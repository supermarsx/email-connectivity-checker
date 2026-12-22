use std::io;
use std::pin::Pin;

use openssl::hash::MessageDigest;
use openssl::ssl::{SslConnector, SslMethod};
use openssl::x509::X509;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::{Digest as Sha2Digest, Sha256};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};
use tokio_openssl::SslStream;

use super::{
    classify_io_error, is_retryable, now_ms, retry_delay_ms, AttemptMetadata, ConnectionState,
    ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};

#[derive(Debug, Clone)]
pub struct CertificateMetadata {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub serial: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub san_dns_names: Vec<String>,
    pub sha256: Option<String>,
    pub sha1: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TlsSessionMetadata {
    pub negotiated_protocol: Option<String>,
    pub negotiated_cipher: Option<String>,
    pub certificate: Option<CertificateMetadata>,
}

impl Default for TlsSessionMetadata {
    fn default() -> Self {
        Self {
            negotiated_protocol: None,
            negotiated_cipher: None,
            certificate: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlsConnectResult {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub metadata: TlsSessionMetadata,
}

#[derive(Debug)]
pub struct TlsConnectSession {
    pub stream: TlsStream,
    pub metadata: TlsSessionMetadata,
}

pub type TlsStream = SslStream<TcpStream>;

pub async fn connect(
    connected_stream: TcpStream,
    hostname: &str,
    request_timeout_ms: u64,
    policy: RetryPolicy,
) -> (TlsConnectResult, Option<TlsConnectSession>) {
    let mut attempts = Vec::new();
    let peer = connected_stream.peer_addr().ok();
    let mut existing_stream = Some(connected_stream);

    for attempt in 1..=policy.max_attempts {
        let started_ms = now_ms();
        let stream = if let Some(stream) = existing_stream.take() {
            stream
        } else {
            let Some(peer_addr) = peer else {
                return (
                    TlsConnectResult {
                        query_status: QueryStatus::InternalError,
                        ttl: None,
                        raw_txt: vec!["missing_peer_addr".to_string()],
                        error_class: Some(ErrorClass::Config),
                        connection_state: ConnectionState::Failed,
                        attempts,
                        metadata: TlsSessionMetadata::default(),
                    },
                    None,
                );
            };
            match TcpStream::connect(peer_addr).await {
                Ok(v) => v,
                Err(err) => {
                    attempts.push(AttemptMetadata::record(
                        attempt,
                        ConnectionState::Failed,
                        started_ms,
                        request_timeout_ms,
                        now_ms().saturating_sub(started_ms),
                        Some(err.to_string()),
                    ));
                    if attempt < policy.max_attempts && policy.enabled {
                        let delay = retry_delay_ms(&policy, attempt);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        continue;
                    }
                    return (
                        TlsConnectResult {
                            query_status: QueryStatus::Timeout,
                            ttl: None,
                            raw_txt: vec![err.to_string()],
                            error_class: Some(ErrorClass::Transient),
                            connection_state: ConnectionState::Failed,
                            attempts,
                            metadata: TlsSessionMetadata::default(),
                        },
                        None,
                    );
                }
            }
        };

        let handshake = do_tls_connect(stream, hostname, request_timeout_ms);
        match timeout(Duration::from_millis(request_timeout_ms), handshake).await {
            Ok(Ok(tls_stream)) => {
                let metadata = read_session_metadata(&tls_stream);
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::TlsHandshaking,
                    started_ms,
                    request_timeout_ms,
                    now_ms().saturating_sub(started_ms),
                    Some("tls_handshake_ok".to_string()),
                ));
                return (
                    TlsConnectResult {
                        query_status: QueryStatus::Success,
                        ttl: None,
                        raw_txt: vec![format!("tls_handshake_ok:{hostname}")],
                        error_class: Some(ErrorClass::Success),
                        connection_state: ConnectionState::TlsHandshaking,
                        attempts,
                        metadata: metadata.clone(),
                    },
                    Some(TlsConnectSession {
                        stream: tls_stream,
                        metadata,
                    }),
                );
            }
            Ok(Err(err)) => {
                let (status, class) = classify_io_error(&err);
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Failed,
                    started_ms,
                    request_timeout_ms,
                    now_ms().saturating_sub(started_ms),
                    Some(err.to_string()),
                ));
                if policy.enabled && attempt < policy.max_attempts && is_retryable(class) {
                    let delay = retry_delay_ms(&policy, attempt);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    continue;
                }
                return (
                    TlsConnectResult {
                        query_status: status,
                        ttl: None,
                        raw_txt: vec![err.to_string()],
                        error_class: Some(class),
                        connection_state: ConnectionState::Failed,
                        attempts,
                        metadata: TlsSessionMetadata::default(),
                    },
                    None,
                );
            }
            Err(_) => {
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Failed,
                    started_ms,
                    request_timeout_ms,
                    now_ms().saturating_sub(started_ms),
                    Some("tls_handshake_timeout".to_string()),
                ));
                if policy.enabled && attempt < policy.max_attempts {
                    let delay = retry_delay_ms(&policy, attempt);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    continue;
                }
                return (
                    TlsConnectResult {
                        query_status: QueryStatus::Timeout,
                        ttl: None,
                        raw_txt: vec!["tls_handshake_timeout".to_string()],
                        error_class: Some(ErrorClass::Transient),
                        connection_state: ConnectionState::Failed,
                        attempts,
                        metadata: TlsSessionMetadata::default(),
                    },
                    None,
                );
            }
        }
    }

    (
        TlsConnectResult {
            query_status: QueryStatus::Timeout,
            ttl: None,
            raw_txt: vec!["tls_handshake_retry_exhausted".to_string()],
            error_class: Some(ErrorClass::Transient),
            connection_state: ConnectionState::Failed,
            attempts,
            metadata: TlsSessionMetadata::default(),
        },
        None,
    )
}

async fn do_tls_connect(
    stream: TcpStream,
    hostname: &str,
    timeout_ms: u64,
) -> io::Result<TlsStream> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
    let connector = builder.build();
    let ssl = connector
        .configure()
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?
        .into_ssl(hostname)
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;

    let mut tls_stream = SslStream::new(ssl, stream)
        .map_err(|err| io::Error::new(io::ErrorKind::Other, err.to_string()))?;
    let mut pinned = Pin::new(&mut tls_stream);
    timeout(Duration::from_millis(timeout_ms), async {
        pinned.as_mut().connect().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls_handshake_timeout"))?
    .map_err(io::Error::other)?;
    Ok(tls_stream)
}

fn read_session_metadata(stream: &TlsStream) -> TlsSessionMetadata {
    let cert = stream
        .ssl()
        .peer_certificate()
        .and_then(|cert| parse_certificate_metadata(&cert));
    TlsSessionMetadata {
        negotiated_protocol: stream
            .ssl()
            .selected_alpn_protocol()
            .map(|value| String::from_utf8_lossy(&value).to_string()),
        negotiated_cipher: stream
            .ssl()
            .current_cipher()
            .map(|cipher| cipher.name().to_string()),
        certificate: cert,
    }
}

fn parse_certificate_metadata(cert: &X509) -> Option<CertificateMetadata> {
    let subject = cert
        .subject_name()
        .entries()
        .next()
        .and_then(|entry| entry.data().as_utf8().ok().map(|v| v.to_string()));
    let issuer = cert
        .issuer_name()
        .entries()
        .next()
        .and_then(|entry| entry.data().as_utf8().ok().map(|v| v.to_string()));
    let serial = cert
        .serial_number()
        .to_bn()
        .ok()
        .and_then(|num| num.to_dec_str().ok())
        .map(|num| num.to_string());

    let mut san_dns_names = Vec::new();
    if let Some(alt) = cert.subject_alt_names() {
        for value in alt.iter() {
            if let Some(dns) = value.dnsname() {
                san_dns_names.push(dns.to_string());
            }
        }
    }

    let der = cert.to_der().ok();
    Some(CertificateMetadata {
        subject,
        issuer,
        serial,
        not_before: Some(cert.not_before().to_string()),
        not_after: Some(cert.not_after().to_string()),
        san_dns_names,
        sha256: der
            .as_ref()
            .and_then(|value| hash_message_digest(value, MessageDigest::sha256())),
        sha1: der
            .as_ref()
            .and_then(|value| hash_message_digest(value, MessageDigest::sha1())),
    })
}

fn hash_message_digest(value: &[u8], algorithm: MessageDigest) -> Option<String> {
    let out = if algorithm == MessageDigest::sha1() {
        let mut hasher = Sha1::new();
        hasher.update(value);
        hasher.finalize().to_vec()
    } else if algorithm == MessageDigest::sha256() {
        let mut hasher = Sha256::new();
        hasher.update(value);
        hasher.finalize().to_vec()
    } else {
        return None;
    };
    Some(out.iter().map(|value| format!("{value:02x}")).collect())
}
