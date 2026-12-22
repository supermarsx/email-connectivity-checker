use tokio::io::AsyncWriteExt;

use super::{
    AttemptMetadata, ConnectionState, ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};
use crate::config::TransportProfile;
use crate::transport::tcp::{connect, read_banner, read_line, BannerResult, TcpConnectConfig};

#[derive(Debug, Clone)]
pub struct Pop3ProbeConfig {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
    pub transport: TransportProfile,
}

impl Default for Pop3ProbeConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 110,
            timeout_ms: 4_000,
            retry: RetryPolicy::default(),
            transport: TransportProfile::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Pop3ProbeResult {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub greeting: Option<String>,
    pub capabilities: Vec<String>,
    pub metadata: ProbeMetadata,
}

impl Pop3ProbeResult {
    fn failure(
        status: QueryStatus,
        class: ErrorClass,
        note: String,
        attempts: Vec<AttemptMetadata>,
    ) -> Self {
        Self {
            query_status: status,
            ttl: None,
            raw_txt: vec![note],
            error_class: Some(class),
            connection_state: ConnectionState::Failed,
            attempts,
            greeting: None,
            capabilities: Vec::new(),
            metadata: ProbeMetadata::default(),
        }
    }
}

pub async fn probe(config: &Pop3ProbeConfig) -> Pop3ProbeResult {
    let mut attempts = Vec::new();
    let tcp = connect(&TcpConnectConfig {
        host: config.host.clone(),
        port: config.port,
        timeout_ms: config.timeout_ms,
        retry: config.retry,
        transport: config.transport.clone(),
    })
    .await;
    attempts.extend(tcp.result.attempts.clone());

    let mut stream = match tcp.stream {
        Some(stream) => stream,
        None => {
            return Pop3ProbeResult {
                query_status: tcp.result.query_status,
                ttl: None,
                raw_txt: tcp.result.raw_txt,
                error_class: tcp.result.error_class,
                connection_state: tcp.result.connection_state,
                attempts,
                greeting: None,
                capabilities: Vec::new(),
                metadata: ProbeMetadata::default(),
            };
        }
    };

    let greeting = match read_banner(&mut stream, config.timeout_ms).await {
        BannerResult {
            query_status: QueryStatus::Success,
            banner: Some(line),
            ..
        } => line,
        other => {
            attempts.extend(other.attempts);
            return Pop3ProbeResult {
                query_status: other.query_status,
                ttl: None,
                raw_txt: other.raw_txt,
                error_class: other.error_class,
                connection_state: other.connection_state,
                attempts,
                greeting: None,
                capabilities: Vec::new(),
                metadata: ProbeMetadata::default(),
            };
        }
    };

    if let Err(err) = stream.write_all(b"CAPA\r\n").await {
        return Pop3ProbeResult::failure(
            QueryStatus::ProtocolError,
            ErrorClass::Transient,
            err.to_string(),
            attempts,
        );
    }

    let mut capability_lines = Vec::new();
    loop {
        let line = match read_line(&mut stream, config.timeout_ms).await {
            Ok(line) => line.trim_end().to_string(),
            Err(err) => {
                return Pop3ProbeResult::failure(
                    QueryStatus::Timeout,
                    ErrorClass::Transient,
                    err.to_string(),
                    attempts,
                );
            }
        };

        if line == "." {
            break;
        }
        if line.starts_with("+OK") || line.starts_with("-ERR") {
            continue;
        }
        if !line.is_empty() {
            capability_lines.push(line);
        }
    }

    Pop3ProbeResult {
        query_status: QueryStatus::Success,
        ttl: None,
        raw_txt: capability_lines.clone(),
        error_class: Some(ErrorClass::Success),
        connection_state: ConnectionState::CapabilityParse,
        attempts,
        greeting: Some(greeting),
        capabilities: capability_lines,
        metadata: ProbeMetadata::default(),
    }
}
