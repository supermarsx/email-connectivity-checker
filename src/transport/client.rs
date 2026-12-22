use std::future::Future;

use crate::config::TransportProfile;

use super::dns::{resolve, DnsRecordType, DnsResolveRequest};
use super::http::{probe as http_probe, HttpRequest};
use super::imap::{probe as imap_probe, ImapProbeConfig};
use super::pop3::{probe as pop3_probe, Pop3ProbeConfig};
use super::smtp::{probe as smtp_probe, SmtpProbeConfig};
use super::tcp::{connect as tcp_connect, TcpConnectConfig};
use super::tls::connect as tls_connect;
use super::{
    PopImapProbeResponse, QueryStatus, RetryPolicy, SmtpProbeResponse, TcpProbe, TransportError,
    TransportResult,
};

#[derive(Debug, Clone)]
pub struct TransportClient {
    profile: TransportProfile,
    retry: RetryPolicy,
    timeout_ms: u64,
}

impl Default for TransportClient {
    fn default() -> Self {
        Self::new(TransportProfile::default())
    }
}

impl TransportClient {
    pub fn new(profile: TransportProfile) -> Self {
        let timeout_ms = profile.default_connect_timeout_ms.unwrap_or(4_000);
        let mut retry = RetryPolicy::default();
        retry.max_attempts = profile.max_attempts.unwrap_or(retry.max_attempts);
        retry.attempt_timeout_ms = timeout_ms;
        Self {
            profile,
            retry,
            timeout_ms,
        }
    }

    pub fn with_profile(profile: TransportProfile) -> Self {
        Self::new(profile)
    }

    pub fn resolve_cname(&self, host: &str) -> TransportResult<Vec<String>> {
        let result = self.block_on(resolve(DnsResolveRequest {
            name: host.to_string(),
            record_types: vec![DnsRecordType::Cname],
            timeout_ms: self
                .profile
                .default_dns_timeout_ms
                .unwrap_or(self.timeout_ms),
            retry: self.retry,
        }));
        if result.query_status != QueryStatus::Success {
            return Err(error_from_status("transport.dns.fail", result.raw_txt));
        }
        Ok(result
            .records
            .into_iter()
            .filter(|record| matches!(record.record_type, DnsRecordType::Cname))
            .map(|record| trim_dns_name(&record.value))
            .collect())
    }

    pub fn resolve_mx(&self, domain: &str) -> TransportResult<Vec<String>> {
        let result = self.block_on(resolve(DnsResolveRequest {
            name: domain.to_string(),
            record_types: vec![DnsRecordType::Mx],
            timeout_ms: self
                .profile
                .default_dns_timeout_ms
                .unwrap_or(self.timeout_ms),
            retry: self.retry,
        }));
        if result.query_status != QueryStatus::Success {
            return Err(error_from_status("transport.dns.fail", result.raw_txt));
        }

        let mut mx = result
            .records
            .into_iter()
            .filter(|record| matches!(record.record_type, DnsRecordType::Mx))
            .filter_map(|record| parse_mx_record(&record.value))
            .collect::<Vec<_>>();
        mx.sort_by_key(|(preference, _)| *preference);
        Ok(mx.into_iter().map(|(_, host)| host).collect())
    }

    pub fn http_get(&self, url: &str) -> TransportResult<String> {
        self.http_request("GET", url, None)
    }

    pub fn http_options(&self, url: &str) -> TransportResult<String> {
        self.http_request("OPTIONS", url, None)
    }

    pub fn http_post(&self, url: &str, body: &str) -> TransportResult<String> {
        self.http_request("POST", url, Some(body.to_string()))
    }

    pub fn probe_tcp_tls(&self, host: &str, port: u16) -> TransportResult<TcpProbe> {
        let mut tcp = self.block_on(tcp_connect(&TcpConnectConfig {
            host: host.to_string(),
            port,
            timeout_ms: self.timeout_ms,
            retry: self.retry,
            transport: self.profile.clone(),
        }));
        let Some(stream) = tcp.stream.take() else {
            return Ok(TcpProbe::unavailable(host, port));
        };

        let tls_retry = single_attempt_retry(self.retry);
        let (tls_result, session) =
            self.block_on(tls_connect(stream, host, self.timeout_ms, tls_retry));
        let Some(session) = session else {
            let _ = tls_result;
            return Ok(TcpProbe {
                host: host.to_string(),
                port,
                reachable: true,
                tls_negotiated: false,
                tls_version: None,
                cert_common_name: None,
            });
        };
        Ok(TcpProbe {
            host: host.to_string(),
            port,
            reachable: true,
            tls_negotiated: true,
            tls_version: session.metadata.negotiated_protocol.clone(),
            cert_common_name: session
                .metadata
                .certificate
                .as_ref()
                .and_then(|cert| cert.subject.clone()),
        })
    }

    pub fn probe_smtp(&self, host: &str, port: u16) -> TransportResult<SmtpProbeResponse> {
        let result = self.block_on(smtp_probe(&SmtpProbeConfig {
            host: host.to_string(),
            port,
            timeout_ms: self.timeout_ms,
            retry: self.retry,
            transport: self.profile.clone(),
            ..SmtpProbeConfig::default()
        }));
        if result.query_status != QueryStatus::Success {
            return Err(error_from_status("transport.smtp.fail", result.raw_txt));
        }
        Ok(SmtpProbeResponse {
            host: host.to_string(),
            port,
            banner: result.banner.clone(),
            capabilities: result.capabilities.clone(),
            tls_available: result.supports_starttls,
            auth_mechanisms: result.supports_auth.clone(),
            response_code: response_code(result.banner.as_deref()),
            raw: result.raw_txt.join("\n"),
        })
    }

    pub fn probe_imap_noop(&self, host: &str, port: u16) -> TransportResult<PopImapProbeResponse> {
        let result = self.block_on(imap_probe(&ImapProbeConfig {
            host: host.to_string(),
            port,
            timeout_ms: self.timeout_ms,
            retry: self.retry,
            transport: self.profile.clone(),
        }));
        if result.query_status != QueryStatus::Success {
            return Err(error_from_status("transport.imap.fail", result.raw_txt));
        }
        Ok(PopImapProbeResponse {
            host: host.to_string(),
            port,
            banner: result.greeting,
            capabilities: result.capabilities.clone(),
            tls_available: result
                .capabilities
                .iter()
                .any(|cap| cap.eq_ignore_ascii_case("STARTTLS")),
            response_code: None,
        })
    }

    pub fn probe_pop3_noop(&self, host: &str, port: u16) -> TransportResult<PopImapProbeResponse> {
        let result = self.block_on(pop3_probe(&Pop3ProbeConfig {
            host: host.to_string(),
            port,
            timeout_ms: self.timeout_ms,
            retry: self.retry,
            transport: self.profile.clone(),
        }));
        if result.query_status != QueryStatus::Success {
            return Err(error_from_status("transport.pop3.fail", result.raw_txt));
        }
        Ok(PopImapProbeResponse {
            host: host.to_string(),
            port,
            banner: result.greeting.clone(),
            capabilities: result.capabilities.clone(),
            tls_available: result
                .capabilities
                .iter()
                .any(|cap| cap.eq_ignore_ascii_case("STLS")),
            response_code: response_code(result.greeting.as_deref()),
        })
    }

    fn http_request(
        &self,
        method: &str,
        url: &str,
        body: Option<String>,
    ) -> TransportResult<String> {
        let result = self.block_on(http_probe(HttpRequest {
            url: url.to_string(),
            method: method.to_string(),
            timeout_ms: self.timeout_ms,
            retry: self.retry,
            body,
            transport: self.profile.clone(),
            ..HttpRequest::default()
        }));
        if result.query_status != QueryStatus::Success {
            return Err(error_from_status("transport.http.fail", result.raw_txt));
        }
        Ok(result.body_snippet.unwrap_or_default())
    }

    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .expect("transport runtime")
            .block_on(future)
    }
}

fn single_attempt_retry(mut retry: RetryPolicy) -> RetryPolicy {
    retry.enabled = false;
    retry.max_attempts = 1;
    retry
}

fn error_from_status(code: &'static str, raw: Vec<String>) -> TransportError {
    let message = if raw.is_empty() {
        code.to_string()
    } else {
        raw.join("; ")
    };
    TransportError::new(code, message)
}

fn trim_dns_name(value: &str) -> String {
    value.trim().trim_end_matches('.').to_string()
}

fn parse_mx_record(value: &str) -> Option<(u16, String)> {
    let mut parts = value.split_whitespace();
    let preference = parts.next()?.parse::<u16>().ok()?;
    let host = parts.next()?;
    Some((preference, trim_dns_name(host)))
}

fn response_code(line: Option<&str>) -> Option<u16> {
    line.and_then(|line| line.get(..3))
        .and_then(|code| code.parse().ok())
}
