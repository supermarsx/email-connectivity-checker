use tokio::io::AsyncWriteExt;

use super::{
    AttemptMetadata, ConnectionState, ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};
use crate::config::TransportProfile;
use crate::transport::tcp::{connect, read_banner, read_line, BannerResult, TcpConnectConfig};

#[derive(Debug, Clone)]
pub struct ImapProbeConfig {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
    pub transport: TransportProfile,
}

impl Default for ImapProbeConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 143,
            timeout_ms: 4_000,
            retry: RetryPolicy::default(),
            transport: TransportProfile::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImapProbeResult {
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

impl ImapProbeResult {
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

pub async fn probe(config: &ImapProbeConfig) -> ImapProbeResult {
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
            return ImapProbeResult {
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
            return ImapProbeResult {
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

    if let Err(err) = stream.write_all(b"A001 CAPABILITY\r\n").await {
        return ImapProbeResult::failure(
            QueryStatus::ProtocolError,
            ErrorClass::Transient,
            err.to_string(),
            attempts,
        );
    }

    let mut lines = Vec::new();
    loop {
        let line = match read_line(&mut stream, config.timeout_ms).await {
            Ok(line) => line,
            Err(err) => {
                return ImapProbeResult::failure(
                    QueryStatus::Timeout,
                    ErrorClass::Transient,
                    err.to_string(),
                    attempts,
                );
            }
        };

        let trimmed = line.trim_end();
        if trimmed.starts_with("a001 ") || trimmed.starts_with("A001 ") {
            if !trimmed.to_uppercase().contains("OK") {
                return ImapProbeResult::failure(
                    QueryStatus::ProtocolError,
                    ErrorClass::Policy,
                    trimmed.to_string(),
                    attempts,
                );
            }
            break;
        }

        if trimmed.starts_with("* CAPABILITY") {
            lines.push(trimmed.to_string());
        }
    }

    let capabilities = parse_imap_capabilities(&lines);
    ImapProbeResult {
        query_status: QueryStatus::Success,
        ttl: None,
        raw_txt: lines,
        error_class: Some(ErrorClass::Success),
        connection_state: ConnectionState::CapabilityParse,
        attempts,
        greeting: Some(greeting),
        capabilities,
        metadata: ProbeMetadata::default(),
    }
}

fn parse_imap_capabilities(lines: &[String]) -> Vec<String> {
    let mut capabilities = Vec::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("* CAPABILITY ") {
            capabilities.extend(rest.split_whitespace().map(|value| value.to_string()));
        }
    }
    capabilities.sort_unstable();
    capabilities.dedup();
    capabilities
}
