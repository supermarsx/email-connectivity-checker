use std::collections::HashMap;
use tokio::io::AsyncWriteExt;

use super::{
    AttemptMetadata, ConnectionState, ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};
use crate::config::TransportProfile;
use crate::transport::tcp::{connect, read_banner, read_line, BannerResult, TcpConnectConfig};

#[derive(Debug, Clone)]
pub struct SmtpProbeConfig {
    pub host: String,
    pub port: u16,
    pub helo_domain: String,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
    pub transport: TransportProfile,
}

impl Default for SmtpProbeConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 25,
            helo_domain: "localhost".to_string(),
            timeout_ms: 4_000,
            retry: RetryPolicy::default(),
            transport: TransportProfile::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SmtpProbeResult {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub banner: Option<String>,
    pub capabilities: Vec<String>,
    pub extensions: HashMap<String, Vec<String>>,
    pub supports_starttls: bool,
    pub supports_auth: Vec<String>,
    pub metadata: ProbeMetadata,
}

impl SmtpProbeResult {
    fn fail(
        status: QueryStatus,
        class: ErrorClass,
        note: String,
        state: ConnectionState,
        attempts: Vec<AttemptMetadata>,
    ) -> Self {
        Self {
            query_status: status,
            ttl: None,
            raw_txt: vec![note],
            error_class: Some(class),
            connection_state: state,
            attempts,
            banner: None,
            capabilities: Vec::new(),
            extensions: HashMap::new(),
            supports_starttls: false,
            supports_auth: Vec::new(),
            metadata: ProbeMetadata::default(),
        }
    }
}

pub async fn probe(config: &SmtpProbeConfig) -> SmtpProbeResult {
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
    if tcp.stream.is_none() {
        return SmtpProbeResult {
            query_status: tcp.result.query_status,
            ttl: None,
            raw_txt: tcp.result.raw_txt,
            error_class: tcp.result.error_class,
            connection_state: tcp.result.connection_state,
            attempts,
            banner: None,
            capabilities: Vec::new(),
            extensions: HashMap::new(),
            supports_starttls: false,
            supports_auth: Vec::new(),
            metadata: ProbeMetadata::default(),
        };
    }

    let mut stream = tcp.stream.unwrap();
    let banner = match read_banner(&mut stream, config.timeout_ms).await {
        BannerResult {
            query_status: QueryStatus::Success,
            banner: Some(line),
            attempts: banner_attempts,
            ..
        } => {
            attempts.extend(banner_attempts);
            line
        }
        other => {
            attempts.extend(other.attempts);
            return SmtpProbeResult {
                query_status: other.query_status,
                ttl: None,
                raw_txt: other.raw_txt,
                error_class: other.error_class,
                connection_state: other.connection_state,
                attempts,
                banner: other.banner,
                capabilities: Vec::new(),
                extensions: HashMap::new(),
                supports_starttls: false,
                supports_auth: Vec::new(),
                metadata: ProbeMetadata::default(),
            };
        }
    };

    let domain = if config.helo_domain.trim().is_empty() {
        "localhost".to_string()
    } else {
        config.helo_domain.clone()
    };

    let ehlo_cmd = format!("EHLO {domain}\r\n");
    if let Err(err) = stream.write_all(ehlo_cmd.as_bytes()).await {
        return SmtpProbeResult::fail(
            QueryStatus::ProtocolError,
            ErrorClass::Transient,
            err.to_string(),
            ConnectionState::Failed,
            attempts,
        );
    }

    let mut capability_lines = Vec::new();
    loop {
        match read_line(&mut stream, config.timeout_ms).await {
            Ok(line) => {
                let trimmed = line.trim_end().to_string();
                if trimmed.len() >= 4 && matches!(trimmed.as_bytes()[3], b' ') {
                    capability_lines.push(trimmed.clone());
                    break;
                }
                capability_lines.push(trimmed);
            }
            Err(err) => {
                return SmtpProbeResult::fail(
                    QueryStatus::Timeout,
                    ErrorClass::Transient,
                    err.to_string(),
                    ConnectionState::Failed,
                    attempts,
                );
            }
        }
    }

    let (extensions, raw_capabilities, auth_mechanisms, supports_starttls) =
        parse_extensions(&capability_lines);

    SmtpProbeResult {
        query_status: QueryStatus::Success,
        ttl: None,
        raw_txt: capability_lines,
        error_class: Some(ErrorClass::Success),
        connection_state: ConnectionState::CapabilityParse,
        attempts,
        banner: Some(banner),
        capabilities: raw_capabilities,
        extensions,
        supports_starttls,
        supports_auth: auth_mechanisms,
        metadata: ProbeMetadata::default(),
    }
}

fn parse_extensions(
    lines: &[String],
) -> (HashMap<String, Vec<String>>, Vec<String>, Vec<String>, bool) {
    let mut extensions = HashMap::new();
    let mut capabilities = Vec::new();
    let mut auth = Vec::new();

    for line in lines {
        if line.len() < 5 {
            continue;
        }
        let mut body = line[4..].trim().to_string();
        if let Some((feature, values)) = body.split_once(' ') {
            let feature = feature.to_ascii_uppercase();
            let parsed_values = values
                .split_whitespace()
                .map(|v| v.to_string())
                .collect::<Vec<_>>();
            if feature == "AUTH" {
                auth.extend(parsed_values.clone());
            }
            capabilities.push(feature.clone());
            extensions.insert(feature, parsed_values);
        } else {
            let feature = body.to_ascii_uppercase();
            capabilities.push(feature.clone());
            extensions.insert(feature, Vec::new());
        }
    }

    let supports_starttls = extensions.contains_key("STARTTLS");
    (extensions, capabilities, auth, supports_starttls)
}

pub fn parse_smtp_capabilities(lines: &[String]) -> Vec<String> {
    let mut caps = Vec::new();
    for line in lines {
        if line.len() < 5 {
            continue;
        }
        let rest = &line[4..];
        let body = rest.trim();
        for token in body.split_whitespace() {
            if token.eq_ignore_ascii_case("AUTH") {
                continue;
            }
            let token = token.trim().to_string();
            if !token.is_empty() {
                caps.push(token);
            }
        }
    }
    caps.sort_unstable();
    caps.dedup();
    caps
}
