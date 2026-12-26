use std::collections::HashMap;
use tokio::io::AsyncWriteExt;

use super::{
    classify_io_error, AttemptMetadata, ConnectionState, ErrorClass, ProbeMetadata, QueryStatus,
    RetryPolicy,
};
use crate::config::TransportProfile;
use crate::transport::tcp::{connect, read_line, TcpConnectConfig};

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
    let budget = std::time::Duration::from_millis(config.timeout_ms);

    let exchange = async {
        let greeting = read_reply(&mut stream, config.timeout_ms).await?;
        require_code(&greeting, 220)?;
        let domain = config.helo_domain.trim();
        let domain = if domain.is_empty() {
            "localhost"
        } else {
            domain
        };
        if !domain.bytes().all(|b| b.is_ascii_graphic()) || domain.len() > 255 {
            return Err((
                QueryStatus::ProtocolError,
                ErrorClass::Config,
                "EHLO identity must be a single ASCII hostname or address literal".into(),
            ));
        }
        stream
            .write_all(format!("EHLO {domain}\r\n").as_bytes())
            .await
            .map_err(io_failure)?;
        let capabilities = read_reply(&mut stream, config.timeout_ms).await?;
        require_code(&capabilities, 250)?;
        Ok((greeting.lines.join("\n"), capabilities.lines))
    };
    let (banner, capability_lines) = match tokio::time::timeout(budget, exchange).await {
        Ok(Ok(result)) => result,
        Ok(Err((status, class, note))) => {
            return SmtpProbeResult::fail(status, class, note, ConnectionState::Failed, attempts);
        }
        Err(_) => {
            return SmtpProbeResult::fail(
                QueryStatus::Timeout,
                ErrorClass::Transient,
                "SMTP greeting and EHLO exceeded the exchange timeout".into(),
                ConnectionState::Failed,
                attempts,
            );
        }
    };

    let (extensions, raw_capabilities, auth_mechanisms, supports_starttls) =
        parse_extensions(&capability_lines[1..]);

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

type ProbeFailure = (QueryStatus, ErrorClass, String);

struct Reply {
    code: u16,
    lines: Vec<String>,
}

fn io_failure(error: std::io::Error) -> ProbeFailure {
    let (status, class) = classify_io_error(&error);
    (status, class, error.to_string())
}

fn malformed() -> ProbeFailure {
    (
        QueryStatus::ProtocolError,
        ErrorClass::Policy,
        "Malformed SMTP reply".into(),
    )
}

fn parse_reply_line(line: &str) -> Result<(u16, bool), ProbeFailure> {
    let body = line.strip_suffix("\r\n").ok_or_else(malformed)?;
    let prefix = body.get(..3).ok_or_else(malformed)?;
    if !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed());
    }
    let code = prefix.parse::<u16>().map_err(|_| malformed())?;
    if !(200..=599).contains(&code) {
        return Err(malformed());
    }
    match body.as_bytes().get(3) {
        Some(b'-') => Ok((code, true)),
        None | Some(b' ') => Ok((code, false)),
        _ => Err(malformed()),
    }
}

async fn read_reply(
    stream: &mut tokio::net::TcpStream,
    timeout_ms: u64,
) -> Result<Reply, ProbeFailure> {
    let mut lines = Vec::new();
    let mut expected = None;
    for _ in 0..64 {
        let line = read_line(stream, timeout_ms).await.map_err(io_failure)?;
        let (code, continued) = parse_reply_line(&line)?;
        if expected.is_some_and(|previous| previous != code) {
            return Err(malformed());
        }
        expected = Some(code);
        lines.push(line.trim_end_matches(['\r', '\n']).to_string());
        if !continued {
            return Ok(Reply { code, lines });
        }
    }
    Err((
        QueryStatus::ProtocolError,
        ErrorClass::Policy,
        "SMTP reply exceeds 64 lines".into(),
    ))
}

fn require_code(reply: &Reply, expected: u16) -> Result<(), ProbeFailure> {
    if reply.code == expected {
        return Ok(());
    }
    let (status, class) = match reply.code / 100 {
        4 => (QueryStatus::TemporaryFailure, ErrorClass::Transient),
        5 => (QueryStatus::PermanentFailure, ErrorClass::Permanent),
        _ => (QueryStatus::ProtocolError, ErrorClass::Policy),
    };
    Err((
        status,
        class,
        format!("Expected SMTP {expected}; received {}", reply.code),
    ))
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
        let body = line[4..].trim().to_string();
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn fixture(greeting: &'static [u8], reply: Option<&'static [u8]>) -> SmtpProbeResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(greeting).await.unwrap();
            if let Some(reply) = reply {
                let mut ehlo = [0; 16];
                stream.read_exact(&mut ehlo).await.unwrap();
                assert_eq!(&ehlo, b"EHLO localhost\r\n");
                stream.write_all(reply).await.unwrap();
            }
        });
        let result = probe(&SmtpProbeConfig {
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        })
        .await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn valid_multiline_greeting_and_capabilities() {
        let result = fixture(
            b"220-fixture.example\r\n220 fixture ready\r\n",
            Some(b"250-fixture.example\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"),
        )
        .await;
        assert_eq!(result.query_status, QueryStatus::Success);
        assert!(result.supports_starttls);
        assert_eq!(result.supports_auth, ["PLAIN", "LOGIN"]);
        assert!(!result.extensions.contains_key("FIXTURE.EXAMPLE"));
    }

    #[tokio::test]
    async fn negative_and_malformed_replies_do_not_pass() {
        assert_eq!(
            fixture(b"421 busy\r\n", None).await.query_status,
            QueryStatus::TemporaryFailure
        );
        assert_eq!(
            fixture(b"220 ready\r\n", Some(b"550 unavailable\r\n"))
                .await
                .query_status,
            QueryStatus::PermanentFailure
        );
        assert_eq!(
            fixture(
                b"220 ready\r\n",
                Some(b"250-fixture\r\n550 mixed codes\r\n")
            )
            .await
            .query_status,
            QueryStatus::ProtocolError
        );
        assert_eq!(
            fixture(b"220 ready\r\n", Some(b"250\r\n"))
                .await
                .query_status,
            QueryStatus::Success
        );
    }

    #[test]
    fn rejects_invalid_prefix_without_panicking() {
        assert!(parse_reply_line("éé nonsense\r\n").is_err());
        assert!(parse_reply_line("250 unterminated").is_err());
    }
}
