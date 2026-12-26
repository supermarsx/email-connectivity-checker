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

    if greeting.split_ascii_whitespace().next() != Some("+OK") {
        return Pop3ProbeResult::failure(
            QueryStatus::ProtocolError,
            ErrorClass::Policy,
            format!("POP3 greeting did not accept the connection: {greeting}"),
            attempts,
        );
    }

    if let Err(err) = stream.write_all(b"CAPA\r\n").await {
        return Pop3ProbeResult::failure(
            QueryStatus::ProtocolError,
            ErrorClass::Transient,
            err.to_string(),
            attempts,
        );
    }

    let mut capability_lines = Vec::new();
    let mut first_line = true;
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

        if first_line {
            first_line = false;
            if line.split_ascii_whitespace().next() != Some("+OK") {
                return Pop3ProbeResult::failure(
                    QueryStatus::ProtocolError,
                    ErrorClass::Policy,
                    format!("POP3 CAPA rejected or malformed: {line}"),
                    attempts,
                );
            }
            continue;
        }
        if line == "." {
            break;
        }
        if !line.is_empty() {
            capability_lines.push(
                line.strip_prefix("..")
                    .map_or_else(|| line.clone(), |rest| format!(".{rest}")),
            );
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncReadExt, net::TcpListener};

    #[tokio::test]
    async fn capability_probe_requires_a_positive_protocol_response() {
        for (greeting, response, success) in [
            (
                "+OK ready\r\n",
                "+OK supported\r\nTOP\r\nUIDL\r\n.\r\n",
                true,
            ),
            ("+OK ready\r\n", "-ERR unavailable\r\n", false),
            ("+OK ready\r\n", "TOP\r\n.\r\n", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut client, _) = listener.accept().await.unwrap();
                client.write_all(greeting.as_bytes()).await.unwrap();
                let mut command = [0; b"CAPA\r\n".len()];
                client.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"CAPA\r\n");
                client.write_all(response.as_bytes()).await.unwrap();
            });
            let result = probe(&Pop3ProbeConfig {
                host: "127.0.0.1".to_string(),
                port,
                timeout_ms: 1000,
                ..Default::default()
            })
            .await;
            assert_eq!(matches!(result.query_status, QueryStatus::Success), success);
            if success {
                assert_eq!(result.capabilities, vec!["TOP", "UIDL"]);
            }
            server.await.unwrap();
        }
    }
}
