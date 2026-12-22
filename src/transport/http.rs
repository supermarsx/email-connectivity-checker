use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, Duration};
use url::Url;

use super::{
    now_ms, AttemptMetadata, ConnectionState, ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};
use crate::config::TransportProfile;
use crate::transport::parser::parse_headers;
use crate::transport::tcp::{connect, TcpConnectConfig};
use crate::transport::tls::{connect as tls_connect, TlsSessionMetadata};

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub url: String,
    pub method: String,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub transport: TransportProfile,
}

impl Default for HttpRequest {
    fn default() -> Self {
        Self {
            url: String::new(),
            method: "GET".to_string(),
            timeout_ms: 4_000,
            retry: RetryPolicy::default(),
            headers: Vec::new(),
            body: None,
            transport: TransportProfile::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpProbeResult {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub status_code: Option<u16>,
    pub status_text: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body_snippet: Option<String>,
    pub tls_metadata: Option<TlsSessionMetadata>,
    pub metadata: ProbeMetadata,
}

impl HttpProbeResult {
    fn fail(
        status: QueryStatus,
        class: ErrorClass,
        reason: String,
        state: ConnectionState,
        attempts: Vec<AttemptMetadata>,
    ) -> Self {
        Self {
            query_status: status,
            ttl: None,
            raw_txt: vec![reason],
            error_class: Some(class),
            connection_state: state,
            attempts,
            status_code: None,
            status_text: None,
            headers: Vec::new(),
            body_snippet: None,
            tls_metadata: None,
            metadata: ProbeMetadata::default(),
        }
    }
}

pub async fn probe(request: HttpRequest) -> HttpProbeResult {
    if request.url.trim().is_empty() {
        return HttpProbeResult::fail(
            QueryStatus::ProtocolError,
            ErrorClass::Config,
            "http.url.empty".to_string(),
            ConnectionState::Failed,
            Vec::new(),
        );
    }

    let parsed = match Url::parse(&request.url) {
        Ok(url) => url,
        Err(err) => {
            return HttpProbeResult::fail(
                QueryStatus::ProtocolError,
                ErrorClass::Config,
                err.to_string(),
                ConnectionState::Failed,
                Vec::new(),
            );
        }
    };

    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let host = parsed.host_str().unwrap_or_default().to_string();
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = path_and_query(&parsed);
    let payload = build_request(
        &parsed,
        &request.method,
        &request.headers,
        &path,
        request.body.as_deref(),
    );

    let mut tcp = connect(&TcpConnectConfig {
        host: host.clone(),
        port,
        timeout_ms: request.timeout_ms,
        retry: request.retry,
        transport: request.transport.clone(),
    })
    .await;

    if tcp.stream.is_none() {
        return HttpProbeResult {
            query_status: tcp.result.query_status,
            ttl: None,
            raw_txt: tcp.result.raw_txt,
            error_class: tcp.result.error_class,
            connection_state: tcp.result.connection_state,
            attempts: tcp.result.attempts,
            status_code: None,
            status_text: None,
            headers: Vec::new(),
            body_snippet: None,
            tls_metadata: None,
            metadata: ProbeMetadata::default(),
        };
    }

    let mut attempts = tcp.result.attempts.clone();
    let mut stream = tcp.stream.take();

    if is_https {
        let (tls_result, tls_session) = tls_connect(
            stream.take().unwrap(),
            &host,
            request.timeout_ms,
            single_attempt_retry(request.retry),
        )
        .await;
        attempts.extend(tls_result.attempts);
        let tls_stream = match tls_session {
            Some(session) => session.stream,
            None => {
                return HttpProbeResult {
                    query_status: tls_result.query_status,
                    ttl: None,
                    raw_txt: tls_result.raw_txt,
                    error_class: tls_result.error_class,
                    connection_state: tls_result.connection_state,
                    attempts,
                    status_code: None,
                    status_text: None,
                    headers: Vec::new(),
                    body_snippet: None,
                    tls_metadata: Some(tls_result.metadata.clone()),
                    metadata: ProbeMetadata::default(),
                };
            }
        };
        return send_http_request(
            request.timeout_ms,
            tls_stream,
            &payload,
            Some(tls_result.metadata),
            attempts,
        )
        .await;
    }

    send_http_request(
        request.timeout_ms,
        stream.take().unwrap(),
        &payload,
        None,
        attempts,
    )
    .await
}

async fn send_http_request<S>(
    timeout_ms: u64,
    mut stream: S,
    request: &[u8],
    tls_metadata: Option<TlsSessionMetadata>,
    mut attempts: Vec<AttemptMetadata>,
) -> HttpProbeResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let write_start = now_ms();
    if let Err(err) = timeout(Duration::from_millis(timeout_ms), stream.write_all(request)).await {
        attempts.push(AttemptMetadata::record(
            1,
            ConnectionState::RequestSent,
            write_start,
            timeout_ms,
            now_ms().saturating_sub(write_start),
            Some(err.to_string()),
        ));
        return HttpProbeResult::fail(
            QueryStatus::Timeout,
            ErrorClass::Transient,
            "http_request_write_timeout".to_string(),
            ConnectionState::RequestSent,
            attempts,
        );
    }

    let read_start = now_ms();
    let mut buf = vec![0_u8; 64 * 1024];
    let n = match timeout(Duration::from_millis(timeout_ms), stream.read(&mut buf)).await {
        Ok(Ok(size)) => size,
        Ok(Err(err)) => {
            attempts.push(AttemptMetadata::record(
                1,
                ConnectionState::ResponseRead,
                read_start,
                timeout_ms,
                now_ms().saturating_sub(read_start),
                Some(err.to_string()),
            ));
            return HttpProbeResult::fail(
                QueryStatus::ProtocolError,
                ErrorClass::Transient,
                err.to_string(),
                ConnectionState::ResponseRead,
                attempts,
            );
        }
        Err(_) => {
            attempts.push(AttemptMetadata::record(
                1,
                ConnectionState::ResponseRead,
                read_start,
                timeout_ms,
                now_ms().saturating_sub(read_start),
                Some("http_response_timeout".to_string()),
            ));
            return HttpProbeResult::fail(
                QueryStatus::Timeout,
                ErrorClass::Transient,
                "http_response_timeout".to_string(),
                ConnectionState::ResponseRead,
                attempts,
            );
        }
    };

    if n == 0 {
        return HttpProbeResult::fail(
            QueryStatus::ProtocolError,
            ErrorClass::Transient,
            "http_response_empty".to_string(),
            ConnectionState::ResponseRead,
            attempts,
        );
    }

    parse_http_payload(&buf[..n], attempts, tls_metadata)
}

fn parse_http_payload(
    bytes: &[u8],
    attempts: Vec<AttemptMetadata>,
    tls_metadata: Option<TlsSessionMetadata>,
) -> HttpProbeResult {
    let payload = String::from_utf8_lossy(bytes).to_string();
    let (head, body) = split_http(&payload);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");

    let mut status_code = None;
    let mut status_text = None;
    if status_line.starts_with("HTTP/") {
        let parts: Vec<_> = status_line.splitn(3, ' ').collect();
        if parts.len() >= 2 {
            status_code = parts[1].parse().ok();
            if let Some(text) = parts.get(2) {
                status_text = Some(text.to_string());
            }
        }
    }

    let headers = lines.collect::<Vec<_>>().join("\r\n");
    let headers = parse_headers(&headers);
    let headers = headers
        .headers
        .into_iter()
        .map(|header| (header.name, header.value))
        .collect::<Vec<_>>();

    let status = if let Some(code) = status_code {
        if code < 400 {
            QueryStatus::Success
        } else {
            QueryStatus::ProtocolError
        }
    } else {
        QueryStatus::ParseError
    };

    let class = match status {
        QueryStatus::Success => ErrorClass::Success,
        QueryStatus::ProtocolError => ErrorClass::Policy,
        _ => ErrorClass::Transient,
    };

    HttpProbeResult {
        query_status: status,
        ttl: None,
        raw_txt: vec![status_line.to_string()],
        error_class: Some(class),
        connection_state: ConnectionState::ResponseRead,
        attempts,
        status_code,
        status_text,
        headers,
        body_snippet: body.map(|body| {
            if body.len() > 1_024 {
                let mut end = 1_024;
                while !body.is_char_boundary(end) {
                    end -= 1;
                }
                body[..end].to_string()
            } else {
                body.to_string()
            }
        }),
        tls_metadata,
        metadata: ProbeMetadata::default(),
    }
}

fn split_http(payload: &str) -> (String, Option<String>) {
    if let Some(idx) = payload.find("\r\n\r\n") {
        let headers = &payload[..idx];
        let body = &payload[idx + 4..];
        (headers.to_string(), Some(body.to_string()))
    } else {
        (payload.to_string(), None)
    }
}

fn path_and_query(url: &Url) -> String {
    let mut path = if url.path().is_empty() {
        "/".to_string()
    } else {
        url.path().to_string()
    };
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    path
}

fn single_attempt_retry(mut retry: RetryPolicy) -> RetryPolicy {
    retry.enabled = false;
    retry.max_attempts = 1;
    retry
}

fn build_request(
    url: &Url,
    method: &str,
    extra_headers: &[(String, String)],
    path: &str,
    body: Option<&str>,
) -> Vec<u8> {
    let method = if method.is_empty() { "GET" } else { method };
    let host = url.host_str().unwrap_or_default();
    let mut request = String::new();
    request.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    request.push_str(&format!("Host: {host}\r\n"));
    request.push_str("User-Agent: ecc-transport/1.0\r\n");
    request.push_str("Accept: */*\r\n");
    request.push_str("Connection: close\r\n");

    for (name, value) in extra_headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        request.push_str("Content-Type: text/xml; charset=utf-8\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.as_bytes().len()));
    }
    request.push_str("\r\n");
    if let Some(body) = body {
        request.push_str(body);
    }
    request.into_bytes()
}
