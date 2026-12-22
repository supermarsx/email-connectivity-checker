pub mod auth;
pub mod client;
pub mod dns;
pub mod http;
pub mod imap;
pub mod parser;
pub mod pop3;
pub mod smtp;
pub mod tcp;
pub mod tls;

use std::time::{SystemTime, UNIX_EPOCH};

pub use self::auth::{
    AuthMechanism, AuthRequest, BasicCredentials, NtlmHandshake, OAuthToken, OidcTokenRequest,
};
pub use self::client::TransportClient;
pub use self::parser::{parse_headers, HeaderField, ParsedHeaders};
pub use self::tls::{CertificateMetadata, TlsConnectResult, TlsConnectSession, TlsSessionMetadata};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryStatus {
    Success,
    NotFound,
    Timeout,
    TemporaryFailure,
    PermanentFailure,
    ProtocolError,
    ParseError,
    InternalError,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    Success,
    Transient,
    Permanent,
    Policy,
    Config,
    External,
    AbuseGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Idle,
    Resolving,
    Connecting,
    TlsHandshaking,
    Connected,
    BannerRead,
    CapabilityParse,
    RequestSent,
    ResponseRead,
    Closed,
    Failed,
}

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub enabled: bool,
    pub max_attempts: u32,
    pub attempt_timeout_ms: u64,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub jitter_percent: u8,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 3,
            attempt_timeout_ms: 4_000,
            base_delay_ms: 250,
            max_delay_ms: 8_000,
            jitter_percent: 20,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AttemptMetadata {
    pub attempt: u32,
    pub state: ConnectionState,
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    pub timeout_ms: u64,
    pub note: Option<String>,
}

impl AttemptMetadata {
    pub fn record(
        attempt: u32,
        state: ConnectionState,
        started_at_ms: u64,
        timeout_ms: u64,
        elapsed_ms: u64,
        note: impl Into<Option<String>>,
    ) -> Self {
        Self {
            attempt,
            state,
            started_at_ms,
            elapsed_ms,
            timeout_ms,
            note: note.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeMetadata {
    pub attempts: Vec<AttemptMetadata>,
}

impl Default for ProbeMetadata {
    fn default() -> Self {
        Self {
            attempts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeResultMetadata {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
}

impl ProbeResultMetadata {
    pub fn success() -> Self {
        Self {
            query_status: QueryStatus::Success,
            ttl: None,
            raw_txt: Vec::new(),
            error_class: Some(ErrorClass::Success),
            connection_state: ConnectionState::Closed,
        }
    }

    pub fn failed(status: QueryStatus, error_class: ErrorClass, state: ConnectionState) -> Self {
        Self {
            query_status: status,
            ttl: None,
            raw_txt: Vec::new(),
            error_class: Some(error_class),
            connection_state: state,
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |v| v.as_millis() as u64)
}

pub fn classify_io_error(error: &std::io::Error) -> (QueryStatus, ErrorClass) {
    use std::io::ErrorKind::*;

    let status = match error.kind() {
        TimedOut => QueryStatus::Timeout,
        ConnectionRefused | ConnectionReset | ConnectionAborted => QueryStatus::TemporaryFailure,
        NotConnected | AddrNotAvailable | NetworkUnreachable | HostUnreachable => {
            QueryStatus::TemporaryFailure
        }
        NotFound => QueryStatus::NotFound,
        PermissionDenied | UnexpectedEof => QueryStatus::PermanentFailure,
        InvalidData | InvalidInput => QueryStatus::ParseError,
        BrokenPipe => QueryStatus::PermanentFailure,
        _ => QueryStatus::InternalError,
    };

    let class = match status {
        QueryStatus::Timeout | QueryStatus::TemporaryFailure => ErrorClass::Transient,
        QueryStatus::NotFound | QueryStatus::ParseError => ErrorClass::Transient,
        QueryStatus::PermanentFailure => ErrorClass::Permanent,
        QueryStatus::ProtocolError => ErrorClass::Policy,
        QueryStatus::InternalError => ErrorClass::External,
        _ => ErrorClass::Config,
    };

    (status, class)
}

pub fn is_retryable(class: ErrorClass) -> bool {
    matches!(class, ErrorClass::Transient | ErrorClass::External)
}

pub fn retry_delay_ms(policy: &RetryPolicy, attempt: u32) -> u64 {
    if !policy.enabled {
        return 0;
    }

    let exp = policy
        .base_delay_ms
        .saturating_mul((1u64 << attempt.min(30)));
    let capped = exp.min(policy.max_delay_ms);
    let jitter = capped.saturating_mul(policy.jitter_percent as u64) / 100;
    capped.saturating_sub(jitter / 2)
}

#[derive(Debug, Clone)]
pub struct TransportError {
    pub code: &'static str,
    pub message: String,
}

impl TransportError {
    pub const fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }
}

impl core::fmt::Display for TransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

pub type TransportResult<T> = core::result::Result<T, TransportError>;

#[derive(Debug, Clone)]
pub struct TcpProbe {
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub tls_negotiated: bool,
    pub tls_version: Option<String>,
    pub cert_common_name: Option<String>,
}

impl TcpProbe {
    pub fn unavailable(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            reachable: false,
            tls_negotiated: false,
            tls_version: None,
            cert_common_name: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SmtpProbeResponse {
    pub host: String,
    pub port: u16,
    pub banner: Option<String>,
    pub capabilities: Vec<String>,
    pub tls_available: bool,
    pub auth_mechanisms: Vec<String>,
    pub response_code: Option<u16>,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct PopImapProbeResponse {
    pub host: String,
    pub port: u16,
    pub banner: Option<String>,
    pub capabilities: Vec<String>,
    pub tls_available: bool,
    pub response_code: Option<u16>,
}
