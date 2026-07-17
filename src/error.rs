use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::models::ErrorClass;

#[derive(Debug, Error, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum EccError {
    #[error("input validation failed: {message}")]
    Input {
        message: String,
        field: Option<String>,
        hint: Option<String>,
    },
    #[error("configuration error: {message}")]
    Config {
        message: String,
        details: Option<String>,
    },
    #[error("io error: {message}")]
    Io {
        message: String,
        details: Option<String>,
    },
    #[error("transport error: {message}")]
    Transport {
        message: String,
        code: Option<String>,
    },
    #[error("authentication error: {message}")]
    Auth {
        message: String,
        code: Option<String>,
    },
    #[error("runtime timeout: {message}")]
    Timeout {
        message: String,
        code: Option<String>,
    },
    #[error("policy blocked: {message}")]
    Policy {
        message: String,
        code: Option<String>,
    },
    #[error("abuse guard triggered: {message}")]
    AbuseGuard {
        message: String,
        code: Option<String>,
        retry_after_ms: Option<u64>,
    },
    #[error("operation aborted: {message}")]
    Aborted { message: String },
    #[error("unexpected runtime error: {message}")]
    Unknown {
        message: String,
        details: Option<String>,
    },
}

pub type EccResult<T> = Result<T, EccError>;

impl From<std::io::Error> for EccError {
    fn from(value: std::io::Error) -> Self {
        Self::Io {
            message: value.to_string(),
            details: Some(value.to_string()),
        }
    }
}

impl EccError {
    pub fn error_class(&self) -> ErrorClass {
        match self {
            Self::Input { .. } | Self::Config { .. } | Self::Aborted { .. } => {
                ErrorClass::Config
            }
            Self::Policy { .. } => ErrorClass::Policy,
            Self::AbuseGuard { .. } => ErrorClass::AbuseGuard,
            Self::Auth { .. } | Self::Timeout { .. } | Self::Transport { .. } => {
                ErrorClass::Transient
            }
            Self::Io { .. } | Self::Unknown { .. } => ErrorClass::External,
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(self.error_class(), ErrorClass::Transient | ErrorClass::External)
    }

    pub fn normalized_code(&self) -> String {
        match self {
            Self::Input { .. } => "input.invalid".to_owned(),
            Self::Config { .. } => "config.invalid".to_owned(),
            Self::Io { .. } => "transport.io_failure".to_owned(),
            Self::Transport { code, .. } => code
                .clone()
                .unwrap_or_else(|| "transport.unclassified".to_owned()),
            Self::Auth { code, .. } => code
                .clone()
                .unwrap_or_else(|| "auth.failure".to_owned()),
            Self::Timeout { code, .. } => {
                code.clone().unwrap_or_else(|| "transport.timeout".to_owned())
            }
            Self::Policy { code, .. } => {
                code.clone().unwrap_or_else(|| "policy.blocked".to_owned())
            }
            Self::AbuseGuard { code, .. } => code
                .clone()
                .unwrap_or_else(|| "policy.abuse_guard".to_owned()),
            Self::Aborted { .. } => "runtime.aborted".to_owned(),
            Self::Unknown { .. } => "external.unknown".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorSource {
    Transport,
    Auth,
    Dns,
    Policy,
    Config,
    UserInput,
    External,
}
