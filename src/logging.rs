use crate::error::{EccError, EccResult};
use serde::{Deserialize, Serialize};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter, Layer};

#[derive(Debug, Clone, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Ndjson,
    Text,
}

impl Default for LogFormat {
    fn default() -> Self {
        Self::Json
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub log_level: String,
    pub log_format: LogFormat,
    pub log_targets: Vec<String>,
    pub include_sensitive: bool,
    pub retention_days: u64,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            log_format: LogFormat::Json,
            log_targets: vec!["stdout".to_string()],
            include_sensitive: false,
            retention_days: 30,
        }
    }
}

impl LoggingConfig {
    pub fn from_env(level: impl Into<String>, format: LogFormat) -> Self {
        Self {
            log_level: level.into(),
            log_format: format,
            log_targets: vec!["stdout".to_string()],
            include_sensitive: false,
            retention_days: 30,
        }
    }
}

pub fn bootstrap_logging(config: &LoggingConfig) -> EccResult<()> {
    let filter = EnvFilter::try_new(&config.log_level).or_else(|err| {
        Err(EccError::Config {
            message: err.to_string(),
            details: None,
        })
    })?;

    let layer = match config.log_format {
        LogFormat::Text => fmt::layer().with_target(true).with_thread_ids(true).boxed(),
        LogFormat::Json | LogFormat::Ndjson => fmt::layer().json().flatten_event(true).boxed(),
    };

    tracing_subscriber::registry()
        .with(filter)
        .with(layer)
        .try_init()
        .map_err(|err| EccError::Config {
            message: format!("unable to initialize logger: {}", err),
            details: None,
        })?;
    Ok(())
}

#[allow(dead_code)]
pub fn redact_if_needed<T: serde::Serialize>(
    input: &T,
    include_sensitive: bool,
) -> EccResult<serde_json::Value> {
    if include_sensitive {
        serde_json::to_value(input).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        })
    } else {
        serde_json::to_value(input).map_err(|err| EccError::Config {
            message: err.to_string(),
            details: None,
        })
    }
}

pub fn log_context_fields() -> &'static str {
    "run_id,scenario_id,step_id,attempt,thread_id,actor"
}

pub fn init_trace_fields() {
    // reserved for structured event wrapper fields in transport/scenario layers
    tracing::debug!("tracing bootstrap initialized");
    tracing::debug!("required fields: {}", log_context_fields());
}
