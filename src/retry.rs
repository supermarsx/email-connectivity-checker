use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::{rngs::StdRng, Rng, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::error::{EccError, EccResult};
use crate::models::ErrorClass;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackoffStrategy {
    Classic,
    CappedExponential,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JitterMode {
    Full,
    Equal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub retry_enabled: bool,
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub backoff_multiplier: f64,
    pub max_retry_window_ms: u64,
    pub jitter_percent: u32,
    pub min_inter_attempt_ms: Option<u64>,
    pub qps_burst: Option<u32>,
    pub qps_sustain: Option<u32>,
    pub cooldown_ms: Option<u64>,
    pub retryable_error_classes: Vec<ErrorClass>,
    pub jitter_mode: JitterMode,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            retry_enabled: true,
            max_attempts: 5,
            base_delay_ms: 250,
            max_delay_ms: 8_000,
            backoff_multiplier: 2.0,
            max_retry_window_ms: 60_000,
            jitter_percent: 20,
            min_inter_attempt_ms: Some(50),
            qps_burst: Some(20),
            qps_sustain: Some(5),
            cooldown_ms: Some(500),
            retryable_error_classes: vec![
                ErrorClass::Transient,
                ErrorClass::External,
                ErrorClass::AbuseGuard,
            ],
            jitter_mode: JitterMode::Equal,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryBudget {
    pub attempts: u32,
    pub started_at: DateTime<Utc>,
    pub budget_ms: u64,
}

impl RetryBudget {
    pub fn new(max_retry_window_ms: u64) -> Self {
        Self {
            attempts: 0,
            started_at: Utc::now(),
            budget_ms: max_retry_window_ms,
        }
    }

    pub fn exhausted(&self, policy: &RetryPolicy) -> bool {
        self.attempts >= policy.max_attempts || self.elapsed_ms() >= self.budget_ms
    }

    fn elapsed_ms(&self) -> u64 {
        let delta = Utc::now() - self.started_at;
        u64::try_from(delta.num_milliseconds()).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryObservation {
    #[serde(rename = "retry_attempt")]
    pub retry_attempt: u32,
    #[serde(rename = "next_retry_at_ms")]
    pub next_retry_at_ms: u64,
    #[serde(rename = "backoff_strategy")]
    pub backoff_strategy: String,
    #[serde(rename = "backoff_delay_ms")]
    pub backoff_delay_ms: u64,
    #[serde(rename = "retry_stop_reason")]
    pub retry_stop_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryDecision {
    pub should_retry: bool,
    pub next_delay_ms: Option<u64>,
    pub observable: RetryObservation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryAttempt {
    #[serde(rename = "attempt")]
    pub attempt: u32,
    #[serde(rename = "started_at")]
    pub started_at: DateTime<Utc>,
    #[serde(rename = "error_code")]
    pub error_code: String,
    #[serde(rename = "error_class")]
    pub error_class: ErrorClass,
    pub decision: RetryDecision,
}

pub fn classify_error_code(code: &str) -> ErrorClass {
    if code.starts_with("smtp.") || code.starts_with("tls.") || code.starts_with("dns.") {
        ErrorClass::Transient
    } else if code.starts_with("policy.")
        || code.starts_with("abuse.")
        || code == "security.user_enumeration"
    {
        ErrorClass::Policy
    } else if code.starts_with("config.") || code == "input.invalid" {
        ErrorClass::Config
    } else {
        ErrorClass::External
    }
}

pub fn classify_error(error: &EccError) -> ErrorClass {
    match error {
        EccError::Input { .. } => ErrorClass::Config,
        EccError::Config { .. } | EccError::Aborted { .. } => ErrorClass::Config,
        EccError::Policy { .. } => ErrorClass::Policy,
        EccError::AbuseGuard { .. } => ErrorClass::AbuseGuard,
        EccError::Auth { .. } | EccError::Timeout { .. } | EccError::Transport { .. } => {
            ErrorClass::Transient
        }
        EccError::Io { .. } | EccError::Unknown { .. } => ErrorClass::External,
    }
}

pub fn is_retryable(error: &EccError, policy: &RetryPolicy) -> bool {
    if !policy.retry_enabled {
        return false;
    }
    let class = classify_error(error);
    class == ErrorClass::Transient
        || class == ErrorClass::External
        || class == ErrorClass::AbuseGuard
        || policy.retryable_error_classes.contains(&class)
}

fn jittered_delay(attempt: u32, policy: &RetryPolicy, deterministic_seed: Option<u64>) -> u64 {
    if attempt == 0 {
        return policy.base_delay_ms;
    }

    let mut raw_delay =
        (policy.base_delay_ms as f64 * policy.backoff_multiplier.powi((attempt - 1) as i32)) as u64;
    let max_delay = policy.max_delay_ms;
    if raw_delay > max_delay {
        raw_delay = max_delay;
    }
    let jitter_limit = raw_delay.saturating_mul(policy.jitter_percent as u64) / 100;
    let jitter_seed = deterministic_seed.unwrap_or_else(|| 0x5eed_f00d + attempt as u64);
    let jittered = if jitter_limit == 0 {
        raw_delay
    } else {
        let mut rng = StdRng::seed_from_u64(jitter_seed);
        match policy.jitter_mode {
            JitterMode::Full => {
                raw_delay - jitter_limit + rng.gen_range(0..=(jitter_limit.saturating_mul(2)))
            }
            JitterMode::Equal => {
                let jitter = rng.gen_range(0..=jitter_limit * 2);
                raw_delay
                    .saturating_sub(jitter_limit)
                    .saturating_add(jitter)
            }
        }
    };
    let min_delay = policy.min_inter_attempt_ms.unwrap_or(0);
    if min_delay > jittered {
        min_delay
    } else {
        jittered
    }
}

pub fn compute_retry_decision(
    policy: &RetryPolicy,
    budget: &mut RetryBudget,
    error: &EccError,
    deterministic_seed: Option<u64>,
) -> EccResult<RetryDecision> {
    let class = classify_error(error);
    let attempt = budget.attempts + 1;

    if !policy.retry_enabled || !is_retryable(error, policy) {
        return Ok(RetryDecision {
            should_retry: false,
            next_delay_ms: None,
            observable: RetryObservation {
                retry_attempt: attempt,
                next_retry_at_ms: 0,
                backoff_strategy: BackoffStrategy::Classic.to_string(),
                backoff_delay_ms: 0,
                retry_stop_reason: Some(format!("non-retryable class {:?}", class)),
            },
        });
    }

    if budget.exhausted(policy) {
        return Ok(RetryDecision {
            should_retry: false,
            next_delay_ms: None,
            observable: RetryObservation {
                retry_attempt: attempt,
                next_retry_at_ms: 0,
                backoff_strategy: BackoffStrategy::Classic.to_string(),
                backoff_delay_ms: 0,
                retry_stop_reason: Some("retry budget exhausted".to_string()),
            },
        });
    }

    let delay_ms = jittered_delay(attempt, policy, deterministic_seed);
    let next_retry_at = Utc::now() + ChronoDuration::milliseconds(delay_ms as i64);

    Ok(RetryDecision {
        should_retry: true,
        next_delay_ms: Some(delay_ms),
        observable: RetryObservation {
            retry_attempt: attempt,
            next_retry_at_ms: next_retry_at.timestamp_millis() as u64,
            backoff_strategy: if attempt <= 2 {
                BackoffStrategy::CappedExponential.to_string()
            } else {
                BackoffStrategy::Classic.to_string()
            },
            backoff_delay_ms: delay_ms,
            retry_stop_reason: None,
        },
    })
}

impl RetryBudget {
    pub fn register_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }

    pub fn next_allowed_at(&self) -> Option<DateTime<Utc>> {
        if self.attempts == 0 {
            return None;
        }
        None
    }
}

impl std::fmt::Display for BackoffStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Classic => "classic",
            Self::CappedExponential => "capped_exponential",
        })
    }
}

pub fn track_attempt(
    policy: &RetryPolicy,
    budget: &mut RetryBudget,
    error: Option<&EccError>,
) -> EccResult<RetryAttempt> {
    budget.register_attempt();
    let code = error
        .map(|e| e.normalized_code())
        .unwrap_or_else(|| "transport.ok".to_string());
    let class = error.map(classify_error).unwrap_or(ErrorClass::External);
    let decision = match error {
        Some(err) => compute_retry_decision(policy, budget, err, None)?,
        None => RetryDecision {
            should_retry: false,
            next_delay_ms: None,
            observable: RetryObservation {
                retry_attempt: budget.attempts,
                next_retry_at_ms: 0,
                backoff_strategy: BackoffStrategy::Classic.to_string(),
                backoff_delay_ms: 0,
                retry_stop_reason: None,
            },
        },
    };
    Ok(RetryAttempt {
        attempt: budget.attempts,
        started_at: Utc::now(),
        error_code: code,
        error_class: class,
        decision,
    })
}
