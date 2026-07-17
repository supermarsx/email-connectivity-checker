use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorClass {
    Transient,
    Permanent,
    Policy,
    Config,
    External,
    AbuseGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepStatus {
    Success,
    Warning,
    Fail,
    Skipped,
    Running,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunStatus {
    Success,
    Warning,
    Fail,
    Aborted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepStateKind {
    Discover,
    Authenticate,
    Negotiate,
    Handshake,
    Transaction,
    Assert,
    Teardown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanProbeCap {
    #[serde(rename = "delayed")]
    pub delayed: bool,
    #[serde(rename = "delay_ms")]
    pub delay_ms: u64,
    #[serde(rename = "reason")]
    pub reason: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureObservation {
    pub error_code: String,
    #[serde(rename = "normalized_error_code")]
    pub normalized_error_code: String,
    #[serde(rename = "error_class")]
    pub error_class: ErrorClass,
    #[serde(rename = "first_seen_at")]
    pub first_seen_at: DateTime<Utc>,
    #[serde(rename = "retry_count")]
    pub retry_count: u32,
    #[serde(rename = "retry_until")]
    pub retry_until: Option<DateTime<Utc>>,
    #[serde(rename = "last_attempt_ms")]
    pub last_attempt_ms: u64,
    #[serde(rename = "fallback_path_taken")]
    pub fallback_path_taken: Option<String>,
    #[serde(rename = "decision_summary")]
    pub decision_summary: String,
    #[serde(rename = "first_error_log_id")]
    pub first_error_log_id: Option<String>,
    #[serde(rename = "last_error_log_id")]
    pub last_error_log_id: Option<String>,
    #[serde(rename = "root_error_family")]
    pub root_error_family: Option<String>,
    #[serde(rename = "attempt_id")]
    pub attempt_id: Option<String>,
    #[serde(rename = "trace_id")]
    pub trace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    pub advisory_id: String,
    pub owner: String,
    pub impact: Option<String>,
    pub evidence_required: Option<bool>,
    #[serde(rename = "recommended_fixes")]
    pub recommended_fixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub evidence_id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub path: String,
    pub retention_policy: Option<String>,
    #[serde(rename = "scenario_id")]
    pub scenario_id: Option<String>,
    #[serde(rename = "step_id")]
    pub step_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    #[serde(rename = "step_id")]
    pub step_id: String,
    pub sequence: u32,
    pub name: String,
    #[serde(rename = "state")]
    pub state: StepStateKind,
    pub status: StepStatus,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "duration_ms")]
    pub duration_ms: u64,
    #[serde(default, rename = "protocol")]
    pub protocol: Option<String>,
    pub attempt_id: Option<String>,
    pub trace_id: Option<String>,
    pub actor: Option<String>,
    #[serde(rename = "target_host")]
    pub target_host: Option<String>,
    #[serde(rename = "target_port")]
    pub target_port: Option<u16>,
    #[serde(rename = "protocol_summary")]
    pub protocol_summary: Option<String>,
    #[serde(rename = "resolved_addresses")]
    pub resolved_addresses: Vec<String>,
    #[serde(default)]
    pub inputs: BTreeMap<String, Value>,
    #[serde(default)]
    pub outputs: BTreeMap<String, Value>,
    #[serde(rename = "error_code")]
    pub error_code: Option<String>,
    #[serde(rename = "error_class")]
    pub error_class: Option<ErrorClass>,
    #[serde(rename = "hint_id")]
    pub hint_id: Option<String>,
    #[serde(rename = "retry_count")]
    pub retry_count: u32,
    #[serde(rename = "retry_until")]
    pub retry_until: Option<DateTime<Utc>>,
    #[serde(rename = "human_probe_cap")]
    pub human_probe_cap: Option<HumanProbeCap>,
    #[serde(rename = "failure")]
    pub failure: Option<FailureObservation>,
    #[serde(rename = "first_error_log_id")]
    pub first_error_log_id: Option<String>,
    #[serde(rename = "last_error_log_id")]
    pub last_error_log_id: Option<String>,
    #[serde(rename = "evidence")]
    pub evidence: Vec<String>,
    pub advisories: Vec<Advisory>,
    #[serde(rename = "correlation")]
    pub correlation: StepCorrelation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepCorrelation {
    pub run_id: String,
    #[serde(rename = "scenario_id")]
    pub scenario_id: String,
    pub step_id: String,
    #[serde(rename = "attempt_id")]
    pub attempt_id: Option<String>,
    #[serde(rename = "trace_id")]
    pub trace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    #[serde(rename = "scenario_id")]
    pub scenario_id: String,
    pub suite: String,
    pub name: String,
    pub version: Option<String>,
    pub prerequisites: Vec<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunMetadata {
    pub suites: Vec<String>,
    #[serde(rename = "target_count")]
    pub target_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Run {
    #[serde(rename = "run_id")]
    pub run_id: String,
    #[serde(rename = "tool_version")]
    pub tool_version: String,
    #[serde(rename = "started_at")]
    pub started_at: DateTime<Utc>,
    #[serde(rename = "completed_at")]
    pub completed_at: Option<DateTime<Utc>>,
    pub environment: String,
    #[serde(rename = "requested_by")]
    pub requested_by: Option<String>,
    #[serde(rename = "tenant")]
    pub tenant: Option<String>,
    #[serde(rename = "scenario_id")]
    pub scenario_id: String,
    pub suite: String,
    pub scenario: Option<Scenario>,
    pub status: RunStatus,
    pub steps: Vec<StepRecord>,
    #[serde(rename = "metadata")]
    pub metadata: Option<RunMetadata>,
    #[serde(rename = "retry_budget_used")]
    pub retry_budget_used: u32,
    #[serde(rename = "max_retry_budget")]
    pub max_retry_budget: Option<u32>,
    #[serde(rename = "error_code")]
    pub error_code: Option<String>,
    #[serde(rename = "error_class")]
    pub error_class: Option<ErrorClass>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub success: usize,
    pub warning: usize,
    pub failed: usize,
    pub skipped: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeContext {
    #[serde(rename = "run_id")]
    pub run_id: String,
    #[serde(rename = "suite")]
    pub suite: String,
    #[serde(rename = "scenario_id")]
    pub scenario_id: String,
    #[serde(rename = "actor")]
    pub actor: String,
    #[serde(rename = "thread_id")]
    pub thread_id: Option<String>,
    pub attempt: u32,
}

impl Run {
    pub fn from_metadata(
        run_id: String,
        suite: String,
        scenario_id: String,
        requested_by: Option<String>,
        tenant: Option<String>,
        environment: String,
    ) -> Self {
        Self {
            run_id,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: Utc::now(),
            completed_at: None,
            environment,
            requested_by,
            tenant,
            scenario_id: scenario_id.clone(),
            suite,
            scenario: Some(Scenario {
                scenario_id,
                suite: String::new(),
                name: String::new(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                prerequisites: Vec::new(),
                notes: None,
            }),
            status: RunStatus::Warning,
            steps: Vec::new(),
            metadata: None,
            retry_budget_used: 0,
            max_retry_budget: None,
            error_code: None,
            error_class: None,
        }
    }

    pub fn summarize(&self) -> RunSummary {
        let mut summary = RunSummary {
            success: 0,
            warning: 0,
            failed: 0,
            skipped: 0,
            total: self.steps.len(),
        };
        for step in &self.steps {
            match step.status {
                StepStatus::Success => summary.success += 1,
                StepStatus::Warning => summary.warning += 1,
                StepStatus::Fail => summary.failed += 1,
                StepStatus::Skipped => summary.skipped += 1,
                StepStatus::Running => {}
            }
        }
        summary
    }
}

impl StepRecord {
    pub fn with_correlation(
        step_id: impl Into<String>,
        state: StepStateKind,
        sequence: u32,
        run_id: impl Into<String>,
        scenario_id: impl Into<String>,
        status: StepStatus,
    ) -> Self {
        let step_id = step_id.into();
        Self {
            step_id: step_id.clone(),
            sequence,
            name: "placeholder-step".to_string(),
            state,
            status,
            started_at: None,
            completed_at: None,
            duration_ms: 0,
            protocol: None,
            attempt_id: Some("attempt-0".to_string()),
            trace_id: None,
            actor: Some("runner".to_string()),
            target_host: None,
            target_port: None,
            protocol_summary: None,
            resolved_addresses: Vec::new(),
            inputs: BTreeMap::new(),
            outputs: BTreeMap::new(),
            error_code: None,
            error_class: None,
            hint_id: None,
            retry_count: 0,
            retry_until: None,
            human_probe_cap: None,
            failure: None,
            first_error_log_id: None,
            last_error_log_id: None,
            evidence: Vec::new(),
            advisories: Vec::new(),
            correlation: StepCorrelation {
                run_id: run_id.into(),
                scenario_id: scenario_id.into(),
                step_id,
                attempt_id: Some("attempt-0".to_string()),
                trace_id: None,
            },
        }
    }
}
