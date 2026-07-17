use chrono::{DateTime, Utc};
use rand::{rngs::StdRng, Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::thread::{self, sleep};
use std::time::Duration;

use crate::config::{AntiAbuseProfile, HumanLikeProfile, ProfileConfig};
use crate::error::{EccError, EccResult};
use crate::models::{
    FailureObservation, HumanProbeCap, Run, RunStatus, RuntimeContext, Scenario, StepRecord, StepStateKind,
    StepStatus,
};
use crate::retry::{self, RetryBudget, RetryPolicy};
use crate::transport::{
    self, AttemptMetadata, ConnectionState, ErrorClass as TransportErrorClass,
    PopImapProbeResponse, QueryStatus, SmtpProbeResponse, TcpProbe, TransportError,
    TransportResult,
};
use crate::transport::RetryPolicy as TransportRetryPolicy;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunMode {
    Single,
    Batch,
}

#[derive(Debug, Clone)]
pub struct WorkerPoolConfig {
    pub min_workers: usize,
    pub max_workers: usize,
    pub queue_capacity: usize,
    pub max_inflight_per_target: usize,
}

impl Default for WorkerPoolConfig {
    fn default() -> Self {
        Self {
            min_workers: 1,
            max_workers: 4,
            queue_capacity: 128,
            max_inflight_per_target: 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunSession {
    pub run_id: String,
    pub suite: String,
    pub scenario_id: String,
    pub tenant: Option<String>,
    pub requested_by: Option<String>,
    pub environment: String,
    pub mode: RunMode,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub profile: ProfileConfig,
    pub worker_pool: WorkerPoolConfig,
    pub attempts: u32,
    pub retry_budget: RetryBudget,
}

impl RunSession {
    pub fn new(run_id: impl Into<String>, suite: impl Into<String>, scenario_id: impl Into<String>, tenant: Option<String>, requested_by: Option<String>, profile: ProfileConfig, mode: RunMode) -> Self {
        let retry_budget_ms = profile.retry.max_retry_window_ms;
        Self {
            run_id: run_id.into(),
            suite: suite.into(),
            scenario_id: scenario_id.into(),
            tenant,
            requested_by,
            environment: "local".to_string(),
            mode,
            started_at: None,
            completed_at: None,
            worker_pool: WorkerPoolConfig::default(),
            profile,
            attempts: 0,
            retry_budget: RetryBudget::new(retry_budget_ms),
        }
    }

    pub fn mark_started(&mut self) {
        self.started_at = Some(Utc::now());
    }

    pub fn mark_completed(&mut self) {
        self.completed_at = Some(Utc::now());
    }

    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.profile.retry
    }

    pub fn anti_abuse(&self) -> &AntiAbuseProfile {
        &self.profile.anti_abuse
    }

    pub fn human_like(&self) -> &HumanLikeProfile {
        &self.profile.human_like
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeStep {
    pub step_id: String,
    pub sequence: u32,
    pub name: String,
    pub state: StepStateKind,
    pub runtime_state: StepRuntimeState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepRuntimePhase {
    Queued,
    Running,
    Retry,
    Finished,
    Failed,
}

#[derive(Debug, Clone)]
pub struct StepRuntimeState {
    pub phase: StepRuntimePhase,
    pub attempts: u32,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_attempt_ms: u64,
    pub last_retry_reason: Option<String>,
}

impl Default for StepRuntimeState {
    fn default() -> Self {
        Self {
            phase: StepRuntimePhase::Queued,
            attempts: 0,
            last_attempt_at: None,
            last_attempt_ms: 0,
            last_retry_reason: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunPlan {
    pub steps: Vec<RuntimeStep>,
}

impl RunPlan {
    pub fn default_for(suite: &str, scenario_id: &str) -> Self {
        let sequence = [
            StepStateKind::Discover,
            StepStateKind::Authenticate,
            StepStateKind::Negotiate,
            StepStateKind::Handshake,
            StepStateKind::Transaction,
            StepStateKind::Assert,
            StepStateKind::Teardown,
        ];
        let steps = sequence
            .into_iter()
            .enumerate()
            .map(|(i, state)| RuntimeStep {
                step_id: format!("{}-{}-{}", suite, scenario_id, i + 1),
                sequence: (i + 1) as u32,
                name: format!("{} ({})", scenario_id, state),
                state,
                runtime_state: StepRuntimeState::default(),
            })
            .collect();
        Self { steps }
    }
}

impl std::fmt::Display for StepStateKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let as_str = match self {
            StepStateKind::Discover => "discover",
            StepStateKind::Authenticate => "authenticate",
            StepStateKind::Negotiate => "negotiate",
            StepStateKind::Handshake => "handshake",
            StepStateKind::Transaction => "transaction",
            StepStateKind::Assert => "assert",
            StepStateKind::Teardown => "teardown",
        };
        write!(f, "{}", as_str)
    }
}

pub trait SchedulerHooks: Send + Sync {
    fn before_run(&self, _session: &RunSession) {}
    fn after_step(&self, _session: &RunSession, _step: &RuntimeStep, _step_record: &StepRecord) {}
    fn on_retry(&self, _session: &RunSession, _step: &RuntimeStep, _wait_ms: u64) {}
    fn after_run(&self, _session: &RunSession, _run: &Run) {}
}

#[derive(Default)]
pub struct NoopHooks;

impl SchedulerHooks for NoopHooks {}

pub fn execute_run(
    session: &mut RunSession,
    plan: RunPlan,
    hooks: &dyn SchedulerHooks,
) -> EccResult<Run> {
    session.mark_started();
    hooks.before_run(session);

    let mut run = Run::from_metadata(
        session.run_id.clone(),
        session.suite.clone(),
        session.scenario_id.clone(),
        session.requested_by.clone(),
        session.tenant.clone(),
        session.environment.clone(),
    );
    run.status = RunStatus::Warning;
    let mut last_status = StepStatus::Success;

    for mut template in plan.steps.into_iter() {
        let mut record = StepRecord::with_correlation(
            template.step_id.clone(),
            template.state.clone(),
            template.sequence,
            session.run_id.clone(),
            session.scenario_id.clone(),
            StepStatus::Running,
        );
        let context = RuntimeContext {
            run_id: session.run_id.clone(),
            suite: session.suite.clone(),
            scenario_id: session.scenario_id.clone(),
            actor: "runner".to_string(),
            thread_id: Some(format!("{:?}", std::thread::current().id())),
            attempt: template.runtime_state.attempts + 1,
        };
        let _ = context;
        let mut step_attempts = 0;

        record.name = format!("{}-{}", template.name, template.state);
        record.started_at = Some(Utc::now());
        record.status = StepStatus::Running;

        let mut maybe_error: Option<EccError> = None;
        loop {
            step_attempts += 1;
            session.attempts += 1;
            record.attempt_id = Some(format!("attempt-{}", step_attempts));
            template.runtime_state.attempts += 1;
            template.runtime_state.last_attempt_at = Some(Utc::now());
            record.correlation.attempt_id = Some(format!("attempt-{}", step_attempts));
            let start = Utc::now();
            let step_duration_ms = if step_attempts == 1 { 120 } else { 80 };
            sleep(Duration::from_millis(step_duration_ms));

            if let Some(wait_ms) = apply_human_like_delay(session.human_like()) {
                template.runtime_state.phase = StepRuntimePhase::Retry;
                template.runtime_state.last_retry_reason = Some("human_like_pause".to_string());
                hooks.on_retry(session, &template, wait_ms);
                sleep(Duration::from_millis(wait_ms));
                record.human_probe_cap = Some(HumanProbeCap {
                    delayed: true,
                    delay_ms: wait_ms,
                    reason: vec!["human_like_mode".to_string()],
                });
            }

            let duration = (Utc::now() - start).num_milliseconds();
            template.runtime_state.last_attempt_ms = u64::try_from(duration).unwrap_or_default();
            maybe_error = check_for_injected_transient_failure(&template.name);
            if maybe_error.is_none() {
                template.runtime_state.phase = StepRuntimePhase::Finished;
                break;
            }

            let decision = retry::compute_retry_decision(
                &session.retry_policy().clone(),
                &mut session.retry_budget,
                maybe_error.as_ref().unwrap(),
                Some(template.runtime_state.attempts as u64),
            )?;
            record.retry_count = session.retry_budget.attempts;
            if decision.should_retry {
                template.runtime_state.phase = StepRuntimePhase::Retry;
                if let Some(wait_ms) = decision.next_delay_ms {
                    hooks.on_retry(session, &template, wait_ms);
                    sleep(Duration::from_millis(wait_ms));
                }
                continue;
            }
            template.runtime_state.phase = StepRuntimePhase::Failed;
            break;
        }

        record.completed_at = Some(Utc::now());
        record.duration_ms = u64::try_from((record.completed_at.unwrap() - record.started_at.unwrap()).num_milliseconds()).unwrap_or_default();
        if let Some(err) = maybe_error.take() {
            let class = err.error_class();
            record.status = StepStatus::Fail;
            last_status = StepStatus::Fail;
            record.error_code = Some(err.normalized_code());
            record.error_class = Some(class.clone());
            record.failure = Some(FailureObservation {
                error_code: err.normalized_code(),
                normalized_error_code: err.normalized_code(),
                error_class: class,
                first_seen_at: Utc::now(),
                retry_count: session.retry_budget.attempts,
                retry_until: Some(Utc::now()),
                last_attempt_ms: record.duration_ms,
                fallback_path_taken: None,
                decision_summary: "hard_fail".to_string(),
                first_error_log_id: Some("log-0".to_string()),
                last_error_log_id: Some("log-1".to_string()),
                root_error_family: Some("transient".to_string()),
                attempt_id: record.correlation.attempt_id.clone(),
                trace_id: None,
            });
        } else {
            record.status = StepStatus::Success;
        }
        record.completed_at = Some(Utc::now());
        record.duration_ms = record.duration_ms.max(1);
        run.steps.push(record.clone());
        hooks.after_step(session, &template, &record);

        if record.status == StepStatus::Fail {
            break;
        }
    }

    session.mark_completed();
    run.completed_at = session.completed_at;
    run.status = if last_status == StepStatus::Fail {
        RunStatus::Fail
    } else {
        RunStatus::Success
    };
    run.retry_budget_used = session.retry_budget.attempts;
    run.max_retry_budget = Some(session.retry_budget.attempts);
    hooks.after_run(session, &run);
    Ok(run)
}

fn apply_human_like_delay(human: &HumanLikeProfile) -> Option<u64> {
    if !human.enabled {
        return None;
    }
    let mut rng = StdRng::seed_from_u64(0xFEED_BEEF);
    let jitter = human
        .interval_ms
        .saturating_mul(u64::from(human.jitter_pct))
        / 100;
    let adjustment = if jitter == 0 {
        0
    } else {
        rng.gen_range(0..=jitter)
    };
    Some(human.interval_ms + adjustment)
}

fn check_for_injected_transient_failure(step_name: &str) -> Option<EccError> {
    if step_name.contains("auth") {
        None
    } else {
        None
    }
}

pub fn run_name(suite: &str, scenario: &str) -> String {
    format!("{}::{}", suite, scenario)
}

pub fn build_default_scenario(suite: &str, scenario: &str) -> Scenario {
    Scenario {
        scenario_id: scenario.to_string(),
        suite: suite.to_string(),
        name: format!("{} {}", suite, scenario),
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        prerequisites: vec!["validate_inputs".to_string(), "resolve_endpoints".to_string()],
        notes: Some("auto-generated scaffold scenario".to_string()),
    }
}

#[derive(Clone, Debug)]
pub struct StepResult {
    pub step_id: &'static str,
    pub status: StepStatus,
    pub summary: &'static str,
    pub details: String,
    pub hint_ids: Vec<&'static str>,
    pub spec_ids: Vec<&'static str>,
    pub evidence: Vec<String>,
    pub header_findings: Vec<HeaderFinding>,
    pub metadata: Vec<(String, String)>,
}

impl StepResult {
    pub fn with_status(
        step_id: &'static str,
        status: StepStatus,
        summary: &'static str,
        details: impl Into<String>,
        hint_ids: &[&'static str],
        spec_ids: &[&'static str],
    ) -> Self {
        Self {
            step_id,
            status,
            summary,
            details: details.into(),
            hint_ids: hint_ids.to_vec(),
            spec_ids: spec_ids.to_vec(),
            evidence: Vec::new(),
            header_findings: Vec::new(),
            metadata: Vec::new(),
        }
    }

    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.push((key.into(), value.into()));
        self
    }

    pub fn with_evidence(mut self, item: impl Into<String>) -> Self {
        self.evidence.push(item.into());
        self
    }

    pub fn with_header_findings(mut self, findings: Vec<HeaderFinding>) -> Self {
        self.header_findings.extend(findings);
        self
    }
}

#[derive(Clone, Debug)]
pub struct HeaderFinding {
    pub id: &'static str,
    pub section: &'static str,
    pub sample_id: String,
    pub summary: &'static str,
    pub spoofing_risk_score: u8,
    pub advisory_owner: &'static str,
}

#[derive(Clone, Debug)]
pub struct ScenarioDescriptor {
    pub id: &'static str,
    pub suite: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub required_step_ids: &'static [&'static str],
}

#[derive(Clone, Debug)]
pub struct ScenarioResult {
    pub scenario_id: &'static str,
    pub suite: &'static str,
    pub status: StepStatus,
    pub steps: Vec<StepResult>,
    pub non_destructive: bool,
}

impl ScenarioResult {
    pub fn new(scenario_id: &'static str, suite: &'static str, steps: Vec<StepResult>) -> Self {
        let status = steps
            .iter()
            .fold(StepStatus::Success, |status, step| status.max(step.status.clone()));
        Self {
            scenario_id,
            suite,
            status,
            steps,
            non_destructive: true,
        }
    }
}

impl StepStatus {
    pub fn max(self, other: StepStatus) -> StepStatus {
        use StepStatus::*;
        match (self, other) {
            (Fail, _) | (_, Fail) => Fail,
            (Warning, _) | (_, Warning) => Warning,
            (Success, Success) => Success,
            _ => Warning,
        }
    }

    pub fn worse(self, other: StepStatus) -> StepStatus {
        self.max(other)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    OAuth2,
    Basic,
    DeviceCode,
    AppOnly,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct AuthProfile {
    pub allow_oauth: bool,
    pub allow_basic: bool,
    pub allow_device_code: bool,
    pub allow_app_only: bool,
    pub allow_legacy_mobile: bool,
    pub allow_hybrid_fallback: bool,
    pub preferred: AuthMode,
}

impl Default for AuthProfile {
    fn default() -> Self {
        Self {
            allow_oauth: true,
            allow_basic: true,
            allow_device_code: false,
            allow_app_only: false,
            allow_legacy_mobile: false,
            allow_hybrid_fallback: true,
            preferred: AuthMode::OAuth2,
        }
    }
}

impl AuthProfile {
    pub fn is_mode_allowed(&self, mode: AuthMode) -> bool {
        match mode {
            AuthMode::OAuth2 => self.allow_oauth,
            AuthMode::Basic => self.allow_basic,
            AuthMode::DeviceCode => self.allow_device_code,
            AuthMode::AppOnly => self.allow_app_only,
            AuthMode::Unknown => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScenarioInput {
    pub tenant_domain: Option<String>,
    pub user_upn: Option<String>,
    pub autodiscover_url: Option<String>,
    pub exchange_host: Option<String>,
    pub ews_url: Option<String>,
    pub activesync_url: Option<String>,
    pub rpc_url: Option<String>,
    pub mapi_url: Option<String>,
    pub smtp_inbound_host: Option<String>,
    pub smtp_outbound_host: Option<String>,
    pub pop_host: Option<String>,
    pub imap_host: Option<String>,
    pub auth_profile: AuthProfile,
    pub hybrid: bool,
    pub mobile_client: bool,
    pub inbound_headers_sample: Option<String>,
    pub outbound_headers_sample: Option<String>,
    pub sender_domain: Option<String>,
    pub recipient_domain: Option<String>,
    pub sample_id: Option<String>,
}

impl Default for ScenarioInput {
    fn default() -> Self {
        Self {
            tenant_domain: None,
            user_upn: None,
            autodiscover_url: None,
            exchange_host: None,
            ews_url: None,
            activesync_url: None,
            rpc_url: None,
            mapi_url: None,
            smtp_inbound_host: None,
            smtp_outbound_host: None,
            pop_host: None,
            imap_host: None,
            auth_profile: AuthProfile::default(),
            hybrid: false,
            mobile_client: false,
            inbound_headers_sample: None,
            outbound_headers_sample: None,
            sender_domain: None,
            recipient_domain: None,
            sample_id: None,
        }
    }
}

impl ScenarioInput {
    pub fn domain_hint(&self) -> Option<&str> {
        self.tenant_domain
            .as_deref()
            .or_else(|| self.sender_domain.as_deref())
            .or_else(|| self.recipient_domain.as_deref())
    }
}

#[derive(Clone)]
pub struct TransportBackoffObservation {
    pub operation: &'static str,
    pub attempt: u32,
    pub delay_ms: u64,
}

pub type TransportBackoffHook = fn(&TransportBackoffObservation);

#[derive(Clone)]
pub struct ScenarioTransportOptions {
    pub enabled: bool,
    pub connect_timeout_ms: u64,
    pub dns_timeout_ms: u64,
    pub retry: TransportRetryPolicy,
    pub backoff_hook: Option<TransportBackoffHook>,
}

impl Default for ScenarioTransportOptions {
    fn default() -> Self {
        let retry = TransportRetryPolicy::default();
        Self {
            enabled: true,
            connect_timeout_ms: retry.attempt_timeout_ms,
            dns_timeout_ms: retry.attempt_timeout_ms,
            retry,
            backoff_hook: None,
        }
    }
}

impl ScenarioTransportOptions {
    pub fn from_profile(profile: &ProfileConfig) -> Self {
        let mut retry = TransportRetryPolicy::default();
        retry.enabled = profile.retry.retry_enabled;
        retry.max_attempts = profile
            .transport
            .max_attempts
            .unwrap_or(profile.retry.max_attempts)
            .max(1);
        retry.base_delay_ms = profile.retry.base_delay_ms;
        retry.max_delay_ms = profile.retry.max_delay_ms;
        retry.jitter_percent = profile.retry.jitter_percent.min(u32::from(u8::MAX)) as u8;

        let connect_timeout_ms = profile
            .transport
            .default_connect_timeout_ms
            .unwrap_or(retry.attempt_timeout_ms);
        let dns_timeout_ms = profile
            .transport
            .default_dns_timeout_ms
            .unwrap_or(connect_timeout_ms);
        retry.attempt_timeout_ms = connect_timeout_ms;

        Self {
            enabled: profile.transport.enabled,
            connect_timeout_ms,
            dns_timeout_ms,
            retry,
            backoff_hook: None,
        }
    }

    pub fn with_backoff_hook(mut self, hook: TransportBackoffHook) -> Self {
        self.backoff_hook = Some(hook);
        self
    }
}

#[derive(Clone, Default)]
pub struct ScenarioTransport {
    options: ScenarioTransportOptions,
}

impl ScenarioTransport {
    pub fn new(options: ScenarioTransportOptions) -> Self {
        Self { options }
    }

    pub fn from_profile(profile: &ProfileConfig) -> Self {
        Self::new(ScenarioTransportOptions::from_profile(profile))
    }

    pub fn options(&self) -> &ScenarioTransportOptions {
        &self.options
    }

    pub fn resolve_cname(&self, host: &str) -> TransportResult<Vec<String>> {
        self.resolve_records("dns.cname", host, vec![transport::dns::DnsRecordType::Cname])
    }

    pub fn resolve_mx(&self, domain: &str) -> TransportResult<Vec<String>> {
        self.resolve_records("dns.mx", domain, vec![transport::dns::DnsRecordType::Mx])
            .map(|records| records.into_iter().map(normalize_mx_host).collect())
    }

    pub fn resolve_txt(&self, name: &str) -> TransportResult<Vec<String>> {
        self.resolve_records("dns.txt", name, vec![transport::dns::DnsRecordType::Txt])
    }

    pub fn resolve_tlsa(&self, name: &str) -> TransportResult<Vec<String>> {
        self.resolve_records("dns.tlsa", name, vec![transport::dns::DnsRecordType::Tlsa])
    }

    pub fn http_get(&self, url: &str) -> TransportResult<String> {
        self.http_request("http.get", "GET", url, None)
    }

    pub fn http_options(&self, url: &str) -> TransportResult<String> {
        self.http_request("http.options", "OPTIONS", url, None)
    }

    pub fn http_post(&self, url: &str, body: &str) -> TransportResult<String> {
        self.http_request("http.post", "POST", url, Some(body))
    }

    pub fn probe_tcp_tls(&self, host: &str, port: u16) -> TransportResult<TcpProbe> {
        self.ensure_enabled("tcp.tls")?;
        let host = normalize_host(host).to_string();
        let connect_config = transport::tcp::TcpConnectConfig {
            host: host.clone(),
            port,
            timeout_ms: self.options.connect_timeout_ms,
            retry: self.options.retry,
        };

        let tcp = self.block_on(async move { transport::tcp::connect(&connect_config).await })?;
        self.emit_backoff_observations("tcp.connect", &tcp.result.attempts);
        let stream = match tcp.stream {
            Some(stream) if tcp.result.query_status == QueryStatus::Success => stream,
            _ => {
                return Err(probe_error(
                    "transport.tcp.fail",
                    "TCP connect failed",
                    tcp.result.query_status,
                    tcp.result.error_class,
                    tcp.result.connection_state,
                    &tcp.result.attempts,
                    &tcp.result.raw_txt,
                ));
            }
        };

        let tls_host = host.clone();
        let retry = self.options.retry;
        let timeout_ms = self.options.connect_timeout_ms;
        let (tls_result, session) = self.block_on(async move {
            transport::tls::connect(stream, &tls_host, timeout_ms, retry).await
        })?;
        self.emit_backoff_observations("tls.connect", &tls_result.attempts);

        if tls_result.query_status != QueryStatus::Success || session.is_none() {
            return Err(probe_error(
                "transport.tls.fail",
                "TLS handshake failed",
                tls_result.query_status,
                tls_result.error_class,
                tls_result.connection_state,
                &tls_result.attempts,
                &tls_result.raw_txt,
            ));
        }

        let metadata = session.map(|session| session.metadata).unwrap_or(tls_result.metadata);
        let cert_common_name = metadata
            .certificate
            .as_ref()
            .and_then(|cert| cert.subject.clone());
        let tls_version = metadata
            .negotiated_protocol
            .clone()
            .or_else(|| metadata.negotiated_cipher.clone());

        Ok(TcpProbe {
            host,
            port,
            reachable: true,
            tls_negotiated: true,
            tls_version,
            cert_common_name,
        })
    }

    pub fn probe_smtp(&self, host: &str, port: u16) -> TransportResult<SmtpProbeResponse> {
        self.ensure_enabled("smtp.probe")?;
        let host = normalize_host(host).to_string();
        let config = transport::smtp::SmtpProbeConfig {
            host: host.clone(),
            port,
            helo_domain: "localhost".to_string(),
            timeout_ms: self.options.connect_timeout_ms,
            retry: self.options.retry,
        };
        let result = self.block_on(async move { transport::smtp::probe(&config).await })?;
        self.emit_backoff_observations("smtp.probe", &result.attempts);
        if result.query_status != QueryStatus::Success {
            return Err(probe_error(
                "transport.smtp.fail",
                "SMTP probe failed",
                result.query_status,
                result.error_class,
                result.connection_state,
                &result.attempts,
                &result.raw_txt,
            ));
        }

        Ok(SmtpProbeResponse {
            host,
            port,
            banner: result.banner,
            capabilities: result.capabilities,
            tls_available: result.supports_starttls,
            auth_mechanisms: result.supports_auth,
            response_code: smtp_response_code(&result.raw_txt),
            raw: result.raw_txt.join("\n"),
        })
    }

    pub fn probe_pop3_noop(&self, host: &str, port: u16) -> TransportResult<PopImapProbeResponse> {
        self.ensure_enabled("pop3.probe")?;
        let host = normalize_host(host).to_string();
        let config = transport::pop3::Pop3ProbeConfig {
            host: host.clone(),
            port,
            timeout_ms: self.options.connect_timeout_ms,
            retry: self.options.retry,
        };
        let result = self.block_on(async move { transport::pop3::probe(&config).await })?;
        self.emit_backoff_observations("pop3.probe", &result.attempts);
        if result.query_status != QueryStatus::Success {
            return Err(probe_error(
                "transport.pop3.fail",
                "POP3 probe failed",
                result.query_status,
                result.error_class,
                result.connection_state,
                &result.attempts,
                &result.raw_txt,
            ));
        }

        Ok(PopImapProbeResponse {
            host,
            port,
            banner: result.greeting,
            tls_available: result
                .capabilities
                .iter()
                .any(|cap| cap.eq_ignore_ascii_case("STLS")),
            capabilities: result.capabilities,
            response_code: None,
        })
    }

    pub fn probe_imap_noop(&self, host: &str, port: u16) -> TransportResult<PopImapProbeResponse> {
        self.ensure_enabled("imap.probe")?;
        let host = normalize_host(host).to_string();
        let config = transport::imap::ImapProbeConfig {
            host: host.clone(),
            port,
            timeout_ms: self.options.connect_timeout_ms,
            retry: self.options.retry,
        };
        let result = self.block_on(async move { transport::imap::probe(&config).await })?;
        self.emit_backoff_observations("imap.probe", &result.attempts);
        if result.query_status != QueryStatus::Success {
            return Err(probe_error(
                "transport.imap.fail",
                "IMAP probe failed",
                result.query_status,
                result.error_class,
                result.connection_state,
                &result.attempts,
                &result.raw_txt,
            ));
        }

        Ok(PopImapProbeResponse {
            host,
            port,
            banner: result.greeting,
            tls_available: result
                .capabilities
                .iter()
                .any(|cap| cap.eq_ignore_ascii_case("STARTTLS")),
            capabilities: result.capabilities,
            response_code: None,
        })
    }

    fn resolve_records(
        &self,
        operation: &'static str,
        name: &str,
        record_types: Vec<transport::dns::DnsRecordType>,
    ) -> TransportResult<Vec<String>> {
        self.ensure_enabled(operation)?;
        let request = transport::dns::DnsResolveRequest {
            name: normalize_host(name).to_string(),
            record_types,
            timeout_ms: self.options.dns_timeout_ms,
            retry: self.options.retry,
        };
        let result = self.block_on(async move { transport::dns::resolve(request).await })?;
        self.emit_backoff_observations(operation, &result.attempts);
        if result.query_status != QueryStatus::Success {
            return Err(probe_error(
                "transport.dns.fail",
                "DNS resolution failed",
                result.query_status,
                result.error_class,
                result.connection_state,
                &result.attempts,
                &result.raw_txt,
            ));
        }
        Ok(result.records.into_iter().map(|record| record.value).collect())
    }

    fn http_request(
        &self,
        operation: &'static str,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> TransportResult<String> {
        self.ensure_enabled(operation)?;
        let request = transport::http::HttpRequest {
            url: normalize_url(url),
            method: method.to_string(),
            timeout_ms: self.options.connect_timeout_ms,
            retry: self.options.retry,
            headers: body
                .map(|_body| {
                    vec![
                        ("Content-Type".to_string(), "text/xml".to_string()),
                        ("Content-Length".to_string(), "0".to_string()),
                    ]
                })
                .unwrap_or_default(),
        };
        let result = self.block_on(async move { transport::http::probe(request).await })?;
        self.emit_backoff_observations(operation, &result.attempts);
        if result.query_status != QueryStatus::Success {
            return Err(probe_error(
                "transport.http.fail",
                "HTTP probe failed",
                result.query_status,
                result.error_class,
                result.connection_state,
                &result.attempts,
                &result.raw_txt,
            ));
        }
        Ok(result
            .body_snippet
            .or_else(|| result.status_text)
            .unwrap_or_else(|| result.raw_txt.join("\n")))
    }

    fn ensure_enabled(&self, operation: &'static str) -> TransportResult<()> {
        if self.options.enabled {
            Ok(())
        } else {
            Err(TransportError::new(
                "transport.disabled",
                format!("{operation} skipped because transport is disabled"),
            ))
        }
    }

    fn emit_backoff_observations(&self, operation: &'static str, attempts: &[AttemptMetadata]) {
        let Some(hook) = self.options.backoff_hook else {
            return;
        };
        for attempt in attempts.iter().filter(|attempt| attempt.attempt > 0) {
            if attempt.attempt >= self.options.retry.max_attempts {
                continue;
            }
            hook(&TransportBackoffObservation {
                operation,
                attempt: attempt.attempt,
                delay_ms: transport::retry_delay_ms(&self.options.retry, attempt.attempt),
            });
        }
    }

    fn block_on<T, F>(&self, future: F) -> TransportResult<T>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            return thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| TransportError::new("transport.runtime", err.to_string()))
                    .map(|runtime| runtime.block_on(future))
            })
            .join()
            .map_err(|_| TransportError::new("transport.runtime", "transport worker panicked".to_string()))?;
        }

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| TransportError::new("transport.runtime", err.to_string()))
            .map(|runtime| runtime.block_on(future))
    }
}

fn probe_error(
    code: &'static str,
    message: &'static str,
    status: QueryStatus,
    class: Option<TransportErrorClass>,
    state: ConnectionState,
    attempts: &[AttemptMetadata],
    raw: &[String],
) -> TransportError {
    let raw_message = if raw.is_empty() {
        "no transport detail".to_string()
    } else {
        raw.join(" | ")
    };
    TransportError::new(
        code,
        format!(
            "{message}: status={status:?}, class={class:?}, state={state:?}, attempts={}, detail={raw_message}",
            attempts.len()
        ),
    )
}

fn normalize_host(value: &str) -> &str {
    value
        .trim()
        .trim_start_matches("smtp://")
        .trim_start_matches("tcp://")
        .trim_end_matches('.')
}

fn normalize_url(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

fn normalize_mx_host(value: String) -> String {
    value
        .split_whitespace()
        .last()
        .unwrap_or(value.as_str())
        .trim_end_matches('.')
        .to_string()
}

fn smtp_response_code(lines: &[String]) -> Option<u16> {
    lines
        .iter()
        .find_map(|line| line.get(0..3).and_then(|code| code.parse::<u16>().ok()))
}

pub struct ScenarioContext {
    pub input: ScenarioInput,
    pub transport: ScenarioTransport,
}

impl Default for ScenarioContext {
    fn default() -> Self {
        Self::new(ScenarioInput::default())
    }
}

impl ScenarioContext {
    pub fn new(input: ScenarioInput) -> Self {
        Self {
            input,
            transport: ScenarioTransport::default(),
        }
    }

    pub fn with_transport(input: ScenarioInput, transport: ScenarioTransport) -> Self {
        Self { input, transport }
    }

    pub fn from_profile(input: ScenarioInput, profile: &ProfileConfig) -> Self {
        Self {
            input,
            transport: ScenarioTransport::from_profile(profile),
        }
    }
}

pub trait ScenarioRunner {
    fn descriptor(&self) -> &'static ScenarioDescriptor;
    fn run(&self, context: &ScenarioContext) -> ScenarioResult;
}
