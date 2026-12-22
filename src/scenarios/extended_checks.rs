use crate::runtime::{AuthMode, HeaderFinding, ScenarioInput, StepResult, StepStatus};
use crate::transport::SmtpProbeResponse;

#[derive(Debug, Clone)]
pub struct AuthMatrixDecision {
    pub selected_mode: AuthMode,
    pub allowed_modes: Vec<AuthMode>,
    pub allow_hybrid_fallback: bool,
    pub allow_mobile_path: bool,
    pub requires_warning: bool,
    pub hint_ids: Vec<&'static str>,
    pub spec_ids: Vec<&'static str>,
}

pub fn evaluate_auth_matrix(
    input: &ScenarioInput,
    scenario_id: &'static str,
    endpoint: &str,
) -> AuthMatrixDecision {
    let mut allowed_modes = Vec::new();
    if input.auth_profile.allow_oauth {
        allowed_modes.push(AuthMode::OAuth2);
    }
    if input.auth_profile.allow_device_code {
        allowed_modes.push(AuthMode::DeviceCode);
    }
    if input.auth_profile.allow_basic {
        allowed_modes.push(AuthMode::Basic);
    }
    if input.auth_profile.allow_app_only {
        allowed_modes.push(AuthMode::AppOnly);
    }

    let preferred = input.auth_profile.preferred;
    let mut selected_mode = AuthMode::Unknown;
    let mut hints = Vec::new();
    let mut spec_ids = Vec::new();
    let mut requires_warning = false;

    for mode in [
        preferred,
        AuthMode::OAuth2,
        AuthMode::DeviceCode,
        AuthMode::Basic,
        AuthMode::AppOnly,
    ] {
        if input.auth_profile.is_mode_allowed(mode) {
            selected_mode = mode;
            break;
        }
    }

    if selected_mode == AuthMode::Unknown {
        requires_warning = true;
        hints.push("auth.matrix.no_mode");
        spec_ids.push("auth.matrix.no_mode");
    }

    if input.mobile_client && selected_mode == AuthMode::Basic {
        requires_warning = true;
        hints.push("security.mobile_legacy_auth");
        spec_ids.push("security.mobile_legacy_auth");
    }

    if input.hybrid
        && !input.auth_profile.allow_hybrid_fallback
        && selected_mode != AuthMode::OAuth2
    {
        requires_warning = true;
        hints.push("auth.matrix.hybrid_fallback_blocked");
        spec_ids.push("auth.matrix.hybrid_fallback_blocked");
    }

    if input.auth_profile.allow_hybrid_fallback && input.hybrid && selected_mode == AuthMode::OAuth2
    {
        hints.push("auth.matrix.hybrid_fallback_possible");
        spec_ids.push("auth.matrix.hybrid_fallback_possible");
    }

    let _ = (scenario_id, endpoint);

    AuthMatrixDecision {
        selected_mode,
        allowed_modes,
        allow_hybrid_fallback: input.auth_profile.allow_hybrid_fallback,
        allow_mobile_path: input.auth_profile.allow_legacy_mobile,
        requires_warning,
        hint_ids: hints,
        spec_ids,
    }
}

impl AuthMatrixDecision {
    pub fn status(&self) -> StepStatus {
        if self.selected_mode == AuthMode::Unknown {
            StepStatus::Fail
        } else if self.requires_warning {
            StepStatus::Warning
        } else {
            StepStatus::Success
        }
    }

    pub fn summary(&self) -> &'static str {
        if self.selected_mode == AuthMode::Unknown {
            "No compatible auth mode"
        } else if self.requires_warning {
            "Auth path uses fallback or constrained flow"
        } else {
            "Auth mode available"
        }
    }
}

pub fn emit_auth_matrix_step(
    step_id: &'static str,
    decision: &AuthMatrixDecision,
    endpoint: &str,
) -> StepResult {
    let status = decision.status();
    let mut details = format!("Selected auth mode: {:?}", decision.selected_mode);
    if !decision.allow_hybrid_fallback {
        details.push_str(", hybrid fallback disabled");
    }
    if !decision.allow_mobile_path {
        details.push_str(", mobile legacy path blocked");
    }
    if !endpoint.is_empty() {
        details.push_str(&format!(", endpoint_hint={endpoint}"));
    }
    StepResult::with_status(
        step_id,
        status,
        "Evaluate auth matrix controls",
        details,
        &decision.hint_ids,
        &decision.spec_ids,
    )
}

pub fn relay_security_hints(
    is_hybrid: bool,
    inbound: bool,
    has_auth: bool,
    tls: bool,
    command_probe: bool,
) -> (StepStatus, Vec<&'static str>, Vec<&'static str>) {
    let mut status = StepStatus::Success;
    let mut hint_ids = Vec::new();
    let mut spec_ids = Vec::new();

    if !tls {
        status = StepStatus::Warning;
        hint_ids.push("smtp.tls.min_protocol");
        spec_ids.push("smtp.tls.min_protocol");
    }

    if !has_auth && !command_probe {
        status = status.worse(StepStatus::Warning);
        if inbound {
            hint_ids.push("smtp.relay.open_relay_possible");
            spec_ids.push("smtp.relay.open_relay_possible");
        } else {
            hint_ids.push("smtp.relay.unauth_relay_blocked");
            spec_ids.push("smtp.relay.unauth_relay_blocked");
        }
    }

    if is_hybrid {
        hint_ids.push("auth.matrix.hybrid_enabled");
        spec_ids.push("auth.matrix.hybrid_enabled");
        status = status.worse(StepStatus::Warning);
    }

    (status, hint_ids, spec_ids)
}

pub fn smtp_tls_and_auth_checks(step_id: &'static str, probe: &SmtpProbeResponse) -> StepResult {
    let mut status = StepStatus::Success;
    let mut hint_ids = Vec::new();
    let mut spec_ids = Vec::new();
    let mut detail_lines = Vec::new();

    detail_lines.push(format!(
        "banner={}",
        probe
            .banner
            .clone()
            .unwrap_or_else(|| "missing".to_string())
    ));

    if !probe.tls_available {
        status = StepStatus::Warning;
        hint_ids.push("smtp.tls.min_protocol");
        spec_ids.push("smtp.tls.min_protocol");
        detail_lines.push("starttls_not_listed".to_string());
    }

    if !probe
        .capabilities
        .iter()
        .any(|entry| entry.to_ascii_lowercase().contains("8bitmime"))
    {
        status = status.worse(StepStatus::Warning);
        hint_ids.push("smtp.capability.8bitmime_missing");
        spec_ids.push("smtp.capability.8bitmime_missing");
    }

    let has_vrfy = probe
        .capabilities
        .iter()
        .any(|cap| cap.to_ascii_uppercase().starts_with("VRFY"));
    if has_vrfy {
        status = status.worse(StepStatus::Warning);
        hint_ids.push("security.vrfy_enabled_exposed");
        spec_ids.push("security.vrfy_enabled_exposed");
    }

    let has_auth = !probe.auth_mechanisms.is_empty();
    if has_auth {
        detail_lines.push(format!("auth_mechanisms={:?}", probe.auth_mechanisms));
    } else {
        detail_lines.push("no_smtp_auth_advected".to_string());
        hint_ids.push("smtp.auth.missing");
        spec_ids.push("smtp.auth.missing");
        status = status.worse(StepStatus::Warning);
    }

    StepResult::with_status(
        step_id,
        status,
        "SMTP transport security checks",
        detail_lines.join(" ; "),
        &hint_ids,
        &spec_ids,
    )
}

#[derive(Debug, Clone)]
pub struct HeaderAnalysis {
    pub status: StepStatus,
    pub risk_score: u8,
    pub findings: Vec<HeaderFinding>,
    pub spec_ids: Vec<&'static str>,
    pub auth_snapshot: String,
    pub redacted_headers: String,
}

pub fn parse_headers(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_val = String::new();

    for line in raw.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            current_val.push(' ');
            current_val.push_str(line.trim());
            continue;
        }

        if let Some(name) = current_name.take() {
            out.push((name, core::mem::take(&mut current_val)));
        }

        if let Some(pos) = line.find(':') {
            current_name = Some(line[..pos].trim().to_ascii_lowercase());
            current_val = line[pos + 1..].trim().to_string();
        }
    }

    if let Some(name) = current_name {
        out.push((name, current_val));
    }

    out
}

fn first_header_value(headers: &[(String, String)], target: &str) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(target))
        .map(|(_, value)| value.clone())
}

pub fn validate_headers(
    section: &'static str,
    sample_id: &str,
    raw_headers: &str,
) -> HeaderAnalysis {
    let headers = parse_headers(raw_headers);
    let mut status = StepStatus::Success;
    let mut risk_score = 0u8;
    let mut findings = Vec::new();
    let mut spec_ids = Vec::new();
    let mut auth_snapshot = String::new();

    let received_count = headers
        .iter()
        .filter(|(name, _)| name == "received")
        .count();
    if received_count == 0 {
        status = StepStatus::Warning;
        risk_score = risk_score.saturating_add(20);
        findings.push(HeaderFinding {
            id: "header.received_chain_broken",
            section,
            sample_id: sample_id.to_string(),
            summary: "Missing Received chain",
            spoofing_risk_score: 20,
            advisory_owner: "mail-team",
        });
        spec_ids.push("header.received_chain_broken");
        findings.push(HeaderFinding {
            id: "message.analyzer.header_integrity_failure",
            section,
            sample_id: sample_id.to_string(),
            summary: "Header chain integrity warning",
            spoofing_risk_score: 20,
            advisory_owner: "mail-team",
        });
    }

    let from = first_header_value(&headers, "from");
    let return_path = first_header_value(&headers, "return-path");
    if let (Some(from), Some(return_path)) = (&from, &return_path) {
        if !from.eq_ignore_ascii_case(return_path) {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(15);
            findings.push(HeaderFinding {
                id: "header.from_returnpath_mismatch",
                section,
                sample_id: sample_id.to_string(),
                summary: "From and Return-Path differ",
                spoofing_risk_score: 15,
                advisory_owner: "security",
            });
            spec_ids.push("header.from_returnpath_mismatch");
        }
    }

    if let Some(date) = first_header_value(&headers, "date") {
        if !date.contains(',') || date.len() < 10 {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(10);
            findings.push(HeaderFinding {
                id: "header.date_invalid",
                section,
                sample_id: sample_id.to_string(),
                summary: "Date header does not appear RFC-valid",
                spoofing_risk_score: 10,
                advisory_owner: "mail-team",
            });
            spec_ids.push("header.date_invalid");
        }
    } else {
        status = status.worse(StepStatus::Warning);
        risk_score = risk_score.saturating_add(10);
        findings.push(HeaderFinding {
            id: "header.date_invalid",
            section,
            sample_id: sample_id.to_string(),
            summary: "Date header missing",
            spoofing_risk_score: 10,
            advisory_owner: "mail-team",
        });
        spec_ids.push("header.date_invalid");
    }

    let message_ids: Vec<_> = headers
        .iter()
        .filter(|(name, _)| name == "message-id")
        .collect();
    if message_ids.is_empty() {
        status = status.worse(StepStatus::Warning);
        risk_score = risk_score.saturating_add(15);
        findings.push(HeaderFinding {
            id: "header.message_id_missing_or_invalid",
            section,
            sample_id: sample_id.to_string(),
            summary: "Message-ID missing",
            spoofing_risk_score: 15,
            advisory_owner: "mail-team",
        });
        spec_ids.push("header.message_id_missing_or_invalid");
    } else {
        if message_ids.len() > 1 {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(5);
            findings.push(HeaderFinding {
                id: "header.duplicate_message_id",
                section,
                sample_id: sample_id.to_string(),
                summary: "Duplicate Message-ID header detected",
                spoofing_risk_score: 8,
                advisory_owner: "security",
            });
            spec_ids.push("header.message_id_missing_or_invalid");
        }
        if let Some((_name, value)) = message_ids.first() {
            let value = value.trim();
            if !value.starts_with('<') || !value.ends_with('>') || !value.contains('@') {
                status = status.worse(StepStatus::Warning);
                risk_score = risk_score.saturating_add(15);
                findings.push(HeaderFinding {
                    id: "header.message_id_missing_or_invalid",
                    section,
                    sample_id: sample_id.to_string(),
                    summary: "Message-ID malformed",
                    spoofing_risk_score: 15,
                    advisory_owner: "mail-team",
                });
                spec_ids.push("header.message_id_missing_or_invalid");
            }
        }
    }

    if let Some(authres) = first_header_value(&headers, "authentication-results") {
        let normalized = authres.to_ascii_lowercase();
        auth_snapshot.push_str(&format!("Authentication-Results={}", authres.trim()));
        if !normalized.contains("spf=pass") {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(10);
            findings.push(HeaderFinding {
                id: "header.authheader.spf_missing",
                section,
                sample_id: sample_id.to_string(),
                summary: "Missing or non-pass SPF result",
                spoofing_risk_score: 10,
                advisory_owner: "mail-team",
            });
            spec_ids.push("header.authheader.spf_missing");
        }
        if !normalized.contains("dkim=pass") {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(10);
            findings.push(HeaderFinding {
                id: "header.authheader.dkim_invalid",
                section,
                sample_id: sample_id.to_string(),
                summary: "Missing or non-pass DKIM result",
                spoofing_risk_score: 10,
                advisory_owner: "security",
            });
            spec_ids.push("header.authheader.dkim_invalid");
        }
        if !normalized.contains("dmarc=pass") {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(10);
            findings.push(HeaderFinding {
                id: "header.authheader.dmarc_fail",
                section,
                sample_id: sample_id.to_string(),
                summary: "Missing or non-pass DMARC result",
                spoofing_risk_score: 10,
                advisory_owner: "mail-team",
            });
            spec_ids.push("header.authheader.dmarc_fail");
        }
        if normalized.contains("arc=fail") || normalized.contains("arc=none") {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(5);
            findings.push(HeaderFinding {
                id: "header.authheader.arc_inconsistent",
                section,
                sample_id: sample_id.to_string(),
                summary: "ARC result indicates forwarding/auth chain inconsistency",
                spoofing_risk_score: 5,
                advisory_owner: "security",
            });
            spec_ids.push("header.authheader.arc_inconsistent");
        }
    } else {
        status = status.worse(StepStatus::Warning);
        risk_score = risk_score.saturating_add(10);
        findings.push(HeaderFinding {
            id: "message.analyzer.header_integrity_failure",
            section,
            sample_id: sample_id.to_string(),
            summary: "Authentication results unavailable",
            spoofing_risk_score: 10,
            advisory_owner: "mail-team",
        });
        spec_ids.push("header.authheader.spf_missing");
    }

    if let Some(typ) = first_header_value(&headers, "content-type") {
        if typ.contains("boundary=") {
            let has_boundary = typ
                .split(';')
                .map(str::trim)
                .any(|part| part.trim().starts_with("boundary=") && part.len() > 9);
            if !has_boundary {
                status = status.worse(StepStatus::Warning);
                risk_score = risk_score.saturating_add(8);
                findings.push(HeaderFinding {
                    id: "message.analyzer.malformed_mime",
                    section,
                    sample_id: sample_id.to_string(),
                    summary: "Boundary declaration missing in MIME Content-Type",
                    spoofing_risk_score: 8,
                    advisory_owner: "security",
                });
                spec_ids.push("message.analyzer.malformed_mime");
            }
        }
    }

    if let Some(origin) = first_header_value(&headers, "x-originating-ip") {
        let low = origin.to_ascii_lowercase();
        if low.contains("10.") || low.contains("192.168.") || low.contains("172.") {
            status = status.worse(StepStatus::Warning);
            risk_score = risk_score.saturating_add(8);
            findings.push(HeaderFinding {
                id: "header.privacy.private_ip_exposed",
                section,
                sample_id: sample_id.to_string(),
                summary: "Private IP exposed in header artifact",
                spoofing_risk_score: 8,
                advisory_owner: "security",
            });
            spec_ids.push("header.privacy.private_ip_exposed");
        }
    }

    if (from.is_some() && return_path.is_none()) || (from.is_none() && return_path.is_some()) {
        findings.push(HeaderFinding {
            id: "header.sender_spoofing_indicator",
            section,
            sample_id: sample_id.to_string(),
            summary: "Sender identity metadata incomplete",
            spoofing_risk_score: 6,
            advisory_owner: "security",
        });
        status = status.worse(StepStatus::Warning);
        risk_score = risk_score.saturating_add(6);
        spec_ids.push("header.sender_spoofing_indicator");
    }

    let redacted_headers = redact_headers(raw_headers);
    spec_ids.sort_unstable();
    spec_ids.dedup();
    if risk_score > 70 {
        findings.push(HeaderFinding {
            id: "message.analyzer.routing_anomaly",
            section,
            sample_id: sample_id.to_string(),
            summary: "High header/routing anomaly risk",
            spoofing_risk_score: risk_score,
            advisory_owner: "security",
        });
    }

    HeaderAnalysis {
        status,
        risk_score: risk_score.min(100),
        findings,
        spec_ids,
        auth_snapshot,
        redacted_headers,
    }
}

fn redact_headers(raw: &str) -> String {
    let mut redacted = String::new();
    for line in raw.lines() {
        if line.to_ascii_lowercase().starts_with("authorization:")
            || line.to_ascii_lowercase().starts_with("cookie:")
            || line.to_ascii_lowercase().contains("password=")
        {
            continue;
        }
        redacted.push_str(line);
        redacted.push('\n');
        if redacted.len() > 1024 {
            redacted.push_str("...[truncated]");
            break;
        }
    }
    redacted
}
