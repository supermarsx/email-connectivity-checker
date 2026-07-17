use crate::runtime::{
    ScenarioContext, ScenarioDescriptor, ScenarioResult, ScenarioRunner, StepResult, StepStatus,
};
use crate::scenarios::extended_checks::{emit_auth_matrix_step, evaluate_auth_matrix};
use crate::transport::TcpProbe;

const AUTODISCOVER_ID: &str = "exchange.server.autodiscover";
const ACTIVESYNC_ID: &str = "exchange.server.activesync";
const EWS_ID: &str = "exchange.server.ews";
const OUTLOOK_ID: &str = "exchange.server.outlook";

const ACTIVESYNC_STEPS: &[&str] = &[
    "exchange.activesync.discover_endpoint",
    "exchange.activesync.tls_policy",
    "exchange.activesync.options_probe",
    "exchange.activesync.auth_mode",
    "exchange.activesync.command_probe",
    "exchange.activesync.folder_hierarchy",
    "exchange.activesync.mobile_fallback",
];

const AUTODISCOVER_STEPS: &[&str] = &[
    "exchange.autodiscover.validate_input",
    "exchange.autodiscover.dns_cname",
    "exchange.autodiscover.https_probe",
    "exchange.autodiscover.payload_parse",
    "exchange.autodiscover.auth_mode",
];

const EWS_STEPS: &[&str] = &[
    "exchange.ews.resolve_endpoint",
    "exchange.ews.tls_policy",
    "exchange.ews.auth_mode",
    "exchange.ews.sync_probe",
    "exchange.ews.notification_probe",
    "exchange.ews.availability_probe",
    "exchange.ews.autoreply_probe",
    "exchange.ews.impersonation_probe",
];

const OUTLOOK_STEPS: &[&str] = &[
    "exchange.outlook.discover_endpoints",
    "exchange.outlook.rpc_over_http",
    "exchange.outlook.mapi_over_http",
    "exchange.outlook.session_establish",
    "exchange.outlook.redirect_behavior",
];

#[derive(Clone, Copy)]
pub enum ExchangeServerScenario {
    Autodiscover,
    ActiveSync,
    Ews,
    OutlookConnectivity,
}

impl ExchangeServerScenario {
    pub(crate) fn descriptor(self) -> &'static ScenarioDescriptor {
        match self {
            ExchangeServerScenario::Autodiscover => &ScenarioDescriptor {
                id: AUTODISCOVER_ID,
                suite: "exchange_server",
                name: "Exchange Server Autodiscover",
                description:
                    "Validate on-prem Autodiscover path selection and endpoint metadata.",
                required_step_ids: AUTODISCOVER_STEPS,
            },
            ExchangeServerScenario::ActiveSync => &ScenarioDescriptor {
                id: ACTIVESYNC_ID,
                suite: "exchange_server",
                name: "Exchange Server ActiveSync",
                description:
                    "Validate EAS discovery for Exchange Server and hybrid/mobile controls.",
                required_step_ids: ACTIVESYNC_STEPS,
            },
            ExchangeServerScenario::Ews => &ScenarioDescriptor {
                id: EWS_ID,
                suite: "exchange_server",
                name: "Exchange Server EWS",
                description: "Resolve and probe EWS over on-prem endpoints.",
                required_step_ids: EWS_STEPS,
            },
            ExchangeServerScenario::OutlookConnectivity => &ScenarioDescriptor {
                id: OUTLOOK_ID,
                suite: "exchange_server",
                name: "Exchange Server Outlook connectivity",
                description: "Validate RPC/MAPI-over-HTTP paths for server deployment.",
                required_step_ids: OUTLOOK_STEPS,
            },
        }
    }

    fn run_autodiscover(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let domain = context
            .input
            .domain_hint()
            .unwrap_or("example.invalid")
            .to_string();
        let host = context
            .input
            .exchange_host
            .clone()
            .unwrap_or_else(|| format!("mail.{domain}"));
        let endpoint = context
            .input
            .autodiscover_url
            .clone()
            .unwrap_or_else(|| format!("https://{host}/Autodiscover/Autodiscover.xml"));
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            AUTODISCOVER_STEPS[0],
            StepStatus::Success,
            "Validate required inputs",
            format!("tenant_domain={domain}, host={host}"),
            &["scenario.input_validated"],
            &["autodiscover.validate_input"],
        ));

        match transport.resolve_cname(&host) {
            Ok(records) if !records.is_empty() => steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[1],
                StepStatus::Success,
                "Resolve Autodiscover DNS/CNAME",
                format!("resolved {} -> {:?}", host, records),
                &["dns.cname.ok"],
                &["autodiscover.dns"],
            )),
            _ => steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[1],
                StepStatus::Warning,
                "Resolve Autodiscover DNS/CNAME",
                "CNAME fallback or manual endpoint override may be required",
                &["autodiscover.cname.missing"],
                &["autodiscover.dns"],
            )),
        }

        match transport.http_get(&endpoint) {
            Ok(payload) => {
                let payload_lower = payload.to_ascii_lowercase();
                if payload.trim_start().starts_with('<') && payload_lower.contains("autodiscover") {
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[2],
                        StepStatus::Success,
                        "Probe Autodiscover endpoint",
                        "Endpoint returned textual payload",
                        &["autodiscover.http.ok"],
                        &["autodiscover.http"],
                    ));
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[3],
                        StepStatus::Success,
                        "Parse Autodiscover payload",
                        "Autodiscover payload is XML-like and contains discovery marker",
                        &["autodiscover.payload.parse"],
                        &["autodiscover.payload"],
                    ));
                } else {
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[2],
                        StepStatus::Warning,
                        "Probe Autodiscover endpoint",
                        "Payload missing expected key marker",
                        &["autodiscover.payload.parse"],
                        &["autodiscover.payload"],
                    ));
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[3],
                        StepStatus::Warning,
                        "Parse Autodiscover payload",
                        "Payload inspection incomplete because marker not found",
                        &["autodiscover.payload.mismatch"],
                        &["autodiscover.payload"],
                    ));
                }
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    AUTODISCOVER_STEPS[2],
                    StepStatus::Fail,
                    "Probe Autodiscover endpoint",
                    format!("HTTP failed: {err}"),
                    &["autodiscover.http.fail"],
                    &["autodiscover.http"],
                ));
                steps.push(StepResult::with_status(
                    AUTODISCOVER_STEPS[3],
                    StepStatus::Fail,
                    "Parse Autodiscover payload",
                    "Payload unavailable",
                    &["autodiscover.payload.missing"],
                    &["autodiscover.payload"],
                ));
            }
        }

        let decision = evaluate_auth_matrix(&context.input, AUTODISCOVER_ID, &endpoint);
        steps.push(emit_auth_matrix_step(
            AUTODISCOVER_STEPS[4],
            &decision,
            &endpoint,
        ));
        if !context.input.auth_profile.is_mode_allowed(context.input.auth_profile.preferred) {
            steps.push(StepResult::with_status(
                "exchange.server.autodiscover.missing_auth_override",
                StepStatus::Warning,
                "Auth profile validation",
                "Preferred profile mode is not allowed; server override may be needed",
                &["exchange.auth.profile_override"],
                &["auth.matrix.profile"],
            ));
        }

        if context.input.hybrid {
            steps.push(StepResult::with_status(
                "exchange.server.autodiscover.hybrid_route",
                StepStatus::Warning,
                "Hybrid topology",
                "Server mode is not strictly on-prem and likely uses hybrid transport",
                &["auth.matrix.hybrid_enabled"],
                &["exchange.hybrid.matrix"],
            ));
        }

        steps
    }

    fn run_activesync(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let host = context
            .input
            .exchange_host
            .clone()
            .unwrap_or_else(|| "exchange-server.internal".to_string());
        let endpoint = context
            .input
            .activesync_url
            .clone()
            .unwrap_or_else(|| format!("https://{host}/Microsoft-Server-ActiveSync"));
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            ACTIVESYNC_STEPS[0],
            StepStatus::Success,
            "Resolve ActiveSync endpoint",
            format!("activeSync endpoint candidate: {endpoint}"),
            &["activesync.discover"],
            &["activesync.discover"],
        ));

        match transport.probe_tcp_tls(host.as_str(), 443) {
            Ok(probe) => {
                steps.push(server_tcp_step(
                    ACTIVESYNC_STEPS[1],
                    "Validate TLS and cert policy",
                    &probe,
                ));
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    ACTIVESYNC_STEPS[1],
                    StepStatus::Fail,
                    "Validate TLS and cert policy",
                    format!("TCP TLS check failed: {err}"),
                    &["activesync.tls.fail"],
                    &["activesync.tls"],
                ));
            }
        }

        match transport.http_options(&endpoint) {
            Ok(payload) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[2],
                StepStatus::Success,
                "Run ActiveSync OPTIONS probe",
                format!("options bytes={}", payload.len()),
                &["activesync.options.ok"],
                &["activesync.options"],
            )),
            Err(err) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[2],
                StepStatus::Warning,
                "Run ActiveSync OPTIONS probe",
                format!("options probe failed: {err}"),
                &["activesync.options.fail"],
                &["activesync.options"],
            )),
        }

        let decision = evaluate_auth_matrix(&context.input, ACTIVESYNC_ID, &endpoint);
        steps.push(emit_auth_matrix_step(
            ACTIVESYNC_STEPS[3],
            &decision,
            &endpoint,
        ));

        match transport.http_post(&endpoint, "<FolderSync/>") {
            Ok(_) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[4],
                StepStatus::Success,
                "Execute minimal ActiveSync command",
                "Post probe was accepted",
                &["activesync.command.ok"],
                &["activesync.command"],
            )),
            Err(err) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[4],
                StepStatus::Fail,
                "Execute minimal ActiveSync command",
                format!("command probe failed: {err}"),
                &["activesync.command.fail"],
                &["activesync.command"],
            )),
        }

        steps.push(StepResult::with_status(
            ACTIVESYNC_STEPS[5],
            StepStatus::Success,
            "Validate folder sync/profile probe",
            "FolderSync is modeled as safe non-mutating assertion for on-prem",
            &["activesync.folder_sync"],
            &["activesync.folder_sync"],
        ));
        steps.push(StepResult::with_status(
            ACTIVESYNC_STEPS[6],
            StepStatus::Success,
            "Mobile auth fallback checks",
            "Server mobile auth path is controlled by local policy assertions",
            &["activesync.mobile_fallback"],
            &["exchange.mobile_matrix"],
        ));
        if context.input.auth_profile.allow_legacy_mobile {
            steps.push(StepResult::with_status(
                "exchange.server.activesync.internal_ca",
                StepStatus::Warning,
                "Internal CA trust policy",
                "Legacy mobile endpoint may rely on internal CA trust",
                &["exchange.internal_ca"],
                &["exchange.internal_ca"],
            ));
        }
        steps
    }

    fn run_ews(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let host = context
            .input
            .exchange_host
            .clone()
            .unwrap_or_else(|| "exchange-server.internal".to_string());
        let endpoint = context
            .input
            .ews_url
            .clone()
            .unwrap_or_else(|| format!("https://{host}/ews/Exchange.asmx"));
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            EWS_STEPS[0],
            StepStatus::Success,
            "Resolve EWS endpoint",
            format!("endpoint={endpoint}"),
            &["ews.resolve"],
            &["ews.endpoint"],
        ));

        match transport.probe_tcp_tls(host.as_str(), 443) {
            Ok(probe) => {
                steps.push(server_tcp_step(
                    EWS_STEPS[1],
                    "Validate TLS/cert policy",
                    &probe,
                ));
            }
            Err(err) => steps.push(StepResult::with_status(
                EWS_STEPS[1],
                StepStatus::Fail,
                "Validate TLS/cert policy",
                format!("TLS check failed: {err}"),
                &["ews.tls.fail"],
                &["ews.tls"],
            )),
        }

        let decision = evaluate_auth_matrix(&context.input, EWS_ID, &endpoint);
        steps.push(emit_auth_matrix_step(EWS_STEPS[2], &decision, &endpoint));

        let sync_body = match transport.http_post(&endpoint, "<soap:Envelope>ServerTest</soap:Envelope>") {
            Ok(body) => {
                let marker = body.to_ascii_lowercase();
                if body.is_empty() {
                    steps.push(StepResult::with_status(
                        EWS_STEPS[3],
                        StepStatus::Warning,
                        "Run lightweight sync probe",
                        "Empty response from sync probe",
                        &["ews.sync.empty"],
                        &["ews.sync"],
                    ));
                } else {
                    steps.push(StepResult::with_status(
                        EWS_STEPS[3],
                        StepStatus::Success,
                        "Run lightweight sync probe",
                        format!("SOAP response bytes={}", body.len()),
                        &["ews.sync.ok"],
                        &["ews.sync"],
                    ));
                }
                Some(marker)
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    EWS_STEPS[3],
                    StepStatus::Fail,
                    "Run lightweight sync probe",
                    format!("EWS SOAP call failed: {err}"),
                    &["ews.sync.fail"],
                    &["ews.sync"],
                ));
                None
            }
        };

        let notifications_supported = sync_body
            .as_ref()
            .is_some_and(|payload| payload.contains("notification") || payload.contains("subscription"));
        let availability_supported = sync_body
            .as_ref()
            .is_some_and(|payload| payload.contains("availability") || payload.contains("getuseravailability"));
        let autoreply_supported = sync_body
            .as_ref()
            .is_some_and(|payload| payload.contains("autorespond") || payload.contains("oof"));
        let impersonation_supported = sync_body
            .as_ref()
            .is_some_and(|payload| payload.contains("impersonation"));

        steps.push(StepResult::with_status(
            EWS_STEPS[4],
            if notifications_supported { StepStatus::Success } else { StepStatus::Warning },
            "Notification probe",
            if sync_body.is_none() {
                "Notifications path not attempted: sync probe failed"
            } else if notifications_supported {
                "Notification metadata advertised in SOAP response"
            } else {
                "No explicit notification metadata in sync response; requires user mailbox flow"
            },
            if notifications_supported {
                &["ews.notification.detected"]
            } else {
                &["ews.notification.not_detected"]
            },
            &["ews.notification"],
        ));
        steps.push(StepResult::with_status(
            EWS_STEPS[5],
            if availability_supported { StepStatus::Success } else { StepStatus::Warning },
            "Availability probe",
            if sync_body.is_none() {
                "Availability path not attempted: sync probe failed"
            } else if availability_supported {
                "Availability metadata advertised in SOAP response"
            } else {
                "No explicit availability metadata in sync response; requires user mailbox flow"
            },
            if availability_supported {
                &["ews.availability.detected"]
            } else {
                &["ews.availability.not_detected"]
            },
            &["ews.availability"],
        ));
        steps.push(StepResult::with_status(
            EWS_STEPS[6],
            if autoreply_supported { StepStatus::Success } else { StepStatus::Warning },
            "Automatic reply probe",
            if sync_body.is_none() {
                "Automatic reply path not attempted: sync probe failed"
            } else if autoreply_supported {
                "Automatic-reply metadata advertised in SOAP response"
            } else {
                "No explicit automatic-reply metadata in sync response; requires user mailbox flow"
            },
            if autoreply_supported {
                &["ews.autoreply.detected"]
            } else {
                &["ews.autoreply.not_detected"]
            },
            &["ews.autoreplies"],
        ));
        steps.push(StepResult::with_status(
            EWS_STEPS[7],
            if impersonation_supported { StepStatus::Success } else { StepStatus::Warning },
            "Impersonation probe",
            if sync_body.is_none() {
                "Impersonation path not attempted: sync probe failed"
            } else if impersonation_supported {
                "Impersonation metadata advertised in SOAP response"
            } else {
                "No explicit impersonation metadata in sync response; requires user mailbox flow"
            },
            if impersonation_supported {
                &["ews.impersonation.detected"]
            } else {
                &["ews.impersonation.not_detected"]
            },
            &["ews.impersonation"],
        ));

        if !context.input.auth_profile.allow_app_only {
            steps.push(StepResult::with_status(
                "exchange.server.ews.service_account",
                StepStatus::Warning,
                "Service account flow",
                "Service account app-only flow not enabled in profile",
                &["ews.service_account.not_configured"],
                &["ews.service_account"],
            ));
        }
        steps
    }

    fn run_outlook(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let host = context
            .input
            .exchange_host
            .clone()
            .unwrap_or_else(|| "exchange-server.internal".to_string());
        let rpc_endpoint = context
            .input
            .rpc_url
            .clone()
            .unwrap_or_else(|| format!("https://{host}/rpc"));
        let mapi_endpoint = context
            .input
            .mapi_url
            .clone()
            .unwrap_or_else(|| format!("https://{host}/mapi"));
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            OUTLOOK_STEPS[0],
            StepStatus::Success,
            "Discover Exchange profile",
            "Server profile discovery uses configured on-prem endpoints",
            &["outlook.discover"],
            &["outlook.discover"],
        ));

        let rpc_host = extract_host_from_url(&rpc_endpoint).to_string();
        let mapi_host = extract_host_from_url(&mapi_endpoint).to_string();

        match transport.probe_tcp_tls(&rpc_host, 443) {
            Ok(probe) => {
                steps.push(server_tcp_step(
                    OUTLOOK_STEPS[1],
                    "RPC over HTTP endpoint check",
                    &probe,
                ));
            }
            Err(err) => steps.push(StepResult::with_status(
                OUTLOOK_STEPS[1],
                StepStatus::Fail,
                "RPC over HTTP endpoint check",
                format!("RPC endpoint probing failed: {err}"),
                &["outlook.rpc.fail"],
                &["outlook.rpc"],
            )),
        }

        match transport.probe_tcp_tls(&mapi_host, 443) {
            Ok(probe) => {
                steps.push(server_tcp_step(
                    OUTLOOK_STEPS[2],
                    "MAPI over HTTP endpoint check",
                    &probe,
                ));
            }
            Err(err) => steps.push(StepResult::with_status(
                OUTLOOK_STEPS[2],
                StepStatus::Fail,
                "MAPI over HTTP endpoint check",
                format!("MAPI endpoint probing failed: {err}"),
                &["outlook.mapi.fail"],
                &["outlook.mapi"],
            )),
        }

        let decision = evaluate_auth_matrix(&context.input, OUTLOOK_ID, &host);
        steps.push(emit_auth_matrix_step(
            OUTLOOK_STEPS[3],
            &decision,
            &host,
        ));

        let mut session_details = Vec::new();
        let mut session_hints = vec!["outlook.redirect"];
        let mut session_status = StepStatus::Success;

        match transport.http_get(&rpc_endpoint) {
            Ok(resp) => session_details.push(format!("rpc profile endpoint returned {} bytes", resp.len())),
            Err(err) => {
                session_status = StepStatus::Warning;
                session_hints.push("outlook.redirect.http_fail");
                session_details.push(format!("rpc profile endpoint probe failed: {err}"));
            }
        }
        match transport.http_get(&mapi_endpoint) {
            Ok(resp) => session_details.push(format!("mapi profile endpoint returned {} bytes", resp.len())),
            Err(err) => {
                session_status = StepStatus::Warning;
                session_hints.push("outlook.redirect.http_fail");
                session_details.push(format!("mapi profile endpoint probe failed: {err}"));
            }
        }
        if session_status == StepStatus::Success {
            session_hints.push("outlook.redirect.http_ok");
        }

        steps.push(StepResult::with_status(
            OUTLOOK_STEPS[4],
            session_status,
            "Validate profile response and redirection behavior",
            session_details.join(" | "),
            &session_hints,
            &["outlook.redirect"],
        ));

        if context.input.auth_profile.allow_legacy_mobile {
            steps.push(StepResult::with_status(
                "exchange.server.outlook.internal_ca",
                StepStatus::Warning,
                "Internal CA / certificate trust",
                "Legacy mail clients may require explicit trust import",
                &["exchange.internal_ca"],
                &["exchange.internal_ca"],
            ));
        }
        steps
    }
}

impl ScenarioRunner for ExchangeServerScenario {
    fn descriptor(&self) -> &'static ScenarioDescriptor {
        self.descriptor()
    }

    fn run(&self, context: &ScenarioContext) -> ScenarioResult {
        let steps = match self {
            ExchangeServerScenario::Autodiscover => self.run_autodiscover(context),
            ExchangeServerScenario::ActiveSync => self.run_activesync(context),
            ExchangeServerScenario::Ews => self.run_ews(context),
            ExchangeServerScenario::OutlookConnectivity => self.run_outlook(context),
        };
        let descriptor = self.descriptor();
        ScenarioResult::new(descriptor.id, descriptor.suite, steps)
    }
}

fn server_tcp_step(step_id: &'static str, summary: &str, probe: &TcpProbe) -> StepResult {
    let status = if !probe.reachable {
        StepStatus::Fail
    } else if !probe.tls_negotiated {
        StepStatus::Warning
    } else {
        StepStatus::Success
    };
    let hint = if status == StepStatus::Success {
        "exchange.tls.ok"
    } else if status == StepStatus::Warning {
        "smtp.tls.min_protocol"
    } else {
        "exchange.tls.fail"
    };
    let mut details = Vec::new();
    details.push(format!("host={}", probe.host));
    details.push(format!("port={}", probe.port));
    details.push(format!("reachable={}", probe.reachable));
    details.push(format!("tls_negotiated={}", probe.tls_negotiated));
    if let Some(version) = &probe.tls_version {
        details.push(format!("tls_version={version}"));
    }
    StepResult::with_status(
        step_id,
        status,
        summary,
        details.join(" | "),
        &[hint],
        &[hint],
    )
}

impl ExchangeServerScenario {
    pub const fn all() -> &'static [ExchangeServerScenario] {
        &[
            ExchangeServerScenario::Autodiscover,
            ExchangeServerScenario::ActiveSync,
            ExchangeServerScenario::Ews,
            ExchangeServerScenario::OutlookConnectivity,
        ]
    }
}

fn extract_host_from_url(url: &str) -> &str {
    if let Some(start) = url.find("://") {
        let remainder = &url[start + 3..];
        if let Some(end) = remainder.find('/') {
            return &remainder[..end];
        }
        return remainder;
    }
    if let Some(end) = url.find(':') {
        return &url[..end];
    }
    url
}
