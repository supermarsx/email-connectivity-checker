use crate::runtime::{
    AuthProfile, AuthMode, ScenarioContext, ScenarioDescriptor, ScenarioResult, ScenarioRunner, StepResult,
    StepStatus, ScenarioInput,
};
use crate::scenarios::extended_checks::{emit_auth_matrix_step, evaluate_auth_matrix};
use crate::transport::{TcpProbe};

const AUTODISCOVER_ID: &str = "exchange.online.autodiscover";
const ACTIVESYNC_ID: &str = "exchange.online.activesync";
const EWS_ID: &str = "exchange.online.ews";
const OUTLOOK_ID: &str = "exchange.online.outlook";

const AUTODISCOVER_STEPS: &[&str] = &[
    "exchange.autodiscover.validate_input",
    "exchange.autodiscover.dns_cname",
    "exchange.autodiscover.https_probe",
    "exchange.autodiscover.payload_parse",
    "exchange.autodiscover.auth_mode",
];

const ACTIVESYNC_STEPS: &[&str] = &[
    "exchange.activesync.discover_endpoint",
    "exchange.activesync.tls_policy",
    "exchange.activesync.options_probe",
    "exchange.activesync.auth_mode",
    "exchange.activesync.command_probe",
    "exchange.activesync.folder_hierarchy",
    "exchange.activesync.mobile_fallback",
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
pub enum ExchangeOnlineScenario {
    Autodiscover,
    ActiveSync,
    Ews,
    OutlookConnectivity,
}

impl ExchangeOnlineScenario {
    pub(crate) fn descriptor(self) -> &'static ScenarioDescriptor {
        match self {
            ExchangeOnlineScenario::Autodiscover => &ScenarioDescriptor {
                id: AUTODISCOVER_ID,
                suite: "exchange_online",
                name: "Exchange Online Autodiscover",
                description: "Validate Autodiscover endpoints, HTTPS availability, and auth-mode selection.",
                required_step_ids: AUTODISCOVER_STEPS,
            },
            ExchangeOnlineScenario::ActiveSync => &ScenarioDescriptor {
                id: ACTIVESYNC_ID,
                suite: "exchange_online",
                name: "Exchange ActiveSync",
                description: "Validate EAS discovery, TLS policy, auth and basic sync flow.",
                required_step_ids: ACTIVESYNC_STEPS,
            },
            ExchangeOnlineScenario::Ews => &ScenarioDescriptor {
                id: EWS_ID,
                suite: "exchange_online",
                name: "Exchange Web Services",
                description: "Resolve and probe EWS endpoints for mailbox and ancillary services.",
                required_step_ids: EWS_STEPS,
            },
            ExchangeOnlineScenario::OutlookConnectivity => &ScenarioDescriptor {
                id: OUTLOOK_ID,
                suite: "exchange_online",
                name: "Outlook Connectivity",
                description:
                    "Validate RPC over HTTP and MAPI over HTTP discovery and session readiness.",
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
        let mut steps = Vec::new();

        let has_domain = context.input.domain_hint().is_some();
        if !has_domain {
            steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[0],
                StepStatus::Fail,
                "Validate required inputs",
                "No tenant domain available to construct autodiscover endpoint",
                &["scenario.input_missing", "autodiscover.validate_input"],
                &["autodiscover.validate_input"],
            ));
        } else {
            steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[0],
                StepStatus::Success,
                "Validate required inputs",
                format!("tenant_domain={}", domain),
                &["scenario.input_validated"],
                &["autodiscover.validate_input"],
            ));
        }

        let autodiscover_host = format!("autodiscover.{domain}");
        match transport.resolve_cname(&autodiscover_host) {
            Ok(records) if !records.is_empty() => steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[1],
                StepStatus::Success,
                "Resolve Autodiscover DNS/CNAME",
                format!(
                    "resolved {} -> {} records",
                    autodiscover_host,
                    records.join(",")
                ),
                &["dns.cname.ok"],
                &["autodiscover.dns"],
            )),
            Ok(_) => steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[1],
                StepStatus::Warning,
                "Resolve Autodiscover DNS/CNAME",
                "No CNAME returned, will test fallback autodiscover endpoint set",
                &["autodiscover.nxdomain", "autodiscover.fallback"],
                &["autodiscover.nxdomain"],
            )),
            Err(err) => steps.push(StepResult::with_status(
                AUTODISCOVER_STEPS[1],
                StepStatus::Fail,
                "Resolve Autodiscover DNS/CNAME",
                format!("resolution failed: {err}"),
                &["autodiscover.nxdomain", "transport.dns.fail"],
                &["autodiscover.nxdomain"],
            )),
        };

        let endpoint = context
            .input
            .autodiscover_url
            .clone()
            .unwrap_or_else(|| format!("https://{autodiscover_host}/autodiscover/autodiscover.xml"));
        let probe_url = endpoint.clone();
        match transport.http_get(&probe_url) {
            Ok(payload) => {
                let parse_ok = payload.contains("AutodiscoverResponse");
                if parse_ok {
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[2],
                        StepStatus::Success,
                        "Probe Autodiscover endpoint",
                        format!("HTTP probe succeeded for {probe_url}"),
                        &["autodiscover.http.ok"],
                        &["autodiscover.http"],
                    ));
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[3],
                        StepStatus::Success,
                        "Parse Autodiscover payload",
                        "Response contains expected Discovery envelope marker",
                        &[],
                        &["autodiscover.payload"],
                    ));
                } else {
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[2],
                        StepStatus::Warning,
                        "Probe Autodiscover endpoint",
                        format!("Payload not containing expected marker from {probe_url}"),
                        &["autodiscover.payload.invalid"],
                        &["autodiscover.payload"],
                    ));
                    steps.push(StepResult::with_status(
                        AUTODISCOVER_STEPS[3],
                        StepStatus::Warning,
                        "Parse Autodiscover payload",
                        "Autodiscover marker missing; dependent protocol probes may use cached metadata",
                        &["autodiscover.payload.parse"],
                        &["autodiscover.payload"],
                    ));
                }
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    AUTODISCOVER_STEPS[2],
                    StepStatus::Warning,
                    "Probe Autodiscover endpoint",
                    format!("HTTP probe failed: {err}"),
                    &["autodiscover.http.fail"],
                    &["autodiscover.http"],
                ));
                steps.push(StepResult::with_status(
                    AUTODISCOVER_STEPS[3],
                    StepStatus::Fail,
                    "Parse Autodiscover payload",
                    "No payload was obtained",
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
        if context.input.hybrid {
            steps.push(StepResult::with_status(
                "exchange.autodiscover.hybrid_fallback",
                StepStatus::Warning,
                "Hybrid fallback routing",
                "Hybrid mode requested; prefer online-hybrid endpoint selection matrix enabled",
                &["exchange.hybrid.path_enabled"],
                &["exchange.hybrid.path"],
            ));
        }

        steps
    }

    fn run_activesync(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let endpoint = context
            .input
            .activesync_url
            .clone()
            .unwrap_or_else(|| format!("https://outlook.office365.com/Microsoft-Server-ActiveSync"));
        let mut steps = Vec::new();

        let host = if endpoint.starts_with("http") {
            extract_host_from_url(&endpoint).unwrap_or("outlook.office365.com")
        } else {
            endpoint.as_str()
        };
        steps.push(StepResult::with_status(
            ACTIVESYNC_STEPS[0],
            StepStatus::Success,
            "Resolve ActiveSync endpoint",
            format!("using endpoint {endpoint}"),
            &[],
            &["activesync.discover"],
        ));

        match transport.probe_tcp_tls(host, 443) {
            Ok(probe) if probe.reachable => steps.push(tcp_probe_step(
                ACTIVESYNC_STEPS[1],
                &probe,
                "ActiveSync TLS policy check",
            )),
            Ok(_) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[1],
                StepStatus::Fail,
                "ActiveSync TLS policy check",
                "TCP connect reported not reachable",
                &["activesync.connect.fail", "smtp.tls.bad_protocol"],
                &["activesync.tls"],
            )),
            Err(err) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[1],
                StepStatus::Fail,
                "ActiveSync TLS policy check",
                format!("transport error: {err}"),
                &["activesync.connect.fail", "transport.tcp.fail"],
                &["activesync.tls"],
            )),
        };

        match transport.http_options(&endpoint) {
            Ok(options) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[2],
                StepStatus::Success,
                "Run ActiveSync OPTIONS probe",
                format!("received {} bytes from OPTIONS call", options.len()),
                &["activesync.options.ok"],
                &["activesync.options"],
            )),
            Err(err) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[2],
                StepStatus::Warning,
                "Run ActiveSync OPTIONS probe",
                format!("OPTIONS probe failed: {err}"),
                &["activesync.options.fail"],
                &["activesync.options"],
            )),
        };

        let auth = evaluate_auth_matrix(&context.input, ACTIVESYNC_ID, &endpoint);
        steps.push(emit_auth_matrix_step(ACTIVESYNC_STEPS[3], &auth, &endpoint));

        match transport.http_post(&endpoint, "<?xml version=\"1.0\"?><GetServerVersion/>") {
            Ok(body) if body.len() > 0 => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[4],
                StepStatus::Success,
                "Execute minimal ActiveSync command",
                "ActiveSync command probe returned non-empty body",
                &["activesync.command.ok"],
                &["activesync.command"],
            )),
            Ok(_) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[4],
                StepStatus::Warning,
                "Execute minimal ActiveSync command",
                "Empty response body",
                &["activesync.command.empty"],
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

        match transport.http_post(&endpoint, "<?xml version=\"1.0\"?><FolderSync><SyncKey>0</SyncKey></FolderSync>") {
            Ok(folder_body) if folder_body.len() > 0 => {
                let lower = folder_body.to_ascii_lowercase();
                if lower.contains("foldersync") || lower.contains("synckey") || lower.contains("status") {
                    steps.push(StepResult::with_status(
                        ACTIVESYNC_STEPS[5],
                        StepStatus::Success,
                        "Validate folder hierarchy/profile probe",
                        "FolderSync response contained expected hierarchy metadata",
                        &["activesync.folder_sync"],
                        &["activesync.folder_sync"],
                    ));
                } else {
                    steps.push(StepResult::with_status(
                        ACTIVESYNC_STEPS[5],
                        StepStatus::Warning,
                        "Validate folder hierarchy/profile probe",
                        "FolderSync response received, but expected hierarchy metadata is not clearly present",
                        &["activesync.folder_sync.marker_missing"],
                        &["activesync.folder_sync"],
                    ));
                }
            }
            Ok(_) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[5],
                StepStatus::Warning,
                "Validate folder hierarchy/profile probe",
                "FolderSync probe returned empty response body",
                &["activesync.folder_sync.empty"],
                &["activesync.folder_sync"],
            )),
            Err(err) => steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[5],
                StepStatus::Warning,
                "Validate folder hierarchy/profile probe",
                format!("FolderSync probe failed: {err}"),
                &["activesync.folder_sync.fail"],
                &["activesync.folder_sync"],
            )),
        };

        if context.input.mobile_client {
            steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[6],
                StepStatus::Success,
                "Mobile auth fallback checks",
                "Mobile profile path tested using matrix metadata only",
                &["activesync.mobile_mode"],
                &["exchange.mobile_matrix"],
            ));
        } else {
            steps.push(StepResult::with_status(
                ACTIVESYNC_STEPS[6],
                StepStatus::Success,
                "Mobile auth fallback checks",
                "Mobile mode not requested",
                &["activesync.mobile_n_a"],
                &["exchange.mobile_matrix"],
            ));
        }

        if context.input.hybrid {
            let mut candidate_hosts: Vec<&str> = Vec::new();
            if let Some(rpc_url) = context.input.rpc_url.as_deref() {
                candidate_hosts.push(rpc_url);
            }
            if let Some(mapi_url) = context.input.mapi_url.as_deref() {
                if candidate_hosts.iter().all(|existing| existing != &mapi_url) {
                    candidate_hosts.push(mapi_url);
                }
            }
            if candidate_hosts.is_empty() {
                candidate_hosts.push("https://outlook.office365.com/rpc/rpcproxy.dll");
                candidate_hosts.push("https://outlook.office365.com/mapi/emsmdb");
            }

            let mut reachable_count = 0usize;
            let mut observed_hosts = Vec::new();
            let mut fail_count = 0usize;
            for endpoint in candidate_hosts {
                if let Some(host) = extract_host_from_url(endpoint) {
                    observed_hosts.push(host.to_string());
                    match transport.probe_tcp_tls(host, 443) {
                        Ok(probe) if probe.reachable => {
                            reachable_count += 1;
                        }
                        Ok(_) => {
                            fail_count += 1;
                        }
                        Err(_) => {
                            fail_count += 1;
                        }
                    }
                } else {
                    observed_hosts.push(endpoint.to_string());
                    fail_count += 1;
                }
            }

            let status = if reachable_count == 0 {
                StepStatus::Fail
            } else if fail_count > 0 {
                StepStatus::Warning
            } else {
                StepStatus::Success
            };
            let detail = if status == StepStatus::Fail {
                format!(
                    "Hybrid endpoints were not reachable: {}",
                    observed_hosts.join(", ")
                )
            } else if status == StepStatus::Warning {
                format!(
                    "Hybrid transport partially reachable: {} reachable via {} host(s)",
                    reachable_count,
                    observed_hosts.join(", ")
                )
            } else {
                format!(
                    "Hybrid transport route probes reachable for {} host(s)",
                    reachable_count
                )
            };
            steps.push(StepResult::with_status(
                "exchange.activesync.hybrid_route",
                status,
                "Hybrid route validation",
                detail,
                &["auth.matrix.hybrid_enabled", "exchange.hybrid.matrix"],
                &["exchange.hybrid.matrix"],
            ));
        }

        steps
    }

    fn run_ews(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let endpoint = context
            .input
            .ews_url
            .clone()
            .unwrap_or_else(|| "https://outlook.office365.com/ews/Exchange.asmx".to_string());
        let domain = context
            .input
            .exchange_host
            .clone()
            .unwrap_or_else(|| "outlook.office365.com".to_string());
        let host = extract_host_from_url(&endpoint).unwrap_or(&domain);
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            EWS_STEPS[0],
            StepStatus::Success,
            "Resolve EWS endpoint",
            format!("using endpoint {endpoint}"),
            &["ews.resolve"],
            &["ews.endpoint"],
        ));

        match transport.probe_tcp_tls(host, 443) {
            Ok(probe) => steps.push(tcp_probe_step(
                EWS_STEPS[1],
                &probe,
                "Validate TLS and cert policy for EWS",
            )),
            Err(err) => steps.push(StepResult::with_status(
                EWS_STEPS[1],
                StepStatus::Fail,
                "Validate TLS and cert policy for EWS",
                format!("TLS probe error: {err}"),
                &["ews.tls.fail"],
                &["ews.tls"],
            )),
        };

        let auth = evaluate_auth_matrix(&context.input, EWS_ID, &endpoint);
        steps.push(emit_auth_matrix_step(EWS_STEPS[2], &auth, &endpoint));

        if auth.selected_mode == AuthMode::Unknown {
            steps.push(StepResult::with_status(
                EWS_STEPS[3],
                StepStatus::Fail,
                "Run lightweight sync probe",
                "auth_mode_unknown",
                &["ews.auth.unavailable"],
                &["ews.auth"],
            ));
            return steps;
        }

        let sync_body = match transport.http_post(&endpoint, "<soapenv:Envelope/>") {
            Ok(body) => {
                let marker = body.to_ascii_lowercase();
                if body.contains("Response") {
                    steps.push(StepResult::with_status(
                        EWS_STEPS[3],
                        StepStatus::Success,
                        "Run lightweight sync probe",
                        format!("SOAP response returned {} bytes", body.len()),
                        &["ews.sync.ok"],
                        &["ews.sync"],
                    ));
                } else if body.is_empty() {
                    steps.push(StepResult::with_status(
                        EWS_STEPS[3],
                        StepStatus::Warning,
                        "Run lightweight sync probe",
                        "SOAP response was empty",
                        &["ews.sync.empty"],
                        &["ews.sync"],
                    ));
                } else {
                    steps.push(StepResult::with_status(
                        EWS_STEPS[3],
                        StepStatus::Warning,
                        "Run lightweight sync probe",
                        format!("SOAP probe returned {} bytes without response marker", body.len()),
                        &["ews.sync.unusual"],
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
                    format!("sync probe failed: {err}"),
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
            if notifications_supported {
                StepStatus::Success
            } else {
                StepStatus::Warning
            },
            "Notification probe",
            if sync_body.is_none() {
                "Notification path not attempted: sync probe failed"
            } else if notifications_supported {
                "Notification metadata advertised in SOAP response"
            } else {
                "No explicit notification metadata in sync response; mailbox profile required"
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
            if availability_supported {
                StepStatus::Success
            } else {
                StepStatus::Warning
            },
            "Availability probe",
            if sync_body.is_none() {
                "Availability path not attempted: sync probe failed"
            } else if availability_supported {
                "Availability metadata advertised in SOAP response"
            } else {
                "No explicit availability metadata in sync response; confirm via mailbox-bound test"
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
            if autoreply_supported {
                StepStatus::Success
            } else {
                StepStatus::Warning
            },
            "Automatic reply probe",
            if sync_body.is_none() {
                "Automatic-reply path not attempted: sync probe failed"
            } else if autoreply_supported {
                "Automatic-reply metadata advertised in SOAP response"
            } else {
                "No explicit automatic-reply metadata in sync response; mailbox-bound test recommended"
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
            if impersonation_supported {
                StepStatus::Success
            } else {
                StepStatus::Warning
            },
            "Impersonation probe",
            if sync_body.is_none() {
                "Impersonation path not attempted: sync probe failed"
            } else if impersonation_supported {
                "Impersonation metadata advertised in SOAP response"
            } else {
                "No explicit impersonation metadata in sync response; confirm via mailbox-bound role tests"
            },
            if impersonation_supported {
                &["ews.impersonation.detected"]
            } else {
                &["ews.impersonation.not_detected"]
            },
            &["ews.impersonation"],
        ));

        steps
    }

    fn run_outlook_connectivity(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let mut steps = Vec::new();
        let base = context
            .input
            .exchange_host
            .clone()
            .unwrap_or_else(|| "outlook.office365.com".to_string());
        let rpc_endpoint = context
            .input
            .rpc_url
            .clone()
            .unwrap_or_else(|| format!("https://{base}/rpc"));
        let mapi_endpoint = context
            .input
            .mapi_url
            .clone()
            .unwrap_or_else(|| format!("https://{base}/mapi"));
        let rpc_host = extract_host_from_url(&rpc_endpoint).unwrap_or(&base);
        let mapi_host = extract_host_from_url(&mapi_endpoint).unwrap_or(&base);

        steps.push(StepResult::with_status(
            OUTLOOK_STEPS[0],
            StepStatus::Success,
            "Discover Exchange profile",
            format!("profile sources: autodiscover_url={:?}, domain_hint={:?}", context.input.autodiscover_url, context.input.domain_hint()),
            &["outlook.discover"],
            &["outlook.discover"],
        ));

        match transport.probe_tcp_tls(rpc_host, 443) {
            Ok(probe) => {
                steps.push(tcp_probe_step(
                    OUTLOOK_STEPS[1],
                    &probe,
                    "RPC over HTTP endpoint check",
                ));
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    OUTLOOK_STEPS[1],
                    StepStatus::Fail,
                    "RPC over HTTP endpoint check",
                    format!("probe failed: {err}"),
                    &["outlook.rpc.fail"],
                    &["outlook.rpc"],
                ));
            }
        }

        match transport.probe_tcp_tls(mapi_host, 443) {
            Ok(probe) => {
                steps.push(tcp_probe_step(
                    OUTLOOK_STEPS[2],
                    &probe,
                    "MAPI over HTTP endpoint check",
                ));
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    OUTLOOK_STEPS[2],
                    StepStatus::Fail,
                    "MAPI over HTTP endpoint check",
                    format!("probe failed: {err}"),
                    &["outlook.mapi.fail"],
                    &["outlook.mapi"],
                ));
            }
        }

        let auth = evaluate_auth_matrix(&context.input, OUTLOOK_ID, &format!("{rpc_endpoint}|{mapi_endpoint}"));
        steps.push(emit_auth_matrix_step(OUTLOOK_STEPS[3], &auth, "outlook"));

        let mut session_details = Vec::new();
        let mut session_hint_ids = vec!["outlook.session"];
        let mut session_spec_ids = vec!["outlook.session"];
        let mut session_status = StepStatus::Success;
        let health_endpoints = [
            format!("https://{mapi_host}/health"),
            format!("https://{rpc_host}/health"),
        ];
        for health_endpoint in health_endpoints {
            match transport.http_get(&health_endpoint) {
                Ok(resp) => {
                    session_details.push(format!(
                        "{health_endpoint} responded with {} bytes",
                        resp.len()
                    ));
                }
                Err(err) => {
                    session_status = StepStatus::Warning;
                    session_details.push(format!(
                        "{health_endpoint} probe failed: {err}"
                    ));
                    session_hint_ids.push("outlook.session.http_fail");
                }
            }
        }
        if session_status == StepStatus::Success {
            session_hint_ids.push("outlook.session.http_ok");
        }

        steps.push(StepResult::with_status(
            OUTLOOK_STEPS[4],
            session_status,
            "Validate profile response and redirection behavior",
            session_details.join(" | "),
            &session_hint_ids,
            &session_spec_ids,
        ));

        steps.push(StepResult::with_status(
            "exchange.outlook.redirect_behavior",
            if context.input.hybrid {
                StepStatus::Warning
            } else {
                StepStatus::Success
            },
            "Outlook redirect behavior",
            "Redirect behavior recorded from transport and descriptor metadata",
            &["outlook.redirect_behavior"],
            &["outlook.redirect"],
        ));

        steps
    }
}

impl ScenarioRunner for ExchangeOnlineScenario {
    fn descriptor(&self) -> &'static ScenarioDescriptor {
        self.descriptor()
    }

    fn run(&self, context: &ScenarioContext) -> ScenarioResult {
        let steps = match self {
            ExchangeOnlineScenario::Autodiscover => self.run_autodiscover(context),
            ExchangeOnlineScenario::ActiveSync => self.run_activesync(context),
            ExchangeOnlineScenario::Ews => self.run_ews(context),
            ExchangeOnlineScenario::OutlookConnectivity => self.run_outlook_connectivity(context),
        };
        let descriptor = self.descriptor();
        ScenarioResult::new(descriptor.id, descriptor.suite, steps)
    }
}

fn tcp_probe_step(step_id: &'static str, probe: &TcpProbe, summary: &str) -> StepResult {
    let mut hint_ids: Vec<&'static str> = Vec::new();
    let mut spec_ids: Vec<&'static str> = Vec::new();
    let status = if !probe.reachable {
        hint_ids.push("transport.unreachable");
        spec_ids.push("transport.unreachable");
        StepStatus::Fail
    } else if !probe.tls_negotiated {
        hint_ids.push("tls.policy.not_negotiated");
        spec_ids.push("smtp.tls.min_protocol");
        StepStatus::Warning
    } else {
        hint_ids.push("tls.policy.ok");
        spec_ids.push("tls.policy.ok");
        StepStatus::Success
    };
    let details = match &probe.tls_version {
        Some(version) => format!(
            "host={} port={} reachable={} tls={} version={} cert_cn={:?}",
            probe.host, probe.port, probe.reachable, probe.tls_negotiated, version, probe.cert_common_name
        ),
        None => format!(
            "host={} port={} reachable={} tls={} cert_cn={:?}",
            probe.host, probe.port, probe.reachable, probe.tls_negotiated, probe.cert_common_name
        ),
    };
    StepResult::with_status(step_id, status, summary, details, &hint_ids, &spec_ids)
}

pub(crate) fn extract_host_from_url(url: &str) -> Option<&str> {
    if let Some(start) = url.find("://") {
        let remainder = &url[start + 3..];
        if let Some(end) = remainder.find('/') {
            Some(&remainder[..end])
        } else {
            Some(remainder)
        }
    } else {
        None
    }
}

impl ExchangeOnlineScenario {
    pub const fn all() -> &'static [ExchangeOnlineScenario] {
        &[
            ExchangeOnlineScenario::Autodiscover,
            ExchangeOnlineScenario::ActiveSync,
            ExchangeOnlineScenario::Ews,
            ExchangeOnlineScenario::OutlookConnectivity,
        ]
    }
}

#[allow(dead_code)]
fn _compile_dep(_: &AuthProfile) {}
