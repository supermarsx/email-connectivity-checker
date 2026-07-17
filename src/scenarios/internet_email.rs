use crate::runtime::{
    ScenarioContext, ScenarioDescriptor, ScenarioResult, ScenarioRunner, StepResult, StepStatus,
};
use crate::scenarios::extended_checks::{evaluate_auth_matrix, emit_auth_matrix_step, relay_security_hints, smtp_tls_and_auth_checks};
use crate::transport::{PopImapProbeResponse, QueryStatus, SmtpProbeResponse};
use crate::lookup::dnsbl;
use std::net::{IpAddr, ToSocketAddrs};
use tokio::runtime::Builder;

const INBOUND_SMTP_ID: &str = "internet_email.inbound_smtp";
const OUTBOUND_SMTP_ID: &str = "internet_email.outbound_smtp";
const POP3_ID: &str = "internet_email.pop3";
const IMAP_ID: &str = "internet_email.imap";

const INBOUND_SMTP_STEPS: &[&str] = &[
    "smtp.inbound.resolve_route",
    "smtp.inbound.connect",
    "smtp.inbound.greeting",
    "smtp.inbound.ehlo",
    "smtp.inbound.tls_policy",
    "smtp.inbound.sender_id_check",
    "smtp.inbound.security_checks",
];

const OUTBOUND_SMTP_STEPS: &[&str] = &[
    "smtp.outbound.resolve_route",
    "smtp.outbound.connect",
    "smtp.outbound.ehlo",
    "smtp.outbound.tls_policy",
    "smtp.outbound.open_relay_check",
    "smtp.outbound.auth_mode",
];

const POP3_STEPS: &[&str] = &[
    "pop3.resolve",
    "pop3.connect",
    "pop3.greeting",
    "pop3.capabilities",
    "pop3.auth_mode",
    "pop3.noop",
];

const IMAP_STEPS: &[&str] = &[
    "imap.resolve",
    "imap.connect",
    "imap.greeting",
    "imap.capabilities",
    "imap.auth_mode",
    "imap.noop",
];

#[derive(Clone, Copy)]
pub enum InternetEmailScenario {
    InboundSmtp,
    OutboundSmtp,
    Pop3,
    Imap,
}

impl InternetEmailScenario {
    pub(crate) fn descriptor(self) -> &'static ScenarioDescriptor {
        match self {
            InternetEmailScenario::InboundSmtp => &ScenarioDescriptor {
                id: INBOUND_SMTP_ID,
                suite: "internet_email",
                name: "SMTP inbound",
                description: "Validate inbound SMTP endpoint behavior without sending messages.",
                required_step_ids: INBOUND_SMTP_STEPS,
            },
            InternetEmailScenario::OutboundSmtp => &ScenarioDescriptor {
                id: OUTBOUND_SMTP_ID,
                suite: "internet_email",
                name: "SMTP outbound",
                description: "Validate outbound SMTP submission path and relay controls.",
                required_step_ids: OUTBOUND_SMTP_STEPS,
            },
            InternetEmailScenario::Pop3 => &ScenarioDescriptor {
                id: POP3_ID,
                suite: "internet_email",
                name: "POP3",
                description: "Validate POP3 connectivity and mailbox metadata flow.",
                required_step_ids: POP3_STEPS,
            },
            InternetEmailScenario::Imap => &ScenarioDescriptor {
                id: IMAP_ID,
                suite: "internet_email",
                name: "IMAP",
                description: "Validate IMAP connectivity and command support.",
                required_step_ids: IMAP_STEPS,
            },
        }
    }

    fn run_inbound_smtp(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let domain = context.input.domain_hint().unwrap_or("example.invalid");
        let mx_host = context
            .input
            .smtp_inbound_host
            .clone()
            .or_else(|| {
                transport
                    .resolve_mx(domain)
                    .ok()
                    .and_then(|records| records.first().cloned())
            })
            .unwrap_or_else(|| domain.to_string());

        let mut steps = Vec::new();
        steps.push(StepResult::with_status(
            INBOUND_SMTP_STEPS[0],
            StepStatus::Success,
            "Resolve inbound route",
            format!("candidate host={mx_host}"),
            &["smtp.mx.resolve"],
            &["smtp.mx"],
        ));

        let probe = match transport.probe_smtp(&mx_host, 25) {
            Ok(probe) => {
                steps.push(StepResult::with_status(
                    INBOUND_SMTP_STEPS[1],
                    if probe.host.is_empty() {
                        StepStatus::Warning
                    } else {
                        StepStatus::Success
                    },
                    "Open SMTP session",
                    format!("reachable for {}:{}", probe.host, probe.port),
                    &["smtp.connect"],
                    &["smtp.connect"],
                ));
                Some(probe)
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    INBOUND_SMTP_STEPS[1],
                    StepStatus::Fail,
                    "Open SMTP session",
                    format!("smtp probe failed: {err}"),
                    &["smtp.connect.fail"],
                    &["smtp.connect"],
                ));
                None
            }
        };

        if let Some(probe) = &probe {
            let greeting = probe.banner.clone().unwrap_or_else(|| "missing".to_string());
            steps.push(StepResult::with_status(
                INBOUND_SMTP_STEPS[2],
                if probe.banner.is_some() {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Read and validate SMTP banner",
                format!("banner={greeting}"),
                &["smtp.banner"],
                &["smtp.banner"],
            ));
            steps.push(StepResult::with_status(
                INBOUND_SMTP_STEPS[3],
                StepStatus::Success,
                "Run EHLO sequence",
                format!("capabilities count={}", probe.capabilities.len()),
                &["smtp.ehlo"],
                &["smtp.ehlo"],
            ));
            let security = smtp_tls_and_auth_checks(INBOUND_SMTP_STEPS[4], probe);
            steps.push(security);
            steps.push(StepResult::with_status(
                INBOUND_SMTP_STEPS[5],
                if probe.capabilities.iter().any(|cap| cap.contains("SPF")) {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Run sender-id / SPF simulation check",
                "Sender-ID check is performed as static policy assertion in this pass",
                &["smtp.sender_id.check"],
                &["smtp.sender_id"],
            ));
            let (status, hint_ids, spec_ids) = relay_security_hints(
                false,
                true,
                !probe.auth_mechanisms.is_empty(),
                probe.tls_available,
                context.input.auth_profile.allow_basic,
            );
            let security_status = status;
            steps.push(StepResult::with_status(
                INBOUND_SMTP_STEPS[6],
                security_status,
                "SMTP relay and security controls",
                "Relay/open policy checks completed in advisory mode",
                &hint_ids,
                &spec_ids,
            ));
        }

        let (reputation_status, reputation_detail, reputation_hint_ids, reputation_spec_ids) =
            dnsbl_reputation_probe(&mx_host, 25);
        steps.push(StepResult::with_status(
            "smtp.inbound.reputation",
            reputation_status,
            "Reputation and abuse checks",
            reputation_detail,
            &reputation_hint_ids,
            &reputation_spec_ids,
        ));

        steps
    }

    fn run_outbound_smtp(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let domain = context
            .input
            .recipient_domain
            .as_deref()
            .or(context.input.domain_hint())
            .unwrap_or("example.invalid");
        let mx_host = context
            .input
            .smtp_outbound_host
            .clone()
            .or_else(|| {
                transport
                    .resolve_mx(domain)
                    .ok()
                    .and_then(|records| records.first().cloned())
            })
            .unwrap_or_else(|| domain.to_string());

        let mut steps = Vec::new();
        steps.push(StepResult::with_status(
            OUTBOUND_SMTP_STEPS[0],
            StepStatus::Success,
            "Resolve outbound route",
            format!("recipient_domain={domain}"),
            &["smtp.mx.resolve"],
            &["smtp.mx"],
        ));

        let probe = match transport.probe_smtp(&mx_host, 587) {
            Ok(probe) => {
                steps.push(StepResult::with_status(
                    OUTBOUND_SMTP_STEPS[1],
                    StepStatus::Success,
                    "Open SMTP session",
                    format!("session to {}:{} established", probe.host, probe.port),
                    &["smtp.connect"],
                    &["smtp.connect"],
                ));
                Some(probe)
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    OUTBOUND_SMTP_STEPS[1],
                    StepStatus::Fail,
                    "Open SMTP session",
                    format!("connect failed: {err}"),
                    &["smtp.connect.fail"],
                    &["smtp.connect"],
                ));
                None
            }
        };

        if let Some(probe) = &probe {
            let has_tls = probe.tls_available;
            steps.push(StepResult::with_status(
                OUTBOUND_SMTP_STEPS[2],
                if has_tls { StepStatus::Success } else { StepStatus::Warning },
                "Execute EHLO on outbound edge",
                format!("ehlo capabilities={:?}", probe.capabilities),
                &["smtp.ehlo"],
                &["smtp.ehlo"],
            ));
            steps.push(StepResult::with_status(
                OUTBOUND_SMTP_STEPS[3],
                if has_tls { StepStatus::Success } else { StepStatus::Warning },
                "TLS policy validation",
                "TLS policy is represented via EHLO and STARTTLS advert checks",
                &["smtp.tls.min_protocol"],
                &["smtp.tls.min_protocol"],
            ));
            let (status, hint_ids, spec_ids) = relay_security_hints(
                false,
                false,
                !probe.auth_mechanisms.is_empty(),
                has_tls,
                context.input.auth_profile.allow_basic,
            );
            steps.push(StepResult::with_status(
                OUTBOUND_SMTP_STEPS[4],
                status,
                "Open relay and submission control checks",
                format!("auth_mechanisms={:?}", probe.auth_mechanisms),
                &hint_ids,
                &spec_ids,
            ));
        }

        let decision = evaluate_auth_matrix(&context.input, OUTBOUND_SMTP_ID, &mx_host);
        steps.push(emit_auth_matrix_step(
            OUTBOUND_SMTP_STEPS[5],
            &decision,
            &mx_host,
        ));
        let (reputation_status, reputation_detail, reputation_hint_ids, reputation_spec_ids) =
            dnsbl_reputation_probe(&mx_host, 587);
        steps.push(StepResult::with_status(
            "smtp.outbound.reputation",
            reputation_status,
            "Reputation and policy checks",
            reputation_detail,
            &reputation_hint_ids,
            &reputation_spec_ids,
        ));
        steps
    }

    fn run_pop3(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let host = context
            .input
            .pop_host
            .clone()
            .or_else(|| context.input.exchange_host.clone())
            .unwrap_or_else(|| "mail.example.invalid".to_string());
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            POP3_STEPS[0],
            StepStatus::Success,
            "Resolve POP3 endpoint",
            format!("host={host}"),
            &["pop3.resolve"],
            &["pop3.resolve"],
        ));
        let probe = match transport.probe_pop3_noop(&host, 110) {
            Ok(probe) => {
                steps.push(StepResult::with_status(
                    POP3_STEPS[1],
                    StepStatus::Success,
                    "Open POP3 session",
                    format!("connected {}:{}", probe.host, probe.port),
                    &["pop3.connect"],
                    &["pop3.connect"],
                ));
                Some(probe)
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    POP3_STEPS[1],
                    StepStatus::Fail,
                    "Open POP3 session",
                    format!("probe failed: {err}"),
                    &["pop3.connect.fail"],
                    &["pop3.connect"],
                ));
                None
            }
        };

        if let Some(pop3) = probe {
            steps.push(StepResult::with_status(
                POP3_STEPS[2],
                if pop3.banner.is_some() {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Read POP3 greeting",
                format!("banner={}", pop3.banner.unwrap_or_else(|| "missing".to_string())),
                &["pop3.banner"],
                &["pop3.banner"],
            ));
            steps.push(StepResult::with_status(
                POP3_STEPS[3],
                if pop3.tls_available {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Check POP3 capabilities",
                format!("capabilities={:?}", pop3.capabilities),
                &["pop3.capability"],
                &["pop3.capability"],
            ));
            steps.push(StepResult::with_status(
                POP3_STEPS[5],
                StepStatus::Success,
                "Run safe POP3 command",
                "NOOP is represented as no-op metadata probe",
                &["pop3.noop"],
                &["pop3.noop"],
            ));
        }
        let decision = evaluate_auth_matrix(&context.input, POP3_ID, &host);
        steps.push(emit_auth_matrix_step(
            POP3_STEPS[4],
            &decision,
            &host,
        ));
        steps
    }

    fn run_imap(&self, context: &ScenarioContext) -> Vec<StepResult> {
        let transport = &context.transport;
        let host = context
            .input
            .imap_host
            .clone()
            .or_else(|| context.input.exchange_host.clone())
            .unwrap_or_else(|| "mail.example.invalid".to_string());
        let mut steps = Vec::new();

        steps.push(StepResult::with_status(
            IMAP_STEPS[0],
            StepStatus::Success,
            "Resolve IMAP endpoint",
            format!("host={host}"),
            &["imap.resolve"],
            &["imap.resolve"],
        ));
        let probe = match transport.probe_imap_noop(&host, 143) {
            Ok(probe) => {
                steps.push(StepResult::with_status(
                    IMAP_STEPS[1],
                    StepStatus::Success,
                    "Open IMAP session",
                    format!("connected {}:{}", probe.host, probe.port),
                    &["imap.connect"],
                    &["imap.connect"],
                ));
                Some(probe)
            }
            Err(err) => {
                steps.push(StepResult::with_status(
                    IMAP_STEPS[1],
                    StepStatus::Fail,
                    "Open IMAP session",
                    format!("probe failed: {err}"),
                    &["imap.connect.fail"],
                    &["imap.connect"],
                ));
                None
            }
        };

        if let Some(imap) = probe {
            steps.push(StepResult::with_status(
                IMAP_STEPS[2],
                if imap.banner.is_some() {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Read IMAP greeting",
                format!("banner={}", imap.banner.unwrap_or_else(|| "missing".to_string())),
                &["imap.banner"],
                &["imap.banner"],
            ));
            steps.push(StepResult::with_status(
                IMAP_STEPS[3],
                if imap.tls_available {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Check IMAP capabilities",
                format!("capabilities={:?}", imap.capabilities),
                &["imap.capability"],
                &["imap.capability"],
            ));
            steps.push(StepResult::with_status(
                IMAP_STEPS[5],
                StepStatus::Success,
                "Run safe IMAP command",
                "NOOP/select/list command represented as metadata-only check",
                &["imap.noop"],
                &["imap.noop"],
            ));
        }

        let decision = evaluate_auth_matrix(&context.input, IMAP_ID, &host);
        steps.push(emit_auth_matrix_step(IMAP_STEPS[4], &decision, &host));
        steps
    }
}

impl ScenarioRunner for InternetEmailScenario {
    fn descriptor(&self) -> &'static ScenarioDescriptor {
        self.descriptor()
    }

    fn run(&self, context: &ScenarioContext) -> ScenarioResult {
        let steps = match self {
            InternetEmailScenario::InboundSmtp => self.run_inbound_smtp(context),
            InternetEmailScenario::OutboundSmtp => self.run_outbound_smtp(context),
            InternetEmailScenario::Pop3 => self.run_pop3(context),
            InternetEmailScenario::Imap => self.run_imap(context),
        };
        let descriptor = self.descriptor();
        ScenarioResult::new(descriptor.id, descriptor.suite, steps)
    }
}

impl InternetEmailScenario {
    pub const fn all() -> &'static [InternetEmailScenario] {
        &[
            InternetEmailScenario::InboundSmtp,
            InternetEmailScenario::OutboundSmtp,
            InternetEmailScenario::Pop3,
            InternetEmailScenario::Imap,
        ]
    }
}

fn dnsbl_reputation_probe(
    host: &str,
    port: u16,
) -> (StepStatus, String, Vec<&'static str>, Vec<&'static str>) {
    let mut hint_ids = vec!["dnsbl.query"];
    let mut spec_ids = vec!["spam.rbl"];

    let addr = format!("{host}:{port}");
    let mut addrs = match addr.to_socket_addrs() {
        Ok(values) => values,
        Err(err) => {
            return (
                StepStatus::Warning,
                format!("DNS resolve failed for {addr}: {err}"),
                vec!["dnsbl.lookup_failed"],
                vec!["dnsbl.lookup_failed"],
            );
        }
    };

    let Some(addr) = addrs.find(|socket_addr| !socket_addr.ip().is_unspecified()) else {
        return (
            StepStatus::Warning,
            format!("No resolved address returned for {addr}"),
            vec!["dnsbl.lookup_empty"],
            vec!["dnsbl.lookup_empty"],
        );
    };
    let ip = addr.ip();

    let runtime = match Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            return (
                StepStatus::Warning,
                format!("Could not initialize DNSBL runtime for {ip}: {err}"),
                vec!["dnsbl.runtime_failed"],
                vec!["dnsbl.runtime_failed"],
            );
        }
    };
    let results = runtime.block_on(dnsbl::query_multiple(ip, 700, None));

    if results.is_empty() {
        return (
            StepStatus::Warning,
            format!("DNSBL query for {host} ({ip}) returned no provider results"),
            vec!["dnsbl.no_results"],
            vec!["dnsbl.no_results"],
        );
    }

    let mut listed: Vec<&str> = Vec::new();
    let mut unreliable: Vec<&str> = Vec::new();
    let mut summary = Vec::new();
    for result in &results {
        let result_line = if result.query_status == QueryStatus::Success {
            if result.listed {
                listed.push(result.provider.as_str());
                format!("{}=listed", result.provider)
            } else {
                format!("{}=not_listed", result.provider)
            }
        } else {
            unreliable.push(result.provider.as_str());
            format!(
                "{}={:?}",
                result.provider,
                result.query_status
            )
        };
        summary.push(result_line);
        if !result.raw_txt.is_empty() {
            summary.push(format!(
                "{}_txt={}",
                result.provider,
                result.raw_txt.join("|")
            ));
        }
    }

    if !listed.is_empty() {
        hint_ids.push("dnsbl.provider_listed");
        spec_ids.push("dnsbl.provider_listed");
        if !unreliable.is_empty() {
            hint_ids.push("dnsbl.query_unreliable");
            spec_ids.push("dnsbl.query_unreliable");
        }
        return (
            StepStatus::Warning,
            format!(
                "DNSBL provider checks for {host} ({ip}) => listed on [{}]; details={{{}}}",
                listed.join(","),
                summary.join(", ")
            ),
            hint_ids,
            spec_ids,
        );
    }

    if !unreliable.is_empty() {
        let status = StepStatus::Warning;
        hint_ids.push("dnsbl.query_unreliable");
        spec_ids.push("dnsbl.query_unreliable");
        (
            status,
            format!(
                "DNSBL provider checks for {host} ({ip}) had unreliable responses for [{}]; details={{{}}}",
                unreliable.join(","),
                summary.join(", ")
            ),
            hint_ids,
            spec_ids,
        );
    }

    let provider_count = results.len();
    hint_ids.push("dnsbl.provider_not_listed");
    spec_ids.push("dnsbl.provider_not_listed");
    (
        StepStatus::Success,
        format!("DNSBL provider checks for {host} ({ip}) reported clean on {provider_count} providers"),
        hint_ids,
        spec_ids,
    )
}
