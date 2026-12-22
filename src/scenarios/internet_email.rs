use crate::lookup::dnsbl;
use crate::runtime::{
    ScenarioContext, ScenarioDescriptor, ScenarioResult, ScenarioRunner, ScenarioTransport,
    StepResult, StepStatus,
};
use crate::scenarios::extended_checks::{
    emit_auth_matrix_step, evaluate_auth_matrix, relay_security_hints, smtp_tls_and_auth_checks,
};
use crate::transport::{PopImapProbeResponse, QueryStatus, SmtpProbeResponse};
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
    "smtp.inbound.dane_tlsa",
    "smtp.inbound.mta_sts",
    "smtp.inbound.sender_id_check",
    "smtp.inbound.security_checks",
];

const OUTBOUND_SMTP_STEPS: &[&str] = &[
    "smtp.outbound.resolve_route",
    "smtp.outbound.connect",
    "smtp.outbound.ehlo",
    "smtp.outbound.tls_policy",
    "smtp.outbound.dane_tlsa",
    "smtp.outbound.mta_sts",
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
    pub(crate) const fn descriptor(self) -> &'static ScenarioDescriptor {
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
            let greeting = probe
                .banner
                .clone()
                .unwrap_or_else(|| "missing".to_string());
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
            steps.push(evaluate_dane_tlsa(
                INBOUND_SMTP_STEPS[5],
                transport,
                &domain,
                25,
            ));
            steps.push(check_mta_sts_policy(
                INBOUND_SMTP_STEPS[6],
                transport,
                &domain,
            ));
            steps.push(StepResult::with_status(
                INBOUND_SMTP_STEPS[7],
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
                INBOUND_SMTP_STEPS[8],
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
                if has_tls {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Execute EHLO on outbound edge",
                format!("ehlo capabilities={:?}", probe.capabilities),
                &["smtp.ehlo"],
                &["smtp.ehlo"],
            ));
            steps.push(StepResult::with_status(
                OUTBOUND_SMTP_STEPS[3],
                if has_tls {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "TLS policy validation",
                "TLS policy is represented via EHLO and STARTTLS advert checks",
                &["smtp.tls.min_protocol"],
                &["smtp.tls.min_protocol"],
            ));
            steps.push(evaluate_dane_tlsa(
                OUTBOUND_SMTP_STEPS[4],
                transport,
                &domain,
                587,
            ));
            steps.push(check_mta_sts_policy(
                OUTBOUND_SMTP_STEPS[5],
                transport,
                &domain,
            ));
            let (status, hint_ids, spec_ids) = relay_security_hints(
                false,
                false,
                !probe.auth_mechanisms.is_empty(),
                has_tls,
                context.input.auth_profile.allow_basic,
            );
            steps.push(StepResult::with_status(
                OUTBOUND_SMTP_STEPS[6],
                status,
                "Open relay and submission control checks",
                format!("auth_mechanisms={:?}", probe.auth_mechanisms),
                &hint_ids,
                &spec_ids,
            ));
        }

        let decision = evaluate_auth_matrix(&context.input, OUTBOUND_SMTP_ID, &mx_host);
        steps.push(emit_auth_matrix_step(
            OUTBOUND_SMTP_STEPS[7],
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

        if let Some(ref pop3) = probe {
            steps.push(StepResult::with_status(
                POP3_STEPS[2],
                if pop3.banner.is_some() {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Read POP3 greeting",
                format!("banner={}", pop3.banner.as_deref().unwrap_or("missing")),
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
        }
        let decision = evaluate_auth_matrix(&context.input, POP3_ID, &host);
        steps.push(emit_auth_matrix_step(POP3_STEPS[4], &decision, &host));
        if probe.is_some() {
            steps.push(StepResult::with_status(
                POP3_STEPS[5],
                StepStatus::Success,
                "Run safe POP3 command",
                "NOOP is represented as no-op metadata probe",
                &["pop3.noop"],
                &["pop3.noop"],
            ));
        }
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

        if let Some(ref imap) = probe {
            steps.push(StepResult::with_status(
                IMAP_STEPS[2],
                if imap.banner.is_some() {
                    StepStatus::Success
                } else {
                    StepStatus::Warning
                },
                "Read IMAP greeting",
                format!("banner={}", imap.banner.as_deref().unwrap_or("missing")),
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
        }

        let decision = evaluate_auth_matrix(&context.input, IMAP_ID, &host);
        steps.push(emit_auth_matrix_step(IMAP_STEPS[4], &decision, &host));
        if probe.is_some() {
            steps.push(StepResult::with_status(
                IMAP_STEPS[5],
                StepStatus::Success,
                "Run safe IMAP command",
                "NOOP/select/list command represented as metadata-only check",
                &["imap.noop"],
                &["imap.noop"],
            ));
        }
        steps
    }
}

impl ScenarioRunner for InternetEmailScenario {
    fn descriptor(&self) -> &'static ScenarioDescriptor {
        Self::descriptor(*self)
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
            format!("{}={:?}", result.provider, result.query_status)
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
        return (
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
        format!(
            "DNSBL provider checks for {host} ({ip}) reported clean on {provider_count} providers"
        ),
        hint_ids,
        spec_ids,
    )
}

#[derive(Debug)]
struct TlsaRecord {
    cert_usage: u8,
    selector: u8,
    matching_type: u8,
    hash_data: String,
}

fn evaluate_dane_tlsa(
    step_id: &'static str,
    transport: &ScenarioTransport,
    domain: &str,
    port: u16,
) -> StepResult {
    let domain = normalize_lookup_domain(domain);
    let dns_name = format!("_{port}._tcp.{domain}");
    let mut hint_ids = vec!["dane.tlsa"];
    let mut spec_ids = vec!["dane.tlsa"];

    let mut details = Vec::new();
    let mut status = StepStatus::Success;
    let mut invalid_records = 0u32;

    let records = match transport.resolve_tlsa(&dns_name) {
        Ok(values) => values,
        Err(err) => {
            return StepResult::with_status(
                step_id,
                StepStatus::Warning,
                "DANE/TLSA lookup failed",
                format!("Could not read TLSA records for {dns_name}: {err}"),
                &["dane.tlsa"],
                &["dane.tlsa"],
            );
        }
    };

    let mut parsed = Vec::new();
    for value in records {
        if let Some(record) = parse_tlsa_record(&value) {
            parsed.push(record);
        } else {
            invalid_records = invalid_records.saturating_add(1);
        }
    }

    details.push(format!(
        "TLSA records discovered for {dns_name}: {}",
        parsed.len()
    ));
    if invalid_records > 0 {
        status = status.worse(StepStatus::Warning);
        hint_ids.push("dane.tlsa.invalid");
        spec_ids.push("dane.tlsa.invalid");
        details.push(format!("invalid_tlsa_records={invalid_records}"));
    }

    if parsed.is_empty() {
        status = StepStatus::Warning;
        hint_ids.push("dane.tlsa.missing");
        spec_ids.push("dane.tlsa.missing");
        details.push("no_tlsa_records_found".to_string());
    } else {
        let strict_count = parsed
            .iter()
            .filter(|record| record.cert_usage >= 2)
            .count();
        let optional_count = parsed.len() - strict_count;
        if strict_count > 0 {
            hint_ids.push("dane.tlsa.strict");
            spec_ids.push("dane.tlsa.strict");
            details.push(format!("strict_records={strict_count}"));
        } else {
            status = status.worse(StepStatus::Warning);
            hint_ids.push("dane.tlsa.optional_only");
            spec_ids.push("dane.tlsa.optional_only");
            details.push(format!("optional_records={optional_count}"));
        }
        details.push(format!(
            "first_record={}-{}-{} {}",
            parsed[0].cert_usage, parsed[0].selector, parsed[0].matching_type, parsed[0].hash_data
        ));
    }

    StepResult::with_status(
        step_id,
        status,
        "DANE/TLSA lookup and parsing",
        details.join("; "),
        &hint_ids,
        &spec_ids,
    )
}

fn parse_tlsa_record(value: &str) -> Option<TlsaRecord> {
    let cleaned = value.trim().trim_matches('"');
    let parts = cleaned.split_whitespace().collect::<Vec<_>>();
    if parts.len() < 4 {
        return None;
    }
    let cert_usage = parts[0].parse::<u8>().ok()?;
    let selector = parts[1].parse::<u8>().ok()?;
    let matching_type = parts[2].parse::<u8>().ok()?;
    let hash_data = parts[3..].join("");
    if hash_data.is_empty() {
        return None;
    }
    Some(TlsaRecord {
        cert_usage,
        selector,
        matching_type,
        hash_data,
    })
}

#[derive(Debug)]
struct MtaStsPolicy {
    version: Option<String>,
    mode: Option<String>,
    max_age: Option<u64>,
    mx: Vec<String>,
}

fn check_mta_sts_policy(
    step_id: &'static str,
    transport: &ScenarioTransport,
    domain: &str,
) -> StepResult {
    let domain = normalize_lookup_domain(domain);
    let policy_domain = format!("mta-sts.{domain}");
    let dns_name = format!("_mta-sts.{domain}");

    let mut status = StepStatus::Success;
    let mut hint_ids = vec!["mtasts.policy"];
    let mut spec_ids = vec!["mtasts.policy"];
    let mut details = Vec::new();

    let dns_records = match transport.resolve_txt(&dns_name) {
        Ok(records) => records,
        Err(err) => {
            status = StepStatus::Warning;
            hint_ids.push("mtasts.dns.missing");
            spec_ids.push("mtasts.dns.missing");
            details.push(format!("_mta-sts TXT lookup failed for {dns_name}: {err}"));
            Vec::new()
        }
    };

    if dns_records.is_empty() {
        status = status.worse(StepStatus::Warning);
        hint_ids.push("mtasts.dns.missing");
        spec_ids.push("mtasts.dns.missing");
        details.push("no _mta-sts TXT records found".to_string());
    } else {
        details.push(format!("_mta-sts TXT records: {}", dns_records.len()));
        for record in dns_records.iter().take(1) {
            if !record.trim().is_empty() {
                details.push(format!("_mta-sts record: {}", record));
            }
        }
    }

    let policy_url = format!("https://{policy_domain}/.well-known/mta-sts.txt");
    let policy_text = match transport.http_get(&policy_url) {
        Ok(text) => text,
        Err(err) => {
            status = status.worse(StepStatus::Warning);
            hint_ids.push("mtasts.policy.fetch_failed");
            spec_ids.push("mtasts.policy.fetch_failed");
            details.push(format!("policy fetch failed for {policy_url}: {err}"));
            String::new()
        }
    };

    if policy_text.is_empty() {
        status = status.worse(StepStatus::Warning);
        hint_ids.push("mtasts.policy.missing");
        spec_ids.push("mtasts.policy.missing");
        details.push("no policy body returned from mta-sts endpoint".to_string());
        return StepResult::with_status(
            step_id,
            status,
            "MTA-STS DNS/policy validation",
            details.join("; "),
            &hint_ids,
            &spec_ids,
        );
    }

    let (policy, parse_errors) = parse_mtasts_policy(&policy_text);
    if let Some(policy) = policy {
        details.push(format!(
            "policy_version={}",
            policy
                .version
                .clone()
                .unwrap_or_else(|| "unknown".to_string())
        ));
        if let Some(mode) = policy.mode {
            let mode = mode.to_ascii_lowercase();
            details.push(format!("policy_mode={mode}"));
            details.push(format!("mx_count={}", policy.mx.len()));
            if let Some(max_age) = policy.max_age {
                details.push(format!("max_age={max_age}"));
                if max_age == 0 {
                    status = status.worse(StepStatus::Warning);
                    hint_ids.push("mtasts.policy.invalid_max_age");
                    spec_ids.push("mtasts.policy.invalid_max_age");
                }
            } else {
                status = status.worse(StepStatus::Warning);
                hint_ids.push("mtasts.policy.missing_max_age");
                spec_ids.push("mtasts.policy.missing_max_age");
            }

            match mode.as_str() {
                "enforce" => {
                    hint_ids.push("mtasts.policy.mode.enforce");
                    spec_ids.push("mtasts.policy.mode.enforce");
                }
                "testing" => {
                    status = status.worse(StepStatus::Warning);
                    hint_ids.push("mtasts.policy.mode.testing");
                    spec_ids.push("mtasts.policy.mode.testing");
                }
                "none" => {
                    status = status.worse(StepStatus::Warning);
                    hint_ids.push("mtasts.policy.mode.none");
                    spec_ids.push("mtasts.policy.mode.none");
                }
                _ => {
                    status = status.worse(StepStatus::Warning);
                    hint_ids.push("mtasts.policy.mode.invalid");
                    spec_ids.push("mtasts.policy.mode.invalid");
                }
            }
        } else {
            status = status.worse(StepStatus::Warning);
            hint_ids.push("mtasts.policy.missing_mode");
            spec_ids.push("mtasts.policy.missing_mode");
        }
        if policy.mx.is_empty() {
            status = status.worse(StepStatus::Warning);
            hint_ids.push("mtasts.policy.mx.missing");
            spec_ids.push("mtasts.policy.mx.missing");
        }
    } else {
        status = status.worse(StepStatus::Warning);
        hint_ids.push("mtasts.policy.parse_failed");
        spec_ids.push("mtasts.policy.parse_failed");
    }

    for err in parse_errors {
        details.push(err);
    }

    StepResult::with_status(
        step_id,
        status,
        "MTA-STS DNS/policy validation",
        details.join("; "),
        &hint_ids,
        &spec_ids,
    )
}

fn parse_mtasts_policy(raw: &str) -> (Option<MtaStsPolicy>, Vec<String>) {
    let mut policy = MtaStsPolicy {
        version: None,
        mode: None,
        max_age: None,
        mx: Vec::new(),
    };

    let mut errors = Vec::new();
    let mut parsed_any = false;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            errors.push(format!("unparsed policy line: {line}"));
            continue;
        };
        parsed_any = true;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "version" => {
                if value.eq_ignore_ascii_case("STSv1") {
                    policy.version = Some("STSv1".to_string());
                } else {
                    policy.version = Some(value.to_string());
                    errors.push(format!("unsupported mta-sts version: {value}"));
                }
            }
            "mode" => {
                let normalized = value.to_ascii_lowercase();
                if matches!(normalized.as_str(), "enforce" | "testing" | "none") {
                    policy.mode = Some(normalized);
                } else {
                    policy.mode = Some(value.to_string());
                    errors.push(format!("invalid mta-sts mode: {value}"));
                }
            }
            "mx" => {
                let values = value
                    .split_whitespace()
                    .filter(|item| !item.trim().is_empty())
                    .map(std::string::ToString::to_string)
                    .collect::<Vec<_>>();
                if !values.is_empty() {
                    policy.mx.extend(values);
                }
            }
            "max_age" => match value.parse::<u64>() {
                Ok(value) => policy.max_age = Some(value),
                Err(_) => errors.push(format!("invalid mta-sts max_age: {value}")),
            },
            _ => {}
        }
    }

    if !parsed_any {
        errors.push("no parsable mta-sts directives in policy body".to_string());
    }

    if policy.version.is_none() {
        errors.push("missing version".to_string());
    }

    if policy.mode.is_none() {
        errors.push("missing mode".to_string());
    }

    if errors.is_empty() {
        (Some(policy), errors)
    } else {
        (None, errors)
    }
}

fn normalize_lookup_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}
