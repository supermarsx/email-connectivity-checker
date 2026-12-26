use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::error::{ResolveError, ResolveErrorKind};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;
use tokio::time::{timeout, Duration};

use super::{
    classify_io_error, is_retryable, now_ms, retry_delay_ms, AttemptMetadata, ConnectionState,
    ErrorClass, ProbeMetadata, QueryStatus, RetryPolicy,
};

#[derive(Debug, Clone, Copy)]
pub enum DnsRecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Tlsa,
    Soa,
}

#[derive(Debug, Clone)]
pub struct DnsResolveRequest {
    pub name: String,
    pub record_types: Vec<DnsRecordType>,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
}

impl Default for DnsResolveRequest {
    fn default() -> Self {
        Self {
            name: String::new(),
            record_types: vec![DnsRecordType::A, DnsRecordType::Aaaa],
            timeout_ms: RetryPolicy::default().attempt_timeout_ms,
            retry: RetryPolicy::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedRecord {
    pub record_type: DnsRecordType,
    pub value: String,
    pub ttl: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct DnsResolveResult {
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
    pub records: Vec<ResolvedRecord>,
    pub metadata: ProbeMetadata,
}

impl DnsResolveResult {
    fn failed(
        query_status: QueryStatus,
        class: ErrorClass,
        reason: String,
        attempts: Vec<AttemptMetadata>,
    ) -> Self {
        Self {
            query_status,
            ttl: None,
            raw_txt: vec![reason],
            error_class: Some(class),
            connection_state: ConnectionState::Failed,
            attempts,
            records: Vec::new(),
            metadata: ProbeMetadata::default(),
        }
    }
}

pub async fn resolve(req: DnsResolveRequest) -> DnsResolveResult {
    if req.name.trim().is_empty() {
        return DnsResolveResult::failed(
            QueryStatus::ProtocolError,
            ErrorClass::Config,
            "dns.name.empty".to_string(),
            Vec::new(),
        );
    }

    let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
    let mut attempts = Vec::new();
    let mut records = Vec::new();
    let mut raw = Vec::new();

    for attempt in 1..=req.retry.max_attempts {
        let started_ms = now_ms();
        let op = async {
            let mut batch_records = Vec::new();
            let mut batch_raw = Vec::new();

            for qtype in &req.record_types {
                match qtype {
                    DnsRecordType::A | DnsRecordType::Aaaa => {
                        let value_set = resolver.lookup_ip(req.name.as_str()).await?;
                        for ip in value_set.iter() {
                            let value = ip.to_string();
                            let parsed = match qtype {
                                DnsRecordType::A if ip.is_ipv4() => Some(DnsRecordType::A),
                                DnsRecordType::Aaaa if ip.is_ipv6() => Some(DnsRecordType::Aaaa),
                                _ => None,
                            };
                            let Some(parsed) = parsed else { continue };
                            batch_records.push(ResolvedRecord {
                                record_type: parsed,
                                value: value.clone(),
                                ttl: None,
                            });
                            batch_raw.push(format!("{:?}:{value}", qtype_to_label(*qtype)));
                        }
                    }
                    DnsRecordType::Txt => {
                        let lookup = resolver.txt_lookup(req.name.as_str()).await?;
                        for record in lookup.iter() {
                            let value = record.to_string();
                            batch_records.push(ResolvedRecord {
                                record_type: DnsRecordType::Txt,
                                value: value.clone(),
                                ttl: None,
                            });
                            batch_raw.push(format!("TXT:{value}"));
                        }
                    }
                    DnsRecordType::Mx => {
                        let lookup = resolver.mx_lookup(req.name.as_str()).await?;
                        for record in lookup.iter() {
                            let value = format!("{} {}", record.preference(), record.exchange());
                            batch_records.push(ResolvedRecord {
                                record_type: DnsRecordType::Mx,
                                value: value.clone(),
                                ttl: None,
                            });
                            batch_raw.push(format!("MX:{value}"));
                        }
                    }
                    DnsRecordType::Tlsa => {
                        let lookup = resolver.lookup(req.name.as_str(), RecordType::TLSA).await?;
                        for record in lookup.iter() {
                            let value = record.to_string();
                            batch_records.push(ResolvedRecord {
                                record_type: DnsRecordType::Tlsa,
                                value: value.clone(),
                                ttl: None,
                            });
                            batch_raw.push(format!("TLSA:{value}"));
                        }
                    }
                    DnsRecordType::Cname => {
                        let lookup = resolver
                            .lookup(req.name.as_str(), RecordType::CNAME)
                            .await?;
                        for record in lookup.iter() {
                            let value = record.to_string();
                            batch_records.push(ResolvedRecord {
                                record_type: DnsRecordType::Cname,
                                value: value.clone(),
                                ttl: None,
                            });
                            batch_raw.push(format!("CNAME:{value}"));
                        }
                    }
                    DnsRecordType::Soa => {
                        let lookup = resolver.soa_lookup(req.name.as_str()).await?;
                        for record in lookup.iter() {
                            let value = format!(
                                "{} {} {}",
                                record.mname(),
                                record.rname(),
                                record.serial()
                            );
                            batch_records.push(ResolvedRecord {
                                record_type: DnsRecordType::Soa,
                                value: value.clone(),
                                ttl: None,
                            });
                            batch_raw.push(format!("SOA:{value}"));
                        }
                    }
                }
            }

            Ok::<_, ResolveError>((batch_records, batch_raw))
        };

        match timeout(Duration::from_millis(req.timeout_ms), op).await {
            Ok(Ok((batch_records, batch_raw))) => {
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Resolving,
                    started_ms,
                    req.timeout_ms,
                    now_ms().saturating_sub(started_ms),
                    Some("dns_query_ok".to_string()),
                ));
                records.extend(batch_records);
                raw.extend(batch_raw);
                return DnsResolveResult {
                    query_status: QueryStatus::Success,
                    ttl: records.first().and_then(|item| item.ttl),
                    raw_txt: dedupe(raw),
                    error_class: Some(ErrorClass::Success),
                    connection_state: ConnectionState::Resolving,
                    attempts,
                    records,
                    metadata: ProbeMetadata::default(),
                };
            }
            Ok(Err(err)) => {
                let (status, class) = classify_resolve_error(&err);
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Failed,
                    started_ms,
                    req.timeout_ms,
                    now_ms().saturating_sub(started_ms),
                    Some("dns_query_error".to_string()),
                ));
                if is_retryable(class) && req.retry.enabled && attempt < req.retry.max_attempts {
                    let delay = retry_delay_ms(&req.retry, attempt);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    continue;
                }
                return DnsResolveResult::failed(status, class, err.to_string(), attempts);
            }
            Err(_) => {
                attempts.push(AttemptMetadata::record(
                    attempt,
                    ConnectionState::Failed,
                    started_ms,
                    req.timeout_ms,
                    now_ms().saturating_sub(started_ms),
                    Some("dns_query_timeout".to_string()),
                ));
                if req.retry.enabled && attempt < req.retry.max_attempts {
                    let delay = retry_delay_ms(&req.retry, attempt);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    continue;
                }
                return DnsResolveResult::failed(
                    QueryStatus::Timeout,
                    ErrorClass::Transient,
                    "dns_query_timeout".to_string(),
                    attempts,
                );
            }
        }
    }

    DnsResolveResult::failed(
        QueryStatus::Timeout,
        ErrorClass::Transient,
        "dns_query_retry_exhausted".to_string(),
        attempts,
    )
}

fn classify_resolve_error(err: &ResolveError) -> (QueryStatus, ErrorClass) {
    match err.kind() {
        ResolveErrorKind::NoRecordsFound { response_code, .. } => match response_code {
            ResponseCode::NXDomain | ResponseCode::NoError => {
                (QueryStatus::NotFound, ErrorClass::Permanent)
            }
            ResponseCode::ServFail => (QueryStatus::TemporaryFailure, ErrorClass::Transient),
            ResponseCode::Refused => (QueryStatus::PermanentFailure, ErrorClass::Policy),
            _ => (QueryStatus::ProtocolError, ErrorClass::Permanent),
        },
        ResolveErrorKind::Timeout => (QueryStatus::Timeout, ErrorClass::Transient),
        ResolveErrorKind::NoConnections => (QueryStatus::TemporaryFailure, ErrorClass::Transient),
        ResolveErrorKind::Io(error) => classify_io_error(error),
        _ => (QueryStatus::InternalError, ErrorClass::External),
    }
}

fn qtype_to_label(ty: DnsRecordType) -> &'static str {
    match ty {
        DnsRecordType::A => "A",
        DnsRecordType::Aaaa => "AAAA",
        DnsRecordType::Cname => "CNAME",
        DnsRecordType::Mx => "MX",
        DnsRecordType::Txt => "TXT",
        DnsRecordType::Tlsa => "TLSA",
        DnsRecordType::Soa => "SOA",
    }
}

fn dedupe(values: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for value in values {
        if seen.insert(value.clone()) {
            out.push(value);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::Query;

    fn response(code: ResponseCode) -> ResolveError {
        ResolveErrorKind::NoRecordsFound {
            query: Box::new(Query::new()),
            soa: None,
            negative_ttl: None,
            response_code: code,
            trusted: false,
        }
        .into()
    }

    #[test]
    fn distinguishes_negative_answers_refusals_and_retryable_failures() {
        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            let got = classify_resolve_error(&response(code));
            assert_eq!(got, (QueryStatus::NotFound, ErrorClass::Permanent));
            assert!(!is_retryable(got.1));
        }
        assert_eq!(
            classify_resolve_error(&response(ResponseCode::Refused)),
            (QueryStatus::PermanentFailure, ErrorClass::Policy)
        );
        assert_eq!(
            classify_resolve_error(&response(ResponseCode::ServFail)),
            (QueryStatus::TemporaryFailure, ErrorClass::Transient)
        );
        assert_eq!(
            classify_resolve_error(&ResolveErrorKind::Timeout.into()),
            (QueryStatus::Timeout, ErrorClass::Transient)
        );
    }
}
