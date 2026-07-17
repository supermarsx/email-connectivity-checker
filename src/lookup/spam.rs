use std::net::IpAddr;

use crate::transport::{AttemptMetadata, ConnectionState, ErrorClass, QueryStatus, RetryPolicy};
use super::dnsbl::{query as dnsbl_query, DnsblCache};

#[derive(Debug, Clone)]
pub struct SpamCheckRequest {
    pub sender_ip: Option<IpAddr>,
    pub token: Option<String>,
    pub timeout_ms: u64,
    pub retry: RetryPolicy,
}

#[derive(Debug, Clone)]
pub struct SpamCheckResult {
    pub source: String,
    pub query_status: QueryStatus,
    pub listed: bool,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
}

fn skipped(source: &str, reason: &str) -> SpamCheckResult {
    SpamCheckResult {
        source: source.to_string(),
        query_status: QueryStatus::Skipped,
        listed: false,
        ttl: None,
        raw_txt: vec![reason.to_string()],
        error_class: Some(ErrorClass::Policy),
        connection_state: ConnectionState::Closed,
        attempts: Vec::new(),
    }
}

pub async fn check_pyzor(req: SpamCheckRequest, cache: Option<&DnsblCache>) -> SpamCheckResult {
    let Some(target) = req.sender_ip else {
        return skipped("pyzor", "missing_sender_ip");
    };
    let dns = dnsbl_query("pyzor.org", target, req.timeout_ms, cache).await;
    SpamCheckResult {
        source: "pyzor".to_string(),
        query_status: dns.query_status,
        listed: dns.listed,
        ttl: dns.ttl,
        raw_txt: dns.raw_txt,
        error_class: dns.error_class,
        connection_state: dns.connection_state,
        attempts: dns.attempts,
    }
}

pub async fn check_surbl(req: SpamCheckRequest, cache: Option<&DnsblCache>) -> SpamCheckResult {
    let Some(token) = req.token.as_deref() else {
        return skipped("surbl", "missing_domain_token");
    };
    if token.trim().is_empty() {
        return skipped("surbl", "empty_domain_token");
    }
    let Some(target) = req.sender_ip else {
        return skipped("surbl", "missing_sender_ip");
    };

    let dns = dnsbl_query("surbl.org", target, req.timeout_ms, cache).await;
    SpamCheckResult {
        source: "surbl".to_string(),
        query_status: dns.query_status,
        listed: dns.listed,
        ttl: dns.ttl,
        raw_txt: dns.raw_txt,
        error_class: dns.error_class,
        connection_state: dns.connection_state,
        attempts: dns.attempts,
    }
}

pub async fn check_uribl(req: SpamCheckRequest, cache: Option<&DnsblCache>) -> SpamCheckResult {
    let Some(token) = req.token.as_deref() else {
        return skipped("uribl", "missing_domain_token");
    };
    if token.trim().is_empty() {
        return skipped("uribl", "empty_domain_token");
    }
    let Some(target) = req.sender_ip else {
        return skipped("uribl", "missing_sender_ip");
    };

    let dns = dnsbl_query("uribl.com", target, req.timeout_ms, cache).await;
    SpamCheckResult {
        source: "uribl".to_string(),
        query_status: dns.query_status,
        listed: dns.listed,
        ttl: dns.ttl,
        raw_txt: dns.raw_txt,
        error_class: dns.error_class,
        connection_state: dns.connection_state,
        attempts: dns.attempts,
    }
}

pub async fn check_all(req: SpamCheckRequest, cache: Option<&DnsblCache>) -> Vec<SpamCheckResult> {
    let mut results = Vec::new();
    results.push(check_pyzor(req.clone(), cache).await);
    results.push(check_surbl(req.clone(), cache).await);
    results.push(check_uribl(req, cache).await);
    results
}
