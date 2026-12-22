use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use super::cache::{CacheKey, TtlCache};
use crate::transport::dns::{resolve, DnsRecordType, DnsResolveRequest};
use crate::transport::{AttemptMetadata, ConnectionState, ErrorClass, QueryStatus, RetryPolicy};

pub const DEFAULT_DNSBL_PROVIDERS: &[&str] = &[
    "zen.spamhaus.org",
    "sbl.spamhaus.org",
    "xbl.spamhaus.org",
    "pbl.spamhaus.org",
    "dbl.spamhaus.org",
    "cbl.abuseat.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
    "spam.dnsbl.sorbs.net",
    "web.dnsbl.sorbs.net",
    "dnsbl-1.uceprotect.net",
    "dnsbl-2.uceprotect.net",
    "dnsbl-3.uceprotect.net",
    "bl.mailspike.net",
    "bl.blocklist.de",
    "bl.scientificspam.net",
    "bl.fmb.la",
    "bl.suomispam.net",
    "bl.konstant.no",
    "bl.spameatingmonkey.net",
    "backscatter.spameatingmonkey.net",
    "all.s5h.net",
    "multi.surbl.org",
    "multi.uribl.com",
    "psbl.surriel.com",
    "dnsbl.spfbl.net",
    "ix.dnsbl.manitu.net",
    "dnsbl.dronebl.org",
    "dnsrbl.org",
    "pofon.foobar.hu",
    "spamrbl.imp.ch",
    "wormrbl.imp.ch",
    "rbl.interserver.net",
    "rbl.megarbl.net",
    "rbl.realtimeblacklist.com",
    "dnsbl.madavi.de",
    "dnsbl.kempt.net",
    "0spam.fusionzero.com",
    "truncate.gbudb.net",
    "dnsbl.rv-soft.info",
    "dnsbl.rymsho.ru",
    "dnsbl.isx.fr",
    "hostkarma.junkemailfilter.com",
    "dnsbl.justspam.org",
    "dnsrbl.swinog.ch",
    "st.technovision.dk",
    "dnsbl.tornevall.org",
    "rbl2.triumf.ca",
    "dnsbl.inps.de",
];

#[derive(Debug, Clone)]
pub enum DnsblCategory {
    Unknown,
    Spam,
    Malware,
    Relay,
    Policy,
}

#[derive(Debug, Clone)]
pub struct DnsblResult {
    pub provider: String,
    pub lookup_domain: String,
    pub query_status: QueryStatus,
    pub listed: bool,
    pub category: DnsblCategory,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub cached: bool,
    pub cache_ttl_remaining: Option<u64>,
    pub provider_rate_hint: Option<u64>,
    pub error_class: Option<ErrorClass>,
    pub connection_state: ConnectionState,
    pub attempts: Vec<AttemptMetadata>,
}

#[derive(Debug, Clone)]
pub struct DnsblCachedRecord {
    pub listed: bool,
    pub category: DnsblCategory,
    pub query_status: QueryStatus,
    pub ttl: Option<u64>,
    pub raw_txt: Vec<String>,
    pub error_class: Option<ErrorClass>,
}

pub type DnsblCache = TtlCache<DnsblCachedRecord>;

fn category_from_provider(provider: &str) -> DnsblCategory {
    let lower = provider.to_ascii_lowercase();
    if lower.contains("spamhaus") {
        DnsblCategory::Spam
    } else if lower.contains("dronebl") || lower.contains("surbl") || lower.contains("uribl") {
        DnsblCategory::Malware
    } else if lower.contains("spfbl") || lower.contains("pbl") {
        DnsblCategory::Policy
    } else if lower.contains("openrelay") {
        DnsblCategory::Relay
    } else {
        DnsblCategory::Unknown
    }
}

fn build_lookup_domain(provider: &str, target: &IpAddr) -> String {
    match target {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!(
                "{}.{}.{}.{}.{}",
                octets[3], octets[2], octets[1], octets[0], provider
            )
        }
        IpAddr::V6(ip) => {
            let mut parts = Vec::with_capacity(32);
            for segment in ip.segments().iter().rev() {
                parts.push(format!("{:x}", segment & 0x000f));
                parts.push(format!("{:x}", (segment >> 4) & 0x000f));
                parts.push(format!("{:x}", (segment >> 8) & 0x000f));
                parts.push(format!("{:x}", (segment >> 12) & 0x000f));
            }
            format!("{}.{}", parts.join("."), provider)
        }
    }
}

type RateState = std::collections::HashMap<String, Instant>;
static DNSBL_RATE: OnceLock<Mutex<RateState>> = OnceLock::new();

fn rate_state() -> &'static Mutex<RateState> {
    DNSBL_RATE.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub async fn query(
    provider: &str,
    target: IpAddr,
    timeout_ms: u64,
    cache: Option<&DnsblCache>,
) -> DnsblResult {
    let lookup_domain = build_lookup_domain(provider, &target);
    let cache_key = CacheKey {
        provider: provider.to_string(),
        family: "dnsbl".to_string(),
        version: "v1".to_string(),
        target: target.to_string(),
        query_type: "ip".to_string(),
    }
    .to_key();

    if let Some(cache) = cache {
        if let Some((cached, remaining_ttl)) = cache.get(&cache_key).await {
            return DnsblResult {
                provider: provider.to_string(),
                lookup_domain: lookup_domain.clone(),
                query_status: cached.query_status,
                listed: cached.listed,
                category: cached.category,
                ttl: cached.ttl,
                raw_txt: cached.raw_txt,
                cached: true,
                cache_ttl_remaining: remaining_ttl,
                provider_rate_hint: None,
                error_class: cached.error_class,
                connection_state: ConnectionState::Closed,
                attempts: Vec::new(),
            };
        }
    }

    let mut provider_rate_hint = None;
    let now = Instant::now();
    {
        let mut store = rate_state().lock().unwrap_or_else(|err| err.into_inner());
        if let Some(last) = store.get(provider) {
            let elapsed_ms = now.duration_since(*last).as_millis() as u64;
            if elapsed_ms < 200 {
                provider_rate_hint = Some(200 - elapsed_ms);
            }
        }
        store.insert(provider.to_string(), now);
    }

    let dns_req = DnsResolveRequest {
        name: lookup_domain.clone(),
        record_types: vec![DnsRecordType::Txt],
        timeout_ms,
        retry: RetryPolicy {
            enabled: true,
            max_attempts: 2,
            attempt_timeout_ms: timeout_ms,
            base_delay_ms: 200,
            max_delay_ms: 1_000,
            jitter_percent: 20,
        },
    };
    let dns_result = resolve(dns_req).await;
    let attempts = dns_result.attempts.clone();
    let listed = dns_result.query_status == QueryStatus::Success && !dns_result.raw_txt.is_empty();
    let ttl = if matches!(dns_result.query_status, QueryStatus::Success) {
        dns_result.ttl.or(Some(if listed { 3600 } else { 900 }))
    } else {
        dns_result.ttl.or(Some(900))
    };

    let category = category_from_provider(provider);
    let cached_record = DnsblCachedRecord {
        listed,
        category: category.clone(),
        query_status: dns_result.query_status,
        ttl,
        raw_txt: dns_result.raw_txt.clone(),
        error_class: dns_result.error_class,
    };

    if let Some(cache) = cache {
        cache.put(cache_key, cached_record.clone(), ttl, 1).await;
    }

    DnsblResult {
        provider: provider.to_string(),
        lookup_domain,
        query_status: dns_result.query_status,
        listed,
        category,
        ttl,
        raw_txt: dns_result.raw_txt,
        cached: false,
        cache_ttl_remaining: ttl,
        provider_rate_hint,
        error_class: dns_result.error_class,
        connection_state: ConnectionState::Closed,
        attempts,
    }
}

pub async fn query_multiple(
    target: IpAddr,
    timeout_ms: u64,
    cache: Option<&DnsblCache>,
) -> Vec<DnsblResult> {
    let mut out = Vec::with_capacity(DEFAULT_DNSBL_PROVIDERS.len());
    for provider in DEFAULT_DNSBL_PROVIDERS {
        let result = query(provider, target, timeout_ms, cache).await;
        out.push(result);
    }
    out
}
