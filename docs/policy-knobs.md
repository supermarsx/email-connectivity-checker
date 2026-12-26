# ECC policy knobs

This document defines the policy controls used by ECC owner-scope packaging and
operational plumbing. It is aligned to spec controls in:

- Human interaction shaping (spec §5.7)
- Retry/backoff behavior (spec §5.7)
- DNSBL/reputation cache policy (spec §23.6)
- Anti-abuse protections (spec §23.6 and §23.8)

## Codename context

The project codename is **ECC** and the binary in this package is `ectool`.

## Human-like controls

Human-like shaping lowers observable automation patterns:

- `policy.human_like.enabled`: `true|false`
- `policy.human_like.min_interval_ms`: minimum delay between sensitive attempts.
- `policy.human_like.jitter_pct`: random jitter percentage around interval.
- `policy.human_like.hourly_cap`: soft upper bound of sensitive probes per hour.

CLI example mapping:

```bash
ectool run --suite exchange-online --scenario smtp-outbound \
  --human-like --human-interval-ms 1500 --human-jitter-pct 20 --human-hourly-cap 80
```

## Retry and backoff controls

- `policy.retry.max_attempts`: maximum number attempts per step.
- `policy.retry.base_delay_ms`: initial delay for first retry.
- `policy.retry.max_delay_ms`: max jittered delay cap.
- `policy.retry.max_jitter_pct`: jitter percent (applies each backoff).
- `policy.retry.transient_error_status`: list of error classes that can be retried.

CLI example mapping:

```bash
ectool run --suite exchange-online --scenario activesync \
  --retry-attempts 4 --retry-base-ms 800 --retry-max-ms 12000 --retry-jitter-pct 15
```

## DNSBL and reputation: plan only

The `dnsbl-validation` scenario previews a plan; it does not perform a live
reputation check or enforce the cache and provider limits listed below. A
skipped step does not mean an address is clean. The current library helper
checks TXT rather than provider-specific A result codes; explanatory TXT can be
mistaken for a listing. Its default resolver uses Google Public DNS, not the
system resolver. Do not send internal names or addresses through this helper,
or rely on its results to diagnose an internal mail environment.

### Planned cache controls

- `policy.cache.enabled`: toggle for cache use.
- `policy.cache.ttl_seconds.listed`: TTL for listed reputation results.
- `policy.cache.ttl_seconds.not_listed`: TTL for negative cache entries.
- `policy.cache.ttl_seconds.default`: fallback TTL when response has no expiry.
- `policy.cache.cache_store.memory`: in-memory cache.
- `policy.cache.cache_store.disk`: disk-backed cache.
- `policy.cache.cache_store.path`: directory for on-disk cache.

### Planned provider safeguards

- `policy.anti_abuse.provider_qps_limit`: per-provider queries per second.
- `policy.anti_abuse.provider_burst`: burst allowance above steady limit.
- `policy.anti_abuse.max_queries_per_hour`: global per-provider hourly cap.
- `policy.anti_abuse.query_backoff_factor`: exponential backoff multiplier.
- `policy.anti_abuse.query_backoff_jitter_pct`: randomness for backoff jitter.
- `policy.anti_abuse.block_private_or_internal_targets`: block private/internal test
  targets unless explicitly allowed.

## Seeded manifest example

Use the script at [`scripts/policy-profile-from-template.ps1`](../scripts/policy-profile-from-template.ps1)
to create a policy file quickly.
