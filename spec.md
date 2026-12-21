# ECC (Email Connectivity Checker) Specification and Implementation Plan

**Owner:** Mariana Mota  
**Project:** `email-connectivity-checker` / `ectool`  
**Type:** Owner-scope implementation guide for transport, discovery, diagnostics, and advisory workflow  
**Prepared by:** Mariana Mota  
**Date:** 17 July 2026  
**Status:** Draft v1.2 for owner implementation handoff  
**License:** MIT (Mariana Mota)  

## Implementation status and protocol acceptance

This document describes requirements, not proof of shipping support. See [the README](readme.md) for what the operator can verify today. A simulated plan, DNS result, TCP connection, or TLS handshake must never stand in for authenticated protocol success.

- **SMTP/IMAP/POP3:** report server greeting, negotiated transport, advertised capabilities and any explicitly attempted authentication separately. Do not send mail or read message contents by default.
- **JMAP:** distinguish HTTPS discovery, validation of a JMAP Session, mail capability/account availability and a successfully parsed matching method response. Reject method errors even on HTTP 200.
- **EWS:** distinguish HTTPS availability from a read-only SOAP operation. Require the exact expected operation, successful response class and NoError response code. Faults, HTML login pages, truncated responses and unrelated XML must not pass. Do not infer mailbox synchronization, subscriptions, availability or impersonation from response keywords.
- **Graph:** distinguish token acquisition from a least-privilege delegated mail request. Validate response status and requested response shape. A call to an identity endpoint alone does not demonstrate mailbox authorization.
- **OAuth:** describe authentication as an authorization mechanism, not a mail protocol. Report expired credentials, lack of consent, and insufficient resource permissions separately where supported. Never log the token, authorization header, refresh token, or mailbox data. Never forward credentials across origins.
- Use synthetic local positive/negative fixtures by default. Keep authorized live interoperability results separate from fixture tests and release packaging checks.

## 0. Purpose

This document is the authoritative implementation specification for the ECC owner scope:
- transport probes
- protocol/authenticity discovery
- email scenario semantics
- reputation checks (DNSBL/SURBL/URIBL/pyzor)
- resilience, diagnostics, diagnostics-to-remediation mappings
- operational controls (threading, retry, failover, rate limiting, logging)
- proxy/SSH routing concerns where applicable

It is intentionally scenario-centric and includes explicit acceptance criteria and delivery plans.

## 1. Scope and non-scope

### In scope

1. Discovery and test workflow for:
   - Exchange Online / Exchange Server parity
   - Internet email protocols (SMTP/SMTPS, IMAP, POP3)
   - ActiveSync, EWS, and Outlook transport checks at a transport-aware level
2. Login/auth behavior modelling:
   - Basic, OAuth2, Device code (placeholder in this phase), NTLM (placeholder in this phase), App-only
3. Transport layer probes using async Tokio:
   - DNS, TCP, TLS, HTTP(S), SMTP, IMAP, POP3
4. Security and trust checks:
   - TLS, TLSA/DANE, MTA-STS, certificate metadata
5. Header and spam/reputation checks:
   - DNSBL top 50 provider support
   - SURBL/URIBL/pyzor placeholder interfaces with safe defaults
6. Resilience and observability:
   - retry/backoff, state metadata, attempt history, structured error classes
7. Operational controls:
   - threading/concurrency, failover, rate limiting, cache policy, logging

### Out of scope for this owner phase

- Runtime orchestration and full CLI behavior wiring (owned by existing runtime layer)
- Full protocol-specific message sending/receiving (only transport-safe placeholders where already indicated)
- Full plugin UI and hosted dashboard implementation
- Deep vendor-specific remediation automation beyond advice generation

## 2. Canonical module responsibilities

### 2.1 Transport modules

- `src/transport/dns.rs`: async DNS resolver + multi-record query support
- `src/transport/tcp.rs`: async TCP connect, read/write/banner utilities
- `src/transport/tls.rs`: async TLS handshake + certificate metadata extraction
- `src/transport/http.rs`: async HTTP(S) probe + header parse + response classification
- `src/transport/smtp.rs`: SMTP banner, `EHLO`, capability and auth-advert parsing
- `src/transport/imap.rs`: IMAP greeting, CAPABILITY negotiation parsing
- `src/transport/pop3.rs`: POP3 greeting, CAPA parsing
- `src/transport/auth.rs`: auth helper interfaces (OAuth/basic/NTLM placeholders)
- `src/transport/parser.rs`: header parser helper for transport and message analysis

### 2.2 Lookup modules

- `src/lookup/dnsbl.rs`: DNSBL/RBL query orchestration and provider policies
- `src/lookup/spam.rs`: pyzor/surbl/uribl placeholders and result contracts
- `src/lookup/cache.rs`: TTL cache model used by reputation checks

### 2.3 Cross-module result schema

All probe results in owner scope must include:

- `query_status`
- `ttl`
- `raw_txt`
- `error_class`
- `connection_state`
- `attempts` metadata (attempt count, timestamps, duration, note)
- retry/backoff outcomes

## 3. Functional requirements

### 3.1 Autodiscovery and endpoint resolution (core requirement)

#### 3.1.1 Domain endpoint resolution

The checker SHALL resolve, at minimum:
- Autodiscover host(s)
- SMTP endpoints (inbound/outbound variants)
- IMAP/POP3 endpoints
- HTTP(S) service endpoints for web protocol checks
- MTA-STS and DANE related domains (`mta-sts.*`, `_mta-sts.*`, `_25._tcp`, `_465._tcp`, `_587._tcp`)

Acceptance criteria:
- Resolve at least one answer for each configured query type or emit explicit `NotFound` classification
- Persist raw resolver payload and TTL
- Expose resolved family details and retry history in output metadata

#### 3.1.2 Failover behavior

For each protocol check, discovery must attempt:
1. Primary endpoint
2. Fallback endpoint set (autodiscover-provided/hardcoded policy order)
3. Alt-scheme fallback (HTTPS/HTTP; SMTP->SMTPS/STARTTLS path as applicable)

Acceptance criteria:
- At least one hard-fail only after all discovery fallbacks are exhausted
- Record `fallback_path_taken` decision in diagnostics

### 3.2 Authentication and login matrix

Required auth modes:

| Priority | Mode | Use case |
| --- | --- | --- |
| 1 | OAuth2 / OIDC interactive or token flow | Office 365 modern auth first-class path |
| 2 | Basic (legacy/test) | Controlled legacy compatibility checks |
| 3 | NTLM placeholder | On-prem/legacy auth compatibility path |
| 4 | App-only token path | automation scenarios where supported |

Rules:
- Owner scope MUST expose safe interfaces for OAuth token request metadata and auth command framing.
- No credentials/tokens may be emitted unredacted in logs or reports.
- Fallback from modern to legacy auth only when policy explicitly permits.
- Mobile legacy fallback path to be flagged as advisory/warning.

### 3.3 Login validation matrix

For each scenario, the checker SHALL emit:
- Selected auth mode
- Allowed modes discovered
- Blocked/fallback decisions
- Warning/fail decisions for insecure mode outcomes

Critical advisory IDs:
- `auth.matrix.no_mode`
- `security.mobile_legacy_auth`
- `auth.matrix.hybrid_fallback_possible`
- `auth.matrix.hybrid_fallback_blocked`

### 3.4 Email server families and scenario classes

The checker SHALL support these protocol families with scenario-level semantics:

1. Exchange Online family
   - Exchange DNS
   - ActiveSync
   - EWS sync/notification/notification-like checks
   - Outlook connectivity (RPC over HTTP / MAPI over HTTP)
   - Message analyzer path
   - Internet email checks (SMTP inbound/outbound, POP3, IMAP)
2. Exchange Server family
   - Mirror of Exchange Online probes with on-prem endpoint overrides
3. Internet email family
   - Inbound SMTP
   - Outbound SMTP/SMTPS
   - POP3
   - IMAP

### 3.5 SMTP/SMTPS (including SSMTP mention)

SYNTACTIC NOTE: **SSMTP** in requirements is interpreted as **SMTPS (implicit TLS)**.

Checks required:
- TCP connect + banner
- `EHLO`/capabilities parse
- `STARTTLS` advertisement (explicit)
- SMTPS implicit TLS path validation on 465 where selected
- TLS policy metadata (protocol/cipher/cert)
- Relay-control heuristics (authentication advert, no open relay indicators)
- Header and reputation advisory integration

Acceptance:
- Inbound and outbound checks execute in ordered steps:
  1. resolve
  2. connect
  3. banner
  4. capabilities
  5. TLS policy
  6. auth/path checks
  7. reputation checks

### 3.6 IMAP / POP3

Checks required:
- Connect + greeting read
- CAPABILITY / CAPA parse
- minimal protocol-compatible auth indicator mapping
- TLS availability checks where available
- safe NOOP/metadata-only command step (no destructive actions)

### 3.7 ActiveSync / OWA / EWS / Outlook transport checks

For each profile, checker SHALL:
- establish endpoint discovery
- verify HTTPS/TLS viability
- execute protocol-safe probe shape consistent with mode
- emit advisory IDs for missing auth methods, auth fallback, endpoint instability

### 3.8 DNS security controls: DANE and MTA-STS

#### 3.8.1 DANE/TLSA

The transport module SHALL:
- Resolve `_mta-sts`/`_25._tcp`/`_465._tcp`/`_587._tcp` as policy indicates
- Parse TLSA and validate format
- Tag advisory by `dnssec` and `dane.tlsa.*` families
- Distinguish policy strict/optional findings

#### 3.8.2 MTA-STS

The checker SHALL:
- Resolve `mta-sts.<domain>` and fetch policy text
- Validate policy version, mode, MX exclusions, `max_age`
- Compare mode expectations for target domain class
- Emit:
  - advisory for missing strict policy where required
  - advisory for expired/unparsable policy

### 3.9 Header diagnostics (inbound + outbound)

The analyzer SHALL validate full header metadata and emit advisory IDs covering:
- received chain continuity
- sender identity coherence (`From`, `Return-Path`, `Sender`, `Reply-To`)
- authentication header posture (`SPF`, `DKIM`, `DMARC`, `ARC`)
- MIME and message-id correctness
- routing/spoofing anomalies

Required output fields per header finding:
- `section` (`inbound` / `outbound`)
- `sample_id`
- `raw_header_redacted`
- `auth_results_snapshot`
- `spoofing_risk_score` 0-100
- `recommended_fixes`
- `advisory_owner`

### 3.10 DNSBL / spam reputation controls

#### 3.10.1 DNSBL provider model

Checker MUST support policy-configured provider list and fallbacks. For this version:
- Top 50 provider catalog is required (section 3.10.3).
- Provider query shape must record:
  - provider name
  - lookup domain
  - query status
  - listed + category
  - TTL
  - raw TXT payload
  - cache hit/miss indicators
  - rate hints

#### 3.10.2 SURBL/URIBL/pyzor

- SURBL/URIBL function surfaces must exist with deterministic behavior and safe no-op default on missing data.
- Pyzor interface must accept sender-domain/body-hash metadata and return:
  - listed
  - clean
  - temp failure
  - permanent failure

#### 3.10.3 DNSBL top 50 minimum catalog

Starter provider list for policy defaults:

1. `zen.spamhaus.org`
2. `sbl.spamhaus.org`
3. `xbl.spamhaus.org`
4. `pbl.spamhaus.org`
5. `dbl.spamhaus.org`
6. `cbl.abuseat.org`
7. `b.barracudacentral.org`
8. `bl.spamcop.net`
9. `dnsbl.sorbs.net`
10. `spam.dnsbl.sorbs.net`
11. `web.dnsbl.sorbs.net`
12. `dnsbl-1.uceprotect.net`
13. `dnsbl-2.uceprotect.net`
14. `dnsbl-3.uceprotect.net`
15. `bl.mailspike.net`
16. `bl.blocklist.de`
17. `bl.scientificspam.net`
18. `bl.fmb.la`
19. `bl.suomispam.net`
20. `bl.konstant.no`
21. `bl.spameatingmonkey.net`
22. `backscatter.spameatingmonkey.net`
23. `all.s5h.net`
24. `multi.surbl.org`
25. `multi.uribl.com`
26. `psbl.surriel.com`
27. `dnsbl.spfbl.net`
28. `ix.dnsbl.manitu.net`
29. `dnsbl.dronebl.org`
30. `dnsrbl.org`
31. `pofon.foobar.hu`
32. `spamrbl.imp.ch`
33. `wormrbl.imp.ch`
34. `rbl.interserver.net`
35. `rbl.megarbl.net`
36. `rbl.realtimeblacklist.com`
37. `dnsbl.madavi.de`
38. `dnsbl.kempt.net`
39. `0spam.fusionzero.com`
40. `truncate.gbudb.net`
41. `dnsbl.rv-soft.info`
42. `dnsbl.rymsho.ru`
43. `dnsbl.isx.fr`
44. `hostkarma.junkemailfilter.com`
45. `dnsbl.justspam.org`
46. `dnsrbl.swinog.ch`
47. `st.technovision.dk`
48. `dnsbl.tornevall.org`
49. `rbl2.triumf.ca`
50. `dnsbl.inps.de`

#### 3.10.4 DNSBL cache and abuse safety

- Cache key MUST include provider + family + version + target + query type.
- Respect response TTL when present.
- Default TTL fallback:
  - listed: `3600` seconds
  - not listed: `900` seconds
- Never cache private/internal IP target results unless profile permits.
- Enforce provider min interval and per-provider QPS/burst limits.
- Exponential backoff on repeated `query_error`/`timeout` for provider-level throttling.
- Cache eviction on:
  - TTL expiry
  - provider failover
  - run boundary + policy change

### 3.11 Threading model

Checker SHALL run with:
- bounded worker pool
- per-scenario concurrency caps
- deterministic scheduling for reproducible manifests
- correlation IDs per run/step/attempt
- optional bounded parallelism by target host to avoid provider spikes

Acceptance:
- default bounded concurrency supports 50+ in-flight probes in batch mode with backpressure
- no unbounded task spawning

### 3.12 Failover behavior

Failover is required at:
- DNS provider level
- endpoint level (primary -> fallback)
- auth mode level (modern -> fallback)
- protocol path level (`HTTPS` -> `HTTP`, `STARTTLS` -> SMTPS)

Decision criteria:
- transient failures should advance to configured fallbacks
- permanent failures should stop and mark as hard fail with root reason
- each failover step emits explicit reason (`fallback_path_taken`)

### 3.13 Resilience and retry

All probes MUST:
- support retry policy:
  - enabled flag
  - max attempts
  - per-attempt timeout
  - base/max delay
  - jitter
- emit per-attempt metadata:
  - attempt index
  - state
  - start/elapsed/duration
  - timeout and note

Classes:
- `query_status`: `Success`, `NotFound`, `Timeout`, `TemporaryFailure`, `PermanentFailure`, `ProtocolError`, `ParseError`, `Skipped`
- `error_class`: `Transient`, `Permanent`, `Policy`, `Config`, `External`, `AbuseGuard`

### 3.14 Diagnostics and logging

Logging requirements:
- default JSON structured logs
- levels: trace/debug/info/warn/error
- trace ids in every emitted item:
  - run_id
  - scenario_id
  - step_id
  - attempt_id
- redaction policy:
  - redact credentials, bearer tokens, cookie/session artifacts
- include transport detail:
  - resolved addresses
  - negotiated TLS protocol/cipher
  - peer certificate summary
  - query status and attempt history

Report evidence:
- each failure includes normalized `error_code`, `error_class`, `retry_count`, `retry_until`, `first_seen_at`, `last_attempt_ms`, `fallback_path_taken`, `decision_summary`
- report must expose summary + per-step artifacts + advisory IDs + remediation guidance

### 3.15 Rate limiting and abuse protection

Mandatory controls:
- per-provider QPS and burst cap
- global/hourly caps for sensitive classes
- jittered delays and human-like pacing controls
- hard stop / advisory mode when cap is exceeded

### 3.16 Proxy and SSH tunnel support (where applicable)

Where network topology requires, transport operations should support:
- explicit proxy configuration (HTTP/SOCKS5 as policy)
- optional SSH tunnel/local port-forward for admin-only diagnostic mode
- proxy/SSH mode must include:
  - policy enforcement logs (disabled by default)
  - per-hop latency/cert chain attribution
  - no blind relay acceptance (all checks tagged as sourced via tunnel/proxy)

If proxy/SSH support is not implemented in owner phase:
- requirements item remains explicitly documented as deferred
- placeholder interface must indicate `degraded_transit` advisory rather than silent pass

## 4. Data model requirements (minimum contract)

Every major probe result SHOULD include:

- `query_status`: success/failure class
- `ttl`: numeric TTL seconds when available
- `raw_txt`: response payload summary lines
- `error_class`: resolved classification
- `connection_state`: explicit state enum
- `attempts`: vector of attempt metadata entries
- `metadata`: transport-specific details (cipher, cert, protocol, headers, etc.)

Example required field names for DNSBL result:
- `dnsbl.provider`
- `dnsbl.lookup_domain`
- `dnsbl.query_status`
- `dnsbl.listed`
- `dnsbl.category`
- `dnsbl.ttl`
- `dnsbl.raw_txt`
- `dnsbl.cached`
- `dnsbl.cache_ttl_remaining`
- `dnsbl.provider_rate_hint`

## 5. Delivery implementation plan

### Phase 1 – Owner baseline (current)

- Transport probes + parser helpers implemented and compile-ready:
  - DNS, TCP, TLS, HTTP, SMTP, IMAP, POP3
- Auth helper interfaces for OAuth/basic/NTLM placeholders
- Lookup modules:
  - DNSBL integration skeleton with cache hooks
  - spam module placeholders for pyzor/surbl/uribl
  - TTL cache model

### Phase 2 – Protocol hardening

- tighten SMTP/IMAP/POP3 parsers for RFC edge cases
- add SSMTP(SMTPS implicit TLS) explicit state machine
- implement robust header parser for header-diagnostic workflows
- add deterministic `RetryPolicy` and error mapping consistency checks across all probes

### Phase 3 – Security trust expansion

- full DANE/TLSA parser
- MTA-STS fetch+parse
- DNSSEC signal capture
- add advisory mapping IDs for failure patterns above
- enable redaction-aware transport audit payload retention

### Phase 4 – Reputation system hardening

- wire top-50 DNSBL provider list as policy default
- DNSBL response cache with provider-rate state and backoff
- SURBL/URIBL tokenization strategy and pyzor signature input normalization
- optional local spam engine hook

### Phase 5 – Operational controls rollout

- threading/failover matrix in runtime integration
- proxy and SSH transport path support if required by deployment
- reporting upgrade to include remediation playbooks and owner assignment
- test matrix and fixtures for key scenarios

## 6. Recommendations and remediation/advisory playbooks

### Immediate hardening recommendations

1. Enforce OAuth-first on Exchange Online and modern endpoints.
2. Treat `smtp.tls.min_protocol`, `security.mfa_policy_bypass`, `smtp.relay.open_relay_possible` as warning/fail policy classes depending on run profile.
3. Block unauthenticated relay paths unless explicitly tested and justified.
4. Introduce private-IP/localhost checks in header and proxy paths.
5. Implement DNSBL/SMTPS/TLSA cache invalidation on policy/profile changes.

### Remediation guidance framework

Each advisory SHOULD include:
- impact
- owner (mail-team / identity / security / network / app team)
- remediation sequence
- validation command/check
- expected re-test outcome

Examples:
- `smtp.tls.min_protocol`: force TLS 1.2+ only, disable weak cipher suites.
- `autodiscover.bad_cert`: repair autodiscover cert chain and URL binding.
- `header.received_chain_broken`: capture full inbound chain and validate hops.
- `spam.dnsbl.listed`: review provider reason, remediate infra, re-run with cooldown.
- `security.vrfy_enabled_exposed`: disable VRFY/EXPN or normalize responses.

### Advisory-only and escalation policy

- Reputation findings (DNSBL/SURBL/URIBL/pyzor) are advisory by default.
- Hard fail only when explicitly configured by profile or when transport/auth failures are deterministic.
- High-impact advisories should escalate into run summary with remediation priority tags.

## 7. Release/readiness checklist

- [ ] Author identity and license fields are consistent (`Mariana Mota`, MIT)
- [ ] Spec references are mirrored in user-facing docs
- [ ] Query result contracts include required metadata fields
- [ ] Transport modules expose consistent attempt/error mapping
- [ ] DNSBL top-50 catalog and defaults documented
- [ ] Rate limiting and backoff controls are honored under fail/retry loops
- [ ] Logging redaction works for secrets and raw credential content
- [ ] Threading limits and failover pathways are deterministic
- [ ] Proxy/SSH behavior documented (implemented or explicitly deferred)
- [ ] Recommendations and advisory output includes owner + remediation + validation path
