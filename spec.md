# ECC (Email Connectivity Checker) Specification

**Version:** 0.1 (Draft)  
**Date:** 2026-07-16  
**Prepared by:** Mariana Mota  
**License:** Mariana Mota (MIT)  
**Codename:** ECC  
**Purpose:** Define the requirements for a cross-platform diagnostic tool inspired by Microsoft Remote Connectivity Analyzer (MRCA), with parity for Exchange and extensibility to other Microsoft communication workloads.

## 1. Vision and Problem Statement

Organizations regularly troubleshoot email and collaboration connectivity issues across Office 365 / Exchange Online and on-premises Exchange, then wait for external tools or support cases to isolate root causes. Microsoft’s web-only Remote Connectivity Analyzer is useful but limited for:

1. Offline scripting workflows (no consistent automation API).
2. Teams/Skype/Microsoft 365 Copilot diagnostics in one local app with reusable runbooks.
3. Cross-platform workflows for administrators using Linux/macOS in mixed environments.
4. Reproducible evidence collection in CI/CD pipelines, change-control processes, and ticketing systems.

**Goal:** Build a cross-platform (Windows, macOS, Linux) connectivity test utility that reproduces MRCA-style diagnostic behavior and outputs machine-readable, audit-ready results.

## 2. Source of Inspiration: Microsoft Remote Connectivity Analyzer

The tool should preserve MRCA's core model:

- Scenario-based diagnostics (e.g., Exchange DNS, ActiveSync, Outlook connectivity, SMTP/IMAP/POP checks).
- Step-by-step simulation of client/server handshakes.
- Result statuses: **Success**, **Warning**, **Fail**.
- Inline remediation guidance and references to known failure patterns.
- Downloadable test report artifacts for escalation.

Microsoft MRCA currently covers, for example, Exchange Online scenarios such as:

- Exchange DNS checks
- Exchange ActiveSync
- Exchange Web Services scenarios (sync/notification/availability/automatic replies, service account access, free/busy)
- Outlook connectivity (RPC-over-HTTP and MAPI-over-HTTP)
- Internet email checks (inbound SMTP, outbound SMTP, POP, IMAP)

and in the broader MRCA coverage includes Exchange Server, Microsoft Teams, Skype for Business Server, and Microsoft 365 Copilot.

## 3. Target Users and Use Cases

### 3.1 Primary users

- IT administrators
- Exchange / Teams / messaging engineers
- Help desk and L1/L2 support staff
- Infrastructure/security teams
- DevOps or change-management teams requiring connectivity validation gates

### 3.2 Use cases

1. Validate a tenant/domain after firewall changes.
2. Validate credentials, protocol availability, and endpoint reachability for client protocols.
3. Troubleshoot SMTP rejection, IMAP/POP issues, and mail flow failures.
4. Validate hybrid Exchange configurations (when test scenario requires external and internal endpoints).
5. Capture evidence for support escalation.
6. Run recurring health checks and produce trend data.

## 4. Product Scope

### 4.1 In-Scope (MVP)

- Cross-platform CLI utility with subcommands for discovery and test execution.
- Core diagnostics for Exchange Online and Exchange Server scenarios listed above.
- Authentication flow support for:
  - App-only tokens (when supported by scenario)
  - OAuth interactive device/browser flow
  - Username/password for legacy/test-only paths where allowed
- Result model with Success / Warning / Fail and actionable guidance.
- JSON, YAML, and HTML report output.
- Optional local web dashboard for visualization of history and diagnostics.
- Export/import of test profiles and saved endpoints.
- Test logs and raw transcripts (redacted) for debugging.

### 4.2 Out-of-Scope (MVP)

- Replacing MRCA UI completely.
- Full parity on every Microsoft proprietary diagnostic article mapping out of the box.
- Managed cloud-hosted SaaS offering in first version.
- Interactive remediation execution (guidance only).
- Native mobile clients at protocol level are in scope:
  - ActiveSync/Exchange ActiveSync endpoint and auth tests.
  - Outlook sync-style discovery and mailbox synchronization probes.
  - Hybrid mobile authentication fallback checks where endpoints support it.

## 5. Product Requirements (Functional)

### 5.1 User Interface Requirements

#### CLI

- `ectool test list`: list available technology areas and scenarios.
- `ectool run --suite <suite> --scenario <scenario> [--tenant <tenant>] [--config file]`.
- `ectool run batch --file <manifest.yml>` to execute multiple scenarios.
- `ectool config set` for defaults and policy profiles.
- `ectool report view <run-id>` and `ectool report diff <run-a> <run-b>`.

#### Optional UI

- Electron/Tauri webview or browser-based dashboard.
- Scenario catalog with search/filter and favorites.
- Live step-by-step status stream.
- Expandable failure details, remediation links, and raw request/response redactions.
- Scheduled recurring runs and alert rules.

### 5.2 Scenario Framework

- Every test is a **Scenario** containing ordered **Steps**.
- Steps execute network probes and return:
  - status (`success|warning|fail`)
  - evidence
  - elapsed time
  - remediation hints
  - raw request/response transcript references (where allowed)
- Scenarios may be run individually or as part of a suite.
- A scenario may stop on hard fail or continue collecting dependent checks (configurable by user profile).

### 5.3 Supported Suites (Initial)

#### A) Exchange Online

1. Exchange DNS
2. Exchange ActiveSync
3. Exchange Web Services:
   - Sync
   - Notification
   - Availability
   - Automatic Replies
   - Service Account Access
   - Free/Busy direction A→B
4. Outlook connectivity:
   - RPC over HTTP path
   - MAPI over HTTP path
5. Outlook sync behavior:
   - FolderSync/Sync command support
   - Ping/Heartbeat semantics
   - Sync state token behavior
6. Message analyzer:
   - Header/auth diagnostics on synthetic and observed messages
   - Delivery and header integrity posture checks
7. Internet email:
   - Inbound SMTP
   - Outbound SMTP
   - POP3
   - IMAP

### 5.3.4 Detailed execution steps (must-have parity)

#### Global run workflow

1. Validate operator inputs (email/UPN, tenant/domain, client IP, auth profile, test region).
2. Resolve and validate all configured endpoints before protocol-level checks.
3. Check DNS and network prerequisites against tool allowlists and tenant policy.
4. Apply scenario-specific step order with explicit state transitions (`discover`, `authenticate`, `negotiate`, `handshake`, `transaction`, `assert`, `teardown`).
5. Emit step output in real time and persist every step with reason codes.
6. Expand remediation guidance automatically for warning/fail states.
7. Produce run artifact set: JSON/YAML/HTML + evidence bundle + execution log.

#### Exchange DNS (Office 365/Exchange Online)

| Step | Required behavior | Pass criteria | Fail criteria |
|---|---|---|---|
| 1 | Resolve domain records for Exchange-related DNS names | At least one valid authoritative response | NXDOMAIN or empty response |
| 2 | Validate Autodiscover-related records | CNAME/URL resolution to expected endpoint pattern | Missing or unresolved host |
| 3 | Resolve MX records and compare primary path | At least one MX record to reachable host | Missing MX / unreachable MX target |
| 4 | Validate SPF and DKIM selectors when available | Syntax-valid records and no hard failures | Record syntax or policy failure |
| 5 | Validate DMARC and DMARC reporting target when present | Record parses and publishes expected policy | Syntax/parse issues or strict rejection |
| 6 | Check Autodiscover HTTPS availability and certificate chain | TLS 1.2+ + trusted chain + expected CN/SAN | TLS/cert mismatch/fail |
| 7 | Execute a minimal Autodiscover query and parse response | Response decodes and returns service URLs | Protocol/auth response errors |
| 8 | Run fallback logic for hybrid and alt endpoints | Secondary path reaches a valid endpoint | All paths return hard protocol errors |
| 9 | Generate one combined verdict with exact failing record(s) | Verdict includes failing record and recommendation | Verdict not attributable to DNS/auth layer |

#### Exchange ActiveSync

1. Resolve Autodiscover or explicit endpoint and confirm HTTPS availability.
2. Discover ActiveSync URL from Autodiscover payload when available.
3. Perform initial OPTIONS and OPTIONS-like feature probe against EAS endpoint.
4. Negotiate TLS cipher suite and certificate policy.
5. Validate ActiveSync protocol version support.
6. Perform a minimal authenticated command sequence.
7. Confirm folder hierarchy and sync response shape.
8. Validate FolderSync/Sync/Ping-like flows for sync-capable clients.
9. Return explicit auth-mode result (basic/OAuth/hybrid).
10. Validate endpoint selection across:
    - direct Exchange Online endpoint
    - Exchange Server / hybrid endpoint
    - fallback and retry behavior for hybrid topologies.

#### Message analyzer

1. Generate controlled message samples:
   - plain text
   - HTML
   - attachment metadata references.
2. Validate inbound and outbound message acceptance paths (policy-permitted capture/replay only).
3. Parse and validate:
   - Authentication headers (`SPF`, `DKIM`, `DMARC`, `ARC`)
   - Received chain continuity and hop plausibility
   - MIME boundary and header encoding health.
4. Detect routing/submission anomalies:
   - Envelope vs Return-Path mismatch
   - header inconsistencies (Date/Message-ID/MIME)
   - suspicious forwarding and spoofing markers.
5. Emit analyzer findings into existing header advisory IDs and add:
   - `message.analyzer.malformed_mime`
   - `message.analyzer.header_integrity_failure`
   - `message.analyzer.routing_anomaly`.
6. Produce remediation guidance for header normalization, sender validation, and sync/profile correction.

#### Exchange Web Services (EWS)

1. Resolve EWS endpoint using Autodiscover and/or configured URL.
2. Confirm TLS policy and certificate chain to endpoint.
3. Authenticate with configured method and obtain valid session/token context.
4. Execute sync-like request and confirm mailbox availability.
5. Execute notification/request sequence relevant to profile.
6. Run availability/free-busy endpoint checks.
7. Validate automatic replies endpoint behavior.
8. For service account workflow, run mailbox access + create/read/delete action sequence.
9. Validate mailbox impersonation capability where test profile requires it.

#### Outlook connectivity

1. Discover endpoints from Autodiscover and legacy methods.
2. Validate RPC-over-HTTP path availability and endpoint response.
3. Validate MAPI-over-HTTP availability and endpoint response.
4. Resolve mailbox metadata and policy checks.
5. Negotiate TLS and validate certificate for both transport paths.
6. Attempt session establishment in both protocol modes.
7. Verify response headers and redirect behavior for modern endpoint discovery.

#### Outlook sync behavior

1. Discover sync-capable profile endpoints from Autodiscover and/or legacy metadata.
2. Validate baseline and incremental sync request behavior.
3. Validate sync state token lifecycle:
   - initial synchronization
   - delta/reconnect sequence
   - state recovery after transient reconnect.
4. Validate folder and item change consistency:
   - created
   - modified
   - deleted.
5. Validate throttling/retry behavior under synthetic sync bursts.

#### Internet email: Inbound SMTP

1. Resolve inbound route MX and destination host.
2. Open TCP session on SMTP port.
3. Read and validate server greeting and protocol banner.
4. Issue EHLO and parse extension list.
5. Validate STARTTLS availability and TLS policy.
6. Verify reverse DNS of tested sender IP against expected PTR policy.
7. Perform Sender ID / SPF simulation checks against target domain policy.
8. Query configured RBL sources and mark reputation status.
9. Produce explicit deliverability recommendation.

#### Internet email: Outbound SMTP

1. Resolve outbound sender path for recipient domain.
2. Validate sender public IP forward DNS and PTR consistency.
3. Confirm outbound connector-like policy expectations.
4. Validate SPF record lookup and include-chain handling.
5. Run Sender ID evaluation and policy checks.
6. Validate TLS policy and certificate where TLS negotiation is expected.
7. Evaluate DNS-based reputation indicators (RBL-equivalent checks).

#### Internet email: POP / IMAP

1. Resolve host from mailbox settings or explicit input.
2. Connect on advertised POP/IMAP port and read server greeting.
3. Negotiate TLS if STARTTLS/implicit TLS is available.
4. Validate certificate chain and protocol version.
5. Attempt authenticate using selected auth mode.
6. Run minimal mailbox command sequence (list/folder discovery + noop).
7. Validate command status codes and mailbox metadata.
8. Return auth/transport compatibility outcome (legacy login vs OAuth supported).

#### Exchange Online/Exchange Server scenario parity matrix

1. Every Exchange Online scenario must map to an equivalent on-premises test mode.
2. Step IDs must remain comparable across modes even when endpoints differ.
3. On-prem suites must support custom endpoint overrides and internal CA trust behavior.

#### B) Exchange Server

- Mirror Exchange Online suite where protocol endpoints are local/on-prem compatible.
- Support for on-prem Autodiscover/OWA/EWS/SMTP endpoints in custom URL patterns.

#### C) Microsoft Teams, Skype for Business, Copilot

- Implemented as plugin suites in v1.1 to avoid overloading v1 with ambiguous protocol behavior.
- Suite interface must be standardized with scenario metadata, required permissions, and remediation hints schema.

#### Teams / Skype / Copilot scenario inventory to include in rollout planning

- Include at least: Teams DNS, Teams sign-in, Teams/Exchange integration, Teams voicemail, meeting delegation, meeting recording, meeting external join, Teams virtual events, Teams calendar app availability, Teams presence from calendar events, Teams guest sign-in, Teams guest invitation/member flow, Teams channel meetings, Teams premium details, Teams Android desk phone sign-in, Teams Rooms sign-in, Copilot license details, and copilot connectivity checks.
- Keep scenario catalog synchronized with the Microsoft Remote Connectivity Analyzer change history; treat new MRCA diagnostics as backlog candidates.
- Remove deprecations from implemented suite by explicit migration/deprecation policy (for example, obsolete mobile migration test families).

### 5.4 Authentication and Secrets

- Support for MFA and interactive auth flows.
- Support service principal token flows for automation.
- Secure storage of secrets:
  - OS keychain/credential manager integration.
  - Encryption-at-rest for local profile files.
  - Optional no-store mode (`--ephemeral`).
- Mandatory redaction of credentials before persistence and report emission.

### 5.5 Diagnostics and Evidence

Each test step must emit:

- Timestamped start/end
- Correlation keys (`run_id`, `scenario_id`, `step_id`, `attempt_id`, `trace_id`)
- target host and port
- protocol and cipher summary (TLS only)
- status + reason code
- explicit `error_class` when non-success (`transient`, `permanent`, `config`, `policy`, `abuse_guard`)
- resolved addresses (DNS A/AAAA/CNAME when relevant)
- verdict mapping to known Microsoft failure patterns when pattern IDs are known
- remediation suggestion ID and text
- raw trace references (pcap, curl-like command trace, smtp/http transcript) with redaction applied

### 5.6 Logging and diagnostics observability model

- Logging mode MUST be structured JSON by default.
- Required log levels:
  - `trace` (all low-level transport events, optional)
  - `debug` (decision steps and protocol state transitions)
  - `info` (scenario progress and major checks)
  - `warn` (policy/risk deviations)
  - `error` (hard failures and retry-stop conditions)
- Every log entry must include:
  - `timestamp`
  - `run_id`
  - `scenario_id`
  - `step_id`
  - `attempt`
  - `thread_id` (if multithreaded)
  - `actor` (`runner`, `resolver`, `smtp`, `ews`, `oauth`, etc.)
  - `message_id`-safe identifiers only (no raw tokens/PII without explicit operator opt-in)
- Redaction controls:
  - credentials, tokens, session cookies, mailbox contents, raw passwords, and OAuth bearer values are removed at sink time.
  - optional redaction exceptions only under explicit `--include-sensitive` and policy-approved output targets.
- Retention and integrity:
  - per-run log retention policy selectable (default 30 days)
  - optional tamper-evident mode (signed log chunk manifest)
  - compressed archival bundle with manifest checksum.

### 5.6 Output and Reporting

- `--format json|yaml|html|markdown`.
- HTML report contains:
  - suite summary
  - step timeline
  - pass/warn/fail counts
  - copyable evidence bundle
- CSV export (optional v1.1) for spreadsheet triage.
- Exit codes:
  - `0` all success
  - `1` warnings only
  - `2` one or more fails
  - `3` invocation/validation failure

### 5.6a Error-handling observability and traceability requirements

- Step-level failure output MUST include:
  - normalized `error_code`
  - `error_class` (`transient`/`permanent`/`policy`/`config`/`external`)
  - `first_seen_at`
  - `retry_count`
  - `retry_until`
  - `last_attempt_ms`
  - `fallback_path_taken` if applicable
  - `decision_summary` (why this failure became fail/warn/resume)
- Failures must be grouped by root error family in reports:
  - DNS resolution
  - TLS handshake
  - auth/session
  - transport/protocol negotiation
  - external validator/dependency outage
  - policy/blocking decisions
- Resume artifacts must include full pre-failure context so rerun from step is deterministic.

### 5.7 Scheduling and Automation

- `--schedule cron|once|interval` (non-UI mode via background daemon service/launch agent optional).
- Job manifest schema:
  - target environment
  - authentication profile
  - scenario set
  - retry policy
  - severity threshold for alerts
- Webhook output for failed runs in automation pipelines.
- Concurrency controls:
  - `--parallel` (boolean or degree)
  - `--max-workers` cap
  - per-scenario `concurrency_group` in manifest
- Bounded queue and execution order controls:
  - `resume_failed_steps` mode
  - `max_inflight_per_target`
  - deterministic ordering in CLI for reproducibility
- Human interaction shaping:
  - `--human-like` (on/off)
  - `--human-interval-ms` minimum delay between sensitive probe attempts
  - `--human-jitter-pct` random jitter around interval
  - `--human-hourly-cap` optional global max probe budget for provider-sensitive tests

### 5.8 Extensibility

- Plugin SDK with:
  - scenario registration API
  - step DSL/templating
  - shared transport modules (DNS/TCP/TLS/HTTP/SMTP)
  - result enrichment hooks
- Plugin manifests must include:
  - `id`, `name`, `version`, `author`
  - minimum tool version
  - permission requirements
  - telemetry category tags

## 6. Non-Functional Requirements

### 6.1 Cross-platform

- Native support for:
  - Windows 10/11
  - macOS 12+
  - Ubuntu LTS and other modern Linux distros
- Packaging:
  - Single self-contained executable per OS
  - Signed binaries where feasible
- Locale support at least en-US initial; i18n-ready architecture.

### 6.2 Performance

- Typical single-scenario runtime under 2.5 minutes.
- Support up to 50 concurrent probes in batch mode with bounded backoff.
- Timeouts configurable per protocol and globally.
- Multi-threaded execution model:
  - Worker pool with configurable minimum and maximum workers.
  - Shared connection pools for TCP/TLS/HTTP transports.
  - Single-flight coalescing within a run for identical targets to reduce duplicate traffic.
  - Adaptive throttling based on recent endpoint error and timeout rates.
- Probe-level isolation:
  - High-priority auth and discovery checks first.
  - Non-blocking fan-out for independent probes.
  - Deterministic tie-breaker for parallel step replay and report ordering.

### 6.3 Reliability

- All scenarios must be resumable and idempotent at step granularity.
- Retry strategy:
  - Transient DNS/connection failures: exponential backoff.
  - Non-recoverable auth/config errors: no retry unless token refresh is possible.
- Circuit breaker for noisy retries on unstable endpoints.
- Endpoint failover and resilience:
  - Multi-endpoint fallback order for every transport-dependent step.
  - Priority classes:
    - primary
    - secondary
    - tertiary
  - Provider failover order for external validators (DNSBL/metadata/reputation feeds).
  - Hard fail when no compliant fallback endpoint remains.
  - Soft fail with explicit warning when fallback route reduces confidence.
  - Sticky endpoint selection to avoid oscillation during unstable windows.
- Retry/timeout circuit policy:
  - transport_timeout_budget_ms
  - per-step attempt budget
  - fail-fast for auth lockout-safe operations
  - quiet mode for expected temporary rejections to avoid endpoint lockouts
- Resilient error-state handling:
  - classify each error into a deterministic class:
    - transient -> retry with bounded budget
    - permanent -> stop and force warning/fail path
    - policy -> continue if policy allows warning, else fail
    - config -> pause-run and emit operator action hint
  - enforce global error budget per run and per endpoint.
  - never silently suppress errors; every non-success must be observable in report + logs.
  - emit "error budget near limit" warning before switching to conservative mode.

### 6.3a Retry and backoff utility requirements

- Retry envelope:
  - `retry_enabled` (bool)
  - `max_attempts` (default 5)
  - `base_delay_ms` (default 250)
  - `max_delay_ms` (default 8_000)
  - `backoff_multiplier` (default 2.0)
  - `max_retry_window_ms` (default 60_000 per step)
- Exponential backoff forms:
  - classic: `delay = min(max_delay_ms, base_delay_ms * 2^(attempt-1))`
  - capped exponential for long-horizon runs to prevent queue blow-up
  - jitter policy: full jitter or equal jitter (configurable)
- Jitter and randomness:
  - `jitter_percent` (default 20%)
  - deterministic seed fallback for reproducible test mode
  - clamp to minimum/maximum delay to avoid zero-delay loops
- Auxiliary retry controls:
  - per-provider rate token bucket (`qps_burst`, `qps_sustain`)  
  - per-endpoint minimum spacing (`min_inter_attempt_ms`)
  - per-run error budget (hard stop when budget exhausted)
  - cool-down window after consecutive failures
  - optional retry escalation ladder:
    - attempt 1–2: fast, bounded
    - attempt 3–4: conservative with jitter increase
    - attempt 5+: conservative mode or manual confirmation if high-risk path.
- Retry classification:
  - only transient/networkly-safe errors are eligible
  - never retry:
    - policy-blocked requests
    - explicit credential failures
    - lockout-triggering authentication flows
  - soft retry:
    - transient DNS
    - TLS handshake timeout
    - temporary 4xx/5xx
- Backoff observability:
  - record `retry_attempt`, `next_retry_at_ms`, `backoff_strategy`, `backoff_delay_ms`, `retry_stop_reason`
  - add grouped run timeline buckets for backoff-triggered delays.

### 6.5 Extended resilience and anti-abuse controls

- Abort behavior:
  - stop-on-fail and continue-on-fail profiles are explicit and profile-scoped.
  - hard-fail and warning-fail must never be auto-coerced.
- Failover policies for connectivity checks:
  - `strict`: only primary endpoint accepted.
  - `adaptive`: allow fallback sequence with scored confidence.
  - `manual`: skip external failover and preserve strict local evidence.
- Human-like probing and load-light mode:
  - `human_like_mode` (off/default/on) controls anti-abuse interaction cadence.
  - In human-like mode the runner MUST apply:
    - minimum per-endpoint interval (think-time) and randomized jitter
    - short burst caps (max continuous attempts per target)
    - cool-down windows after any `4xx/5xx` or timeout spike
    - reduced parallelism for sensitive providers/services (mail, auth, reputation feeds)
    - deterministic but less repetitive timing pattern within bounded randomness.
  - Human-like mode must also support:
    - soft throttling on repeated non-fatal throttling hints (`429`, temporary blocks)
    - explicit pause-before-retry behavior for ambiguous temporary errors
    - optional maximum hourly query caps for high-noise providers
  - Hard requirement: if throttling behavior is detected, scheduling must switch from aggressive concurrency to conservative mode automatically.
- Abuse safeguards for parallelism:
  - per-provider and per-endpoint in-flight limit.
  - automatic backoff when repeat timeouts exceed trend threshold.
  - optional cool-down windows for repeated failover attempts.
- `human_probe_cap` output field:
  - indicates whether a step was delayed to reduce load
  - includes delay_ms and reason codes (`throttle_detected`, `cooldown_enforced`, `rate_guard`)

### 6.6 Security & Privacy

- Least-privilege credentials for each scenario.
- No persistent credential logging.
- Sensitive headers and bodies redacted by default from reports.
- Optional full transcript export only when `--include-sensitive` explicitly set.
- Signed and integrity-checked report output for chain-of-custody use cases.

### 6.7 Compliance

- Data-minimization principle:
  - keep report artifacts local by default
  - no automatic telemetry without explicit opt-in
- Audit logs for access to stored credentials and report exports.

## 7. Data Models

### 7.1 Core entities

- `Run`:
  - `run_id`, `tool_version`, `started_at`, `completed_at`, `environment`, `requested_by`
- `Scenario`:
  - `scenario_id`, `suite`, `name`, `version`, `prerequisites`, `notes`
- `Step`:
  - `step_id`, `sequence`, `name`, `protocol`, `inputs`, `outputs`, `status`, `duration_ms`, `error_code`, `hint_id`
- `Evidence`:
  - `evidence_id`, `type` (dns_trace, http_trace, smtp_trace, dnssec_dump, etc.), `path`, `retention_policy`

### 7.2 Error and hint model

- `error_code` follows namespaced enums (`smtp.connect.timeout`, `ews.auth.mfa_required`, `autodiscover.mx.misconfigured`, etc.).
- Hint mapping:
  - short summary
  - immediate fix
  - verification command
  - upstream reference links
- Advisory contract (mandatory for Warning/Fail):
  - affected step and scenario
  - probable impact
  - ordered `recommended_fixes`
  - `owner` and `evidence_required` fields
  - optional `rollback_hint` when change is configuration-based
- Suggested log-hint linkage:
  - include matching log pointers:
    - `correlation_id`
    - `first_error_log_id`
    - `last_error_log_id`


## 8. Configuration

- Hierarchical config sources:
  - system defaults
  - workspace config
  - user profile
  - CLI flags
- Profile fields:
  - endpoint aliases
  - credential references (not raw credentials)
  - default output folder
  - redaction profile
  - retry policies
  - anti-abuse profile (`human_like_mode`, per-provider budget caps, jitter profile)
  - query pacing policy (`min_interval_ms`, jitter_percent, cooldown_seconds)
  - backoff policy defaults:
    - `retry_enabled`
    - `max_attempts`
    - `base_delay_ms`
    - `max_delay_ms`
    - `backoff_multiplier`
    - `max_retry_window_ms`
    - `jitter_percent`
    - `retryable_error_classes`
  - logging profile:
    - `log_level`
    - `log_format` (`json`, `ndjson`, `text`)
    - `log_targets` (stdout/file/syslog)
    - retention and compression policy
    - redaction preset (`strict`, `moderate`, `full`)

## 9. CLI Contract (Example)

```bash
# list suites and scenarios
ectool test list

# run a single scenario
ectool run exchange-online --scenario exchange-active-sync --tenant contoso.onmicrosoft.com --format html

# run multiple scenarios from manifest
ectool run batch --file ./diagnostic-manifest.yml

# output JSON for CI
ectool run exchange-online --suite internet-email --format json > run.json
```

## 10. Error Handling Strategy

### 10.1 Hard failures (abort by default)

- Invalid or missing auth token
- Endpoint DNS completely unavailable for required domain
- Unsupported auth mode for requested scenario

### 10.2 Warnings (continue)

- Slow but successful DNS or TLS handshake
- Cert chain length/permissiveness mismatches
- Non-fatal policy mismatches in optional checks

### 10.3 Recoverability

- Failed step can be rerun in isolation:
  - `ectool run --resume <run-id> --from-step <step-id>`

## 11. Accessibility and UX Requirements

- CLI output should be readable in monochrome terminals.
- Optional colorized output with graceful fallback.
- HTML report uses high-contrast themes and semantic headers for screen readers.
- Error guidance must include at least one "next action" and one "escalation artifact" path.

## 12. Deployment and Distribution

- Package artifacts:
  - `msft-connectivity-tool-<os>-<arch>.zip`
  - SHA-256 checksum
  - Release notes file
- Recommended installation methods:
  - package manager (brew / winget / apt / snap where possible)
  - direct binary download
- Update mechanism:
  - in-app self-update check (opt-in, disabled by default in enterprise mode)

## 13. Test and Validation Plan (for tool itself)

- Unit tests:
  - protocol builder/serializer
  - auth token injection
  - redaction engine
- Integration tests:
  - local mock servers for SMTP/IMAP/HTTP
  - DNS simulation matrix (A/AAAA/CNAME)
- Contract tests:
  - JSON schema compatibility
  - schema versioning and backward compatibility
- Regression tests:
  - parse and classify known MRCA-equivalent failures
  - scenario timing and report schema stability
- Security tests:
  - secret leakage checks
  - report redaction checks
  - path traversal and injection hardening

## 14. Risks and Mitigations

1. **Risk:** Protocol behavior differs by Microsoft tenant/environment.  
   **Mitigation:** Use tenant- and environment-specific profiles and conservative parser layers.
2. **Risk:** Rate limits and throttling.  
   **Mitigation:** adaptive throttling and explicit backoff; allow low-intensity mode.
3. **Risk:** Non-support of government cloud variants.  
   **Mitigation:** document unsupported environments explicitly and provide a hard stop message if detected.
4. **Risk:** False-positive recommendations.  
   **Mitigation:** include confidence level and avoid absolute statements in warning actions.

## 15. Milestones (Proposed)

### Phase 1 (Discovery + Architecture)
- Finalize protocol catalog and auth strategy.
- Define scenario DSL and schema contracts.

### Phase 2 (Core MVP)
- Implement Exchange Online + Exchange Server suites.
- CLI and reporting pipeline.
- Basic credential secure storage.

### Phase 3 (Ops Features)
- Batch mode, scheduling, and webhook integrations.
- HTML dashboard and report diff.
- Plugin scaffolding for future suites.

### Phase 4 (Expanded Suites)
- Microsoft Teams and Skype for Business scenarios.
- Copilot validation scenarios and additional protocol coverage.

## 16. Acceptance Criteria

- Tool can run at least five Exchange Online/Exchange Server scenarios in a clean environment and return coherent pass/warn/fail statuses with evidence.
- CLI output can be consumed by automation pipelines.
- HTML report includes step-level detail and actionable remediation hints.
- Test runs include redaction by default and no secret values in artifacts.
- Runs are reproducible on all supported OSes with equivalent outputs.

## 17. Open Questions

1. Which transport/runtime is preferred for the first implementation (Rust, Go, Node, .NET)?
2. Should Teams/Skype/Copilot scenarios be included in v1 or deferred to v1.1?
3. Should report artifacts be signed by default in enterprise mode only or always?
4. Do we need a web UI in v1, or should we ship CLI-only first and add UI later?
5. Which ticketing/incident systems require native webhook payload schemas?

## 18. Extended test coverage checklist (autodiscovery, login, and auth modes)

### 18.1 Autodiscovery test set

Each run must execute all autodiscovery paths that exist for the target class:

1. O365 autodiscovery endpoint discovery and fallback to tenant CNAME.
2. Domain-level autodiscovery record resolution.
3. On-prem virtual directory fallback and SCP-style discovery when explicit server mode is selected.
4. Autodiscover response parse validation (internal, external, legacy URL blocks).
5. Certificate/trust validation of all endpoints returned by autodiscover.
6. Redirect-chain validation for 3xx outcomes.
7. Failure branch tests:
   - `autodiscover.nxdomain`
   - `autodiscover.timeout`
   - `autodiscover.bad_cert`
   - `autodiscover.redirect.loop`
   - `autodiscover.no_mailbox_urls`

### 18.2 Login and auth test set

#### Exchange Online

1. OAuth interactive login smoke.
2. OAuth token reuse check for consecutive protocol calls.
3. OAuth scope/audience validation against service endpoint.
4. Explicit OAuth refusal path and fallback behavior where scenario supports it.
5. Legacy login attempts for diagnostics-only legacy mode (basic/auth fallback warning).

#### Exchange Server / Hybrid

1. NTLM/Negotiate negotiation and accepted scheme.
2. Kerberos/NTLM failover order where configured.
3. Basic auth compatibility test for explicitly enabled legacy services.
4. OAuth compatibility where server role and virtual directory support it.
5. Hybrid mobile auth matrix:
   - ActiveSync modern auth path where supported.
   - Legacy credential fallback only when explicitly allowed by policy.
   - Cross-endpoint parity for on-prem, hybrid bridge, and cloud endpoint.
6. Validate hybrid sync profile parity across topologies:
   - same identity and mailbox tested on both paths
   - identical sync-state behavior where both paths are reachable.

#### Generic POP/IMAP/SMTP targets

1. AUTH mechanism enumeration (CAPS/Extensions and AUTH list parsing).
2. LOGIN vs XOAUTH2 behavior check.
3. Basic auth enabled/disabled and enforcement behavior.
4. Anonymous capability behavior where allowed by policy.

#### Failure-aware completion

- For each auth mode and login phase, the run must always emit:
  - challenged mechanism
  - selected mechanism
  - negotiated protocol version
  - fallback path taken
  - explicit reason code if fallback was rejected

### 18.3 SMTP, POP3, IMAP direct email server test set

1. TCP connect + banner read on common and custom ports.
2. TLS policy check (TLS minimum, chain, SAN/CN match).
3. STARTTLS/implicit TLS behavior.
4. HELO/EHLO and capability parsing.
5. Sender domain/SPF and reverse lookup checks on test addresses when supported.
6. Mailflow path checks:
   - RCPT acceptance simulation
   - relay policy probe where appropriate
   - temporary failure interpretation
7. POP3/IMAP smoke session and mailbox command probe.
8. End-to-end header evidence capture and validation for a sampled test message.
9. Header compliance checks: From/Reply-To/Return-Path consistency, Date, Message-ID, Received chain.

### 18.4 Extended TCP/protocol probe suite

The tool must include deeper transport diagnostics as part of extended mode and optionally in standard mode when enabled.

1. Multi-port probe matrix:
   - SMTP: 25, 587, 465
   - IMAP: 143, 993
   - POP3: 110, 995
   - HTTP/HTTPS and HTTPS-only service ports as discovered.
   - In `human_like_mode`, port scans MUST be spread over time and avoid adjacent port bursts.
2. TCP socket behavior checks:
   - handshake latency and initial TTL-like behavior
   - banner timing profile
   - graceful close vs hard reset classification
3. TLS/HTTP deep checks:
   - SNI matching and certificate chain integrity during direct socket probes
   - ALPN and protocol negotiation capture for HTTPS paths
   - optional stapled status handling
4. Negative-path TCP checks:
   - closed port / refuse behavior
   - no-response timeout classification
   - cert mismatch + expired certificate branch handling
5. Throughput and stability checks:
   - short burst + sustained burst window behavior
   - keep-alive and session reuse validation where supported
6. Recovery behavior:
   - verify retry is blocked for lockout-sensitive auth paths
   - verify fallback host/path after controlled failure where policy permits
7. Evidence outputs:
   - connection state per attempt
   - response code mapping by port path
   - probe latency histogram and error class distribution

## 19. Advisory and recommended remediation model

Every warning/fail must produce a recommendation block with:

1. Root symptom and affected test step.
2. Probable causes.
3. Ordered remediation actions (minimum 1, maximum 6).
4. Expected validation command/check after fix.
5. Escalation guidance when customer action is insufficient.

### 19.1 Example advisory catalog

- `ews.autodiscover.no_mailbox_urls`
  - Issue: no usable autodiscover endpoint URL returned.
  - Fix: repoint Autodiscover DNS to correct CAS/OWA endpoint; verify SCP/virtual directory exposure.
  - Validate: rerun autodiscover + EWS sync step.
  - Escalation: include `evidence.autodiscover.*` + auth header redaction bundle.

- `ews.auth.oauth_required`
  - Issue: server expects OAuth and rejects legacy/basic paths.
  - Fix: ensure modern auth is enabled for tenant/service account and re-grant consent when using admin-approved application.
  - Validate: rerun with OAuth-only mode; confirm token scope claim includes Exchange service audience.
  - Escalation: verify directory/service principal permissions.

- `ews.auth.legacy_blocked`
  - Issue: Basic/NTLM path blocked while legacy path selected.
  - Fix: switch to OAuth or enable the required legacy auth method if required by migration window.
  - Validate: rerun with explicitly selected auth mode.
  - Escalation: involve identity/security teams before changing auth policy.

- `smtp.tls.fail_min_protocol`
  - Issue: server does not meet minimum TLS policy.
  - Fix: enable TLS 1.2+ and preferred cipher suites on outbound/inbound gateway and endpoint.
  - Validate: rerun SMTP and verify negotiated protocol in transcript.
  - Escalation: if managed by external provider, open vendor support with certificate/tls trace.

- `pop.imap.auth.mechanism_mismatch`
  - Issue: client protocol uses unsupported mechanism.
  - Fix: enable required mechanisms on server and align clients to supported auth method (XOAUTH2/OAuth where required).
  - Validate: rerun POP/IMAP with selected mechanism list and confirm `OK` response.
  - Escalation: include mechanism matrix from diagnostics and endpoint policy state.

- `dns.mxdomain_unreachable`
  - Issue: advertised mail route hosts cannot be resolved/reached.
  - Fix: validate MX target ownership, SPF/DKIM alignment, and public DNS visibility.
  - Validate: rerun DNS + SMTP inbound path checks.
  - Escalation: escalate network/DNS team with zone diff and resolver output.
## 20. Advanced protocol and delivery security checks (required extensions)

### 20.1 TLS validation stack

Every relevant scenario must include TLS validation with explicit results, not just binary pass/fail:

- Protocol floor/ceiling negotiation and negotiated version (TLS 1.2 / TLS 1.3).
- Cipher suite allow-list validation against policy.
- Certificate trust chain, SAN/CN match, expiration, issuer trust, and revocation status.
- SCT/OCSP/CRL behavior where available.
- TLS fallback behavior and security-grade downgrade detection.
- Separate failure advisories for certificate mismatch, weak crypto, unsupported protocol, and revocation failures.

### 20.2 DANE and DNSSEC-based transport validation

- Lookup and verify `_25._tcp`/`_587._tcp`/`_465._tcp` TLSA records.
- Validate TLSA record format and association mode.
- Verify DNSSEC chain integrity when validating DANE assertions.
- Correlate TLSA key usage and usage modes against server certificate.
- Emit explicit advisory when DANE is configured but not enforceable due to DNSSEC failures.

### 20.3 MTA-STS and SMTP policy checks

- Discover MTA-STS policy records and policy mode.
- Validate policy syntax and host match rules.
- Detect expired policy, policy retrieval failures, and strict mode mismatches.
- Validate certificate policy alignment when MTA-STS indicates strict enforcement.
- Include fallback decision note when policy is absent and opportunistic TLS is enforced only by default behavior.

### 20.4 sSMTP / secure SMTP submission diagnostics

The tool must explicitly cover these submission variants:

1. SMTP submission over `587` (STARTTLS + AUTH).
2. SMTP over implicit TLS (`465`/SMTPS profile).
3. AUTH mechanism discovery and mechanism-to-policy compatibility.
4. Mail submission path tests with sender identity checks and relay controls.
5. Failure branch checks for tempfail, authfail, relay-restriction, and policy block outcomes.
6. Optional queue simulation checks on mail path where local submission interfaces are available.

### 20.5 SMTP relay behavior and abuse diagnostics (mandatory)

Relay checks must run for inbound and outbound mail-flow scenarios:

1. **Open relay probe**
   - Attempt controlled relay-style `MAIL FROM` / `RCPT TO` sequence to external recipient from non-authorized test identity.
   - Validate server either rejects with policy-compliant 5xx code or requires AUTH+authorized path.
2. **Authenticated relay-path validation**
   - Validate relay acceptance behavior for allowed identity/profile set.
   - Confirm authenticated users can relay only according to role/policy scopes.
3. **Internal relay host validation**
   - Verify permitted internal subnets/source ranges are accepted only where expected.
   - Validate connector/source IP restrictions map to documented rules.
4. **Spoofing/false-relay detection**
   - Detect behavior where internal sender with external domain is accepted without policy check.
5. **Relay abuse signal checks**
   - Confirm rate-limit, connection throttling, and sender-domain restrictions are enforced on suspicious attempts.
6. **Header and envelope consistency checks**
   - Validate `MAIL FROM`, `HELO/EHLO`, and authenticated identity relationship and report inconsistencies.

### 20.6 Relay advisory mapping

- `smtp.relay.open_relay_possible`
  - Impact: server can be abused for spam/abuse and domain reputation damage.
  - Fix: enforce auth/TLS for relay, lock relay rules to approved subnet/application identities, disable unauthenticated relay on submission edges.
  - Validate: rerun open relay probe and confirm rejection.
- `smtp.relay.unauth_relay_blocked` (warning-level)
  - Impact: likely normal security posture; verify expected internal flow still works.
  - Fix: review authorized relay policy and allowed senders.
  - Validate: run authenticated relay test and one expected-authorized internal test.
- `smtp.relay.auth_miswired`
  - Impact: authenticated users receive inconsistent relay behavior.
  - Fix: normalize authentication identity mapping and SMTP AUTH policy.
  - Validate: rerun auth relay scenario with same identity and compare headers/bounce codes.

### 20.5 Recommended remediation output model for these tests

For every warning/fail tied to TLS/DANE/MTA-STS/secure SMTP tests, report:

- the exact protocol artifact (`TLS/STARTTLS/DANE/MTA-STS/SMTP` and port),
- why it failed,
- one immediate operational fix,
- one structural/fix-planning action,
- one validation action,
- and the owning team (`mail-team`, `security`, `identity`, or `network`).

Additions to acceptance criteria:

- All TLS checks above are mandatory for Exchange SMTP, IMAP, and POP tests.
- DANE and MTA-STS checks are mandatory for inbound/outbound mail tests when DNSSEC-capable sources are supplied.
- sSMTP submission diagnostics must validate at least STARTTLS and AUTH negotiation on `587` and SMTPS behavior on `465`.
## 21. Security-focused diagnostics (must include enumeration and abuse checks)

### 21.1 User enumeration and authentication hardening checks

For any login-capable protocol tested, the runner must include safe, non-disruptive checks for enumeration resilience:

1. **Uniform error behavior**
   - Compare responses for unknown user, disabled user, wrong password, and locked user cases.
   - Pass: identical timing/error semantics (or expected policy-obscured result).
   - Fail: distinguishable error signals that expose account validity.
   - Advisory: normalize auth responses and disable verbose SMTP/IMAP/POP/OAuth challenge differences.

2. **Timing side-channel baseline**
   - Measure response-latency spread across valid/invalid user states.
   - Pass: no high-confidence separation attributable to account existence.
   - Fail: statistically significant user-state timing differences.
   - Advisory: unify auth path timing where feasible and use token/rate protections.

3. **RCPT/VRFY/EXPN behavior check (SMTP)**
   - Check SMTP server behavior for recipient verification commands.
   - Pass: safe policy-compatible behavior (or disabled/limited verification).
   - Fail: explicit recipient enumeration through command replies.
   - Advisory: disable VRFY/EXPN unless needed and rely on submission policy.

4. **Brute force and lockout simulation (non-intrusive)**
   - Validate lockout/rate-limit policy triggers without account lock abuse.
   - Pass: repeated invalid attempts are throttled or delayed by policy.
   - Fail: no throttling and no lockout signal.
   - Advisory: tighten authentication throttling and enable SIEM alerts.

5. **MFA and conditional access enforcement checks**
   - Confirm required authentication strength for interactive and admin paths.
   - Fail: low-assurance path allowed for protected roles.
   - Advisory: enforce CA/MFA for privileged and sensitive operations.

### 21.2 Protocol abuse and impersonation checks

1. **Account/passphrase spray guardrails**
   - Verify endpoint advertises and enforces anti-automation safeguards.
2. **Replay/token misuse checks**
   - Confirm token lifetime and audience constraints on OAuth flows.
3. **Header and sender integrity**
   - Verify unauthorized header injection and fake From spoofing are blocked/reported.
4. **Impersonation and least-privilege validation**
   - For service-account and app-level tests, verify delegated/permitted scope only.

### 21.3 TLS/SMTP abuse hardening extension

- Validate TLS session resumption and renegotiation security posture where exposed by implementation.
- Confirm STARTTLS stripping protections are not trivially bypassed by fallback-only logic.
- Verify warning generation when downgrade attempts are possible.

### 21.4 Security advisory contract additions

For user enumeration and abuse findings, advisory blocks MUST include:

- impact scope (account-level, domain-level, relay-level)
- privacy risk level
- remediation priority
- ownership (`security`, `identity`, `mail`, `network`)
- post-fix validation command/test

Add these error codes to the catalog for implementation:

- `security.user_enumeration`.
- `security.timing_oracle`.
- `security.vrfy_enabled_exposed`.
- `security.lockout_not_enforced`.
  - `security.replayable_token_path`.
  - `security.mfa_policy_bypass`.

## 23. Email header diagnostics (inbound and outbound)

### 23.1 Inbound header validation suite

The tool must parse and validate full message headers for at least one synthetic and one sampled live message where allowed:

1. **Received chain integrity**
   - Presence of one or more `Received:` hops.
   - Expected chronology and monotonic timestamp progression.
   - No malformed private-host leakage on internet-facing paths (optional warning when exposed).
2. **Sender identity coherence**
   - Compare `From`, `Sender`, `Reply-To`, and `Return-Path`.
   - Detect spoofing indicators (mismatched visible sender vs return path without authorized path evidence).
3. **Authentication header checks**
   - Validate `Authentication-Results`, SPF result, DKIM result, DMARC result headers.
   - Confirm ARC if present has expected sealing behavior for forwarding/middlebox scenarios.
4. **Message integrity and routing headers**
   - Validate `Message-ID` format uniqueness pattern.
   - Validate `Date`, `Subject` encodings, MIME boundary integrity where parseable.
   - Validate `X-MS-Exchange-Organization-*` and tenant-specific internal headers when available.
5. **Forwarding/relay behavior**
   - Validate `X-Originating-IP`, `X-Forwarded-For`-like artifacts for consistency.
   - Detect rewritten vs trusted-origin header gaps where policy expects strict submission paths.

### 23.2 Outbound header validation suite

1. Validate outbound message path from test sender includes expected `Received:` chain and signing headers.
2. Verify envelope-to-header mapping (`MAIL FROM` vs `Return-Path`) is coherent and not rewritten unexpectedly.
3. Verify SPF/DKIM/DMARC signing results are present or expected-unavailable depending on policy.
4. Validate anti-spoofing posture for outbound test identities.
5. Confirm optional strict transport headers (`List-ID`/`List-Unsubscribe` when lists are used) are not malformed.

### 23.3 Header advisory catalog (examples)

- `header.received_chain_broken`
  - Impact: routing and source attribution troubleshooting becomes unreliable.
  - Fix: preserve gateway received insertion order and enable full message trace headers.
  - Validate: send test message and compare chained `Received:` sequence with hop expectation.
  - Escalation: include full raw header dump when opening service tickets.

- `header.spf_dkim_dmarc.missing`
  - Impact: poor deliverability and spoofing risk.
  - Fix: publish/repair SPF/DKIM/DMARC publishing and policy alignment with sending hosts.
  - Validate: resubmit test message and confirm authentication headers.

- `header.from_returnpath.mismatch`
  - Impact: sender trust failures and potential misdelivery in strict inbound filters.
  - Fix: align submission identity, envelope sender, and return path policy.
  - Validate: send/receive controlled inbound test and verify sender-header mapping.

- `header.duplicate_message_id`
  - Impact: threading, deduplication, and anti-replay logic anomalies.
  - Fix: validate MTA/client message-id generation policy.
  - Validate: issue two distinct messages and verify unique IDs.

### 23.4 Header test ID mapping

- `header.received_chain_broken`
- `header.date_invalid`
- `header.from_returnpath_mismatch`
- `header.sender_spoofing_indicator`
- `header.message_id_missing_or_invalid`
- `header.authheader.spf_missing`
- `header.authheader.dkim_invalid`
- `header.authheader.dmarc_fail`
- `header.authheader.arc_inconsistent`
- `header.privacy.private_ip_exposed`

### 23.5 Recommended report output for header tests

Each header test MUST emit:
- `section` (`inbound` or `outbound`)
- `sample_id`
- `raw_header_redacted`
- `auth_results_snapshot` (spf/dkim/dmarc verdicts)
- `spoofing_risk_score` (0-100)
- `recommended_fixes` from the catalog above
- advisory owner (`mail-team` or `security`)

### 23.6 Spam and message reputation validators

The connectivity analyzer spec must include non-intrusive spam-reputation checks for inbound mail paths.

Required validators:

1. **DNSBL/RBL lookups**
   - Test core provider sets configured by policy (e.g., SBL/XBL/RBL style feeds).
2. **SURBL / URIBL style checks**
   - Validate sender domain and body URLs against URI/domain reputation sources when available.
3. **Pyzor check**
   - Generate deterministic body sample hashes/metadata and query configured Pyzor servers.
   - Classify response as clean / listed / unknown / temporary-fail.
4. **Spam score baseline**
   - Integrate with local or endpoint spam engines where available (e.g., SpamAssassin score, Rspamd verdict, or equivalent).
5. **Content-level heuristics**
   - Safe detection for malformed MIME, attachment risk headers, and anomalous encoding patterns.
6. **Reputation continuity checks**
   - Compare sender IP reputation across DNSBL + Pyzor + optional external reputation sets.
7. **False-positive-safe design**
   - Never block test execution based on reputation checks alone; only annotate as advisory/warning unless hard failure is explicitly configured.

### 23.6a DNSBL/RBL module (explicit requirements)

DNSBL checks must be explicit and policy-driven:

1. Run DNSBL lookups against at least:
   - default vendor-agnostic providers defined in policy
   - fallback provider set when defaults are unavailable.
2. Input source for DNSBL lookup:
   - connecting edge IP used in test run
   - sender test IP used for outbound tests (where policy permits)
3. Parse and classify list types:
   - `listed` (hard list)
   - `not_listed`
   - `policy_block` (provider-specific temporary status)
   - `query_error` / `timeout`.
4. Record TTL and raw TXT payload when available.
5. Correlate DNSBL findings with DNS and SPF/DKIM/DMARC diagnostics to avoid false positives.
6. Cache and abuse-protect DNSBL lookups for repeated test runs:
   - In-memory cache per run and optional encrypted on-disk cache by policy.
   - Cache key MUST include provider zone + query type + target value + family/version.
   - Honor DNS TTL from provider response where present.
   - Apply fallback TTL when no TTL is returned:
     - listed results: 3600 seconds
     - not listed results: 900 seconds
   - Enforce query budget and minimum interval per provider to avoid provider abuse and rate limits:
     - no burst above configured per-provider QPS
     - exponential backoff on repeated `query_error` / `timeout`
   - Never cache anonymous/internal/private IP test artifacts without explicit operator consent.
   - Cache must not suppress one required first-fail/final-fail hard-state transition.
   - Add cache eviction on:
     - TTL expiry
     - provider failover
     - target/IP class change in the run
     - policy override.

DNSBL output contract:

- `dnsbl.provider`
- `dnsbl.lookup_domain`
- `dnsbl.query_status`
- `dnsbl.listed`
- `dnsbl.category` (spam, malware, relay, policy, unknown)
- `dnsbl.ttl`
- `dnsbl.raw_txt`
- `dnsbl.cached`
- `dnsbl.cache_ttl_remaining`
- `dnsbl.provider_rate_hint`

### 23.6b 50 most common open DNSBL/RBL targets (starter catalog)

The analyzer must include these as policy-configurable providers, with at least 50 entries available in default policy.

| # | DNSBL / RBL zone | Focus |
| --- | --- | --- |
| 1 | zen.spamhaus.org | merged spam/abuse list (SBL+XBL+PBL) |
| 2 | sbl.spamhaus.org | confirmed spam sources |
| 3 | xbl.spamhaus.org | exploited/botnet hosts |
| 4 | pbl.spamhaus.org | policy/dynamic source ranges |
| 5 | dbl.spamhaus.org | domain/domain-like spam indicators |
| 6 | cbl.abuseat.org | spam trap confirmed sources |
| 7 | b.barracudacentral.org | open relay and spam reports |
| 8 | bl.spamcop.net | user-driven spam reports |
| 9 | dnsbl.sorbs.net | legacy broad list (many sublists) |
| 10 | spam.dnsbl.sorbs.net | suspected spam origin IPs |
| 11 | web.dnsbl.sorbs.net | web abuse / relay-related activity |
| 12 | dnsbl-1.uceprotect.net | UCEPROTECT level 1 |
| 13 | dnsbl-2.uceprotect.net | UCEPROTECT level 2 |
| 14 | dnsbl-3.uceprotect.net | UCEPROTECT level 3 |
| 15 | bl.mailspike.net | sender quality/complaint behavior |
| 16 | bl.blocklist.de | complaint- and abuse-oriented list |
| 17 | bl.scientificspam.net | reputation and abuse indicators |
| 18 | bl.fmb.la | machine-learning-assisted sender scoring |
| 19 | bl.suomispam.net | sender abuse reputation |
| 20 | bl.konstant.no | ISP / hosting abuse reputation |
| 21 | bl.spameatingmonkey.net | spam reputation feed |
| 22 | backscatter.spameatingmonkey.net | backscatter and forged mail |
| 23 | all.s5h.net | legacy SURBL/URIBL style signals |
| 24 | multi.surbl.org | spam URLs and domain signatures in message bodies |
| 25 | multi.uribl.com | URI reputation and spam URL reputation |
| 26 | psbl.surriel.com | passive blocklist (historical senders) |
| 27 | dnsbl.spfbl.net | SPF/DKIM alignment abuse patterns |
| 28 | ix.dnsbl.manitu.net | regional spam and abuse list |
| 29 | dnsbl.dronebl.org | drone, open proxy, and malware source IPs |
| 30 | dnsrbl.org | DNSRBL umbrella coverage |
| 31 | pofon.foobar.hu | open relay/proxy abuse list |
| 32 | spamrbl.imp.ch | spam source IP behavior list |
| 33 | wormrbl.imp.ch | worm and malware traffic senders |
| 34 | rbl.interserver.net | low-noise sender abuse list |
| 35 | rbl.megarbl.net | high-volume abuse and spam list |
| 36 | rbl.realtimeblacklist.com | real-time sender reputation list |
| 37 | dnsbl.madavi.de | multi-country RBL signal provider |
| 38 | dnsbl.kempt.net | high-volume malware/abuse list |
| 39 | 0spam.fusionzero.com | anti-spam sender scoring |
| 40 | truncate.gbudb.net | spam corpus / domain correlation |
| 41 | dnsbl.rv-soft.info | policy-style spam indicators |
| 42 | dnsbl.rymsho.ru | local abuse indicator feed |
| 43 | dnsbl.isx.fr | malware and compromise behavior |
| 44 | hostkarma.junkemailfilter.com | sender reputation / quality score |
| 45 | dnsbl.justspam.org | supplemental sender reputation feed |
| 46 | dnsrbl.swinog.ch | regional RBL source |
| 47 | st.technovision.dk | regional blacklist source |
| 48 | dnsbl.tornevall.org | attack-source abuse list |
| 49 | rbl2.triumf.ca | public DNSRBL target |
| 50 | dnsbl.inps.de | low-frequency DNSBL signal |

DNSBL advisory examples:

- `spam.dnsbl.listed`
  - Impact: likely sender reputation issue and high spam probability.
  - Fix: review listing reason, clean source infrastructure, apply best-practice auth/DKIM policies.
  - Validate: requery after remediation and verify outbound/inbound path scores.
- `spam.dnsbl.query_error`
  - Impact: incomplete reputation signal, noisy false confidence.
  - Fix: validate resolver path and DNS transport; classify result as advisory.
  - Validate: rerun in alternative network path and compare query consistency.

Suggested spam validation output model:

- `spam.pyzor.listed`
- `spam.rbl.listed`
- `spam.rbl.temporary_failure`
- `spam.surbl.listed`
- `spam.spamassassin.score_high`
- `spam.content.malformed_mime`

Failure advisories:

- `spam.pyzor.listed`
  - Impact: sender/source reputation risk and potential spam-like behavior.
  - Fix: inspect content hash, rotate sender path if needed, verify sending reputation and posting patterns.
  - Validate: rerun pyzor with corrected content and alternate sample.
- `spam.rbl.listed`
  - Impact: potential source blocking by receiving MTAs.
  - Fix: evaluate listed listing reason and request delisting after cleanup.
  - Validate: retest DNSBL lookup and test connection behavior post-cleanup.
- `spam.surbl.listed`
  - Impact: URL/domain reputation penalty in downstream filtering.
  - Fix: scan message URLs, remove/replace malicious links, enforce URL scanning controls.
  - Validate: resubmit clean sample and compare SURBL/URIBL verdict.

### 23.7 Required spam test sequencing

Execution order for inbound outbound suites:

1. DNS and TLS checks.
2. Envelope/authentication checks.
3. Header/authenticated-results checks.
4. Spam validators:
   - DNSBL/SURBL/URIBL
   - Pyzor
   - Optional local scoring engine
5. Relay abuse and lockout diagnostics.
6. Final aggregated risk score with per-validator remediation.

### 23.8 Config and privacy controls for spam checks

- Pyzor and third-party validator endpoints must be configurable with explicit allow/deny and timeout policies.
- Optional dry-run mode where only local checks are executed.
- Redact all tokens, secrets, and sensitive body content before submission.
- Cache validator results per run id with cache TTL policy to avoid repeated sensitive submissions.

## 22. Risk-ranked security matrix and fix playbooks

Use this matrix when prioritizing implementation and remediation actions.

### 22.1 Critical risk (immediate action)

- `smtp.relay.open_relay_possible`
  - Finding: unauthenticated outbound relay.
  - Likelihood: high in exposed SMTP edges.
  - Impact: domain abuse, spam abuse, blacklist risk.
  - Fix playbook:
    1. Remove unauthenticated relay globally.
    2. Enforce connector/source IP + auth for relay submission paths.
    3. Re-test open-relay probe and require hard fail.
  - Owner: mail-team + network.

- `security.user_enumeration`
  - Finding: account existence disclosed across login paths.
  - Likelihood: medium.
  - Impact: phishing/account-targeting amplification.
  - Fix playbook:
    1. Normalize error responses and response timing.
    2. Disable verbose recipient/username differentiation.
    3. Enable SIEM correlation for repeated auth probes.
  - Owner: identity + security.

- `security.mfa_policy_bypass`
  - Finding: privileged account path bypasses MFA or conditional policy.
  - Likelihood: medium.
  - Impact: tenant-level account compromise.
  - Fix playbook:
    1. Enforce MFA and CA policy for all sensitive scenarios.
    2. Remove legacy auth paths that bypass MFA.
    3. Validate token claims and risk-based controls.
  - Owner: identity + security.

- `security.timing_oracle`
  - Finding: distinguishable timing between valid/invalid account outcomes.
  - Likelihood: medium.
  - Impact: credential-targeting pre-auth reconnaissance.
  - Fix playbook:
    1. Add uniform response timing/codes.
    2. Add lockout and throttling early.
    3. Re-run timing spread analysis.
  - Owner: security + identity.

- `security.replayable_token_path`
  - Finding: OAuth/session replay risk or weak token lifetime/audience checks.
  - Likelihood: medium.
  - Impact: unauthorized mailbox or service access.
  - Fix playbook:
    1. Validate token audience and scope in each test phase.
    2. Reduce token lifetimes and enable replay protections.
    3. Rotate app credentials and verify signing keys.
  - Owner: identity + security.

### 22.2 High risk (within sprint)

- `smtp.tls.min_protocol` and `smtp.tls.bad_protocol` family
  - Finding: TLS 1.0/1.1 or weak cipher negotiation.
  - Likelihood: medium.
  - Impact: passive/active traffic interception risk.
  - Fix playbook:
    1. Enforce TLS 1.2+ and approved ciphers.
    2. Disable weak protocol fallbacks and weak certificate algorithms.
    3. Re-run TLS negotiation checks on 25/465/587.
  - Owner: security + mail-team.

- `dane.tlsa.*` and `dnssec.*` family
  - Finding: incomplete/invalid DANE or DNSSEC chain.
  - Likelihood: medium-low.
  - Impact: downgraded trust or policy bypass in DANE-capable paths.
  - Fix playbook:
    1. Fix DNSSEC signing and DNS policy propagation.
    2. Correct TLSA record format and key usage.
    3. Re-run DNS/DANE checks.
  - Owner: network + security.

- `mta-sts.policy.strict_mismatch`
  - Finding: policy missing/invalid in strict-required path.
  - Likelihood: medium.
  - Impact: opportunistic delivery despite security policy.
  - Fix playbook:
    1. Publish correct MTA-STS policy host + mode.
    2. Align certificates and policy identifiers.
    3. Recheck policy and TLS alignment.
  - Owner: security + mail-team.

- `ews.auth.oauth_required` and `smtp.auth.missing`
  - Finding: legacy auth accepted where hardening requires modern auth.
  - Likelihood: high in mixed estates.
  - Impact: credential theft risk and control bypass.
  - Fix playbook:
    1. Standardize auth mode matrix per service.
    2. Disable legacy auth only after compatibility validation.
    3. Re-run OAuth-only and auth enumeration checks.
  - Owner: identity + admin.

- `security.vrfy_enabled_exposed`
  - Finding: SMTP recipient verification exposed via RCPT/VRFY/EXPN behavior.
  - Likelihood: medium.
  - Impact: recipient enumeration and directory harvesting.
  - Fix playbook:
    1. Disable VRFY/EXPN unless required.
    2. Normalize recipient error behavior.
    3. Validate with controlled recipient probe.
  - Owner: mail-team + security.

- `autodiscover.bad_cert` and `autodiscover.redirect.loop`
  - Finding: trust/path manipulation via autodiscover endpoint.
  - Likelihood: medium.
  - Impact: failed client bootstrap and possible auth interception.
  - Fix playbook:
    1. Correct discovery CNAME/virtual directory binding.
    2. Repair certificate chain for autodiscover URLs.
    3. Retest autodiscover path and dependent protocol probes.
  - Owner: exchange/admin + network.

### 22.3 Medium risk (time-bound backlog)

- `smtp.relay.unauth_relay_blocked` (expected in secure defaults) with compatibility warnings
  - Finding: unauthenticated relay blocked as expected.
  - Likelihood: high.
  - Impact: can break legacy clients if misconfigured.
  - Playbook:
    1. Map approved internal senders and clients.
    2. Configure allowed authentication or submission connectors.
    3. Re-test legacy and modern submission paths.
  - Owner: mail-team.

- `security.lockout_not_enforced`
  - Finding: weak brute-force resistance.
  - Likelihood: medium.
  - Impact: password-guessing exposure.
  - Playbook:
    1. Enable throttling and lockout policy checks.
    2. Add IP reputation/risk scoring thresholds.
    3. Re-run abuse simulation paths.
  - Owner: security + identity.

- `security.vrfy_enabled_exposed` in non-production relay segment
  - Finding: safe enumeration in dev/test only.
  - Likelihood: low.
  - Impact: minor leakage if internet-facing.
  - Playbook:
    1. Keep strict controls in production-only network zones.
    2. Gate test-only behavior behind internal networks.
    3. Re-run environment validation.
  - Owner: mail-team + network.

### 22.4 Low risk (hardening/quality improvements)

- `autodiscover.nxdomain` and DNS validation warnings
  - Finding: discoverability issues that impact client bootstrap.
  - Likelihood: low.
  - Impact: degraded client behavior.
  - Playbook:
    1. Correct DNS entries and split-horizon behavior.
    2. Validate external/internal resolvability.
    3. Rerun DNS + autodiscover steps.
  - Owner: network + dns.

- `dane.tlsa.not_configured` and optional policy warnings
  - Finding: optional hardening not enabled.
  - Likelihood: high.
  - Impact: missing opportunistic extra hardening only.
  - Playbook:
    1. Document approved security baseline.
    2. Enable DANE/MTA-STS roadmap if required by policy.
    3. Add to hardening backlog and schedule.
  - Owner: security + network.

### 22.5 Matrix usage

- During run execution, each failing step maps to one or more entries above and must emit:
  - severity
  - owner
  - fix playbook references
  - verification command/check
  - required change window priority
- Any critical or high item must default to “must fix before production changes” in report summaries.
