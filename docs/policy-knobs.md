# Configuration and policy boundaries

See the [handbook](https://supermarsx.github.io/email-connectivity-checker/) for the runnable interfaces. Settings can express a plan or library behavior; they do not prove that the CLI executed a check.

- `run`, `batch`, and the desktop preview do not connect to servers or perform retries.
- The explicit plaintext capability probe uses one authorized endpoint and no automatic retries.
- The read-only HTTPS checks do not follow redirects or acquire credentials.
- Configure profiles from [the example](../config/default-config.yml); keep credentials out of persisted configuration and reports.

## DNS and reputation

The DNSBL scenario is plan-only. The legacy TXT-based helper is not suitable for deciding whether a target is listed: provider explanations can look like hits and its default resolver is public, not a system split-horizon resolver. Do not send internal labels or addresses through it. TLSA presence alone does not establish DANE/DNSSEC validation; MTA-STS enforcement is not available as a verified end-to-end probe.

See [coverage and development](https://supermarsx.github.io/email-connectivity-checker/coverage.html) and the [design spec](../spec.md) for what remains.
