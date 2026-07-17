# ECC (Email Connectivity Checker) / `ectool`

Codename: **ECC** (Email Connectivity Checker).
Prepared by: **Mariana Mota**.

This repository contains the packaging and operational plumbing for ECC and the `ectool` CLI entrypoint.
It contains the owner-facing implementation specification handoff and supports transport/lookup-focused roadmap tasks.

## Quickstart

### Prerequisites

- Rust 1.76+.
- `cargo`.

### Build/install

```bash
cargo build --release
cargo install --path . --locked --bins
```

### Run

```bash
./target/release/ectool --help
./target/release/ectool list
./target/release/ectool run --suite exchange-online --scenario exchange-dns --tenant contoso.com --config config/default-config.yml
```

## CLI examples mapped to spec scenarios

The examples below map directly to ECC spec sections in `spec.md`.

| Example command | Spec scenario |
| --- | --- |
| `ectool list` | Scenario catalog discovery (spec §5.1) |
| `ectool run --suite exchange-online --scenario exchange-dns ...` | Exchange DNS suite (spec §5.3.1) |
| `ectool run --suite exchange-online --scenario activesync ...` | Exchange ActiveSync (spec §5.3.2) |
| `ectool run --suite exchange-online --scenario ews-sync` | Exchange Web Services profiles (spec §5.3.3) |
| `ectool run --suite exchange-online --scenario outlook-rpc-over-http ...` | Outlook connectivity RPC-over-HTTP path (spec §5.3.4) |
| `ectool run --suite exchange-online --scenario smtp-inbound` | Internet email inbound SMTP (spec §5.3.8) |
| `ectool run --suite exchange-online --scenario message-analyzer` | Message analyzer requirements (spec §5.3.7) |
| `ectool batch --file config/manifests/exchange-online-foundation.yml` | Batch run workflow from manifest (spec §5.7) |
| `ectool batch --file config/manifests/spam-dnsbl-validation.yml` | DNSBL/anti-spam checks (spec §23.6) |

## Configuration and manifests

- Default policy/config: `config/default-config.yml`
- Example batch manifests:
  - `config/manifests/exchange-online-foundation.yml`
  - `config/manifests/spam-dnsbl-validation.yml`

Use `--config` for global defaults on `run`. For batched runs, use `ectool batch --file <manifest>`. 

## Policy knobs

See [`docs/policy-knobs.md`](docs/policy-knobs.md) for:

- Human-like timing controls (`--human-like`, intervals, jitter, hourly caps).
- Retry and exponential backoff controls.
- Result/result-cache controls for reputation checks.
- Anti-abuse protections (QPS caps, burst limits, per-provider budgets).

A helper script is available at [`scripts/policy-profile-from-template.ps1`](scripts/policy-profile-from-template.ps1).

## License references

ECC is distributed under the MIT License terms in `LICENSE` and `license.md`.

## Notes

- Package name: `email-connectivity-checker`
- Binary name: `ectool`
- Codename: `ECC`

## Documentation status

- `spec.md` contains the owner scope requirements and implementation plan.
- `readme.md` is the operator-facing bootstrap and CLI map.
- `license.md` and `LICENSE` are both present with Mariana Mota attribution.
