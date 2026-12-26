# Email Connectivity Checker

A Rust toolkit for finding out **which part of a mail connection works**, without confusing a connection plan with a successful login or delivery.

[![Docs](https://img.shields.io/badge/docs-handbook-d7b455?style=flat-square)](https://supermarsx.github.io/email-connectivity-checker/)
[![Downloads](https://img.shields.io/badge/downloads-releases-54452e?style=flat-square)](https://github.com/supermarsx/email-connectivity-checker/releases)
[![MIT](https://img.shields.io/badge/license-MIT-54452e?style=flat-square)](license.md)

## Quick start

```sh
cargo build --locked --release --bins
./target/release/ectool --help
./target/release/ectool list
```

On Windows use `target\release\ectool.exe`. Launch `ecc-gui` for an offline plan preview.

| Mode | What it establishes |
| --- | --- |
| Desktop, `run`, `batch` | Shows planned steps. No connection is attempted. |
| `probe smtp\|imap\|pop3` | Checks one plaintext endpoint’s greeting and capabilities. No TLS negotiation, login, or mail delivery. |
| `probe smtp-starttls` | Requires a valid SMTP TLS upgrade and post-upgrade EHLO; does not log in or send mail. |
| `mail-api jmap` | Validates the Session; optional method test sends a same-origin, read-only request with no mailbox IDs. |
| `mail-api ews\|graph` | Validates a read-only inbox folder check. Graph uses a supplied delegated token; ECC does not obtain one. |

[Installation](https://supermarsx.github.io/email-connectivity-checker/setup.html) · [Protocol examples](https://supermarsx.github.io/email-connectivity-checker/protocols.html) · [Authentication and TLS](https://supermarsx.github.io/email-connectivity-checker/authentication.html) · [Reports](https://supermarsx.github.io/email-connectivity-checker/results.html) · [Coverage and development](https://supermarsx.github.io/email-connectivity-checker/coverage.html)

Only test authorized endpoints. Never put tokens, passwords or mailbox content in command-line arguments, issues, or shared reports.

[MIT license](license.md) · [Contributing](contributing.md) · [Security reporting](security.md) · [Design spec](spec.md)
