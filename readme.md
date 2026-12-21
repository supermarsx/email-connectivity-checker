# Email Connectivity Checker

ECC is a Rust project for diagnosing mail connectivity. It has a command-line interface (`ectool`) and a native desktop interface (`ecc-gui`).

**Current limitation:** the interactive and batch run paths generate a plan, not an end-to-end mail transaction. A completed plan does not demonstrate that a mailbox authenticated, synchronized, or sent a message.

## Getting started

From a source checkout with Rust and Cargo installed:

```sh
cargo build --locked --release --bins
./target/release/ectool --help
./target/release/ectool list
```

On Windows use `target\release\ectool.exe`. To start the desktop UI, run the sibling `ecc-gui` executable. If the locked build fails, do not treat an unpinned rebuild as a release.

## What does a check prove?

| Area | Current evidence |
| --- | --- |
| SMTP, IMAP, POP3 | Transport modules exist. A generic run report does not establish a successful protocol exchange. |
| Exchange Web Services (EWS) | Endpoint and transport diagnostics are separate from a validated SOAP operation. No mailbox sync claim. |
| Microsoft Graph | A default OAuth scope references Graph. That is not a Graph mail request. |
| JMAP | No implemented JMAP session or method check in the audited source. |
| OAuth | Token structures and command construction are not proof of interactive sign-in, scope consent, or resource access. |

Use explicitly authorized endpoints. Never put passwords, bearer tokens or mailbox contents in issues or diagnostic attachments.

## Downloads and documentation

- [GitHub Releases](https://github.com/supermarsx/email-connectivity-checker/releases): only listed assets are available. An Actions artifact is not a published release.
- [Specification and acceptance criteria](spec.md)
- [Configuration and policy guide](docs/policy-knobs.md) · [Example configuration](config/default-config.yml)
- [Contributing](contributing.md) · [Community conduct](code_of_conduct.md) · [Security reporting](security.md)

## License

[MIT](license.md).
