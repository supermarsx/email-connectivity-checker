# Contributing to ECC

For a small fix, open a focused pull request with a failing fixture or a reproducible example. For a new mail provider, protocol, permission requirement or packaging format, discuss the intended behavior first.

Use synthetic hosts and mailboxes for tests. Cover a successful response and at least one denial, timeout, malformed response or unsupported operation. State exactly what the check proves. Never claim authentication, mailbox access, or delivery based only on a successful connection. Keep secrets and customer data out of patches, logs and fixtures.

Run `cargo fmt --all --check`, `cargo test --locked --all-targets`, and `cargo clippy --locked --all-targets -- -D warnings`. State which OS/architecture you tested and which checks you couldn't run. For packaging changes, test the packaged binaries rather than only the development build. Update the README and spec when public behavior changes.
