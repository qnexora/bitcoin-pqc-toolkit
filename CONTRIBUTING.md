# Contributing to `bitcoin-pqc-toolkit`

Contributions, BIP-360/BIP-362 test vectors, bug reports, and security reviews are welcome.

## Development Requirements

* Rust `1.85+` (edition 2024) with `rustfmt` and `clippy`.
* Zero `unsafe` code (`#![deny(unsafe_code)]`).
* All pull requests must pass:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets -- -D warnings
  cargo test --workspace
  ```

## Guidelines

* Keep all code, comments, commit messages, and documentation in clear English.
* Clearly distinguish verified specification vectors (`done_verified`) from draft-BIP assumptions.
* Never commit private keys, seed phrases, credentials, or internal environment configuration.

## Licensing

By submitting a contribution, you agree that your work will be dual-licensed under `MIT OR Apache-2.0`.
