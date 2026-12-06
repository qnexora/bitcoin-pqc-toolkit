# Security Policy

## Scope

This policy covers all Rust crates and CLI binaries in `qnexora/bitcoin-pqc-toolkit`, including BIP-360 P2MR script-tree validation, BIP-362 exposure classification, and NIST PQC cryptographic wrappers.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security-sensitive vulnerabilities (e.g., witness verification bypasses, key-zeroization regressions, fail-open exposure classification bugs, or signature validation flaws).

Instead:
1. Use GitHub **Private Vulnerability Reporting** (Security tab -> Report a vulnerability), or
2. Contact the maintainer directly via the email listed on the organization profile.

Include:
* Affected crate, version/commit hash, and reproduction steps or failing test vector.
* Expected vs. actual security invariant.

## Security Invariants

* `#![deny(unsafe_code)]` is enforced workspace-wide.
* Secret keys implement `ZeroizeOnDrop` and intentionally omit `Debug` and `Clone`.
* Offline exposure classification is strictly **fail-closed**: missing spend history for hash-commitment outputs must return `UNDETERMINED` / `Unknown`, never `Safe`.
* BIP-360 P2MR witnesses with empty Merkle proof (`depth = 0`) are explicitly rejected per Draft v0.12.1.
