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
* Secret keys implement `ZeroizeOnDrop` and intentionally omit `Debug` and `Clone` (enforced via compile-time negative trait assertions).
* Encrypted keystores (`v2` format) bind envelope metadata (`version`, `algorithm`, `kdf_params`, `salt`, `nonce`, `public_key`) into AES-256-GCM AAD, zeroize derived encryption keys, and verify public/secret keypair consistency on import and decryption (legacy `v1` keystores remain read-compatible).
* Private key material (`xprv`, `tprv`, WIF) is redacted across CLI outputs, audit reports, and error paths so sensitive inputs are not echoed back in diagnostics.
* Offline exposure classification is strictly **fail-closed**: missing spend history for hash-commitment outputs must return `UNDETERMINED` / `Unknown`, never `Safe`.
* BIP-360 P2MR wallet/CLI construction defaults to depth-1 script trees (`default_p2mr_tree`), and `verify_p2mr_control_block` rejects empty Merkle proofs (`depth = 0`) per Draft `v0.12.1`; callers needing Draft `v0.13.0` (`depth = 0..=128`) verification must opt in explicitly via `verify_p2mr_control_block_for_version(..., Bip360Version::DraftV0_13_0)`. Native P2MR signing requires empty `script_sig` (BIP-141) and verifies the Merkle proof against the spent `scriptPubKey`.
