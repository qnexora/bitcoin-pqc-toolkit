# QNexora Bitcoin Post-Quantum Toolkit (`bitcoin-pqc-toolkit`)

[![CI](https://github.com/qnexora/bitcoin-pqc-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/qnexora/bitcoin-pqc-toolkit/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Unsafe Code: Denied](https://img.shields.io/badge/unsafe__code-deny-brightgreen.svg)](Cargo.toml)

Pure-Rust (`#![deny(unsafe_code)]`), MIT/Apache-2.0 open-source toolkit for **Bitcoin post-quantum readiness**: BIP-362 output public-key exposure classification, BIP-360 Draft v0.12.1 P2MR script-tree validation, NIST FIPS 204/205/206 cryptographic kernel, and reproducible offline Bitcoin block-space benchmarks.

> **Engineering Honesty Notice:** Bitcoin mainnet does **not** currently activate BIP-360 (P2MR) or post-quantum signature opcodes. This toolkit clearly separates `done_verified` capabilities (offline BIP-362 classification, BIP-340 Schnorr vectors, NIST PQC benchmarks, BIP-360 Draft v0.12.1 depth-1 P2MR construction) from draft-specification assumptions. No private keys ever leave your machine.

---

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/qw-btc-cli` | Zero-network offline CLI (`classify`, `audit-file`, `p2mr`, `benchmark`) |
| `crates/qw-risk-engine` | BIP-362 output public-key exposure classifier (`bip362.rs`), quantum risk scorer, fee-aware migration planner, and Markdown audit reports |
| `crates/qw-chain-btc` | BIP-360 Draft v0.12.1 P2MR depth-1 script trees, BIP-341/342 `TapSighash`, BIP-340 Schnorr signing, canonical SegWit serialization |
| `crates/qw-crypto` | Crypto-agile runtime registry: ECDSA secp256k1, BIP-340 Schnorr, ML-DSA-44/65/87 (FIPS 204), FN-DSA-512/1024 (FIPS 206 draft), SLH-DSA-SHA2-128s/256s (FIPS 205), Hybrid ECDSA+ML-DSA-65, BIP-39/HD, Argon2id+AES-256-GCM keystores |
| `crates/qw-wasm` | WebAssembly (`wasm-bindgen`) bindings for `qw-crypto` signing and verification |
| `crates/qw-common` | Shared zeroized key types, Bitcoin network identifiers, and errors |

---

## Quick Start (100% Offline)

```bash
# Run the full test suite and strict clippy lints
cargo test --workspace
cargo clippy --all-targets -- -D warnings

# Build the release CLI
cargo build --release -p qw-btc-cli

# 1. Classify a Bitcoin address or raw scriptPubKey per BIP-362 v0.8.1
./target/release/qw-btc-cli classify bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
./target/release/qw-btc-cli classify script:5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

# 2. Batch-audit a CSV/TXT inventory, Bitcoin Core `listunspent` JSON, or `listdescriptors` JSON offline
./target/release/qw-btc-cli audit-file examples/sample-btc-inventory.csv
./target/release/qw-btc-cli audit-file examples/sample-listunspent.json
./target/release/qw-btc-cli audit-file examples/sample-listdescriptors.json

# 3. Validate or build an experimental BIP-360 depth-1 P2MR script tree (defaults to testnet `tb1z...`)
./target/release/qw-btc-cli p2mr build-tree 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

# 4. Reproduce the 10-algorithm Bitcoin PQC benchmark locally
./target/release/qw-btc-cli benchmark --iterations 20
```

---

## Empirical Benchmark Highlights

Full reproducible report: [docs/pqc-bitcoin-benchmark-2026-12.md](docs/pqc-bitcoin-benchmark-2026-12.md) (1-in-2-out SegWit v2 BIP-360 depth-1 P2MR, 4M weight blocks):

| Algorithm | Standard | Est. 1-in-2-out vSize | Max Tx / Block | 10M UTXO Sweep (100% block space) |
| :--- | :--- | :---: | :---: | :---: |
| BIP-340 Schnorr (baseline) | BIP-340 | `172 vB` | `5,813` | `11.9 days` |
| FN-DSA-512 (Falcon) | FIPS 206 draft | `539 vB` | `1,855` | `37.4 days` |
| ML-DSA-44 | FIPS 204 L2 | `1,081 vB` | `925` | `75.1 days` |
| ML-DSA-65 | FIPS 204 L3 | `1,464 vB` | `683` | `101.7 days` |
| Hybrid ECDSA + ML-DSA-65 | Hybrid L3 | `1,489 vB` | `671` | `103.5 days` |
| SLH-DSA-SHA2-128s | FIPS 205 L1 | `2,120 vB` | `471` | `147.4 days` |
| SLH-DSA-SHA2-256s | FIPS 205 L5 | `7,612 vB` | `131` | `530.1 days` |

---

## Specification Alignment & Security

* **BIP-360 Audit:** [docs/bip360-alignment-audit.md](docs/bip360-alignment-audit.md) (explicitly enforces depth-1 default script trees and rejects depth-0 anyone-can-spend witnesses per Draft v0.12.1).
* **BIP-362 Classification:** Fail-closed (`UNDETERMINED` when spend history for hash-commitment outputs is unavailable; never downgrades missing data to `Safe`).
* **Memory Safety:** `#![deny(unsafe_code)]` workspace-wide; all secret keys implement `ZeroizeOnDrop` without `Debug` or `Clone`.
* **Security Policy:** See [SECURITY.md](SECURITY.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
