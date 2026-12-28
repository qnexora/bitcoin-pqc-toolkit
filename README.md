# QNexora Bitcoin Post-Quantum Toolkit (`bitcoin-pqc-toolkit`)

[![CI](https://github.com/qnexora/bitcoin-pqc-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/qnexora/bitcoin-pqc-toolkit/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Unsafe Code: Denied](https://img.shields.io/badge/unsafe__code-deny-brightgreen.svg)](Cargo.toml)

Pure-Rust (`#![deny(unsafe_code)]`), MIT/Apache-2.0 open-source toolkit for **Bitcoin post-quantum readiness**: BIP-362 (ref `v0.9.0`) output public-key exposure classification (address, raw `scriptPubKey`, `listunspent`, and BIP-380 descriptors), versioned BIP-360 (`v0.12.1` / `v0.13.0`) P2MR script-tree validation, full Legacy + BIP-144 SegWit wire transaction deserialization, NIST FIPS 204/205/206 cryptographic primitives, and reproducible offline Bitcoin block-space benchmarks.

> **Engineering Honesty Notice:** Bitcoin mainnet does **not** currently activate BIP-360 (P2MR) or post-quantum signature opcodes. This toolkit separates verified offline capabilities (BIP-362 ref `v0.9.0` classification cross-checked against upstream vectors and mainnet block 975,019 samples, BIP-340 Schnorr vectors, canonical Legacy/SegWit tx decoding, NIST PQC benchmarks, and versioned BIP-360 P2MR construction/validation) from draft-specification assumptions. No private keys ever leave your machine.

---

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/qw-btc-cli` | Zero-network offline CLI (`classify`, `audit-file` for CSV/TXT/`listunspent`/`listdescriptors`, `p2mr`, `benchmark`) with BIP-380 descriptor validation (45/45 official vectors), in-batch cross-script key linkage, and automatic `xprv`/`tprv`/WIF redaction across outputs and errors |
| `crates/qw-risk-engine` | BIP-362 (ref `v0.9.0`) output public-key exposure classifier (`bip362.rs`, with `k256` curve/parity checks and bare multisig parsing), quantum risk scorer, fee-aware migration planner, and Markdown audit reports |
| `crates/qw-chain-btc` | Versioned BIP-360 (`v0.12.1` / `v0.13.0`) P2MR script-tree & control-block verification (verified against official `p2mr_construction.json` vectors), BIP-341/342 `TapSighash`, BIP-340 Schnorr signing, full Legacy + BIP-144 SegWit wire serialization & deserialization, and BIP-174 PSBT v0 codec (30/30 official vectors) |
| `crates/qw-crypto` | Crypto-agile runtime registry: ECDSA secp256k1, BIP-340 Schnorr, ML-DSA-44/65/87 (FIPS 204), FN-DSA-512/1024 (FIPS 206 draft), SLH-DSA-SHA2-128s/256s (FIPS 205), Hybrid ECDSA+ML-DSA-65, BIP-39/HD, Argon2id+AES-256-GCM `v2` AAD-authenticated keystores (legacy `v1` read-compatible) |
| `crates/qw-wasm` | WebAssembly (`wasm-bindgen`) bindings for `qw-crypto` signing and verification |
| `crates/qw-common` | Shared zeroized key types, Bitcoin network identifiers, and errors |

---

## Prebuilt Binaries (No Rust Toolchain Required)

Prebuilt `qw-btc-cli` binaries for Linux (`x86_64`), macOS (`aarch64` Apple Silicon), and Windows (`x86_64`) are published on the [GitHub Releases](https://github.com/qnexora/bitcoin-pqc-toolkit/releases) page alongside a `SHA256SUMS` manifest (other architectures can build from source below):

```bash
# Verify archive integrity before running
sha256sum -c SHA256SUMS --ignore-missing
./qw-btc-cli --version
```

---

## Quick Start (Build from Source, Rust 1.86+, 100% Offline)

```bash
# Run the full test suite and strict clippy lints
cargo test --workspace
cargo clippy --all-targets -- -D warnings

# Build the release CLI
cargo build --release -p qw-btc-cli
./target/release/qw-btc-cli --version

# 1. Classify a Bitcoin address or raw scriptPubKey per BIP-362 (ref v0.9.0)
./target/release/qw-btc-cli classify bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
./target/release/qw-btc-cli classify script:5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

# 2. Batch-audit a CSV/TXT inventory, Bitcoin Core `listunspent` JSON, or `listdescriptors` JSON offline
./target/release/qw-btc-cli audit-file examples/sample-btc-inventory.csv
./target/release/qw-btc-cli audit-file examples/sample-listunspent.json
./target/release/qw-btc-cli audit-file examples/sample-listdescriptors.json

# 3. Validate or build an experimental BIP-360 depth-1 P2MR script tree (defaults to testnet `tb1z...`)
./target/release/qw-btc-cli p2mr build-tree 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

# 4. Reproduce the 10-algorithm Bitcoin PQC benchmark locally
./target/release/qw-btc-cli benchmark --iterations 20 --slow-iterations 3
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

* **BIP-360 Audit:** [docs/bip360-alignment-audit.md](docs/bip360-alignment-audit.md) (defaults to depth-1 P2MR trees in wallet/CLI construction, while `verify_p2mr_control_block_for_version` supports both Draft `v0.12.1` depth-0 rejection and Draft `v0.13.0` depth `0..=128` execution).
* **BIP-362 Classification:** Strictly fail-closed per BIP-362 (ref `v0.9.0`): `UNDETERMINED` (`VERIFY`) when spend history is unavailable, `OP_RETURN`, off-curve keys, pre-activation `5220{32}` (P2MR), or P2SH/P2WSH/P2MR outputs with uninspected spends; never downgrades missing data to `Safe`. Supports offline in-batch cross-script public-key `HASH160` linkage across `listunspent` and CSV audits, and is cross-checked against official BIP-362 reference vectors and `btcmigrationkit` block 975,019 mainnet samples.
* **Memory Safety:** `#![deny(unsafe_code)]` workspace-wide; all secret keys implement `ZeroizeOnDrop` without `Debug` or `Clone`.
* **Security Policy:** See [SECURITY.md](SECURITY.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
