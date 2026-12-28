# BIP-360 Conformance Audit Report

> Last updated: 2026-12-28
> Reference specifications: BIP-360 Draft `v0.12.1` & Draft `v0.13.0` (`2026-12-04`, plus upstream `p2mr_construction.json` through `bitcoin/bips#2387`) ([official BIP text](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki))
> Audit scope: `crates/qw-chain-btc/src/address.rs`, `crates/qw-chain-btc/src/transaction.rs`, `crates/qw-chain-btc/tests/bip360_vectors.rs`, `crates/qw-crypto/src/schnorr.rs`

---

## 1. Conformance Summary

| # | BIP-360 Requirement | Implementation | Location |
|---|---|---|---|
| 1 | SegWit witness version **2** | `SEGWIT_VERSION = 2` | `address.rs` |
| 2 | Bech32m address prefixes (`bc1z` mainnet / `tb1z` testnet) | Verified by roundtrip tests | `address.rs` |
| 3 | `scriptPubKey = OP_2 OP_PUSHBYTES_32 <32B merkle_root>` (`0x52 0x20`) | Byte-exact | `address.rs` |
| 4 | Tagged hashes `TapLeaf` / `TapBranch` with lexicographic child sorting | Byte-exact, independently verified | `address.rs` |
| 5 | Control block = `1 + 32 * m` bytes (no 32B internal pubkey) | Byte-exact | `address.rs` |
| 6 | Control byte parity bit = `1` (key-path removed) | `LEAF_VERSION \| 0x01` | `address.rs` |
| 7 | Depth-0 / depth-`m` control-block policy (`v0.12.1` vs `v0.13.0`) | Wallet/CLI defaults to depth-1 (`default_p2mr_tree`); `verify_p2mr_control_block_for_version` supports both `DraftV0_12_1` (`1..=128`) and `DraftV0_13_0` (`0..=128`), including empty leaf scripts | `address.rs`, `tests/bip360_vectors.rs` |
| 8 | Decode rejects SegWit v1 (Taproot) and non-32-byte programs | Verified by unit tests | `address.rs` |
| 9 | Native SegWit v2 signing guards & depth-aware weight math | `p2mr_xonly_key` validates on-curve compressed secp256k1 points; `sign_p2mr_input` rejects non-empty `script_sig` (BIP-141) and verifies the Merkle proof against the spent `scriptPubKey` before signing; `build_unsigned_transaction_with_depth` models exact weight for depths `1..=128` | `address.rs`, `transaction.rs` |
| 10 | Official `p2mr_construction.json` vectors | All 8 valid construction trees (depth-0 single leaf, mixed leaf versions `0xFA`, Lightning contract, 2-leaf, two 3-leaf asymmetric variants, duplicate leaves, empty leaf script) + 2 error vectors verified byte-for-byte | `tests/bip360_vectors.rs` |

---

## 2. Historical Divergences & Fixes

### D1. Missing `compact_size(len(script))` prefix in `TapLeaf` hash — Fixed (2026-07-21)

- **Spec:** `k0 = hashTapLeaf(v || compact_size(len(s)) || s)` (shared with BIP-341).
- **Fix:** Added `encode_compact_size` in `address.rs`. Cross-verified byte-for-byte against an independent Python `hashlib` implementation (`tapleaf_hash_matches_independent_computation` -> `c8cd9b71...29b4ed`).

### D2. Obsolete placeholder opcode `0xBA` collided with `OP_CHECKSIGADD` — Fixed (2026-07-21)

- **Context:** Post-quantum signature opcodes were deferred out of BIP-360 starting in Draft 0.8.0. In BIP-342 tapscript, `0xBA` is the real opcode `OP_CHECKSIGADD`.
- **Fix:** Replaced placeholder leaf script with `<32B x-only pubkey> OP_CHECKSIG` (`build_checksig_leaf_script`, 34 bytes). Pure-PQC keys return an explicit error on P2MR address/tx construction until Bitcoin adopts post-quantum signature opcodes.

### D3. Non-standard sighash & ECDSA witness signature — Fixed (2026-07-21)

- **Spec:** Common Signature Message follows BIP-342 (`epoch 0x00` + SigMsg + `TapSighash` tagged hash) with BIP-340 64-byte Schnorr signatures for `OP_CHECKSIG`.
- **Fix:** Implemented `compute_taproot_sighash` (`transaction.rs`, independently cross-verified -> `bc782333...54c9df`) and `qw-crypto/src/schnorr.rs` (verified against official BIP-340 test vectors including FALSE rejection vectors).

### D4. BIP-360 Draft `v0.12.1` `depth = 0` anyone-can-spend rule — Fixed (2026-12-05)

- **Spec change:** Draft `v0.12.1` explicitly defines `depth = 0` P2MR script trees (single leaf, empty Merkle path, 1-byte control block) as **anyone-can-spend**; secure spends require `depth >= 1`.
- **Fix:**
  1. Added `default_p2mr_tree` in `crates/qw-chain-btc/src/address.rs`, pairing the primary `<32B x-only pubkey> OP_CHECKSIG` leaf with a deterministic unspendable `OP_RETURN` (`0x6A`) sibling leaf (`depth = 1`, 33-byte control block).
  2. `generate_p2mr_address` uses `default_p2mr_tree` by default.
  3. `build_p2mr_witness` rejects empty `merkle_proof.path` (`depth == 0`) with an explicit `ChainError::Address`.
  4. Updated CLI `p2mr build-tree` and all integration tests accordingly.

### D5. BIP-360 Draft `v0.13.0` (`2026-12-04`) Depth-0 Script Execution Restored — Added Versioned Verification (2026-12-21)

- **Spec change:** Draft `v0.13.0` (`2026-12-04`) removed the `v0.12.0`/`v0.12.1` special case that treated `depth = 0` (1-byte control block, `m = 0`) as anyone-can-spend, restoring normal Tapscript execution for `m = 0..=128` when `TapLeaf(script) == witness_program`.
- **Implementation:**
  1. Added `Bip360Version::{DraftV0_12_1, DraftV0_13_0}` and `verify_p2mr_control_block_for_version` in `crates/qw-chain-btc/src/address.rs`.
  2. Preserved backward compatibility: `verify_p2mr_control_block` defaults to `DraftV0_12_1` (rejecting depth-0), and wallet/CLI tree construction keeps depth-1 (`default_p2mr_tree`) as the safe default across both draft versions.
  3. Added boundary tests covering `depth = 0`, `depth = 1`, `depth = 128` (max valid), and `depth = 129` (rejected under all versions).

### D6. Signing Input Validation, Depth-Aware Fee Estimation, and Official Upstream Vectors (2026-12-27 / 2026-12-28)

- **Hardening:**
  1. `p2mr_xonly_key` validates compressed secp256k1 keys as real points on the curve (`k256`), rejecting off-curve inputs before leaf script construction.
  2. `sign_p2mr_input` enforces BIP-141 empty `script_sig` on native P2MR inputs, validates the prevout `OP_2 <32B>` `scriptPubKey`, and verifies the supplied `MerkleProof` against the committed Merkle root before computing `TapSighash` and writing witness items.
  3. Fee estimation in `build_unsigned_transaction` / `build_unsigned_transaction_with_depth` uses the actual BIP-340 Schnorr script-path witness size across explicit Merkle depths `1..=128`.
- **Official Vector Verification:** Ingested `bip-0360/ref-impl/common/tests/data/p2mr_construction.json` from `bitcoin/bips` (including `p2mr_empty_leaf_script` added in `bitcoin/bips#2387`) in `crates/qw-chain-btc/tests/bip360_vectors.rs`; all leaf hashes, Merkle roots, `scriptPubKey`s, `bc1z` Bech32m addresses, and control blocks match byte-for-byte.

---

## 3. Honest Boundaries & Open Observations

| # | Item | Status / Boundary |
|---|---|---|
| O1 | Optional BIP-341 annex (`0x50`) | Not implemented; does not block standard script-path spends. |
| O2 | Upstream `p2mr_construction.json` test vectors | **Verified** in `crates/qw-chain-btc/tests/bip360_vectors.rs` (`8/8` valid construction trees + `2` error cases, including `p2mr_empty_leaf_script`). Spend-path vector execution remains tracked upstream (`bitcoin/bips#2396`). |
| O3 | Live node acceptance & P2MR PSBT extensions | BIP-360 is not activated on Bitcoin mainnet or official signet. Dedicated P2MR PSBT field drafts (`bip-p2mr-psbt`) remain unassigned; our BIP-174 PSBT v0 codec preserves unknown extension keys losslessly until field numbers are assigned. |
