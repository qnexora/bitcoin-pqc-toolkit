# BIP-360 Conformance Audit Report

> Last updated: 2026-12-05
> Reference specification: BIP-360 Draft `v0.12.1` ([official BIP text](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki))
> Audit scope: `crates/qw-chain-btc/src/address.rs`, `crates/qw-chain-btc/src/transaction.rs`, `crates/qw-crypto/src/schnorr.rs`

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
| 7 | Draft `v0.12.1`: `depth = 0` trees forbidden (anyone-can-spend) | Default `depth = 1` tree (`default_p2mr_tree`) + explicit rejection in `build_p2mr_witness` | `address.rs` |
| 8 | Decode rejects SegWit v1 (Taproot) and non-32-byte programs | Verified by unit tests | `address.rs` |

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
  4. Updated `crates/qw-api/src/handlers.rs::assemble_p2mr_send` and all tests accordingly.

---

## 3. Honest Boundaries & Open Observations

| # | Item | Status / Boundary |
|---|---|---|
| O1 | Optional BIP-341 annex (`0x50`) | Not implemented; does not block standard script-path spends. |
| O2 | Upstream `P2MR_construction.json` test vectors | Official URL returned 404 during initial audit; verified via spec address roundtrip + independent Python `hashlib` computations. Full upstream vector ingestion is planned once finalized in `bitcoin/bips`. |
| O3 | Live node acceptance | BIP-360 is not activated on Bitcoin mainnet or official signet. Cross-network testing against independent PQC testnets (e.g., BTQ `v0.5.0-testnet`) requires protocol-diff validation. |
