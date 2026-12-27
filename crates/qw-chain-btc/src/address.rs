use sha2::{Digest, Sha256};

use qw_common::algorithm::Algorithm;
use qw_common::error::ChainError;
use qw_common::types::PublicKey;

// ── BIP-360 P2MR constants ─────────────────────────────────────────

// SegWit witness version for P2MR (version 2).
const SEGWIT_VERSION: u8 = 2;

// Tagged hash domain separator for TapLeaf (shared with BIP-341).
const TAG_TAPLEAF: &[u8] = b"TapLeaf";

// Tagged hash domain separator for TapBranch (shared with BIP-341).
const TAG_TAPBRANCH: &[u8] = b"TapBranch";

/// Default leaf version for P2MR tapscript.
/// Standard BIP-342 tapscript leaf version (`0xC0`).
pub const LEAF_VERSION: u8 = 0xC0;

/// Length of a compressed SEC1 secp256k1 public key (`0x02`/`0x03` prefix +
/// 32-byte x coordinate).
const COMPRESSED_SEC1_LEN: usize = 33;

// ── P2MR data structures ───────────────────────────────────────────

/// A P2MR (Pay-to-Merkle-Root) address derived from a public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrAddress {
    /// The Bech32m-encoded address string (e.g. `tb1z...` for testnet).
    pub address: String,
    /// The 32-byte Merkle root committed in the output.
    pub merkle_root: [u8; 32],
    /// Human-readable part for the network (`bc` for mainnet, `tb` for testnet).
    pub hrp: String,
}

/// A P2MR transaction output.
#[derive(Debug, Clone)]
pub struct P2mrOutput {
    /// Value in satoshis.
    pub value: u64,
    /// The output script: `OP_2 <32-byte merkle_root>`.
    pub script_pubkey: Vec<u8>,
}

/// Witness data for spending a P2MR output via script-path.
#[derive(Debug, Clone)]
pub struct P2mrWitness {
    /// Stack items pushed before the script executes (e.g., signature).
    pub stack: Vec<Vec<u8>>,
    /// The serialized leaf script being executed.
    pub script: Vec<u8>,
    /// Control block: `leaf_version` byte + Merkle proof path.
    pub control_block: Vec<u8>,
}

/// A Merkle proof for a leaf in the script tree.
#[derive(Debug, Clone)]
pub struct MerkleProof {
    /// The leaf script hash.
    pub leaf_hash: [u8; 32],
    /// Sibling hashes from leaf to root (each 32 bytes).
    pub path: Vec<[u8; 32]>,
}

// ── Tagged hash (BIP-340/341 standard) ──────────────────────────────

/// Compute a BIP-340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub(crate) fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}

/// Encode a Bitcoin `CompactSize` (varint) length prefix.
///
/// Required by the `TapLeaf` hash preimage: `v || compact_size(len(s)) || s`.
#[allow(clippy::cast_possible_truncation)]
fn encode_compact_size(buf: &mut Vec<u8>, value: usize) {
    let v = value as u64;
    if v < 0xFD {
        buf.push(v as u8);
    } else if v <= 0xFFFF {
        buf.push(0xFD);
        buf.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= 0xFFFF_FFFF {
        buf.push(0xFE);
        buf.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        buf.push(0xFF);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// Compute the `TapLeaf` hash for a script.
///
/// BIP-341/BIP-360 preimage: `leaf_version || compact_size(len(script)) || script`.
/// Compute the BIP-341/360 `TapLeaf` tagged hash for a leaf script.
#[must_use]
pub fn tapleaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + 9 + script.len());
    data.push(leaf_version);
    encode_compact_size(&mut data, script.len());
    data.extend_from_slice(script);
    tagged_hash(TAG_TAPLEAF, &data)
}

/// Compute the `TapBranch` hash from two child hashes.
/// Children are sorted lexicographically before hashing.
/// Compute the BIP-341/360 lexicographically-sorted `TapBranch` tagged hash.
#[must_use]
pub fn tapbranch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(left);
    data[32..].copy_from_slice(right);
    tagged_hash(TAG_TAPBRANCH, &data)
}

// ── P2MR address generation ────────────────────────────────────────

/// Extract the 32-byte x-only secp256k1 key committed by a P2MR leaf script.
///
/// Key layout by algorithm:
/// * `EcdsaSecp256k1` — 33-byte compressed SEC1 key; the x-only key is
///   bytes 1..33.
/// * `HybridEcdsaMlDsa65` — public key layout is
///   `[ecdsa_pk (33 bytes)][ml_dsa_pk (1952 bytes)]` (see
///   `qw_crypto::provider::hybrid`), so the ECDSA component is the first 33
///   bytes and is used here: only the secp256k1 component can satisfy the
///   `OP_CHECKSIG` leaf on today's Bitcoin.
/// * Everything else (Ed25519, ML-DSA, FN-DSA, SLH-DSA) — BIP-360 Draft
///   0.11.0 defines no post-quantum signature opcodes, so no spendable leaf
///   script exists for these keys; returns an honest error instead of
///   fabricating a script.
///
/// # Errors
/// Returns `ChainError::Address` for non-secp256k1 algorithms and for
/// malformed secp256k1 keys (wrong length or missing 0x02/0x03 prefix).
pub fn p2mr_xonly_key(public_key: &PublicKey) -> Result<[u8; 32], ChainError> {
    let compressed = match public_key.algorithm {
        Algorithm::EcdsaSecp256k1 => public_key.bytes.as_slice(),
        Algorithm::HybridEcdsaMlDsa65 => {
            public_key.bytes.get(..COMPRESSED_SEC1_LEN).ok_or_else(|| {
                ChainError::Address(format!(
                    "malformed hybrid public key: expected at least {COMPRESSED_SEC1_LEN} bytes \
                     (ECDSA component), got {}",
                    public_key.bytes.len()
                ))
            })?
        }
        other => {
            return Err(ChainError::Address(format!(
                "cannot generate a P2MR address from a {other} key: BIP-360 (Draft 0.11.0) only \
                 defines the `<x-only pubkey> OP_CHECKSIG` leaf script for secp256k1; \
                 post-quantum signature opcodes are deferred to a future BIP, so real P2MR \
                 spends with {other} keys are impossible until Bitcoin adopts them"
            )));
        }
    };

    qw_crypto::schnorr::validate_compressed_secp256k1_pubkey(compressed)
        .map_err(|e| ChainError::Address(e.to_string()))
}

/// Build the BIP-360 spec-form P2MR leaf script:
/// `<32-byte x-only pubkey> OP_CHECKSIG`, i.e. `0x20 || xonly || 0xAC`
/// (34 bytes). This is the leaf script used throughout the BIP-360 Draft
/// 0.11.0 text and its official `p2mr_construction.json` test vectors.
#[must_use]
pub fn build_checksig_leaf_script(xonly_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(1 + 32 + 1);
    script.push(0x20); // push 32 bytes
    script.extend_from_slice(xonly_pubkey);
    script.push(0xAC); // OP_CHECKSIG
    script
}

/// Compute the `TapLeaf` hash of the spec-form `<x-only pubkey> OP_CHECKSIG`
/// leaf script for a public key.
///
/// Needed for the BIP-342 sighash extension (script-path spends commit to
/// the tapleaf hash being spent) as well as for address generation.
///
/// # Errors
/// Returns `ChainError::Address` if the key cannot back a spendable P2MR leaf.
pub fn p2mr_leaf_hash(public_key: &PublicKey) -> Result<[u8; 32], ChainError> {
    let xonly = p2mr_xonly_key(public_key)?;
    Ok(tapleaf_hash(
        LEAF_VERSION,
        &build_checksig_leaf_script(&xonly),
    ))
}

/// Unspendable padding leaf (`OP_RETURN`) paired with the primary spending leaf
/// so that single-key P2MR trees have depth 1 rather than depth 0.
///
/// BIP-360 Draft v0.12.1 defines depth-0 P2MR script trees as anyone-can-spend;
/// pairing with a provably unspendable `OP_RETURN` leaf enforces depth ≥ 1
/// without introducing any secondary spending key.
const UNSPENDABLE_PADDING_SCRIPT: &[u8] = &[0x6A];

/// Build the default BIP-360 Draft v0.12.1 compliant depth-1 P2MR script tree
/// for a single key:
/// - Leaf A (spendable): `<32-byte x-only pubkey> OP_CHECKSIG`
/// - Leaf B (unspendable padding): `OP_RETURN`
///
/// Returns `(merkle_root, proof_for_leaf_a)` where `proof_for_leaf_a.path` has
/// length 1 (depth 1, 33-byte control block).
///
/// # Errors
/// Returns `ChainError::Address` if the key cannot back a spendable P2MR leaf.
pub fn default_p2mr_tree(public_key: &PublicKey) -> Result<([u8; 32], MerkleProof), ChainError> {
    let xonly = p2mr_xonly_key(public_key)?;
    let spend_script = build_checksig_leaf_script(&xonly);
    let (root, proof_a, _proof_b) = build_two_leaf_tree(&spend_script, UNSPENDABLE_PADDING_SCRIPT);
    Ok((root, proof_a))
}

/// Generate a P2MR address from a public key (BIP-360 Draft v0.12.1).
///
/// Creates a depth-1 two-leaf script tree via [`default_p2mr_tree`] (primary
/// `<x-only pubkey> OP_CHECKSIG` leaf + unspendable `OP_RETURN` sibling) so
/// that the output never falls under the BIP-360 v0.12.1 depth-0
/// anyone-can-spend rule. Only secp256k1-capable keys (ECDSA, or the ECDSA
/// component of a hybrid key) are accepted — see [`p2mr_xonly_key`].
///
/// # Errors
/// Returns `ChainError::Address` if the key cannot back a spendable P2MR
/// leaf (pure-PQC keys) or if Bech32m encoding fails.
pub fn generate_p2mr_address(public_key: &PublicKey, hrp: &str) -> Result<P2mrAddress, ChainError> {
    let (merkle_root, _proof) = default_p2mr_tree(public_key)?;
    generate_p2mr_address_from_merkle_root(merkle_root, hrp)
}

/// Generate a P2MR address from a Merkle root of a multi-leaf script tree.
///
/// Use this when you have multiple spending conditions (e.g., primary PQC key
/// + backup key + timelock recovery).
///
/// # Errors
/// Returns `ChainError::Address` if Bech32m encoding fails.
pub fn generate_p2mr_address_from_merkle_root(
    merkle_root: [u8; 32],
    hrp: &str,
) -> Result<P2mrAddress, ChainError> {
    let address = encode_bech32m(hrp, SEGWIT_VERSION, &merkle_root)?;
    Ok(P2mrAddress {
        address,
        merkle_root,
        hrp: hrp.to_string(),
    })
}

/// Decode a Bech32m P2MR address string back into its components.
///
/// Inverse of [`generate_p2mr_address`]. Validates that the address is a
/// witness-version-2 program of exactly 32 bytes (the Merkle root), so callers
/// can safely treat the result as a spendable P2MR destination.
///
/// # Errors
/// Returns `ChainError::Address` if the string is not valid Bech32m, is not
/// witness version 2, or the program is not 32 bytes.
pub fn decode_p2mr_address(address: &str) -> Result<P2mrAddress, ChainError> {
    let (hrp, version, program) = bech32::segwit::decode(address)
        .map_err(|e| ChainError::Address(format!("invalid Bech32m address: {e}")))?;

    if version.to_u8() != SEGWIT_VERSION {
        return Err(ChainError::Address(format!(
            "expected witness version {SEGWIT_VERSION} (P2MR), got {}",
            version.to_u8()
        )));
    }

    let merkle_root: [u8; 32] = program.as_slice().try_into().map_err(|_| {
        ChainError::Address(format!(
            "P2MR program must be 32 bytes (Merkle root), got {}",
            program.len()
        ))
    })?;

    Ok(P2mrAddress {
        address: address.to_string(),
        merkle_root,
        hrp: hrp.to_string(),
    })
}

/// Build a P2MR output script: `OP_2 <32-byte merkle_root>`.
#[must_use]
pub fn build_p2mr_script_pubkey(merkle_root: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(34);
    script.push(0x52); // OP_2 (witness version 2)
    script.push(0x20); // push 32 bytes
    script.extend_from_slice(merkle_root);
    script
}

/// Build a P2MR output from address and value.
///
/// # Errors
/// Returns `ChainError::Address` if the address is invalid.
pub fn build_p2mr_output(address: &P2mrAddress, value: u64) -> P2mrOutput {
    P2mrOutput {
        value,
        script_pubkey: build_p2mr_script_pubkey(&address.merkle_root),
    }
}

/// Build a P2MR witness for spending via script-path.
///
/// # Arguments
/// * `signature` - The secp256k1 signature bytes for the `OP_CHECKSIG` leaf
/// * `public_key` - The wallet public key (see [`p2mr_xonly_key`] for accepted
///   algorithms)
/// * `merkle_proof` - Proof that the leaf is in the tree
///
/// # Errors
/// Returns `ChainError::Address` if the key cannot back a spendable P2MR leaf
/// or if `merkle_proof.path` is empty (BIP-360 Draft v0.12.1 forbids depth-0
/// trees as anyone-can-spend).
pub fn build_p2mr_witness(
    signature: &[u8],
    public_key: &PublicKey,
    merkle_proof: &MerkleProof,
) -> Result<P2mrWitness, ChainError> {
    if merkle_proof.path.is_empty() {
        return Err(ChainError::Address(
            "BIP-360 Draft v0.12.1 forbids depth-0 (empty Merkle path) P2MR script trees as \
             anyone-can-spend; construct a depth >= 1 tree via `default_p2mr_tree` or \
             `build_two_leaf_tree`"
                .into(),
        ));
    }
    if merkle_proof.path.len() > MAX_MERKLE_TREE_DEPTH {
        return Err(ChainError::Address(format!(
            "P2MR Merkle proof depth {} exceeds maximum {MAX_MERKLE_TREE_DEPTH}",
            merkle_proof.path.len()
        )));
    }

    let xonly = p2mr_xonly_key(public_key)?;
    let script = build_checksig_leaf_script(&xonly);

    // Control block: leaf_version | merkle_proof_path
    let mut control_block = Vec::with_capacity(1 + merkle_proof.path.len() * 32);
    control_block.push(LEAF_VERSION | 0x01); // lowest bit = 1 for P2MR
    for sibling in &merkle_proof.path {
        control_block.extend_from_slice(sibling);
    }

    Ok(P2mrWitness {
        stack: vec![signature.to_vec()],
        script,
        control_block,
    })
}

/// Build a two-leaf Merkle tree from two scripts and return the root and proofs.
#[must_use]
pub fn build_two_leaf_tree(
    script_a: &[u8],
    script_b: &[u8],
) -> ([u8; 32], MerkleProof, MerkleProof) {
    let hash_a = tapleaf_hash(LEAF_VERSION, script_a);
    let hash_b = tapleaf_hash(LEAF_VERSION, script_b);
    let root = tapbranch_hash(&hash_a, &hash_b);

    let proof_a = MerkleProof {
        leaf_hash: hash_a,
        path: vec![hash_b],
    };
    let proof_b = MerkleProof {
        leaf_hash: hash_b,
        path: vec![hash_a],
    };

    (root, proof_a, proof_b)
}

/// Maximum Merkle tree depth permitted by BIP-341 / BIP-360 script trees.
pub const MAX_MERKLE_TREE_DEPTH: usize = 128;

/// BIP-360 consensus specification version governing depth-0 P2MR control blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bip360Version {
    /// Draft v0.12.0 / v0.12.1: depth-0 (1-byte, empty Merkle path) P2MR trees
    /// were treated as anyone-can-spend and rejected by the verifier.
    DraftV0_12_1,
    /// Draft v0.13.0 (2026-12-04): restores normal script execution for depth-0
    /// P2MR trees (`control_block = [leaf_version | 0x01]`, `m = 0`), while
    /// wallets may still default to depth-1 trees by policy.
    DraftV0_13_0,
}

/// Verify a wire-encoded BIP-360 P2MR control block against a leaf script and
/// expected 32-byte Merkle root under the specified [`Bip360Version`].
///
/// Enforces:
/// 1. Control block is non-empty, length is `1 + 32 * m` with `m <= 128`.
/// 2. Under [`Bip360Version::DraftV0_12_1`], rejects `m == 0` (1-byte empty path);
///    under [`Bip360Version::DraftV0_13_0`], permits `m == 0` and checks
///    `TapLeaf(leaf_version, leaf_script) == expected_merkle_root`.
/// 3. Lowest header bit is `1` (P2MR control-block flag) and leaf version is
///    extracted via `control_block[0] & 0xFE`.
/// 4. Folding `TapLeaf(leaf_version, leaf_script)` with each 32-byte sibling via
///    `TapBranch` matches `expected_merkle_root`.
///
/// # Errors
/// Returns `ChainError::Address` describing the violated control-block invariant.
pub fn verify_p2mr_control_block_for_version(
    control_block: &[u8],
    leaf_script: &[u8],
    expected_merkle_root: &[u8; 32],
    version: Bip360Version,
) -> Result<(), ChainError> {
    if control_block.is_empty() {
        return Err(ChainError::Address("empty P2MR control block".into()));
    }
    if control_block.len() == 1 && version == Bip360Version::DraftV0_12_1 {
        return Err(ChainError::Address(
            "BIP-360 Draft v0.12.1 rejects depth-0 (1-byte, empty Merkle path) P2MR control blocks"
                .into(),
        ));
    }
    let path_bytes = control_block.len() - 1;
    if path_bytes % 32 != 0 {
        return Err(ChainError::Address(format!(
            "malformed P2MR control block length {}: expected 1 + 32*k bytes",
            control_block.len()
        )));
    }
    let depth = path_bytes / 32;
    if depth > MAX_MERKLE_TREE_DEPTH {
        return Err(ChainError::Address(format!(
            "P2MR Merkle proof depth {depth} exceeds maximum {MAX_MERKLE_TREE_DEPTH}"
        )));
    }
    let header = control_block[0];
    if header & 0x01 != 0x01 {
        return Err(ChainError::Address(format!(
            "invalid P2MR control block flag bit in header {header:#04x} (expected low bit = 1)"
        )));
    }
    let leaf_version = header & 0xFE;
    let mut current = tapleaf_hash(leaf_version, leaf_script);
    for chunk in control_block[1..].chunks_exact(32) {
        let sibling: [u8; 32] = chunk
            .try_into()
            .map_err(|_| ChainError::Address("invalid 32-byte Merkle sibling slice".into()))?;
        current = tapbranch_hash(&current, &sibling);
    }
    if current != *expected_merkle_root {
        return Err(ChainError::Address(
            "P2MR control block Merkle root mismatch".into(),
        ));
    }
    Ok(())
}

/// Verify a wire-encoded BIP-360 Draft v0.12.1 P2MR control block (rejecting
/// depth-0 empty Merkle paths). For BIP-360 v0.13.0 depth-0 support, call
/// [`verify_p2mr_control_block_for_version`] with [`Bip360Version::DraftV0_13_0`].
///
/// # Errors
/// Returns `ChainError::Address` describing the violated control-block invariant.
pub fn verify_p2mr_control_block(
    control_block: &[u8],
    leaf_script: &[u8],
    expected_merkle_root: &[u8; 32],
) -> Result<(), ChainError> {
    verify_p2mr_control_block_for_version(
        control_block,
        leaf_script,
        expected_merkle_root,
        Bip360Version::DraftV0_12_1,
    )
}

/// Verify a Merkle proof against a root.
#[must_use]
pub fn verify_merkle_proof(proof: &MerkleProof, root: &[u8; 32]) -> bool {
    let mut current = proof.leaf_hash;
    for sibling in &proof.path {
        current = tapbranch_hash(&current, sibling);
    }
    current == *root
}

// ── Bech32m encoding ────────────────────────────────────────────────

fn encode_bech32m(hrp: &str, version: u8, data: &[u8]) -> Result<String, ChainError> {
    use bech32::Hrp;

    let hrp =
        Hrp::parse(hrp).map_err(|e| ChainError::Address(format!("invalid HRP '{hrp}': {e}")))?;

    let witness_ver = bech32::Fe32::try_from(version)
        .map_err(|e| ChainError::Address(format!("invalid witness version: {e}")))?;

    bech32::segwit::encode(hrp, witness_ver, data)
        .map_err(|e| ChainError::Address(format!("bech32m encoding failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_common::algorithm::Algorithm;

    fn test_pubkey() -> PublicKey {
        // Valid on-curve compressed secp256k1 point (1 * G).
        PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: hex::decode(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )
            .unwrap(),
        }
    }

    fn test_pubkey_different() -> PublicKey {
        // Valid on-curve compressed secp256k1 point (2 * G).
        PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: hex::decode(
                "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            )
            .unwrap(),
        }
    }

    // ── Address generation determinism ───────────────────────────────

    #[test]
    fn address_generation_deterministic() {
        let pk = test_pubkey();
        let addr1 = generate_p2mr_address(&pk, "tb").unwrap();
        let addr2 = generate_p2mr_address(&pk, "tb").unwrap();
        assert_eq!(addr1.address, addr2.address);
        assert_eq!(addr1.merkle_root, addr2.merkle_root);
    }

    // ── Address format validation ───────────────────────────────────

    #[test]
    fn address_starts_with_correct_prefix() {
        let pk = test_pubkey();
        let addr = generate_p2mr_address(&pk, "tb").unwrap();
        // SegWit v2 + testnet → tb1z...
        assert!(
            addr.address.starts_with("tb1z"),
            "expected tb1z prefix, got: {}",
            addr.address
        );
    }

    #[test]
    fn mainnet_address_starts_with_bc1z() {
        let pk = test_pubkey();
        let addr = generate_p2mr_address(&pk, "bc").unwrap();
        assert!(
            addr.address.starts_with("bc1z"),
            "expected bc1z prefix, got: {}",
            addr.address
        );
    }

    // ── Different keys produce different addresses ───────────────────

    #[test]
    fn different_keys_produce_different_addresses() {
        let pk1 = test_pubkey();
        let pk2 = test_pubkey_different();
        let addr1 = generate_p2mr_address(&pk1, "tb").unwrap();
        let addr2 = generate_p2mr_address(&pk2, "tb").unwrap();
        assert_ne!(addr1.address, addr2.address);
        assert_ne!(addr1.merkle_root, addr2.merkle_root);
    }

    // ── Script pubkey format ────────────────────────────────────────

    #[test]
    fn p2mr_script_pubkey_format() {
        let merkle_root = [0xAB; 32];
        let script = build_p2mr_script_pubkey(&merkle_root);
        assert_eq!(script.len(), 34);
        assert_eq!(script[0], 0x52); // OP_2
        assert_eq!(script[1], 0x20); // push 32 bytes
        assert_eq!(&script[2..], &merkle_root);
    }

    // ── P2MR output ─────────────────────────────────────────────────

    #[test]
    fn p2mr_output_construction() {
        let pk = test_pubkey();
        let addr = generate_p2mr_address(&pk, "tb").unwrap();
        let output = build_p2mr_output(&addr, 100_000);
        assert_eq!(output.value, 100_000);
        assert_eq!(output.script_pubkey.len(), 34);
        assert_eq!(output.script_pubkey[0], 0x52);
    }

    // ── Tagged hash ─────────────────────────────────────────────────

    #[test]
    fn tagged_hash_deterministic() {
        let h1 = tagged_hash(b"test", b"data");
        let h2 = tagged_hash(b"test", b"data");
        assert_eq!(h1, h2);
    }

    #[test]
    fn tagged_hash_different_tags_differ() {
        let h1 = tagged_hash(b"tag1", b"data");
        let h2 = tagged_hash(b"tag2", b"data");
        assert_ne!(h1, h2);
    }

    // ── Merkle tree ─────────────────────────────────────────────────

    #[test]
    fn two_leaf_tree_proofs_verify() {
        let script_a = b"script_a";
        let script_b = b"script_b";
        let (root, proof_a, proof_b) = build_two_leaf_tree(script_a, script_b);

        assert!(verify_merkle_proof(&proof_a, &root));
        assert!(verify_merkle_proof(&proof_b, &root));
    }

    #[test]
    fn merkle_proof_fails_with_wrong_root() {
        let (_, proof_a, _) = build_two_leaf_tree(b"a", b"b");
        let wrong_root = [0xFF; 32];
        assert!(!verify_merkle_proof(&proof_a, &wrong_root));
    }

    #[test]
    fn tapbranch_hash_is_order_independent() {
        let a = [0x01; 32];
        let b = [0x02; 32];
        assert_eq!(tapbranch_hash(&a, &b), tapbranch_hash(&b, &a));
    }

    // ── Witness construction ────────────────────────────────────────

    #[test]
    fn witness_structure() {
        let pk = test_pubkey();
        let proof = MerkleProof {
            leaf_hash: [0; 32],
            path: vec![[0xAA; 32]],
        };

        let witness = build_p2mr_witness(&[0xCC; 64], &pk, &proof).unwrap();
        assert_eq!(witness.stack.len(), 1);
        assert_eq!(witness.stack[0], vec![0xCC; 64]);
        assert_ne!(witness.script.len(), 0);
        // Control block: 1 byte version + 32 bytes sibling
        assert_eq!(witness.control_block.len(), 33);
        assert_eq!(witness.control_block[0], LEAF_VERSION | 0x01);
    }

    #[test]
    fn witness_rejects_depth_zero_per_bip360_v012() {
        let pk = test_pubkey();
        let depth_zero_proof = MerkleProof {
            leaf_hash: p2mr_leaf_hash(&pk).unwrap(),
            path: vec![],
        };
        let err = build_p2mr_witness(&[0xCC; 64], &pk, &depth_zero_proof).unwrap_err();
        assert!(
            err.to_string().contains("depth-0"),
            "error should explain BIP-360 v0.12.1 depth-0 rule: {err}"
        );
    }

    #[test]
    fn default_p2mr_tree_has_depth_one_and_verifies() {
        let pk = test_pubkey();
        let (root, proof) = default_p2mr_tree(&pk).unwrap();
        assert_eq!(proof.path.len(), 1, "default P2MR tree must be depth 1");
        assert!(verify_merkle_proof(&proof, &root));
        let addr = generate_p2mr_address(&pk, "tb").unwrap();
        assert_eq!(addr.merkle_root, root);
        assert_ne!(
            root,
            p2mr_leaf_hash(&pk).unwrap(),
            "depth-1 root must differ from bare single-leaf hash"
        );
    }

    // ── Address decode (inverse of generate) ────────────────────────

    #[test]
    fn decode_roundtrips_testnet_address() {
        let pk = test_pubkey();
        let addr = generate_p2mr_address(&pk, "tb").unwrap();
        let decoded = decode_p2mr_address(&addr.address).unwrap();
        assert_eq!(decoded.merkle_root, addr.merkle_root);
        assert_eq!(decoded.hrp, "tb");
        assert_eq!(decoded.address, addr.address);
    }

    #[test]
    fn decode_roundtrips_mainnet_address() {
        let pk = test_pubkey();
        let addr = generate_p2mr_address(&pk, "bc").unwrap();
        let decoded = decode_p2mr_address(&addr.address).unwrap();
        assert_eq!(decoded.merkle_root, addr.merkle_root);
        assert_eq!(decoded.hrp, "bc");
    }

    #[test]
    fn decode_rejects_non_bech32() {
        assert!(decode_p2mr_address("definitely not an address").is_err());
    }

    #[test]
    fn decode_rejects_wrong_witness_version() {
        // A valid Bech32m segwit address but witness version 1 (taproot),
        // not version 2 (P2MR) — must be rejected.
        let v1 = encode_bech32m("tb", 1, &[0xAB; 32]).unwrap();
        assert!(
            decode_p2mr_address(&v1).is_err(),
            "v1 (taproot) must be rejected as non-P2MR"
        );
    }

    #[test]
    fn decode_rejects_wrong_program_length() {
        // Valid segwit v2 program but 20 bytes, not the 32-byte Merkle root.
        let short = encode_bech32m("tb", 2, &[0xAB; 20]).unwrap();
        assert!(decode_p2mr_address(&short).is_err());
    }

    // ── Multi-leaf address ──────────────────────────────────────────

    #[test]
    fn multi_leaf_address_differs_from_single() {
        let pk = test_pubkey();

        // Single-leaf address
        let single = generate_p2mr_address(&pk, "tb").unwrap();

        // Two-leaf tree address
        let script_a = build_checksig_leaf_script(&p2mr_xonly_key(&pk).unwrap());
        let script_b = b"OP_RETURN deadbeef".to_vec();
        let (root, _, _) = build_two_leaf_tree(&script_a, &script_b);
        let multi = generate_p2mr_address_from_merkle_root(root, "tb").unwrap();

        assert_ne!(single.address, multi.address);
    }

    // ── Spec-form leaf script (BIP-360 Draft 0.11.0) ───────────────

    #[test]
    fn leaf_script_matches_spec_form() {
        let xonly = [0x42; 32];
        let script = build_checksig_leaf_script(&xonly);
        // `<32-byte x-only pubkey> OP_CHECKSIG`: 0x20 || xonly || 0xAC.
        assert_eq!(script.len(), 34);
        assert_eq!(script[0], 0x20);
        assert_eq!(&script[1..33], &xonly);
        assert_eq!(script[33], 0xAC); // OP_CHECKSIG
    }

    #[test]
    fn tapleaf_hash_matches_independent_computation() {
        // Independently computed with python3 hashlib (2026-07-21):
        //   preimage = 0xC0 || compact_size(34)=0x22 || (0x20 || 0x42*32 || 0xAC)
        //   tagged_hash("TapLeaf", preimage)
        // = c8cd9b71a933b6d71a993a4faa7b14cb298cad75aedcac5c10abc72d4129b4ed
        let script = build_checksig_leaf_script(&[0x42; 32]);
        let hash = tapleaf_hash(LEAF_VERSION, &script);
        assert_eq!(
            hash,
            [
                0xc8, 0xcd, 0x9b, 0x71, 0xa9, 0x33, 0xb6, 0xd7, 0x1a, 0x99, 0x3a, 0x4f, 0xaa, 0x7b,
                0x14, 0xcb, 0x29, 0x8c, 0xad, 0x75, 0xae, 0xdc, 0xac, 0x5c, 0x10, 0xab, 0xc7, 0x2d,
                0x41, 0x29, 0xb4, 0xed,
            ]
        );
    }

    #[test]
    fn off_curve_secp256k1_pubkey_is_rejected_for_p2mr() {
        let mut off_curve = vec![0x02];
        off_curve.extend_from_slice(&[0xFF; 32]);
        let pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: off_curve,
        };
        assert!(p2mr_xonly_key(&pk).is_err());
        assert!(default_p2mr_tree(&pk).is_err());
        assert!(generate_p2mr_address(&pk, "tb").is_err());
    }

    #[test]
    fn witness_rejects_merkle_depth_above_128() {
        let pk = test_pubkey();
        let too_deep = MerkleProof {
            leaf_hash: p2mr_leaf_hash(&pk).unwrap(),
            path: vec![[0xAA; 32]; MAX_MERKLE_TREE_DEPTH + 1],
        };
        let err = build_p2mr_witness(&[0xCC; 64], &pk, &too_deep).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"), "{err}");
    }

    #[test]
    fn pqc_keys_are_rejected_for_p2mr() {
        let pk = PublicKey {
            algorithm: Algorithm::MlDsa65,
            bytes: vec![0x42; 1952],
        };
        let err = generate_p2mr_address(&pk, "tb").unwrap_err();
        assert!(
            err.to_string().contains("post-quantum"),
            "error should explain the PQ-opcode gap, got: {err}"
        );
    }

    #[test]
    fn hybrid_key_uses_ecdsa_component() {
        // Hybrid layout: [ecdsa_pk (33B)][ml_dsa_pk (1952B)] — address must
        // equal the one from the pure ECDSA component.
        let ecdsa = test_pubkey();
        let mut hybrid_bytes = ecdsa.bytes.clone();
        hybrid_bytes.extend_from_slice(&[0x77; 1952]);
        let hybrid = PublicKey {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: hybrid_bytes,
        };
        let from_ecdsa = generate_p2mr_address(&ecdsa, "tb").unwrap();
        let from_hybrid = generate_p2mr_address(&hybrid, "tb").unwrap();
        assert_eq!(from_ecdsa.merkle_root, from_hybrid.merkle_root);
    }

    #[test]
    fn spec_example_address_roundtrips() {
        // The example P2MR address from the BIP-360 Draft 0.11.0 text
        // (https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki).
        let decoded =
            decode_p2mr_address("bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve")
                .unwrap();
        assert_eq!(decoded.hrp, "bc");
        // Re-encoding the decoded program must reproduce the exact string.
        let reencoded = generate_p2mr_address_from_merkle_root(decoded.merkle_root, "bc").unwrap();
        assert_eq!(
            reencoded.address,
            "bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve"
        );
    }
}
