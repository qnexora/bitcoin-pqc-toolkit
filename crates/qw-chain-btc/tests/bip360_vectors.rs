use qw_chain_btc::address::{
    Bip360Version, LEAF_VERSION, MAX_MERKLE_TREE_DEPTH, MerkleProof, build_checksig_leaf_script,
    build_p2mr_script_pubkey, build_p2mr_witness, decode_p2mr_address, default_p2mr_tree,
    generate_p2mr_address, generate_p2mr_address_from_merkle_root, p2mr_xonly_key, tapbranch_hash,
    tapleaf_hash, verify_merkle_proof, verify_p2mr_control_block,
    verify_p2mr_control_block_for_version,
};
use qw_common::algorithm::Algorithm;
use qw_common::types::PublicKey;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct Bip360VectorFile {
    spec: String,
    valid_keys: Vec<ValidKeyVector>,
    invalid_addresses: Vec<InvalidAddressVector>,
}

#[derive(Debug, Deserialize)]
struct ValidKeyVector {
    id: String,
    description: String,
    compressed_pubkey_hex: String,
    hrp: String,
    expected_prefix: String,
}

#[derive(Debug, Deserialize)]
struct InvalidAddressVector {
    id: String,
    address: String,
    reason: String,
}

fn load_vectors() -> Bip360VectorFile {
    let raw = include_str!("vectors/bip360_p2mr_vectors.json");
    serde_json::from_str(raw).expect("valid bip360_p2mr_vectors.json fixture")
}

#[test]
fn bip360_valid_depth1_vectors_roundtrip_and_verify_control_block() {
    let file = load_vectors();
    assert_ne!(file.spec, "");

    for v in &file.valid_keys {
        let pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: hex::decode(&v.compressed_pubkey_hex)
                .unwrap_or_else(|e| panic!("vector '{}': invalid hex: {e}", v.id)),
        };

        let (root, proof) = default_p2mr_tree(&pk)
            .unwrap_or_else(|e| panic!("vector '{}' ({}): {e}", v.id, v.description));
        assert_eq!(
            proof.path.len(),
            1,
            "vector '{}' must use depth-1 default tree per BIP-360 Draft v0.12.1",
            v.id
        );
        assert!(verify_merkle_proof(&proof, &root));

        let addr = generate_p2mr_address(&pk, &v.hrp).unwrap();
        assert!(
            addr.address.starts_with(&v.expected_prefix),
            "vector '{}': expected prefix '{}', got '{}'",
            v.id,
            v.expected_prefix,
            addr.address
        );
        assert_eq!(addr.merkle_root, root);

        let decoded = decode_p2mr_address(&addr.address).unwrap();
        assert_eq!(decoded.merkle_root, root);
        assert_eq!(decoded.hrp, v.hrp);

        let spk = build_p2mr_script_pubkey(&root);
        assert_eq!(spk.len(), 34);
        assert_eq!(spk[0], 0x52); // OP_2 (SegWit v2)
        assert_eq!(spk[1], 0x20); // PUSH32

        let dummy_sig = [0x11u8; 64];
        let witness = build_p2mr_witness(&dummy_sig, &pk, &proof).unwrap();
        assert_eq!(witness.control_block.len(), 33);
        assert_eq!(witness.control_block[0] & 0x01, 0x01);

        let xonly = p2mr_xonly_key(&pk).unwrap();
        let leaf_script = build_checksig_leaf_script(&xonly);
        assert_eq!(witness.script, leaf_script);
        verify_p2mr_control_block(&witness.control_block, &witness.script, &root)
            .unwrap_or_else(|e| panic!("vector '{}' failed control block verify: {e}", v.id));
    }
}

#[test]
fn bip360_invalid_addresses_are_rejected() {
    let file = load_vectors();
    for v in &file.invalid_addresses {
        assert!(
            decode_p2mr_address(&v.address).is_err(),
            "invalid address vector '{}' should fail ({})",
            v.id,
            v.reason
        );
    }
}

#[test]
fn bip360_adversarial_control_block_negative_vectors_are_rejected() {
    let pk = PublicKey {
        algorithm: Algorithm::EcdsaSecp256k1,
        bytes: hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap(),
    };
    let (root, proof) = default_p2mr_tree(&pk).unwrap();
    let witness = build_p2mr_witness(&[0x22u8; 64], &pk, &proof).unwrap();

    // 1. Depth-0 empty Merkle path rejected by build_p2mr_witness
    let depth0_proof = MerkleProof {
        leaf_hash: proof.leaf_hash,
        path: vec![],
    };
    assert!(build_p2mr_witness(&[0x22u8; 64], &pk, &depth0_proof).is_err());

    // 2. Empty and 1-byte (depth-0) control blocks rejected by verifier
    assert!(verify_p2mr_control_block(&[], &witness.script, &root).is_err());
    assert!(verify_p2mr_control_block(&[0xC1], &witness.script, &root).is_err());

    // 3. Malformed lengths (32 bytes, 34 bytes) rejected
    assert!(
        verify_p2mr_control_block(&witness.control_block[..32], &witness.script, &root).is_err()
    );
    let mut extra_byte = witness.control_block.clone();
    extra_byte.push(0x00);
    assert!(verify_p2mr_control_block(&extra_byte, &witness.script, &root).is_err());

    // 4. Missing P2MR flag bit (0xC0 instead of 0xC1) rejected
    let mut bad_flag = witness.control_block.clone();
    bad_flag[0] &= 0xFE;
    assert!(verify_p2mr_control_block(&bad_flag, &witness.script, &root).is_err());

    // 5. Tampered sibling hash / Merkle root mismatch rejected
    let mut bad_sibling = witness.control_block.clone();
    bad_sibling[1] ^= 0xFF;
    assert!(verify_p2mr_control_block(&bad_sibling, &witness.script, &root).is_err());

    // 6. Tampered leaf script rejected
    let mut bad_script = witness.script.clone();
    bad_script[1] ^= 0x01;
    assert!(verify_p2mr_control_block(&witness.control_block, &bad_script, &root).is_err());

    // 7. Excessive tree depth (> 128) rejected
    let mut too_deep = vec![0xC1];
    too_deep.extend(std::iter::repeat_n(
        0xAAu8,
        (MAX_MERKLE_TREE_DEPTH + 1) * 32,
    ));
    assert!(verify_p2mr_control_block(&too_deep, &witness.script, &root).is_err());
    assert!(
        verify_p2mr_control_block_for_version(
            &too_deep,
            &witness.script,
            &root,
            Bip360Version::DraftV0_13_0,
        )
        .is_err()
    );
}

#[test]
fn bip360_v013_supports_depth0_and_exact_depth128_boundary() {
    let pk = PublicKey {
        algorithm: Algorithm::EcdsaSecp256k1,
        bytes: hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap(),
    };
    let xonly = p2mr_xonly_key(&pk).unwrap();
    let leaf_script = build_checksig_leaf_script(&xonly);
    let leaf_hash = tapleaf_hash(LEAF_VERSION, &leaf_script);

    // Depth-0 control block: single byte 0xC1 (leaf_version 0xC0 | P2MR flag bit 0x01)
    let depth0_cb = [LEAF_VERSION | 0x01];

    // v0.12.1 rejects depth-0; v0.13.0 accepts depth-0 when root == leaf_hash
    assert!(
        verify_p2mr_control_block_for_version(
            &depth0_cb,
            &leaf_script,
            &leaf_hash,
            Bip360Version::DraftV0_12_1,
        )
        .is_err()
    );
    assert!(
        verify_p2mr_control_block_for_version(
            &depth0_cb,
            &leaf_script,
            &leaf_hash,
            Bip360Version::DraftV0_13_0,
        )
        .is_ok()
    );

    // Even under v0.13.0, wrong control flag bit (0xC0) or wrong root must fail
    assert!(
        verify_p2mr_control_block_for_version(
            &[LEAF_VERSION],
            &leaf_script,
            &leaf_hash,
            Bip360Version::DraftV0_13_0,
        )
        .is_err()
    );
    let mut wrong_root = leaf_hash;
    wrong_root[0] ^= 0xFF;
    assert!(
        verify_p2mr_control_block_for_version(
            &depth0_cb,
            &leaf_script,
            &wrong_root,
            Bip360Version::DraftV0_13_0,
        )
        .is_err()
    );

    // Exact maximum boundary depth = 128 must succeed under both v0.12.1 and v0.13.0
    let mut cb128 = Vec::with_capacity(1 + MAX_MERKLE_TREE_DEPTH * 32);
    cb128.push(LEAF_VERSION | 0x01);
    let mut expected_root = leaf_hash;
    for i in 0..MAX_MERKLE_TREE_DEPTH {
        #[allow(clippy::cast_possible_truncation)]
        let sibling = [i as u8; 32];
        cb128.extend_from_slice(&sibling);
        expected_root = tapbranch_hash(&expected_root, &sibling);
    }
    assert!(
        verify_p2mr_control_block_for_version(
            &cb128,
            &leaf_script,
            &expected_root,
            Bip360Version::DraftV0_12_1,
        )
        .is_ok()
    );
    assert!(
        verify_p2mr_control_block_for_version(
            &cb128,
            &leaf_script,
            &expected_root,
            Bip360Version::DraftV0_13_0,
        )
        .is_ok()
    );
}

// ── Official bitcoin/bips p2mr_construction.json conformance suite ──

#[derive(Debug, Deserialize)]
struct OfficialConstructionFile {
    version: u32,
    test_vectors: Vec<OfficialConstructionVector>,
}

#[derive(Debug, Deserialize)]
struct OfficialConstructionVector {
    id: String,
    given: OfficialGiven,
    #[serde(default)]
    intermediary: OfficialIntermediary,
    expected: OfficialExpected,
}

#[derive(Debug, Deserialize)]
struct OfficialGiven {
    #[serde(rename = "internalPubkey")]
    internal_pubkey: Option<String>,
    #[serde(rename = "scriptTree")]
    script_tree: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
struct OfficialIntermediary {
    #[serde(rename = "leafHashes")]
    leaf_hashes: Option<Vec<String>>,
    #[serde(rename = "merkleRoot")]
    merkle_root: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OfficialExpected {
    #[serde(rename = "scriptPubKey")]
    script_pubkey: Option<String>,
    #[serde(rename = "bip350Address")]
    bip350_address: Option<String>,
    #[serde(rename = "scriptPathControlBlocks")]
    script_path_control_blocks: Option<Vec<String>>,
    error: Option<String>,
}

struct OfficialLeafInfo {
    leaf_version: u8,
    script: Vec<u8>,
    leaf_hash: [u8; 32],
}

fn eval_official_tree(node: &Value, leaves: &mut Vec<OfficialLeafInfo>) -> [u8; 32] {
    if let Some(arr) = node.as_array() {
        assert_eq!(arr.len(), 2, "P2MR branch node must have 2 children");
        let left = eval_official_tree(&arr[0], leaves);
        let right = eval_official_tree(&arr[1], leaves);
        tapbranch_hash(&left, &right)
    } else if let Some(obj) = node.as_object() {
        let script_hex = obj
            .get("script")
            .and_then(Value::as_str)
            .expect("leaf missing script");
        let leaf_version_u64 = obj
            .get("leafVersion")
            .and_then(Value::as_u64)
            .expect("leaf missing leafVersion");
        let leaf_version = u8::try_from(leaf_version_u64).expect("leafVersion fits u8");
        let script = hex::decode(script_hex).expect("valid script hex");
        let leaf_hash = tapleaf_hash(leaf_version & 0xFE, &script);
        leaves.push(OfficialLeafInfo {
            leaf_version,
            script,
            leaf_hash,
        });
        leaf_hash
    } else {
        panic!("unexpected scriptTree node: {node:?}");
    }
}

fn decode_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32-byte hash")
}

fn verify_official_control_blocks(
    vector_id: &str,
    leaves: &[OfficialLeafInfo],
    control_blocks: &[String],
    merkle_root: [u8; 32],
) {
    assert_eq!(
        leaves.len(),
        control_blocks.len(),
        "control block count mismatch in {vector_id}"
    );

    for (idx, (leaf, cb_hex)) in leaves.iter().zip(control_blocks).enumerate() {
        let cb = hex::decode(cb_hex).expect("valid control block hex");
        assert_eq!(
            cb[0],
            (leaf.leaf_version & 0xFE) | 0x01,
            "control byte mismatch in {vector_id} leaf {idx}"
        );

        verify_p2mr_control_block_for_version(
            &cb,
            &leaf.script,
            &merkle_root,
            Bip360Version::DraftV0_13_0,
        )
        .unwrap_or_else(|e| panic!("v0.13.0 verification failed for {vector_id} leaf {idx}: {e}"));

        let v12_res = verify_p2mr_control_block(&cb, &leaf.script, &merkle_root);
        if cb.len() == 1 {
            assert!(
                v12_res.is_err(),
                "v0.12.1 must reject depth-0 control block in {vector_id}"
            );
        } else {
            v12_res.unwrap_or_else(|e| {
                panic!("v0.12.1 verification failed for {vector_id} leaf {idx}: {e}")
            });
        }

        let mut wrong_root = merkle_root;
        wrong_root[0] ^= 0x01;
        assert!(
            verify_p2mr_control_block_for_version(
                &cb,
                &leaf.script,
                &wrong_root,
                Bip360Version::DraftV0_13_0,
            )
            .is_err(),
            "corrupted root must fail in {vector_id} leaf {idx}"
        );
    }
}

fn verify_official_vector(v: &OfficialConstructionVector) {
    let tree = v
        .given
        .script_tree
        .as_ref()
        .unwrap_or_else(|| panic!("valid vector {} missing scriptTree", v.id));

    let mut leaves = Vec::new();
    let computed_root = eval_official_tree(tree, &mut leaves);

    let expected_leaf_hashes = v
        .intermediary
        .leaf_hashes
        .as_ref()
        .expect("valid vector missing leafHashes");
    assert_eq!(
        leaves.len(),
        expected_leaf_hashes.len(),
        "leaf count mismatch in {}",
        v.id
    );
    for (idx, (leaf, exp_hex)) in leaves.iter().zip(expected_leaf_hashes).enumerate() {
        assert_eq!(
            hex::encode(leaf.leaf_hash),
            *exp_hex,
            "leaf hash mismatch in {} leaf {idx}",
            v.id
        );
    }

    let expected_root = decode_32(
        v.intermediary
            .merkle_root
            .as_deref()
            .expect("valid vector missing merkleRoot"),
    );
    assert_eq!(
        computed_root, expected_root,
        "merkle root mismatch in {}",
        v.id
    );

    let spk = build_p2mr_script_pubkey(&computed_root);
    assert_eq!(
        hex::encode(&spk),
        v.expected
            .script_pubkey
            .as_deref()
            .expect("valid vector missing scriptPubKey"),
        "scriptPubKey mismatch in {}",
        v.id
    );

    let addr = generate_p2mr_address_from_merkle_root(computed_root, "bc")
        .expect("mainnet P2MR address encoding");
    let expected_addr = v
        .expected
        .bip350_address
        .as_deref()
        .expect("valid vector missing bip350Address");
    assert_eq!(addr.address, expected_addr, "address mismatch in {}", v.id);

    let decoded = decode_p2mr_address(&addr.address).expect("roundtrip decode");
    assert_eq!(decoded.merkle_root, computed_root);
    assert_eq!(decoded.hrp, "bc");

    let control_blocks = v
        .expected
        .script_path_control_blocks
        .as_ref()
        .expect("valid vector missing scriptPathControlBlocks");
    verify_official_control_blocks(&v.id, &leaves, control_blocks, computed_root);
}

#[test]
fn bip360_official_p2mr_construction_vectors() {
    let raw = include_str!("vectors/p2mr_construction.json");
    let file: OfficialConstructionFile =
        serde_json::from_str(raw).expect("parse p2mr_construction.json");
    assert_eq!(file.version, 1);
    assert_eq!(file.test_vectors.len(), 10);

    let mut valid_count = 0usize;
    let mut error_count = 0usize;

    for v in &file.test_vectors {
        if let Some(err_msg) = &v.expected.error {
            assert!(
                v.given.script_tree.is_none() || v.given.internal_pubkey.is_some(),
                "error vector {} should have missing scriptTree or forbidden internalPubkey: {err_msg}",
                v.id
            );
            error_count += 1;
        } else {
            verify_official_vector(v);
            valid_count += 1;
        }
    }

    assert_eq!(valid_count, 8);
    assert_eq!(error_count, 2);
}
