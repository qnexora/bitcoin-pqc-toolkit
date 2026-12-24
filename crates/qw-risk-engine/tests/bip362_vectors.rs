use qw_risk_engine::bip362::{Bip362ExposureClass, classify_script_pubkey_with_bip360};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Bip362VectorFile {
    spec: String,
    vectors: Vec<Bip362Vector>,
}

#[derive(Debug, Deserialize)]
struct Bip362Vector {
    id: String,
    description: String,
    script_pubkey_hex: String,
    spent_before: Option<bool>,
    #[serde(default)]
    bip360_active: bool,
    expected_class: Bip362ExposureClass,
}

#[test]
fn bip362_json_reference_and_adversarial_vectors() {
    let raw = include_str!("vectors/bip362_vectors.json");
    let file: Bip362VectorFile =
        serde_json::from_str(raw).expect("valid bip362_vectors.json fixture");

    assert_ne!(file.spec, "");
    assert!(
        file.vectors.len() >= 40,
        "expected comprehensive BIP-362 vector coverage"
    );

    for v in &file.vectors {
        let script = hex::decode(&v.script_pubkey_hex)
            .unwrap_or_else(|e| panic!("vector '{}' has invalid hex: {e}", v.id));
        let result = classify_script_pubkey_with_bip360(&script, v.spent_before, v.bip360_active);

        assert_eq!(
            result.class, v.expected_class,
            "vector '{}' failed ({}): got {:?}, expected {:?}",
            v.id, v.description, result.class, v.expected_class
        );
        assert!(
            !result.evidence.is_empty(),
            "vector '{}' must provide non-empty classification evidence",
            v.id
        );
    }
}
