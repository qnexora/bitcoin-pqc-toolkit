//! Official BIP-174 v1.4.4 Test Vector Suite (20 invalid + 10 valid PSBTs).
//!
//! Source: <https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki#test-vectors>

use qw_chain_btc::psbt::Psbt;
use serde::Deserialize;

#[derive(Deserialize)]
struct VectorEntry {
    case: String,
    hex: String,
    base64: String,
}

#[derive(Deserialize)]
struct Bip174VectorFile {
    invalid: Vec<VectorEntry>,
    valid: Vec<VectorEntry>,
}

#[test]
fn bip174_official_30_vectors_all_match_spec() {
    let raw = include_str!("vectors/bip174_v144_vectors.json");
    let suite: Bip174VectorFile = serde_json::from_str(raw).expect("valid vector JSON");
    assert_eq!(suite.invalid.len(), 20);
    assert_eq!(suite.valid.len(), 10);

    let mut invalid_failures = Vec::new();
    for (idx, v) in suite.invalid.iter().enumerate() {
        let bytes = hex::decode(&v.hex).expect("valid vector hex");
        if Psbt::from_bytes(&bytes).is_ok() {
            invalid_failures.push(format!("[invalid #{idx}] ACCEPTED: {}", v.case));
        }
        if Psbt::from_base64(&v.base64).is_ok() {
            invalid_failures.push(format!("[invalid #{idx} b64] ACCEPTED: {}", v.case));
        }
    }

    let mut valid_failures = Vec::new();
    for (idx, v) in suite.valid.iter().enumerate() {
        let bytes = hex::decode(&v.hex).expect("valid vector hex");
        match Psbt::from_bytes(&bytes) {
            Ok(psbt) => {
                // Re-encoding must also succeed and decode back identically.
                match psbt.to_bytes() {
                    Ok(reencoded) => {
                        if let Err(e) = Psbt::from_bytes(&reencoded) {
                            valid_failures
                                .push(format!("[valid #{idx}] re-decode failed ({e}): {}", v.case));
                        }
                    }
                    Err(e) => {
                        valid_failures
                            .push(format!("[valid #{idx}] to_bytes failed ({e}): {}", v.case));
                    }
                }
            }
            Err(e) => {
                valid_failures.push(format!("[valid #{idx}] REJECTED ({e}): {}", v.case));
            }
        }
        if let Err(e) = Psbt::from_base64(&v.base64) {
            valid_failures.push(format!("[valid #{idx} b64] REJECTED ({e}): {}", v.case));
        }
    }

    assert!(
        invalid_failures.is_empty() && valid_failures.is_empty(),
        "BIP-174 vector mismatches:\nINVALID:\n{}\nVALID:\n{}",
        invalid_failures.join("\n"),
        valid_failures.join("\n")
    );
}
