use wasm_bindgen::prelude::*;

use qw_common::algorithm::Algorithm;
use qw_crypto::provider::CryptoProvider;
use qw_crypto::provider::ecdsa::EcdsaProvider;
use qw_crypto::provider::ml_dsa::MlDsaProvider;

/// Generate a key pair for the given algorithm.
/// Returns JSON: `{"public_key": "hex...", "secret_key": "hex..."}`
#[wasm_bindgen(js_name = generateKeypair)]
pub fn generate_keypair(algorithm: &str) -> Result<String, JsError> {
    let provider = create_provider(algorithm)?;
    let kp = provider
        .generate_keypair()
        .map_err(|e| JsError::new(&e.to_string()))?;

    let result = serde_json::json!({
        "algorithm": algorithm,
        "public_key": hex_encode(kp.public_key.bytes.as_slice()),
        "secret_key": hex_encode(kp.secret_key.as_bytes()),
    });

    serde_json::to_string(&result).map_err(|e| JsError::new(&e.to_string()))
}

/// Sign a message with a secret key.
/// Returns the signature as a hex string.
#[wasm_bindgen(js_name = signMessage)]
pub fn sign_message(
    algorithm: &str,
    secret_key_hex: &str,
    message: &[u8],
) -> Result<String, JsError> {
    let provider = create_provider(algorithm)?;
    let algo = parse_algorithm(algorithm)?;

    let sk_bytes = hex_decode(secret_key_hex)?;
    let sk = qw_common::types::SecretKey::new(algo, sk_bytes);

    let sig = provider
        .sign(&sk, message)
        .map_err(|e| JsError::new(&e.to_string()))?;

    Ok(hex_encode(&sig.bytes))
}

/// Verify a signature.
/// Returns `true` if valid, `false` if invalid.
#[wasm_bindgen(js_name = verifySignature)]
pub fn verify_signature(
    algorithm: &str,
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<bool, JsError> {
    let provider = create_provider(algorithm)?;
    let algo = parse_algorithm(algorithm)?;

    let pk_bytes = hex_decode(public_key_hex)?;
    let pk = qw_common::types::PublicKey {
        algorithm: algo,
        bytes: pk_bytes,
    };

    let sig_bytes = hex_decode(signature_hex)?;
    let sig = qw_common::types::Signature {
        algorithm: algo,
        bytes: sig_bytes,
    };

    provider
        .verify(&pk, message, &sig)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Get the version string of the WASM module.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// List supported algorithms.
#[wasm_bindgen(js_name = supportedAlgorithms)]
pub fn supported_algorithms() -> String {
    serde_json::json!(["ecdsa-secp256k1", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]).to_string()
}

fn parse_algorithm(name: &str) -> Result<Algorithm, JsError> {
    match name {
        "ecdsa-secp256k1" => Ok(Algorithm::EcdsaSecp256k1),
        "ml-dsa-44" => Ok(Algorithm::MlDsa44),
        "ml-dsa-65" => Ok(Algorithm::MlDsa65),
        "ml-dsa-87" => Ok(Algorithm::MlDsa87),
        other => Err(JsError::new(&format!("unsupported algorithm: {other}"))),
    }
}

fn create_provider(algorithm: &str) -> Result<Box<dyn CryptoProvider>, JsError> {
    match algorithm {
        "ecdsa-secp256k1" => Ok(Box::new(EcdsaProvider)),
        "ml-dsa-44" => Ok(Box::new(
            MlDsaProvider::new(Algorithm::MlDsa44).map_err(|e| JsError::new(&e.to_string()))?,
        )),
        "ml-dsa-65" => Ok(Box::new(
            MlDsaProvider::new(Algorithm::MlDsa65).map_err(|e| JsError::new(&e.to_string()))?,
        )),
        "ml-dsa-87" => Ok(Box::new(
            MlDsaProvider::new(Algorithm::MlDsa87).map_err(|e| JsError::new(&e.to_string()))?,
        )),
        other => Err(JsError::new(&format!("unsupported algorithm: {other}"))),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, JsError> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(JsError::new("odd-length hex string"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| JsError::new("invalid hex character"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| JsError::new("invalid hex character"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

// Native (non-WASM) tests
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_keypair_ecdsa() {
        let json = generate_keypair("ecdsa-secp256k1").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.get("public_key").is_some());
        assert!(parsed.get("secret_key").is_some());
    }

    #[test]
    fn generate_keypair_ml_dsa_65() {
        let json = generate_keypair("ml-dsa-65").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.get("public_key").is_some());
    }

    #[test]
    fn sign_verify_roundtrip_ecdsa() {
        let json = generate_keypair("ecdsa-secp256k1").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let sk = parsed["secret_key"].as_str().unwrap();
        let pk = parsed["public_key"].as_str().unwrap();

        let sig = sign_message("ecdsa-secp256k1", sk, b"hello wasm").unwrap();
        let valid = verify_signature("ecdsa-secp256k1", pk, b"hello wasm", &sig).unwrap();
        assert!(valid);
    }

    #[test]
    fn sign_verify_roundtrip_ml_dsa() {
        let json = generate_keypair("ml-dsa-65").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let sk = parsed["secret_key"].as_str().unwrap();
        let pk = parsed["public_key"].as_str().unwrap();

        let sig = sign_message("ml-dsa-65", sk, b"pqc wasm test").unwrap();
        let valid = verify_signature("ml-dsa-65", pk, b"pqc wasm test", &sig).unwrap();
        assert!(valid);
    }

    #[test]
    fn wrong_message_rejects() {
        let json = generate_keypair("ecdsa-secp256k1").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let sk = parsed["secret_key"].as_str().unwrap();
        let pk = parsed["public_key"].as_str().unwrap();

        let sig = sign_message("ecdsa-secp256k1", sk, b"message A").unwrap();
        let valid = verify_signature("ecdsa-secp256k1", pk, b"message B", &sig).unwrap();
        assert!(!valid);
    }

    #[test]
    #[should_panic(expected = "wasm-bindgen")]
    fn unsupported_algorithm_rejected() {
        // JsError::new panics in non-WASM context
        let _ = generate_keypair("rsa-2048");
    }

    #[test]
    fn version_returns_string() {
        assert_ne!(version(), "");
    }

    #[test]
    fn supported_algorithms_returns_json() {
        let json = supported_algorithms();
        let parsed: Vec<String> = serde_json::from_str(&json).unwrap();
        assert!(parsed.contains(&"ml-dsa-65".to_string()));
    }

    #[test]
    fn hex_roundtrip() {
        let data = vec![0x00, 0xFF, 0xAB];
        let encoded = hex_encode(&data);
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(data, decoded);
    }
}
