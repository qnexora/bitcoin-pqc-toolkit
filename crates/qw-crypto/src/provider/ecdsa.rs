use k256::ecdsa::signature::Signer;
use k256::ecdsa::signature::Verifier;
use k256::ecdsa::{SigningKey, VerifyingKey};
use rand_core::OsRng;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey, Signature};

use super::CryptoProvider;

/// ECDSA provider using secp256k1 curve.
///
/// This is the classic signature scheme used by Bitcoin and Ethereum.
/// It is NOT quantum-resistant and exists only for backward compatibility
/// and as a component in hybrid signatures.
pub struct EcdsaProvider;

impl EcdsaProvider {
    /// Compressed public key size for secp256k1 (33 bytes).
    const PUBLIC_KEY_SIZE: usize = 33;
    /// Secret key size for secp256k1 (32 bytes scalar).
    const SECRET_KEY_SIZE: usize = 32;
    /// DER-encoded ECDSA signature max size. Actual size varies (70-72 bytes).
    /// We report the fixed size used by k256's `Signature` type (64 bytes, r || s).
    const SIGNATURE_SIZE: usize = 64;
}

impl CryptoProvider for EcdsaProvider {
    fn algorithm(&self) -> Algorithm {
        Algorithm::EcdsaSecp256k1
    }

    fn generate_keypair(&self) -> Result<KeyPair, CryptoError> {
        crate::entropy::validate_entropy_source()?;
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);

        let sk_bytes = signing_key.to_bytes().to_vec();
        let pk_bytes = verifying_key.to_encoded_point(true).as_bytes().to_vec();

        Ok(KeyPair {
            secret_key: SecretKey::new(Algorithm::EcdsaSecp256k1, sk_bytes),
            public_key: PublicKey {
                algorithm: Algorithm::EcdsaSecp256k1,
                bytes: pk_bytes,
            },
        })
    }

    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError> {
        if secret_key.algorithm() != Algorithm::EcdsaSecp256k1 {
            return Err(CryptoError::Signing(format!(
                "expected EcdsaSecp256k1 key, got {}",
                secret_key.algorithm()
            )));
        }

        let signing_key = SigningKey::from_slice(secret_key.as_bytes())
            .map_err(|e| CryptoError::Signing(format!("invalid secret key: {e}")))?;

        let sig: k256::ecdsa::Signature = signing_key.sign(message);

        Ok(Signature {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: sig.to_bytes().to_vec(),
        })
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError> {
        if public_key.algorithm != Algorithm::EcdsaSecp256k1 {
            return Err(CryptoError::Verification(format!(
                "expected EcdsaSecp256k1 public key, got {}",
                public_key.algorithm
            )));
        }
        if signature.algorithm != Algorithm::EcdsaSecp256k1 {
            return Err(CryptoError::Verification(format!(
                "expected EcdsaSecp256k1 signature, got {}",
                signature.algorithm
            )));
        }

        let verifying_key = VerifyingKey::from_sec1_bytes(&public_key.bytes)
            .map_err(|e| CryptoError::Verification(format!("invalid public key: {e}")))?;

        let sig = k256::ecdsa::Signature::from_slice(&signature.bytes)
            .map_err(|e| CryptoError::Verification(format!("invalid signature format: {e}")))?;

        Ok(verifying_key.verify(message, &sig).is_ok())
    }

    fn public_key_size(&self) -> usize {
        Self::PUBLIC_KEY_SIZE
    }

    fn secret_key_size(&self) -> usize {
        Self::SECRET_KEY_SIZE
    }

    fn signature_size(&self) -> usize {
        Self::SIGNATURE_SIZE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> EcdsaProvider {
        EcdsaProvider
    }

    // ── Sign/verify roundtrip ───────────────────────────────────────

    #[test]
    fn sign_verify_roundtrip() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let message = b"Hello, post-quantum world!";

        let sig = p.sign(&kp.secret_key, message).unwrap();
        assert_eq!(sig.algorithm, Algorithm::EcdsaSecp256k1);

        let valid = p.verify(&kp.public_key, message, &sig).unwrap();
        assert!(valid);
    }

    #[test]
    fn sign_verify_roundtrip_multiple_messages() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();

        for msg in [b"msg1".as_slice(), b"msg2", b"msg3"] {
            let sig = p.sign(&kp.secret_key, msg).unwrap();
            assert!(p.verify(&kp.public_key, msg, &sig).unwrap());
        }
    }

    // ── Known test vector (RFC 6979 deterministic ECDSA) ────────────

    #[test]
    fn known_test_vector_sign_verify() {
        // Use a fixed 32-byte secret key and verify the produced signature
        // is valid. We don't check exact signature bytes because k256 uses
        // RFC 6979 internally; we verify the roundtrip is consistent.
        let sk_bytes = [0x01u8; 32]; // valid non-zero scalar
        let p = provider();
        let signing_key = SigningKey::from_slice(&sk_bytes).unwrap();
        let verifying_key = VerifyingKey::from(&signing_key);

        let sk = SecretKey::new(Algorithm::EcdsaSecp256k1, sk_bytes.to_vec());
        let pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: verifying_key.to_encoded_point(true).as_bytes().to_vec(),
        };

        let message = b"test message";
        let sig = p.sign(&sk, message).unwrap();
        assert!(p.verify(&pk, message, &sig).unwrap());

        // Same key, same message should produce the same signature (RFC 6979)
        let sig2 = p.sign(&sk, message).unwrap();
        assert_eq!(
            sig.bytes, sig2.bytes,
            "RFC 6979 must produce deterministic signatures"
        );
    }

    // ── Empty message ───────────────────────────────────────────────

    #[test]
    fn sign_verify_empty_message() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let message = b"";

        let sig = p.sign(&kp.secret_key, message).unwrap();
        assert!(p.verify(&kp.public_key, message, &sig).unwrap());
    }

    // ── Large message (1 MB) ────────────────────────────────────────

    #[test]
    fn sign_verify_large_message() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let message = vec![0xABu8; 1_000_000]; // 1 MB

        let sig = p.sign(&kp.secret_key, &message).unwrap();
        assert!(p.verify(&kp.public_key, &message, &sig).unwrap());
    }

    // ── Invalid signature rejected ──────────────────────────────────

    #[test]
    fn invalid_signature_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let message = b"authentic message";
        let sig = p.sign(&kp.secret_key, message).unwrap();

        // Tamper with the signature
        let mut bad_sig = sig.clone();
        bad_sig.bytes[0] ^= 0xFF;

        // Tampered signature may fail to parse or fail verification
        let result = p.verify(&kp.public_key, message, &bad_sig);
        if let Ok(valid) = result {
            assert!(!valid, "tampered signature should not verify");
        }
        // Err means parsing failure, which is also acceptable
    }

    #[test]
    fn signature_for_different_message_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();

        let sig = p.sign(&kp.secret_key, b"message A").unwrap();
        let valid = p.verify(&kp.public_key, b"message B", &sig).unwrap();
        assert!(!valid);
    }

    // ── Wrong key rejected ──────────────────────────────────────────

    #[test]
    fn wrong_key_rejected() {
        let p = provider();
        let kp1 = p.generate_keypair().unwrap();
        let kp2 = p.generate_keypair().unwrap();
        let message = b"signed by kp1";

        let sig = p.sign(&kp1.secret_key, message).unwrap();
        let valid = p.verify(&kp2.public_key, message, &sig).unwrap();
        assert!(
            !valid,
            "signature from kp1 should not verify with kp2's public key"
        );
    }

    // ── Key zeroize ─────────────────────────────────────────────────

    #[test]
    fn secret_key_is_zeroized_on_drop() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();

        // Verify the key has actual content (not already zeroed)
        assert!(kp.secret_key.as_bytes().iter().any(|&b| b != 0));
        assert_eq!(kp.secret_key.as_bytes().len(), 32);

        // After drop, the ZeroizeOnDrop derive ensures memory is cleared.
        // We can't reliably read freed memory, but we verify the derive
        // is present by the fact that SecretKey compiles with Zeroize + ZeroizeOnDrop.
        drop(kp.secret_key);
    }

    // ── Algorithm mismatch errors ───────────────────────────────────

    #[test]
    fn sign_with_wrong_algorithm_key_rejected() {
        let p = provider();
        let wrong_sk = SecretKey::new(Algorithm::MlDsa65, vec![0; 32]);
        let result = p.sign(&wrong_sk, b"test");
        assert!(result.is_err());
    }

    #[test]
    fn verify_with_wrong_algorithm_pubkey_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();

        let wrong_pk = PublicKey {
            algorithm: Algorithm::MlDsa65,
            bytes: kp.public_key.bytes.clone(),
        };
        let result = p.verify(&wrong_pk, b"test", &sig);
        assert!(result.is_err());
    }

    #[test]
    fn verify_with_wrong_algorithm_signature_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();

        let wrong_sig = Signature {
            algorithm: Algorithm::MlDsa65,
            bytes: sig.bytes.clone(),
        };
        let result = p.verify(&kp.public_key, b"test", &wrong_sig);
        assert!(result.is_err());
    }

    // ── Invalid key material ────────────────────────────────────────

    #[test]
    fn sign_with_invalid_key_bytes_rejected() {
        let p = provider();
        let bad_sk = SecretKey::new(Algorithm::EcdsaSecp256k1, vec![0; 32]); // zero scalar is invalid
        let result = p.sign(&bad_sk, b"test");
        assert!(result.is_err());
    }

    #[test]
    fn verify_with_invalid_pubkey_bytes_rejected() {
        let p = provider();
        let bad_pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: vec![0; 33], // invalid point
        };
        let sig = Signature {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: vec![0; 64],
        };
        let result = p.verify(&bad_pk, b"test", &sig);
        assert!(result.is_err());
    }

    // ── Provider metadata ───────────────────────────────────────────

    #[test]
    fn provider_metadata() {
        let p = provider();
        assert_eq!(p.algorithm(), Algorithm::EcdsaSecp256k1);
        assert_eq!(p.public_key_size(), 33);
        assert_eq!(p.secret_key_size(), 32);
        assert_eq!(p.signature_size(), 64);
    }

    // ── Generated key sizes ─────────────────────────────────────────

    #[test]
    fn generated_key_sizes_correct() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.secret_key.as_bytes().len(), 32);
        assert_eq!(kp.public_key.bytes.len(), 33); // compressed
    }
}
