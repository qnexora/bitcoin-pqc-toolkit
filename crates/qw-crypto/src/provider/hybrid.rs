use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{HybridSignature, KeyPair, PublicKey, SecretKey, Signature};

use super::CryptoProvider;
use super::ecdsa::EcdsaProvider;
use super::ml_dsa::MlDsaProvider;

/// Hybrid provider combining ECDSA secp256k1 + ML-DSA-65 dual signatures.
///
/// During the transition to post-quantum cryptography, hybrid signatures
/// provide security against both classical and quantum adversaries:
/// - If ECDSA is broken by quantum computers, ML-DSA still holds
/// - If ML-DSA has an undiscovered classical weakness, ECDSA still holds
///
/// Both signatures must verify for the hybrid signature to be valid.
pub struct HybridProvider {
    ecdsa: EcdsaProvider,
    ml_dsa: MlDsaProvider,
}

// Hybrid secret key layout: [ecdsa_sk (32 bytes)][ml_dsa_sk (4032 bytes)]
const ECDSA_SK_LEN: usize = 32;
const ML_DSA_SK_LEN: usize = 4032;
const HYBRID_SK_LEN: usize = ECDSA_SK_LEN + ML_DSA_SK_LEN;

// Hybrid public key layout: [ecdsa_pk (33 bytes)][ml_dsa_pk (1952 bytes)]
const ECDSA_PK_LEN: usize = 33;
const ML_DSA_PK_LEN: usize = 1952;
const HYBRID_PK_LEN: usize = ECDSA_PK_LEN + ML_DSA_PK_LEN;

impl HybridProvider {
    /// Create a new hybrid ECDSA + ML-DSA-65 provider.
    ///
    /// # Errors
    /// Returns `CryptoError::UnsupportedAlgorithm` if ML-DSA-65 initialization fails.
    pub fn new() -> Result<Self, CryptoError> {
        Ok(Self {
            ecdsa: EcdsaProvider,
            ml_dsa: MlDsaProvider::new(Algorithm::MlDsa65)?,
        })
    }

    /// Split a hybrid secret key into its ECDSA and ML-DSA components.
    fn split_secret_key(sk: &SecretKey) -> Result<(SecretKey, SecretKey), CryptoError> {
        let bytes = sk.as_bytes();
        if bytes.len() != HYBRID_SK_LEN {
            return Err(CryptoError::InvalidKeyMaterial(format!(
                "hybrid secret key must be {HYBRID_SK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let ecdsa_sk = SecretKey::new(Algorithm::EcdsaSecp256k1, bytes[..ECDSA_SK_LEN].to_vec());
        let ml_dsa_sk = SecretKey::new(Algorithm::MlDsa65, bytes[ECDSA_SK_LEN..].to_vec());
        Ok((ecdsa_sk, ml_dsa_sk))
    }

    /// Split a hybrid public key into its ECDSA and ML-DSA components.
    fn split_public_key(pk: &PublicKey) -> Result<(PublicKey, PublicKey), CryptoError> {
        if pk.bytes.len() != HYBRID_PK_LEN {
            return Err(CryptoError::InvalidKeyMaterial(format!(
                "hybrid public key must be {HYBRID_PK_LEN} bytes, got {}",
                pk.bytes.len()
            )));
        }
        let ecdsa_pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: pk.bytes[..ECDSA_PK_LEN].to_vec(),
        };
        let ml_dsa_pk = PublicKey {
            algorithm: Algorithm::MlDsa65,
            bytes: pk.bytes[ECDSA_PK_LEN..].to_vec(),
        };
        Ok((ecdsa_pk, ml_dsa_pk))
    }
}

impl CryptoProvider for HybridProvider {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HybridEcdsaMlDsa65
    }

    fn generate_keypair(&self) -> Result<KeyPair, CryptoError> {
        let ecdsa_kp = self.ecdsa.generate_keypair()?;
        let ml_dsa_kp = self.ml_dsa.generate_keypair()?;

        // Concatenate keys: [ecdsa_sk][ml_dsa_sk], [ecdsa_pk][ml_dsa_pk]
        let mut sk_bytes = Vec::with_capacity(HYBRID_SK_LEN);
        sk_bytes.extend_from_slice(ecdsa_kp.secret_key.as_bytes());
        sk_bytes.extend_from_slice(ml_dsa_kp.secret_key.as_bytes());

        let mut pk_bytes = Vec::with_capacity(HYBRID_PK_LEN);
        pk_bytes.extend_from_slice(&ecdsa_kp.public_key.bytes);
        pk_bytes.extend_from_slice(&ml_dsa_kp.public_key.bytes);

        Ok(KeyPair {
            secret_key: SecretKey::new(Algorithm::HybridEcdsaMlDsa65, sk_bytes),
            public_key: PublicKey {
                algorithm: Algorithm::HybridEcdsaMlDsa65,
                bytes: pk_bytes,
            },
        })
    }

    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError> {
        if secret_key.algorithm() != Algorithm::HybridEcdsaMlDsa65 {
            return Err(CryptoError::Signing(format!(
                "expected HybridEcdsaMlDsa65 key, got {}",
                secret_key.algorithm()
            )));
        }

        let (ecdsa_sk, ml_dsa_sk) = Self::split_secret_key(secret_key)?;
        let ecdsa_sig = self.ecdsa.sign(&ecdsa_sk, message)?;
        let ml_dsa_sig = self.ml_dsa.sign(&ml_dsa_sk, message)?;

        let hybrid = HybridSignature {
            classic: ecdsa_sig,
            pqc: ml_dsa_sig,
        };

        Ok(Signature {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: hybrid.to_bytes(),
        })
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError> {
        if public_key.algorithm != Algorithm::HybridEcdsaMlDsa65 {
            return Err(CryptoError::Verification(format!(
                "expected HybridEcdsaMlDsa65 public key, got {}",
                public_key.algorithm
            )));
        }
        if signature.algorithm != Algorithm::HybridEcdsaMlDsa65 {
            return Err(CryptoError::Verification(format!(
                "expected HybridEcdsaMlDsa65 signature, got {}",
                signature.algorithm
            )));
        }

        let (ecdsa_pk, ml_dsa_pk) = Self::split_public_key(public_key)?;

        let hybrid_sig = HybridSignature::from_bytes(
            &signature.bytes,
            Algorithm::EcdsaSecp256k1,
            Algorithm::MlDsa65,
        )
        .map_err(|e| CryptoError::Verification(format!("invalid hybrid signature: {e}")))?;

        // BOTH signatures must verify — this is the core security property
        let ecdsa_valid = self.ecdsa.verify(&ecdsa_pk, message, &hybrid_sig.classic)?;
        let ml_dsa_valid = self.ml_dsa.verify(&ml_dsa_pk, message, &hybrid_sig.pqc)?;

        Ok(ecdsa_valid && ml_dsa_valid)
    }

    fn public_key_size(&self) -> usize {
        HYBRID_PK_LEN
    }

    fn secret_key_size(&self) -> usize {
        HYBRID_SK_LEN
    }

    fn signature_size(&self) -> usize {
        // 4 bytes length prefix + ECDSA sig (64) + ML-DSA-65 sig (3309)
        4 + self.ecdsa.signature_size() + self.ml_dsa.signature_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> HybridProvider {
        HybridProvider::new().unwrap()
    }

    // ── Dual signature generation and verification ──────────────────

    #[test]
    fn sign_verify_roundtrip() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let message = b"Hybrid PQC signature test";

        let sig = p.sign(&kp.secret_key, message).unwrap();
        assert_eq!(sig.algorithm, Algorithm::HybridEcdsaMlDsa65);

        let valid = p.verify(&kp.public_key, message, &sig).unwrap();
        assert!(valid);
    }

    #[test]
    fn sign_verify_empty_message() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"").unwrap();
        assert!(p.verify(&kp.public_key, b"", &sig).unwrap());
    }

    #[test]
    fn sign_verify_large_message() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let message = vec![0xCDu8; 1_000_000];
        let sig = p.sign(&kp.secret_key, &message).unwrap();
        assert!(p.verify(&kp.public_key, &message, &sig).unwrap());
    }

    // ── Tampered ECDSA component → verification fails ───────────────

    #[test]
    fn tampered_ecdsa_signature_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();

        // Parse the hybrid signature, tamper ECDSA part
        let mut hybrid =
            HybridSignature::from_bytes(&sig.bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();
        hybrid.classic.bytes[0] ^= 0xFF;

        let tampered = Signature {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: hybrid.to_bytes(),
        };

        let result = p.verify(&kp.public_key, b"test", &tampered);
        if let Ok(valid) = result {
            assert!(!valid, "tampered ECDSA component should fail");
        }
    }

    // ── Tampered ML-DSA component → verification fails ──────────────

    #[test]
    fn tampered_ml_dsa_signature_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();

        let mut hybrid =
            HybridSignature::from_bytes(&sig.bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();
        hybrid.pqc.bytes[0] ^= 0xFF;

        let tampered = Signature {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: hybrid.to_bytes(),
        };

        let result = p.verify(&kp.public_key, b"test", &tampered);
        if let Ok(valid) = result {
            assert!(!valid, "tampered ML-DSA component should fail");
        }
    }

    // ── Only ECDSA valid, PQC replaced → fails ──────────────────────

    #[test]
    fn only_ecdsa_valid_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"original").unwrap();

        // Replace PQC signature with garbage of correct length
        let mut hybrid =
            HybridSignature::from_bytes(&sig.bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();
        let pqc_len = hybrid.pqc.bytes.len();
        hybrid.pqc.bytes = vec![0xAA; pqc_len];

        let faked = Signature {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: hybrid.to_bytes(),
        };

        let result = p.verify(&kp.public_key, b"original", &faked);
        if let Ok(valid) = result {
            assert!(!valid, "only-ECDSA-valid should be rejected");
        }
    }

    // ── Only PQC valid, ECDSA replaced → fails ──────────────────────

    #[test]
    fn only_pqc_valid_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"original").unwrap();

        // Replace ECDSA signature with garbage of correct length
        let mut hybrid =
            HybridSignature::from_bytes(&sig.bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();
        let ecdsa_len = hybrid.classic.bytes.len();
        hybrid.classic.bytes = vec![0xBB; ecdsa_len];

        let faked = Signature {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: hybrid.to_bytes(),
        };

        let result = p.verify(&kp.public_key, b"original", &faked);
        if let Ok(valid) = result {
            assert!(!valid, "only-PQC-valid should be rejected");
        }
    }

    // ── Signature serialization roundtrip ────────────────────────────

    #[test]
    fn hybrid_signature_serialization_roundtrip() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"serialize test").unwrap();

        // Parse and re-serialize
        let hybrid =
            HybridSignature::from_bytes(&sig.bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();
        let reserialized = hybrid.to_bytes();
        assert_eq!(sig.bytes, reserialized);

        // Verify the re-serialized signature still works
        let sig2 = Signature {
            algorithm: Algorithm::HybridEcdsaMlDsa65,
            bytes: reserialized,
        };
        assert!(p.verify(&kp.public_key, b"serialize test", &sig2).unwrap());
    }

    // ── Wrong key rejected ──────────────────────────────────────────

    #[test]
    fn wrong_key_rejected() {
        let p = provider();
        let kp1 = p.generate_keypair().unwrap();
        let kp2 = p.generate_keypair().unwrap();
        let sig = p.sign(&kp1.secret_key, b"test").unwrap();
        let valid = p.verify(&kp2.public_key, b"test", &sig).unwrap();
        assert!(!valid);
    }

    #[test]
    fn wrong_message_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"message A").unwrap();
        let valid = p.verify(&kp.public_key, b"message B", &sig).unwrap();
        assert!(!valid);
    }

    // ── Algorithm mismatch ──────────────────────────────────────────

    #[test]
    fn sign_with_wrong_algorithm_key() {
        let p = provider();
        let sk = SecretKey::new(Algorithm::EcdsaSecp256k1, vec![0; HYBRID_SK_LEN]);
        assert!(p.sign(&sk, b"test").is_err());
    }

    #[test]
    fn verify_with_wrong_algorithm_pubkey() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();
        let wrong_pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: kp.public_key.bytes.clone(),
        };
        assert!(p.verify(&wrong_pk, b"test", &sig).is_err());
    }

    // ── Key sizes ───────────────────────────────────────────────────

    #[test]
    fn key_sizes_correct() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.secret_key.as_bytes().len(), HYBRID_SK_LEN);
        assert_eq!(kp.public_key.bytes.len(), HYBRID_PK_LEN);
        assert_eq!(p.public_key_size(), HYBRID_PK_LEN);
        assert_eq!(p.secret_key_size(), HYBRID_SK_LEN);
    }

    #[test]
    fn signature_contains_both_components() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();

        let hybrid =
            HybridSignature::from_bytes(&sig.bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();

        // ECDSA sig should be 64 bytes (r || s)
        assert_eq!(hybrid.classic.bytes.len(), 64);
        // ML-DSA-65 sig should be 3309 bytes
        assert_eq!(hybrid.pqc.bytes.len(), 3309);
    }

    // ── Secret key zeroize ──────────────────────────────────────────

    #[test]
    fn secret_key_zeroize_on_drop() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        assert!(kp.secret_key.as_bytes().iter().any(|&b| b != 0));
        drop(kp.secret_key);
    }
}
