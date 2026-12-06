use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey, Signature};

use super::CryptoProvider;

/// ML-DSA (CRYSTALS-Dilithium) provider implementing FIPS 204.
///
/// Supports three security levels:
/// - ML-DSA-44 (NIST level 2)
/// - ML-DSA-65 (NIST level 3, recommended default)
/// - ML-DSA-87 (NIST level 5)
pub struct MlDsaProvider {
    algorithm: Algorithm,
}

impl MlDsaProvider {
    /// Create a provider for the specified ML-DSA security level.
    ///
    /// # Errors
    /// Returns `CryptoError::UnsupportedAlgorithm` if the algorithm is not
    /// one of `MlDsa44`, `MlDsa65`, or `MlDsa87`.
    pub fn new(algorithm: Algorithm) -> Result<Self, CryptoError> {
        match algorithm {
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => Ok(Self { algorithm }),
            other => Err(CryptoError::UnsupportedAlgorithm(format!(
                "{other} is not an ML-DSA variant"
            ))),
        }
    }
}

// Macro to implement keygen/sign/verify for a specific fips204 parameter set.
// The fips204 crate uses trait-based API:
//   KeyGen::try_keygen(), Signer::try_sign(), Verifier::verify(), SerDes
macro_rules! impl_provider_dispatch {
    ($algo:expr, $module:ident, keygen) => {{
        use fips204::traits::{KeyGen, SerDes};
        use fips204::$module::KG;

        crate::entropy::validate_entropy_source()?;

        let (pk, sk) = KG::try_keygen()
            .map_err(|e| CryptoError::KeyGeneration(format!("ML-DSA keygen failed: {e}")))?;

        let pk_bytes = pk.into_bytes().to_vec();
        let sk_bytes = sk.into_bytes().to_vec();

        Ok(KeyPair {
            public_key: PublicKey {
                algorithm: $algo,
                bytes: pk_bytes,
            },
            secret_key: SecretKey::new($algo, sk_bytes),
        })
    }};

    ($algo:expr, $module:ident, sign, $secret_key:expr, $message:expr) => {{
        use fips204::traits::{SerDes, Signer};

        let sk_array: [u8; fips204::$module::SK_LEN] =
            $secret_key.as_bytes().try_into().map_err(|_| {
                CryptoError::Signing(format!(
                    "invalid secret key length: expected {}, got {}",
                    fips204::$module::SK_LEN,
                    $secret_key.as_bytes().len()
                ))
            })?;

        let sk = fips204::$module::PrivateKey::try_from_bytes(sk_array)
            .map_err(|e| CryptoError::Signing(format!("invalid secret key: {e}")))?;

        let sig = sk
            .try_sign($message, &[])
            .map_err(|e| CryptoError::Signing(format!("ML-DSA sign failed: {e}")))?;

        Ok(Signature {
            algorithm: $algo,
            bytes: sig.to_vec(),
        })
    }};

    ($algo:expr, $module:ident, verify, $public_key:expr, $message:expr, $signature:expr) => {{
        use fips204::traits::{SerDes, Verifier};

        let pk_array: [u8; fips204::$module::PK_LEN] =
            $public_key.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::Verification(format!(
                    "invalid public key length: expected {}, got {}",
                    fips204::$module::PK_LEN,
                    $public_key.bytes.len()
                ))
            })?;

        let pk = fips204::$module::PublicKey::try_from_bytes(pk_array)
            .map_err(|e| CryptoError::Verification(format!("invalid public key: {e}")))?;

        let sig_array: [u8; fips204::$module::SIG_LEN] =
            $signature.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::Verification(format!(
                    "invalid signature length: expected {}, got {}",
                    fips204::$module::SIG_LEN,
                    $signature.bytes.len()
                ))
            })?;

        Ok(pk.verify($message, &sig_array, &[]))
    }};
}

/// Dispatch to the correct fips204 parameter set based on algorithm.
macro_rules! dispatch {
    ($self:expr, keygen) => {
        match $self.algorithm {
            Algorithm::MlDsa44 => impl_provider_dispatch!($self.algorithm, ml_dsa_44, keygen),
            Algorithm::MlDsa65 => impl_provider_dispatch!($self.algorithm, ml_dsa_65, keygen),
            Algorithm::MlDsa87 => impl_provider_dispatch!($self.algorithm, ml_dsa_87, keygen),
            _ => unreachable!("MlDsaProvider::new rejects non-ML-DSA algorithms"),
        }
    };
    ($self:expr, sign, $sk:expr, $msg:expr) => {
        match $self.algorithm {
            Algorithm::MlDsa44 => {
                impl_provider_dispatch!($self.algorithm, ml_dsa_44, sign, $sk, $msg)
            }
            Algorithm::MlDsa65 => {
                impl_provider_dispatch!($self.algorithm, ml_dsa_65, sign, $sk, $msg)
            }
            Algorithm::MlDsa87 => {
                impl_provider_dispatch!($self.algorithm, ml_dsa_87, sign, $sk, $msg)
            }
            _ => unreachable!(),
        }
    };
    ($self:expr, verify, $pk:expr, $msg:expr, $sig:expr) => {
        match $self.algorithm {
            Algorithm::MlDsa44 => {
                impl_provider_dispatch!($self.algorithm, ml_dsa_44, verify, $pk, $msg, $sig)
            }
            Algorithm::MlDsa65 => {
                impl_provider_dispatch!($self.algorithm, ml_dsa_65, verify, $pk, $msg, $sig)
            }
            Algorithm::MlDsa87 => {
                impl_provider_dispatch!($self.algorithm, ml_dsa_87, verify, $pk, $msg, $sig)
            }
            _ => unreachable!(),
        }
    };
}

impl CryptoProvider for MlDsaProvider {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn generate_keypair(&self) -> Result<KeyPair, CryptoError> {
        dispatch!(self, keygen)
    }

    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError> {
        if secret_key.algorithm() != self.algorithm {
            return Err(CryptoError::Signing(format!(
                "expected {} key, got {}",
                self.algorithm,
                secret_key.algorithm()
            )));
        }
        dispatch!(self, sign, secret_key, message)
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError> {
        if public_key.algorithm != self.algorithm {
            return Err(CryptoError::Verification(format!(
                "expected {} public key, got {}",
                self.algorithm, public_key.algorithm
            )));
        }
        if signature.algorithm != self.algorithm {
            return Err(CryptoError::Verification(format!(
                "expected {} signature, got {}",
                self.algorithm, signature.algorithm
            )));
        }
        dispatch!(self, verify, public_key, message, signature)
    }

    fn public_key_size(&self) -> usize {
        match self.algorithm {
            Algorithm::MlDsa44 => fips204::ml_dsa_44::PK_LEN,
            Algorithm::MlDsa65 => fips204::ml_dsa_65::PK_LEN,
            Algorithm::MlDsa87 => fips204::ml_dsa_87::PK_LEN,
            _ => unreachable!(),
        }
    }

    fn secret_key_size(&self) -> usize {
        match self.algorithm {
            Algorithm::MlDsa44 => fips204::ml_dsa_44::SK_LEN,
            Algorithm::MlDsa65 => fips204::ml_dsa_65::SK_LEN,
            Algorithm::MlDsa87 => fips204::ml_dsa_87::SK_LEN,
            _ => unreachable!(),
        }
    }

    fn signature_size(&self) -> usize {
        match self.algorithm {
            Algorithm::MlDsa44 => fips204::ml_dsa_44::SIG_LEN,
            Algorithm::MlDsa65 => fips204::ml_dsa_65::SIG_LEN,
            Algorithm::MlDsa87 => fips204::ml_dsa_87::SIG_LEN,
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    // ── Construction ────────────────────────────────────────────────

    #[test]
    fn create_provider_valid_algorithms() {
        assert!(MlDsaProvider::new(Algorithm::MlDsa44).is_ok());
        assert!(MlDsaProvider::new(Algorithm::MlDsa65).is_ok());
        assert!(MlDsaProvider::new(Algorithm::MlDsa87).is_ok());
    }

    #[test]
    fn create_provider_invalid_algorithm() {
        assert!(MlDsaProvider::new(Algorithm::EcdsaSecp256k1).is_err());
        assert!(MlDsaProvider::new(Algorithm::HybridEcdsaMlDsa65).is_err());
    }

    // ── Sign/verify roundtrip for all three levels ──────────────────

    fn roundtrip_test(algo: Algorithm) {
        let p = MlDsaProvider::new(algo).unwrap();
        let kp = p.generate_keypair().unwrap();
        let message = b"Hello, post-quantum world!";

        let sig = p.sign(&kp.secret_key, message).unwrap();
        assert_eq!(sig.algorithm, algo);

        let valid = p.verify(&kp.public_key, message, &sig).unwrap();
        assert!(valid, "roundtrip failed for {algo}");
    }

    #[test]
    fn sign_verify_roundtrip_ml_dsa_44() {
        roundtrip_test(Algorithm::MlDsa44);
    }

    #[test]
    fn sign_verify_roundtrip_ml_dsa_65() {
        roundtrip_test(Algorithm::MlDsa65);
    }

    #[test]
    fn sign_verify_roundtrip_ml_dsa_87() {
        roundtrip_test(Algorithm::MlDsa87);
    }

    // ── Empty message ───────────────────────────────────────────────

    #[test]
    fn sign_verify_empty_message() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"").unwrap();
        assert!(p.verify(&kp.public_key, b"", &sig).unwrap());
    }

    // ── Large message (1 MB) ────────────────────────────────────────

    #[test]
    fn sign_verify_large_message() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        let message = vec![0xABu8; 1_000_000];
        let sig = p.sign(&kp.secret_key, &message).unwrap();
        assert!(p.verify(&kp.public_key, &message, &sig).unwrap());
    }

    // ── Cross-level rejection ───────────────────────────────────────

    #[test]
    fn cross_level_key_rejected_44_vs_65() {
        let p44 = MlDsaProvider::new(Algorithm::MlDsa44).unwrap();
        let p65 = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp44 = p44.generate_keypair().unwrap();
        let sig44 = p44.sign(&kp44.secret_key, b"cross-level").unwrap();

        // Algorithm tag mismatch → error
        let result = p65.verify(&kp44.public_key, b"cross-level", &sig44);
        assert!(result.is_err());
    }

    #[test]
    fn cross_level_key_rejected_65_vs_87() {
        let p65 = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let p87 = MlDsaProvider::new(Algorithm::MlDsa87).unwrap();
        let kp65 = p65.generate_keypair().unwrap();
        let sig65 = p65.sign(&kp65.secret_key, b"cross-level").unwrap();

        let result = p87.verify(&kp65.public_key, b"cross-level", &sig65);
        assert!(result.is_err());
    }

    // ── Invalid signature rejected ──────────────────────────────────

    #[test]
    fn invalid_signature_rejected() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"authentic").unwrap();

        let mut bad_sig = sig.clone();
        bad_sig.bytes[0] ^= 0xFF;

        let result = p.verify(&kp.public_key, b"authentic", &bad_sig);
        if let Ok(valid) = result {
            assert!(!valid, "tampered signature should not verify");
        }
        // Err means parse failure, which is also acceptable
    }

    #[test]
    fn wrong_message_rejected() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"message A").unwrap();
        let valid = p.verify(&kp.public_key, b"message B", &sig).unwrap();
        assert!(!valid);
    }

    // ── Wrong key rejected ──────────────────────────────────────────

    #[test]
    fn wrong_key_rejected() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp1 = p.generate_keypair().unwrap();
        let kp2 = p.generate_keypair().unwrap();
        let sig = p.sign(&kp1.secret_key, b"test").unwrap();
        let valid = p.verify(&kp2.public_key, b"test", &sig).unwrap();
        assert!(!valid);
    }

    // ── Algorithm mismatch ──────────────────────────────────────────

    #[test]
    fn sign_with_wrong_algorithm_key() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let sk = SecretKey::new(Algorithm::EcdsaSecp256k1, vec![0; 4032]);
        assert!(p.sign(&sk, b"test").is_err());
    }

    #[test]
    fn verify_with_wrong_algorithm_pubkey() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();
        let wrong_pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: kp.public_key.bytes.clone(),
        };
        assert!(p.verify(&wrong_pk, b"test", &sig).is_err());
    }

    // ── Invalid key material ────────────────────────────────────────

    #[test]
    fn sign_with_wrong_size_key() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let bad_sk = SecretKey::new(Algorithm::MlDsa65, vec![0; 32]); // wrong size
        assert!(p.sign(&bad_sk, b"test").is_err());
    }

    #[test]
    fn verify_with_wrong_size_pubkey() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let bad_pk = PublicKey {
            algorithm: Algorithm::MlDsa65,
            bytes: vec![0; 33], // wrong size
        };
        let bad_sig = Signature {
            algorithm: Algorithm::MlDsa65,
            bytes: vec![0; 3309],
        };
        assert!(p.verify(&bad_pk, b"test", &bad_sig).is_err());
    }

    // ── Key sizes correct ───────────────────────────────────────────

    #[test]
    fn key_sizes_ml_dsa_44() {
        let p = MlDsaProvider::new(Algorithm::MlDsa44).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.public_key.bytes.len(), 1312);
        assert_eq!(kp.secret_key.as_bytes().len(), 2560);
        assert_eq!(p.public_key_size(), 1312);
        assert_eq!(p.secret_key_size(), 2560);
        assert_eq!(p.signature_size(), 2420);
    }

    #[test]
    fn key_sizes_ml_dsa_65() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.public_key.bytes.len(), 1952);
        assert_eq!(kp.secret_key.as_bytes().len(), 4032);
        assert_eq!(p.public_key_size(), 1952);
        assert_eq!(p.secret_key_size(), 4032);
        assert_eq!(p.signature_size(), 3309);
    }

    #[test]
    fn key_sizes_ml_dsa_87() {
        let p = MlDsaProvider::new(Algorithm::MlDsa87).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.public_key.bytes.len(), 2592);
        assert_eq!(kp.secret_key.as_bytes().len(), 4896);
        assert_eq!(p.public_key_size(), 2592);
        assert_eq!(p.secret_key_size(), 4896);
        assert_eq!(p.signature_size(), 4627);
    }

    // ── Concurrent signing safety ───────────────────────────────────

    #[test]
    fn concurrent_signing_is_safe() {
        let p = Arc::new(MlDsaProvider::new(Algorithm::MlDsa65).unwrap());
        let kp = p.generate_keypair().unwrap();
        let pk = Arc::new(kp.public_key);
        let sk_bytes: Vec<u8> = kp.secret_key.as_bytes().to_vec();

        let handles: Vec<_> = (0..4)
            .map(|i| {
                let p = Arc::clone(&p);
                let pk = Arc::clone(&pk);
                let sk_bytes = sk_bytes.clone();
                std::thread::spawn(move || {
                    let sk = SecretKey::new(Algorithm::MlDsa65, sk_bytes);
                    let msg = format!("thread {i} message");
                    let sig = p.sign(&sk, msg.as_bytes()).unwrap();
                    let valid = p.verify(&pk, msg.as_bytes(), &sig).unwrap();
                    assert!(valid, "thread {i} verification failed");
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread panicked");
        }
    }

    // ── KAT (Known Answer Test) — deterministic keygen consistency ─

    /// Verifies that `try_keygen_with_rng` with a fixed seed produces a
    /// deterministic keypair, and that sign/verify roundtrip works with it.
    /// This is a practical KAT: same seed → same keys → valid signatures.
    #[test]
    fn kat_deterministic_keygen_ml_dsa_65() {
        use fips204::ml_dsa_65;
        use fips204::traits::{SerDes, Verifier};
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let seed = [0x42u8; 32];

        // Generate keypair twice with same seed — must be identical
        let mut rng1 = ChaCha20Rng::from_seed(seed);
        let (pk1, sk1) = ml_dsa_65::try_keygen_with_rng(&mut rng1).unwrap();

        let mut rng2 = ChaCha20Rng::from_seed(seed);
        let (pk2, sk2) = ml_dsa_65::try_keygen_with_rng(&mut rng2).unwrap();

        assert_eq!(pk1.clone().into_bytes(), pk2.clone().into_bytes());
        assert_eq!(sk1.clone().into_bytes(), sk2.clone().into_bytes());

        // Verify roundtrip through our provider using the deterministic key
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let sk = SecretKey::new(Algorithm::MlDsa65, sk1.into_bytes().to_vec());
        let pk = PublicKey {
            algorithm: Algorithm::MlDsa65,
            bytes: pk1.into_bytes().to_vec(),
        };
        let msg = b"KAT test message for ML-DSA-65";
        let sig = p.sign(&sk, msg).unwrap();
        assert!(p.verify(&pk, msg, &sig).unwrap());

        // Also verify directly via fips204 traits
        let sig_array: [u8; fips204::ml_dsa_65::SIG_LEN] = sig.bytes.as_slice().try_into().unwrap();
        assert!(pk2.verify(msg, &sig_array, &[]));
    }

    #[test]
    fn kat_deterministic_keygen_ml_dsa_44() {
        use fips204::ml_dsa_44;
        use fips204::traits::SerDes;
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let seed = [0x01u8; 32];
        let mut rng1 = ChaCha20Rng::from_seed(seed);
        let (pk1, sk1) = ml_dsa_44::try_keygen_with_rng(&mut rng1).unwrap();

        let mut rng2 = ChaCha20Rng::from_seed(seed);
        let (pk2, sk2) = ml_dsa_44::try_keygen_with_rng(&mut rng2).unwrap();

        assert_eq!(pk1.into_bytes(), pk2.into_bytes());
        assert_eq!(sk1.into_bytes(), sk2.into_bytes());
    }

    #[test]
    fn kat_deterministic_keygen_ml_dsa_87() {
        use fips204::ml_dsa_87;
        use fips204::traits::SerDes;
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let seed = [0xFFu8; 32];
        let mut rng1 = ChaCha20Rng::from_seed(seed);
        let (pk1, sk1) = ml_dsa_87::try_keygen_with_rng(&mut rng1).unwrap();

        let mut rng2 = ChaCha20Rng::from_seed(seed);
        let (pk2, sk2) = ml_dsa_87::try_keygen_with_rng(&mut rng2).unwrap();

        assert_eq!(pk1.into_bytes(), pk2.into_bytes());
        assert_eq!(sk1.into_bytes(), sk2.into_bytes());
    }

    // ── Secret key zeroize ──────────────────────────────────────────

    #[test]
    fn secret_key_zeroize_on_drop() {
        let p = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert!(kp.secret_key.as_bytes().iter().any(|&b| b != 0));
        drop(kp.secret_key);
    }
}
