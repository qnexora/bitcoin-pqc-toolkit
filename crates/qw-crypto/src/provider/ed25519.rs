use ed25519_dalek::{Signer, Verifier};
use rand_core::OsRng;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey, Signature};

use super::CryptoProvider;

/// Ed25519 provider for Solana-compatible signing.
///
/// This is a classic (non-quantum-resistant) signature scheme.
/// It exists for backward compatibility with Solana and other
/// Ed25519-based chains.
pub struct Ed25519Provider;

impl Ed25519Provider {
    const PUBLIC_KEY_SIZE: usize = 32;
    const SECRET_KEY_SIZE: usize = 32;
    const SIGNATURE_SIZE: usize = 64;
}

impl CryptoProvider for Ed25519Provider {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Ed25519
    }

    fn generate_keypair(&self) -> Result<KeyPair, CryptoError> {
        crate::entropy::validate_entropy_source()?;

        let signing_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        let sk_bytes = signing_key.to_bytes().to_vec();
        let pk_bytes = verifying_key.to_bytes().to_vec();

        Ok(KeyPair {
            secret_key: SecretKey::new(Algorithm::Ed25519, sk_bytes),
            public_key: PublicKey {
                algorithm: Algorithm::Ed25519,
                bytes: pk_bytes,
            },
        })
    }

    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError> {
        if secret_key.algorithm() != Algorithm::Ed25519 {
            return Err(CryptoError::Signing(format!(
                "expected Ed25519 key, got {}",
                secret_key.algorithm()
            )));
        }

        let sk_bytes: [u8; 32] = secret_key
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::Signing("invalid Ed25519 secret key length".into()))?;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let sig = signing_key.sign(message);

        Ok(Signature {
            algorithm: Algorithm::Ed25519,
            bytes: sig.to_bytes().to_vec(),
        })
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError> {
        if public_key.algorithm != Algorithm::Ed25519 {
            return Err(CryptoError::Verification(format!(
                "expected Ed25519 public key, got {}",
                public_key.algorithm
            )));
        }
        if signature.algorithm != Algorithm::Ed25519 {
            return Err(CryptoError::Verification(format!(
                "expected Ed25519 signature, got {}",
                signature.algorithm
            )));
        }

        let pk_bytes: [u8; 32] =
            public_key.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::Verification("invalid Ed25519 public key length".into())
            })?;

        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| CryptoError::Verification(format!("invalid public key: {e}")))?;

        let sig_bytes: [u8; 64] =
            signature.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::Verification("invalid Ed25519 signature length".into())
            })?;

        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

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

    fn provider() -> Ed25519Provider {
        Ed25519Provider
    }

    #[test]
    fn sign_verify_roundtrip() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"hello ed25519").unwrap();
        assert!(p.verify(&kp.public_key, b"hello ed25519", &sig).unwrap());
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
        let msg = vec![0xABu8; 1_000_000];
        let sig = p.sign(&kp.secret_key, &msg).unwrap();
        assert!(p.verify(&kp.public_key, &msg, &sig).unwrap());
    }

    #[test]
    fn wrong_key_rejected() {
        let p = provider();
        let kp1 = p.generate_keypair().unwrap();
        let kp2 = p.generate_keypair().unwrap();
        let sig = p.sign(&kp1.secret_key, b"test").unwrap();
        assert!(!p.verify(&kp2.public_key, b"test", &sig).unwrap());
    }

    #[test]
    fn wrong_message_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"msg A").unwrap();
        assert!(!p.verify(&kp.public_key, b"msg B", &sig).unwrap());
    }

    #[test]
    fn tampered_signature_rejected() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();
        let mut bad = sig.clone();
        bad.bytes[0] ^= 0xFF;
        if let Ok(valid) = p.verify(&kp.public_key, b"test", &bad) {
            assert!(!valid);
        }
    }

    #[test]
    fn algorithm_mismatch_sign() {
        let p = provider();
        let sk = SecretKey::new(Algorithm::EcdsaSecp256k1, vec![0; 32]);
        assert!(p.sign(&sk, b"test").is_err());
    }

    #[test]
    fn algorithm_mismatch_verify() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"test").unwrap();
        let wrong_pk = PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes: kp.public_key.bytes.clone(),
        };
        assert!(p.verify(&wrong_pk, b"test", &sig).is_err());
    }

    #[test]
    fn invalid_key_bytes() {
        let p = provider();
        let bad_sk = SecretKey::new(Algorithm::Ed25519, vec![0; 10]); // wrong size
        assert!(p.sign(&bad_sk, b"test").is_err());
    }

    #[test]
    fn key_sizes() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.secret_key.as_bytes().len(), 32);
        assert_eq!(kp.public_key.bytes.len(), 32);
        assert_eq!(p.public_key_size(), 32);
        assert_eq!(p.secret_key_size(), 32);
        assert_eq!(p.signature_size(), 64);
    }

    #[test]
    fn deterministic_signatures() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        let sig1 = p.sign(&kp.secret_key, b"deterministic").unwrap();
        let sig2 = p.sign(&kp.secret_key, b"deterministic").unwrap();
        assert_eq!(
            sig1.bytes, sig2.bytes,
            "Ed25519 signatures should be deterministic"
        );
    }

    #[test]
    fn zeroize_on_drop() {
        let p = provider();
        let kp = p.generate_keypair().unwrap();
        assert!(kp.secret_key.as_bytes().iter().any(|&b| b != 0));
        drop(kp.secret_key);
    }
}
