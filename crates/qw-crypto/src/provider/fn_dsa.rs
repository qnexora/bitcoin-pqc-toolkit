use fn_dsa::{KeyPairGenerator, SigningKey, VerifyingKey};
use rand_core::OsRng;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey, Signature};

use super::CryptoProvider;

/// FN-DSA (Falcon) provider implementing FIPS 206 draft.
///
/// Lattice-based signature scheme with compact signatures.
/// WARNING: FIPS 206 is not yet finalized — key encodings may change.
///
/// Supports:
/// - FN-DSA-512 (NIST level 1)
/// - FN-DSA-1024 (NIST level 5)
pub struct FnDsaProvider {
    algorithm: Algorithm,
    logn: u32,
}

impl FnDsaProvider {
    /// Create a provider for the specified FN-DSA parameter set.
    ///
    /// # Errors
    /// Returns `CryptoError::UnsupportedAlgorithm` if not FN-DSA-512 or FN-DSA-1024.
    pub fn new(algorithm: Algorithm) -> Result<Self, CryptoError> {
        let logn = match algorithm {
            Algorithm::FnDsa512 => fn_dsa::FN_DSA_LOGN_512,
            Algorithm::FnDsa1024 => fn_dsa::FN_DSA_LOGN_1024,
            other => {
                return Err(CryptoError::UnsupportedAlgorithm(format!(
                    "{other} is not an FN-DSA variant"
                )));
            }
        };
        Ok(Self { algorithm, logn })
    }

    fn sign_key_size(&self) -> usize {
        fn_dsa::sign_key_size(self.logn)
    }

    fn vrfy_key_size(&self) -> usize {
        fn_dsa::vrfy_key_size(self.logn)
    }

    fn sig_size(&self) -> usize {
        fn_dsa::signature_size(self.logn)
    }
}

impl CryptoProvider for FnDsaProvider {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn generate_keypair(&self) -> Result<KeyPair, CryptoError> {
        crate::entropy::validate_entropy_source()?;

        let mut sk_buf = vec![0u8; self.sign_key_size()];
        let mut pk_buf = vec![0u8; self.vrfy_key_size()];

        let mut kg = fn_dsa::KeyPairGeneratorStandard::default();
        kg.keygen(self.logn, &mut OsRng, &mut sk_buf, &mut pk_buf);

        Ok(KeyPair {
            public_key: PublicKey {
                algorithm: self.algorithm,
                bytes: pk_buf,
            },
            secret_key: SecretKey::new(self.algorithm, sk_buf),
        })
    }

    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError> {
        if secret_key.algorithm() != self.algorithm {
            return Err(CryptoError::Signing(format!(
                "expected {} key, got {}",
                self.algorithm,
                secret_key.algorithm()
            )));
        }

        let mut sk = fn_dsa::SigningKeyStandard::decode(secret_key.as_bytes())
            .ok_or_else(|| CryptoError::Signing("failed to decode FN-DSA signing key".into()))?;

        let mut sig_buf = vec![0u8; self.sig_size()];
        sk.sign(
            &mut OsRng,
            &fn_dsa::DOMAIN_NONE,
            &fn_dsa::HASH_ID_RAW,
            message,
            &mut sig_buf,
        );

        Ok(Signature {
            algorithm: self.algorithm,
            bytes: sig_buf,
        })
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

        let vk = fn_dsa::VerifyingKeyStandard::decode(&public_key.bytes).ok_or_else(|| {
            CryptoError::Verification("failed to decode FN-DSA verifying key".into())
        })?;

        Ok(vk.verify(
            &signature.bytes,
            &fn_dsa::DOMAIN_NONE,
            &fn_dsa::HASH_ID_RAW,
            message,
        ))
    }

    fn public_key_size(&self) -> usize {
        self.vrfy_key_size()
    }

    fn secret_key_size(&self) -> usize {
        self.sign_key_size()
    }

    fn signature_size(&self) -> usize {
        self.sig_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_provider_valid() {
        assert!(FnDsaProvider::new(Algorithm::FnDsa512).is_ok());
        assert!(FnDsaProvider::new(Algorithm::FnDsa1024).is_ok());
    }

    #[test]
    fn create_provider_invalid() {
        assert!(FnDsaProvider::new(Algorithm::MlDsa65).is_err());
    }

    #[test]
    fn sign_verify_roundtrip_512() {
        let p = FnDsaProvider::new(Algorithm::FnDsa512).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"FN-DSA-512 test").unwrap();
        assert!(p.verify(&kp.public_key, b"FN-DSA-512 test", &sig).unwrap());
    }

    #[test]
    fn sign_verify_roundtrip_1024() {
        let p = FnDsaProvider::new(Algorithm::FnDsa1024).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"FN-DSA-1024 test").unwrap();
        assert!(p.verify(&kp.public_key, b"FN-DSA-1024 test", &sig).unwrap());
    }

    #[test]
    fn wrong_message_rejected() {
        let p = FnDsaProvider::new(Algorithm::FnDsa512).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"message A").unwrap();
        assert!(!p.verify(&kp.public_key, b"message B", &sig).unwrap());
    }

    #[test]
    fn wrong_key_rejected() {
        let p = FnDsaProvider::new(Algorithm::FnDsa512).unwrap();
        let kp1 = p.generate_keypair().unwrap();
        let kp2 = p.generate_keypair().unwrap();
        let sig = p.sign(&kp1.secret_key, b"test").unwrap();
        assert!(!p.verify(&kp2.public_key, b"test", &sig).unwrap());
    }

    #[test]
    fn empty_message() {
        let p = FnDsaProvider::new(Algorithm::FnDsa512).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"").unwrap();
        assert!(p.verify(&kp.public_key, b"", &sig).unwrap());
    }

    #[test]
    fn algorithm_mismatch_rejected() {
        let p = FnDsaProvider::new(Algorithm::FnDsa512).unwrap();
        let sk = SecretKey::new(Algorithm::MlDsa65, vec![0; 100]);
        assert!(p.sign(&sk, b"test").is_err());
    }

    #[test]
    fn key_sizes_512() {
        let p = FnDsaProvider::new(Algorithm::FnDsa512).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.public_key.bytes.len(), p.public_key_size());
        assert_eq!(kp.secret_key.as_bytes().len(), p.secret_key_size());
    }

    #[test]
    fn key_sizes_1024() {
        let p = FnDsaProvider::new(Algorithm::FnDsa1024).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.public_key.bytes.len(), p.public_key_size());
        assert_eq!(kp.secret_key.as_bytes().len(), p.secret_key_size());
    }
}
