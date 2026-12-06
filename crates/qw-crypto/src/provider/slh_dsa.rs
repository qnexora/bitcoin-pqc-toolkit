use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey, Signature};

use super::CryptoProvider;

/// SLH-DSA (SPHINCS+) provider implementing FIPS 205.
///
/// Hash-based signature scheme — the most conservative PQC option.
/// Larger signatures but based on minimal security assumptions (hash functions only).
///
/// Supports:
/// - SLH-DSA-SHA2-128s (NIST level 1, smallest signatures in this family)
/// - SLH-DSA-SHA2-256s (NIST level 5, highest security)
pub struct SlhDsaProvider {
    algorithm: Algorithm,
}

impl SlhDsaProvider {
    /// Create a provider for the specified SLH-DSA parameter set.
    ///
    /// # Errors
    /// Returns `CryptoError::UnsupportedAlgorithm` if the algorithm is not supported.
    pub fn new(algorithm: Algorithm) -> Result<Self, CryptoError> {
        match algorithm {
            Algorithm::SlhDsaSha2128s | Algorithm::SlhDsaSha2256s => Ok(Self { algorithm }),
            other => Err(CryptoError::UnsupportedAlgorithm(format!(
                "{other} is not an SLH-DSA variant"
            ))),
        }
    }
}

// fips205 API is identical to fips204: trait-based KeyGen/Signer/Verifier/SerDes
macro_rules! impl_slh_dispatch {
    ($algo:expr, $module:ident, keygen) => {{
        use fips205::traits::{KeyGen, SerDes};
        use fips205::$module::KG;

        crate::entropy::validate_entropy_source()?;

        let (pk, sk) = KG::try_keygen()
            .map_err(|e| CryptoError::KeyGeneration(format!("SLH-DSA keygen failed: {e}")))?;

        Ok(KeyPair {
            public_key: PublicKey {
                algorithm: $algo,
                bytes: pk.into_bytes().to_vec(),
            },
            secret_key: SecretKey::new($algo, sk.into_bytes().to_vec()),
        })
    }};

    ($algo:expr, $module:ident, sign, $sk:expr, $msg:expr) => {{
        use fips205::traits::{SerDes, Signer};

        let sk_array: [u8; fips205::$module::SK_LEN] = $sk.as_bytes().try_into().map_err(|_| {
            CryptoError::Signing(format!(
                "invalid secret key length: expected {}, got {}",
                fips205::$module::SK_LEN,
                $sk.as_bytes().len()
            ))
        })?;

        let sk = fips205::$module::PrivateKey::try_from_bytes(&sk_array)
            .map_err(|e| CryptoError::Signing(format!("invalid secret key: {e}")))?;

        let sig = sk
            .try_sign($msg, &[], true)
            .map_err(|e| CryptoError::Signing(format!("SLH-DSA sign failed: {e}")))?;

        Ok(Signature {
            algorithm: $algo,
            bytes: sig.to_vec(),
        })
    }};

    ($algo:expr, $module:ident, verify, $pk:expr, $msg:expr, $sig:expr) => {{
        use fips205::traits::{SerDes, Verifier};

        let pk_array: [u8; fips205::$module::PK_LEN] =
            $pk.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::Verification(format!(
                    "invalid public key length: expected {}, got {}",
                    fips205::$module::PK_LEN,
                    $pk.bytes.len()
                ))
            })?;

        let pk = fips205::$module::PublicKey::try_from_bytes(&pk_array)
            .map_err(|e| CryptoError::Verification(format!("invalid public key: {e}")))?;

        let sig_array: [u8; fips205::$module::SIG_LEN] =
            $sig.bytes.as_slice().try_into().map_err(|_| {
                CryptoError::Verification(format!(
                    "invalid signature length: expected {}, got {}",
                    fips205::$module::SIG_LEN,
                    $sig.bytes.len()
                ))
            })?;

        Ok(pk.verify($msg, &sig_array, &[]))
    }};
}

macro_rules! dispatch_slh {
    ($self:expr, keygen) => {
        match $self.algorithm {
            Algorithm::SlhDsaSha2128s => {
                impl_slh_dispatch!($self.algorithm, slh_dsa_sha2_128s, keygen)
            }
            Algorithm::SlhDsaSha2256s => {
                impl_slh_dispatch!($self.algorithm, slh_dsa_sha2_256s, keygen)
            }
            _ => unreachable!(),
        }
    };
    ($self:expr, sign, $sk:expr, $msg:expr) => {
        match $self.algorithm {
            Algorithm::SlhDsaSha2128s => {
                impl_slh_dispatch!($self.algorithm, slh_dsa_sha2_128s, sign, $sk, $msg)
            }
            Algorithm::SlhDsaSha2256s => {
                impl_slh_dispatch!($self.algorithm, slh_dsa_sha2_256s, sign, $sk, $msg)
            }
            _ => unreachable!(),
        }
    };
    ($self:expr, verify, $pk:expr, $msg:expr, $sig:expr) => {
        match $self.algorithm {
            Algorithm::SlhDsaSha2128s => {
                impl_slh_dispatch!($self.algorithm, slh_dsa_sha2_128s, verify, $pk, $msg, $sig)
            }
            Algorithm::SlhDsaSha2256s => {
                impl_slh_dispatch!($self.algorithm, slh_dsa_sha2_256s, verify, $pk, $msg, $sig)
            }
            _ => unreachable!(),
        }
    };
}

impl CryptoProvider for SlhDsaProvider {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn generate_keypair(&self) -> Result<KeyPair, CryptoError> {
        dispatch_slh!(self, keygen)
    }

    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError> {
        if secret_key.algorithm() != self.algorithm {
            return Err(CryptoError::Signing(format!(
                "expected {} key, got {}",
                self.algorithm,
                secret_key.algorithm()
            )));
        }
        dispatch_slh!(self, sign, secret_key, message)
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
        dispatch_slh!(self, verify, public_key, message, signature)
    }

    fn public_key_size(&self) -> usize {
        match self.algorithm {
            Algorithm::SlhDsaSha2128s => fips205::slh_dsa_sha2_128s::PK_LEN,
            Algorithm::SlhDsaSha2256s => fips205::slh_dsa_sha2_256s::PK_LEN,
            _ => unreachable!(),
        }
    }

    fn secret_key_size(&self) -> usize {
        match self.algorithm {
            Algorithm::SlhDsaSha2128s => fips205::slh_dsa_sha2_128s::SK_LEN,
            Algorithm::SlhDsaSha2256s => fips205::slh_dsa_sha2_256s::SK_LEN,
            _ => unreachable!(),
        }
    }

    fn signature_size(&self) -> usize {
        match self.algorithm {
            Algorithm::SlhDsaSha2128s => fips205::slh_dsa_sha2_128s::SIG_LEN,
            Algorithm::SlhDsaSha2256s => fips205::slh_dsa_sha2_256s::SIG_LEN,
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_provider_valid() {
        assert!(SlhDsaProvider::new(Algorithm::SlhDsaSha2128s).is_ok());
        assert!(SlhDsaProvider::new(Algorithm::SlhDsaSha2256s).is_ok());
    }

    #[test]
    fn create_provider_invalid() {
        assert!(SlhDsaProvider::new(Algorithm::MlDsa65).is_err());
    }

    #[test]
    fn sign_verify_roundtrip_128s() {
        let p = SlhDsaProvider::new(Algorithm::SlhDsaSha2128s).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"SLH-DSA test").unwrap();
        assert!(p.verify(&kp.public_key, b"SLH-DSA test", &sig).unwrap());
    }

    #[test]
    fn sign_verify_roundtrip_256s() {
        let p = SlhDsaProvider::new(Algorithm::SlhDsaSha2256s).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"SLH-DSA 256s").unwrap();
        assert!(p.verify(&kp.public_key, b"SLH-DSA 256s", &sig).unwrap());
    }

    #[test]
    fn wrong_message_rejected() {
        let p = SlhDsaProvider::new(Algorithm::SlhDsaSha2128s).unwrap();
        let kp = p.generate_keypair().unwrap();
        let sig = p.sign(&kp.secret_key, b"message A").unwrap();
        assert!(!p.verify(&kp.public_key, b"message B", &sig).unwrap());
    }

    #[test]
    fn wrong_key_rejected() {
        let p = SlhDsaProvider::new(Algorithm::SlhDsaSha2128s).unwrap();
        let kp1 = p.generate_keypair().unwrap();
        let kp2 = p.generate_keypair().unwrap();
        let sig = p.sign(&kp1.secret_key, b"test").unwrap();
        assert!(!p.verify(&kp2.public_key, b"test", &sig).unwrap());
    }

    #[test]
    fn key_sizes_128s() {
        let p = SlhDsaProvider::new(Algorithm::SlhDsaSha2128s).unwrap();
        let kp = p.generate_keypair().unwrap();
        assert_eq!(kp.public_key.bytes.len(), 32);
        assert_eq!(kp.secret_key.as_bytes().len(), 64);
        assert_eq!(p.signature_size(), 7856);
    }

    #[test]
    fn algorithm_mismatch_rejected() {
        let p = SlhDsaProvider::new(Algorithm::SlhDsaSha2128s).unwrap();
        let sk = SecretKey::new(Algorithm::MlDsa65, vec![0; 64]);
        assert!(p.sign(&sk, b"test").is_err());
    }
}
