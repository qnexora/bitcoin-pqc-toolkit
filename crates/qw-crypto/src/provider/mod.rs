pub mod ecdsa;
pub mod ed25519;
pub mod fn_dsa;
pub mod hybrid;
pub mod ml_dsa;
pub mod slh_dsa;

use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey, Signature};

/// Core trait for all cryptographic providers (classic and PQC).
pub trait CryptoProvider: Send + Sync {
    /// Returns the algorithm this provider implements.
    fn algorithm(&self) -> qw_common::algorithm::Algorithm;

    /// Generate a new key pair.
    ///
    /// # Errors
    /// Returns `CryptoError::KeyGeneration` if key generation fails.
    fn generate_keypair(&self) -> Result<KeyPair, CryptoError>;

    /// Sign a message with the given secret key.
    ///
    /// # Errors
    /// Returns `CryptoError::Signing` if signing fails.
    fn sign(&self, secret_key: &SecretKey, message: &[u8]) -> Result<Signature, CryptoError>;

    /// Verify a signature against a message and public key.
    ///
    /// # Errors
    /// Returns `CryptoError::Verification` if the verification process itself fails
    /// (not if the signature is simply invalid — that returns `Ok(false)`).
    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<bool, CryptoError>;

    /// Returns the public key size in bytes.
    fn public_key_size(&self) -> usize;

    /// Returns the secret key size in bytes.
    fn secret_key_size(&self) -> usize;

    /// Returns the signature size in bytes.
    fn signature_size(&self) -> usize;
}
