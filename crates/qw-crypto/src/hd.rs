//! BIP-32 / BIP-44 hierarchical-deterministic key derivation for secp256k1.
//!
//! A BIP-39 mnemonic (or its 64-byte seed) is turned into a *deterministic*
//! ECDSA keypair: importing the same mnemonic always reproduces the same key.
//! The HD math (HMAC-SHA512 chain-code expansion, hardened/normal child
//! derivation, scalar addition mod n) is delegated entirely to the audited
//! [`bip32`] crate — per project crypto rules we never re-implement primitives.
//! `bip32`'s `secp256k1` feature is backed by the pure-Rust `k256` crate (the
//! same one [`crate::provider::ecdsa`] uses), so derived keys are byte-for-byte
//! interchangeable with [`crate::provider::ecdsa::EcdsaProvider`] output.

use bip32::{DerivationPath, XPrv};
use k256::ecdsa::VerifyingKey;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey};

use crate::keystore::mnemonic_to_seed;

/// Default BIP-44 derivation path for ECDSA accounts: `m/44'/0'/0'/0/0`
/// (coin type 0 = Bitcoin, account 0, external chain, first address). The
/// stored keystore holds the raw secp256k1 keypair; the chain-specific address
/// is rendered later from the public key.
pub const DEFAULT_ECDSA_DERIVATION_PATH: &str = "m/44'/0'/0'/0/0";

/// Derive a deterministic secp256k1 keypair from a 64-byte BIP-39 `seed` along
/// the BIP-32 `path` (e.g. `m/44'/0'/0'/0/0`).
///
/// The returned [`KeyPair`] is encoded identically to
/// [`crate::provider::ecdsa::EcdsaProvider::generate_keypair`]: a 32-byte secret
/// scalar and a 33-byte compressed SEC1 public key.
///
/// # Errors
/// Returns [`CryptoError::InvalidKeyMaterial`] if `path` is malformed or the
/// derivation produces an invalid (e.g. zero) child key.
pub fn derive_ecdsa_keypair_from_seed(seed: &[u8], path: &str) -> Result<KeyPair, CryptoError> {
    let path: DerivationPath = path
        .parse()
        .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid derivation path: {e}")))?;

    let xprv = XPrv::derive_from_path(seed, &path)
        .map_err(|e| CryptoError::InvalidKeyMaterial(format!("HD derivation failed: {e}")))?;

    let signing_key = xprv.private_key();
    let verifying_key = VerifyingKey::from(signing_key);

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

/// Derive a deterministic secp256k1 keypair from a BIP-39 `mnemonic_phrase`
/// (with optional `passphrase`) along the BIP-32 `path`.
///
/// Convenience wrapper over [`mnemonic_to_seed`] + [`derive_ecdsa_keypair_from_seed`];
/// the same mnemonic, passphrase and path always reproduce the same key.
///
/// # Errors
/// Returns [`CryptoError::InvalidKeyMaterial`] if the mnemonic or path is
/// invalid.
pub fn derive_ecdsa_keypair_from_mnemonic(
    mnemonic_phrase: &str,
    passphrase: &str,
    path: &str,
) -> Result<KeyPair, CryptoError> {
    let seed = mnemonic_to_seed(mnemonic_phrase, passphrase)?;
    derive_ecdsa_keypair_from_seed(&seed, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::CryptoProvider;
    use crate::provider::ecdsa::EcdsaProvider;
    use qw_common::algorithm::Algorithm;

    // Canonical industry test vector: the all-`abandon … about` mnemonic
    // (BIP-39 zero-entropy). The ETH BIP-44 path `m/44'/60'/0'/0/0` yields a
    // widely published private key (MetaMask / Trezor / Ganache). Asserting it
    // proves our derivation matches the ecosystem, not merely that it is
    // self-consistent.
    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const ETH_PATH: &str = "m/44'/60'/0'/0/0";
    const ETH_EXPECTED_SK_HEX: &str =
        "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727";

    fn sk_hex(kp: &qw_common::types::KeyPair) -> String {
        use std::fmt::Write;
        kp.secret_key
            .as_bytes()
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }

    #[test]
    fn matches_canonical_bip44_eth_vector() {
        let kp = derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", ETH_PATH).unwrap();
        assert_eq!(sk_hex(&kp), ETH_EXPECTED_SK_HEX);
    }

    #[test]
    fn derivation_is_deterministic() {
        let a =
            derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", DEFAULT_ECDSA_DERIVATION_PATH)
                .unwrap();
        let b =
            derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", DEFAULT_ECDSA_DERIVATION_PATH)
                .unwrap();
        assert_eq!(a.secret_key.as_bytes(), b.secret_key.as_bytes());
        assert_eq!(a.public_key.bytes, b.public_key.bytes);
    }

    #[test]
    fn different_path_yields_different_key() {
        let a = derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", "m/44'/0'/0'/0/0").unwrap();
        let b = derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", "m/44'/0'/0'/0/1").unwrap();
        assert_ne!(a.secret_key.as_bytes(), b.secret_key.as_bytes());
    }

    #[test]
    fn different_passphrase_yields_different_key() {
        let a =
            derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", DEFAULT_ECDSA_DERIVATION_PATH)
                .unwrap();
        let b = derive_ecdsa_keypair_from_mnemonic(
            TEST_MNEMONIC,
            "trezor",
            DEFAULT_ECDSA_DERIVATION_PATH,
        )
        .unwrap();
        assert_ne!(a.secret_key.as_bytes(), b.secret_key.as_bytes());
    }

    #[test]
    fn output_format_matches_ecdsa_provider() {
        let kp =
            derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", DEFAULT_ECDSA_DERIVATION_PATH)
                .unwrap();
        // 32-byte scalar, 33-byte compressed SEC1 pubkey, correct algorithm —
        // byte-identical to what `EcdsaProvider::generate_keypair` produces.
        assert_eq!(kp.secret_key.as_bytes().len(), 32);
        assert_eq!(kp.public_key.bytes.len(), 33);
        assert_eq!(kp.public_key.algorithm, Algorithm::EcdsaSecp256k1);
        assert_eq!(kp.secret_key.algorithm(), Algorithm::EcdsaSecp256k1);

        // sk and pk must correspond: sign with the derived secret, verify with
        // the derived public, through the existing provider.
        let provider = EcdsaProvider;
        let msg = b"phase-c1 derivation roundtrip";
        let sig = provider.sign(&kp.secret_key, msg).unwrap();
        assert!(provider.verify(&kp.public_key, msg, &sig).unwrap());
    }

    #[test]
    fn derive_from_seed_matches_from_mnemonic() {
        let seed = crate::keystore::mnemonic_to_seed(TEST_MNEMONIC, "").unwrap();
        let from_seed =
            derive_ecdsa_keypair_from_seed(&seed, DEFAULT_ECDSA_DERIVATION_PATH).unwrap();
        let from_mnem =
            derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", DEFAULT_ECDSA_DERIVATION_PATH)
                .unwrap();
        assert_eq!(
            from_seed.secret_key.as_bytes(),
            from_mnem.secret_key.as_bytes()
        );
        assert_eq!(from_seed.public_key.bytes, from_mnem.public_key.bytes);
    }

    #[test]
    fn invalid_mnemonic_rejected() {
        assert!(
            derive_ecdsa_keypair_from_mnemonic(
                "not a real mnemonic",
                "",
                DEFAULT_ECDSA_DERIVATION_PATH
            )
            .is_err()
        );
    }

    #[test]
    fn invalid_path_rejected() {
        assert!(derive_ecdsa_keypair_from_mnemonic(TEST_MNEMONIC, "", "not/a/path").is_err());
    }
}
