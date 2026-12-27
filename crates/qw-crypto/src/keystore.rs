use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::{KeyPair, PublicKey, SecretKey};

use crate::entropy::validate_entropy_source;
use crate::registry::ProviderRegistry;

// ── Argon2id parameters (OWASP recommended) ─────────────────────────

const ARGON2_MEMORY_KIB: u32 = 65_536; // 64 MB
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 4;
const MIN_ARGON2_MEMORY_KIB: u32 = 8_192;
const MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576; // 1 GiB cap to prevent DoS
const MAX_ARGON2_ITERATIONS: u32 = 32;
const MAX_ARGON2_PARALLELISM: u32 = 16;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12; // AES-256-GCM standard nonce
const KEY_LEN: usize = 32; // AES-256
const KEYSTORE_VERSION_LEGACY_V1: u32 = 1;
const KEYSTORE_VERSION_AAD_V2: u32 = 2;
const KEYPAIR_CHECK_MSG: &[u8] = b"qnexora-keystore-keypair-consistency-v1";

// ── Keystore JSON format ────────────────────────────────────────────

/// Encrypted keystore file format, extending Ethereum keystore v3 concepts
/// with PQC algorithm support.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreFile {
    pub version: u32,
    pub algorithm: Algorithm,
    pub crypto: KeystoreCrypto,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreCrypto {
    pub cipher: String,
    pub ciphertext_hex: String,
    pub kdf: String,
    pub kdf_params: KdfParams,
    pub nonce_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub salt_hex: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

// ── Core functions ──────────────────────────────────────────────────

/// Derive an AES-256 encryption key from a password using Argon2id.
/// Returned inside [`Zeroizing`] so key material is wiped on every return path.
fn derive_key(
    password: &[u8],
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if params.memory_kib < MIN_ARGON2_MEMORY_KIB || params.memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(CryptoError::PasswordDerivation(format!(
            "Argon2 memory_kib {} out of allowed range [{MIN_ARGON2_MEMORY_KIB}, {MAX_ARGON2_MEMORY_KIB}]",
            params.memory_kib
        )));
    }
    if params.iterations == 0 || params.iterations > MAX_ARGON2_ITERATIONS {
        return Err(CryptoError::PasswordDerivation(format!(
            "Argon2 iterations {} out of allowed range [1, {MAX_ARGON2_ITERATIONS}]",
            params.iterations
        )));
    }
    if params.parallelism == 0 || params.parallelism > MAX_ARGON2_PARALLELISM {
        return Err(CryptoError::PasswordDerivation(format!(
            "Argon2 parallelism {} out of allowed range [1, {MAX_ARGON2_PARALLELISM}]",
            params.parallelism
        )));
    }
    if salt.len() < SALT_LEN {
        return Err(CryptoError::PasswordDerivation(format!(
            "Argon2 salt too short: got {} bytes, need at least {SALT_LEN}",
            salt.len()
        )));
    }

    let argon2 = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|e| CryptoError::PasswordDerivation(format!("invalid Argon2 params: {e}")))?,
    );

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| CryptoError::PasswordDerivation(format!("Argon2id failed: {e}")))?;

    Ok(key)
}

/// Canonical AES-GCM AAD binding keystore metadata (version, algorithm, public key, KDF params).
fn keystore_aad(
    version: u32,
    algorithm: Algorithm,
    public_key_hex: &str,
    kdf_params: &KdfParams,
) -> Vec<u8> {
    format!(
        "qnexora-ks|v={version}|alg={algorithm}|pk={public_key_hex}|salt={}|mem={}|iter={}|par={}",
        kdf_params.salt_hex, kdf_params.memory_kib, kdf_params.iterations, kdf_params.parallelism
    )
    .into_bytes()
}

/// Cryptographically verify that `keypair.secret_key` and `keypair.public_key`
/// share the same algorithm, valid sizes, and actually sign/verify together.
fn verify_keypair_consistency(keypair: &KeyPair) -> Result<(), CryptoError> {
    if keypair.secret_key.algorithm() != keypair.public_key.algorithm {
        return Err(CryptoError::Keystore(
            "secret key algorithm does not match public key algorithm".into(),
        ));
    }
    let registry = ProviderRegistry::with_defaults()?;
    let provider = registry.get(keypair.public_key.algorithm)?;
    if keypair.public_key.bytes.len() != provider.public_key_size() {
        return Err(CryptoError::Keystore(format!(
            "public key length {} does not match expected {} for {}",
            keypair.public_key.bytes.len(),
            provider.public_key_size(),
            keypair.public_key.algorithm
        )));
    }
    if keypair.secret_key.as_bytes().len() != provider.secret_key_size() {
        return Err(CryptoError::Keystore(format!(
            "secret key length {} does not match expected {} for {}",
            keypair.secret_key.as_bytes().len(),
            provider.secret_key_size(),
            keypair.public_key.algorithm
        )));
    }

    let sig = provider
        .sign(&keypair.secret_key, KEYPAIR_CHECK_MSG)
        .map_err(|e| CryptoError::Keystore(format!("keypair self-sign check failed: {e}")))?;
    let valid = provider
        .verify(&keypair.public_key, KEYPAIR_CHECK_MSG, &sig)
        .map_err(|e| CryptoError::Keystore(format!("keypair self-verify check failed: {e}")))?;
    if !valid {
        return Err(CryptoError::Keystore(
            "decrypted secret key does not match keystore public key".into(),
        ));
    }
    Ok(())
}

/// Encrypt a secret key with a password, producing a keystore file.
///
/// # Errors
/// Returns `CryptoError::Cipher` or `CryptoError::Keystore` on encryption or
/// keypair consistency failure.
pub fn encrypt_keypair(keypair: &KeyPair, password: &[u8]) -> Result<KeystoreFile, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::Keystore("password must not be empty".into()));
    }
    verify_keypair_consistency(keypair)?;
    validate_entropy_source()?;

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let kdf_params = KdfParams {
        salt_hex: hex_encode(&salt),
        memory_kib: ARGON2_MEMORY_KIB,
        iterations: ARGON2_ITERATIONS,
        parallelism: ARGON2_PARALLELISM,
    };
    let public_key_hex = hex_encode(&keypair.public_key.bytes);
    let encryption_key = derive_key(password, &salt, &kdf_params)?;

    let cipher = Aes256Gcm::new_from_slice(encryption_key.as_ref())
        .map_err(|e| CryptoError::Cipher(format!("AES-256-GCM init failed: {e}")))?;

    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = keystore_aad(
        KEYSTORE_VERSION_AAD_V2,
        keypair.public_key.algorithm,
        &public_key_hex,
        &kdf_params,
    );
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: keypair.secret_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|e| CryptoError::Cipher(format!("encryption failed: {e}")))?;

    Ok(KeystoreFile {
        version: KEYSTORE_VERSION_AAD_V2,
        algorithm: keypair.public_key.algorithm,
        crypto: KeystoreCrypto {
            cipher: "aes-256-gcm".into(),
            ciphertext_hex: hex_encode(&ciphertext),
            kdf: "argon2id".into(),
            kdf_params,
            nonce_hex: hex_encode(&nonce_bytes),
        },
        public_key_hex,
    })
}

/// Decrypt a keystore file (`v2` metadata-bound AAD or legacy `v1` empty AAD)
/// with a password, recovering and verifying the keypair.
///
/// # Errors
/// Returns `CryptoError::Cipher` or `CryptoError::Keystore` on unsupported
/// version, wrong password, malformed metadata/hex/nonce, tampered AAD, or
/// mismatched public/secret keys.
pub fn decrypt_keystore(keystore: &KeystoreFile, password: &[u8]) -> Result<KeyPair, CryptoError> {
    if keystore.version != KEYSTORE_VERSION_LEGACY_V1 && keystore.version != KEYSTORE_VERSION_AAD_V2
    {
        return Err(CryptoError::Keystore(format!(
            "unsupported keystore version: {} (supported: v1 legacy, v2 AAD-authenticated)",
            keystore.version
        )));
    }
    if keystore.crypto.cipher != "aes-256-gcm" {
        return Err(CryptoError::Keystore(format!(
            "unsupported cipher: {}",
            keystore.crypto.cipher
        )));
    }
    if keystore.crypto.kdf != "argon2id" {
        return Err(CryptoError::Keystore(format!(
            "unsupported KDF: {}",
            keystore.crypto.kdf
        )));
    }

    let salt = hex_decode(&keystore.crypto.kdf_params.salt_hex)
        .map_err(|e| CryptoError::Keystore(format!("invalid salt hex: {e}")))?;
    let nonce_bytes = hex_decode(&keystore.crypto.nonce_hex)
        .map_err(|e| CryptoError::Keystore(format!("invalid nonce hex: {e}")))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(CryptoError::Keystore(format!(
            "invalid nonce length: expected {NONCE_LEN} bytes, got {}",
            nonce_bytes.len()
        )));
    }
    let ciphertext = hex_decode(&keystore.crypto.ciphertext_hex)
        .map_err(|e| CryptoError::Keystore(format!("invalid ciphertext hex: {e}")))?;
    if ciphertext.len() < 16 {
        return Err(CryptoError::Keystore(
            "ciphertext too short (missing 16-byte GCM auth tag)".into(),
        ));
    }
    let pk_bytes = hex_decode(&keystore.public_key_hex)
        .map_err(|e| CryptoError::Keystore(format!("invalid public key hex: {e}")))?;

    let encryption_key = derive_key(password, &salt, &keystore.crypto.kdf_params)?;

    let cipher = Aes256Gcm::new_from_slice(encryption_key.as_ref())
        .map_err(|e| CryptoError::Cipher(format!("AES-256-GCM init failed: {e}")))?;

    let nonce = Nonce::from_slice(&nonce_bytes);
    let sk_bytes = match keystore.version {
        KEYSTORE_VERSION_AAD_V2 => {
            let aad = keystore_aad(
                keystore.version,
                keystore.algorithm,
                &keystore.public_key_hex,
                &keystore.crypto.kdf_params,
            );
            cipher.decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_ref(),
                    aad: &aad,
                },
            )
        }
        KEYSTORE_VERSION_LEGACY_V1 => cipher.decrypt(nonce, ciphertext.as_ref()),
        _ => unreachable!("version validated above"),
    }
    .map_err(|_| {
        CryptoError::Cipher("decryption failed: wrong password or corrupted data".into())
    })?;

    let keypair = KeyPair {
        secret_key: SecretKey::new(keystore.algorithm, sk_bytes),
        public_key: PublicKey {
            algorithm: keystore.algorithm,
            bytes: pk_bytes,
        },
    };
    verify_keypair_consistency(&keypair)?;
    Ok(keypair)
}

/// Serialize a keystore to JSON.
///
/// # Errors
/// Returns `CryptoError::Keystore` if serialization fails.
pub fn keystore_to_json(keystore: &KeystoreFile) -> Result<String, CryptoError> {
    serde_json::to_string_pretty(keystore)
        .map_err(|e| CryptoError::Keystore(format!("JSON serialization failed: {e}")))
}

/// Deserialize a keystore from JSON.
///
/// # Errors
/// Returns `CryptoError::Keystore` if the JSON is invalid.
pub fn keystore_from_json(json: &str) -> Result<KeystoreFile, CryptoError> {
    serde_json::from_str(json)
        .map_err(|e| CryptoError::Keystore(format!("JSON deserialization failed: {e}")))
}

// ── BIP-39 mnemonic support ─────────────────────────────────────────

/// Generate a new BIP-39 mnemonic (24 words = 256 bits of entropy).
///
/// # Errors
/// Returns `CryptoError::KeyGeneration` if entropy source is unhealthy.
pub fn generate_mnemonic() -> Result<String, CryptoError> {
    validate_entropy_source()?;
    // 32 bytes of entropy → 24-word mnemonic (256 bits)
    let entropy = crate::entropy::secure_random_bytes(32)?;
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy)
        .map_err(|e| CryptoError::KeyGeneration(format!("mnemonic generation failed: {e}")))?;
    Ok(mnemonic.to_string())
}

/// Derive a seed from a BIP-39 mnemonic phrase with optional passphrase.
///
/// Returns a 64-byte seed suitable for HD key derivation.
///
/// # Errors
/// Returns `CryptoError::InvalidKeyMaterial` if the mnemonic is invalid.
pub fn mnemonic_to_seed(mnemonic_phrase: &str, passphrase: &str) -> Result<Vec<u8>, CryptoError> {
    let mnemonic = bip39::Mnemonic::parse(mnemonic_phrase)
        .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid mnemonic: {e}")))?;
    let seed = mnemonic.to_seed(passphrase);
    Ok(seed.to_vec())
}

// ── PQC independent seed generation ─────────────────────────────────

/// Generate an independent random seed for PQC key generation.
///
/// PQC keys cannot be derived from BIP-39/BIP-32 HD paths (different
/// mathematical structure). This generates a fresh 64-byte seed from
/// the system CSPRNG, independent of any mnemonic.
///
/// # Errors
/// Returns `CryptoError::KeyGeneration` if the entropy source is unhealthy.
pub fn generate_pqc_seed() -> Result<Vec<u8>, CryptoError> {
    crate::entropy::secure_random_bytes(64)
}

// ── Hex encoding helpers (no external dep) ──────────────────────────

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

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd-length hex string".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::CryptoProvider;
    use crate::provider::ecdsa::EcdsaProvider;
    use crate::provider::hybrid::HybridProvider;
    use crate::provider::ml_dsa::MlDsaProvider;

    // ── Encrypt/decrypt roundtrip ───────────────────────────────────

    #[test]
    fn encrypt_decrypt_roundtrip_ecdsa() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let password = b"strong-test-password-123!";

        let keystore = encrypt_keypair(&kp, password).unwrap();
        assert_eq!(keystore.version, 2);
        assert_eq!(keystore.algorithm, Algorithm::EcdsaSecp256k1);
        assert_eq!(keystore.crypto.cipher, "aes-256-gcm");
        assert_eq!(keystore.crypto.kdf, "argon2id");

        let recovered = decrypt_keystore(&keystore, password).unwrap();
        assert_eq!(recovered.secret_key.as_bytes(), kp.secret_key.as_bytes());
        assert_eq!(recovered.public_key.bytes, kp.public_key.bytes);
        assert_eq!(recovered.public_key.algorithm, Algorithm::EcdsaSecp256k1);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_ml_dsa() {
        let provider = MlDsaProvider::new(Algorithm::MlDsa65).unwrap();
        let kp = provider.generate_keypair().unwrap();
        let password = b"pqc-keystore-password";

        let keystore = encrypt_keypair(&kp, password).unwrap();
        let recovered = decrypt_keystore(&keystore, password).unwrap();
        assert_eq!(recovered.secret_key.as_bytes(), kp.secret_key.as_bytes());
        assert_eq!(recovered.public_key.bytes, kp.public_key.bytes);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_hybrid() {
        let provider = HybridProvider::new().unwrap();
        let kp = provider.generate_keypair().unwrap();
        let password = b"hybrid-keystore-pwd!";

        let keystore = encrypt_keypair(&kp, password).unwrap();
        let recovered = decrypt_keystore(&keystore, password).unwrap();
        assert_eq!(recovered.secret_key.as_bytes(), kp.secret_key.as_bytes());
        assert_eq!(recovered.public_key.bytes, kp.public_key.bytes);
        assert_eq!(
            recovered.public_key.algorithm,
            Algorithm::HybridEcdsaMlDsa65
        );
    }

    // ── Wrong password rejected ─────────────────────────────────────

    #[test]
    fn wrong_password_rejected() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let keystore = encrypt_keypair(&kp, b"correct-password").unwrap();

        let result = decrypt_keystore(&keystore, b"wrong-password");
        match result {
            Ok(_) => panic!("should fail with wrong password"),
            Err(err) => assert!(
                err.to_string().contains("decryption failed"),
                "expected decryption failure, got: {err}"
            ),
        }
    }

    // ── Empty password rejected ─────────────────────────────────────

    #[test]
    fn empty_password_rejected() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let result = encrypt_keypair(&kp, b"");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("empty"));
    }

    // ── JSON serialization roundtrip ────────────────────────────────

    #[test]
    fn keystore_json_roundtrip() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let keystore = encrypt_keypair(&kp, b"json-test-pwd").unwrap();

        let json = keystore_to_json(&keystore).unwrap();
        let restored = keystore_from_json(&json).unwrap();

        assert_eq!(keystore.version, restored.version);
        assert_eq!(keystore.algorithm, restored.algorithm);
        assert_eq!(keystore.public_key_hex, restored.public_key_hex);
        assert_eq!(
            keystore.crypto.ciphertext_hex,
            restored.crypto.ciphertext_hex
        );

        // Decrypt the restored keystore
        let recovered = decrypt_keystore(&restored, b"json-test-pwd").unwrap();
        assert_eq!(recovered.secret_key.as_bytes(), kp.secret_key.as_bytes());
    }

    #[test]
    fn keystore_json_format_has_expected_fields() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let keystore = encrypt_keypair(&kp, b"fields-test").unwrap();
        let json = keystore_to_json(&keystore).unwrap();

        // Verify JSON contains all expected fields
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.get("version").is_some());
        assert!(parsed.get("algorithm").is_some());
        assert!(parsed.get("crypto").is_some());
        assert!(parsed.get("public_key_hex").is_some());

        let crypto = parsed.get("crypto").unwrap();
        assert!(crypto.get("cipher").is_some());
        assert!(crypto.get("ciphertext_hex").is_some());
        assert!(crypto.get("kdf").is_some());
        assert!(crypto.get("kdf_params").is_some());
        assert!(crypto.get("nonce_hex").is_some());
    }

    // ── BIP-39 mnemonic ─────────────────────────────────────────────

    #[test]
    fn generate_mnemonic_produces_24_words() {
        let mnemonic = generate_mnemonic().unwrap();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 24);
    }

    #[test]
    fn mnemonic_to_seed_deterministic() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let seed1 = mnemonic_to_seed(mnemonic, "").unwrap();
        let seed2 = mnemonic_to_seed(mnemonic, "").unwrap();
        assert_eq!(seed1, seed2);
        assert_eq!(seed1.len(), 64);
    }

    #[test]
    fn mnemonic_to_seed_passphrase_changes_seed() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let seed_no_pass = mnemonic_to_seed(mnemonic, "").unwrap();
        let seed_with_pass = mnemonic_to_seed(mnemonic, "my-secret-passphrase").unwrap();
        assert_ne!(seed_no_pass, seed_with_pass);
    }

    #[test]
    fn invalid_mnemonic_rejected() {
        let result = mnemonic_to_seed("invalid mnemonic words here", "");
        assert!(result.is_err());
    }

    // ── PQC independent seed ────────────────────────────────────────

    #[test]
    fn pqc_seed_generation() {
        let seed1 = generate_pqc_seed().unwrap();
        let seed2 = generate_pqc_seed().unwrap();
        assert_eq!(seed1.len(), 64);
        assert_eq!(seed2.len(), 64);
        assert_ne!(seed1, seed2, "PQC seeds must be unique");
    }

    // ── Each encryption produces unique ciphertext ──────────────────

    #[test]
    fn encryption_is_non_deterministic() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let password = b"same-password";

        let ks1 = encrypt_keypair(&kp, password).unwrap();
        let ks2 = encrypt_keypair(&kp, password).unwrap();

        // Different salt and nonce → different ciphertext
        assert_ne!(
            ks1.crypto.kdf_params.salt_hex,
            ks2.crypto.kdf_params.salt_hex
        );
        assert_ne!(ks1.crypto.nonce_hex, ks2.crypto.nonce_hex);
        assert_ne!(ks1.crypto.ciphertext_hex, ks2.crypto.ciphertext_hex);

        // Both decrypt correctly
        let r1 = decrypt_keystore(&ks1, password).unwrap();
        let r2 = decrypt_keystore(&ks2, password).unwrap();
        assert_eq!(r1.secret_key.as_bytes(), r2.secret_key.as_bytes());
    }

    // ── Hex encode/decode ───────────────────────────────────────────

    #[test]
    fn hex_roundtrip() {
        let data = vec![0x00, 0xFF, 0xAB, 0x12, 0x34];
        let encoded = hex_encode(&data);
        assert_eq!(encoded, "00ffab1234");
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn hex_decode_odd_length_rejected() {
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn hex_decode_invalid_char_rejected() {
        assert!(hex_decode("zzzz").is_err());
        // Non-ASCII UTF-8 bytes must return Err without panicking on char boundaries
        assert!(hex_decode("你好").is_err());
    }

    #[test]
    fn mismatched_public_key_and_corrupted_nonce_are_rejected_without_panic() {
        let provider = EcdsaProvider;
        let kp1 = provider.generate_keypair().unwrap();
        let kp2 = provider.generate_keypair().unwrap();
        let password = b"audit-regression-pwd";

        // Tampered public key metadata must fail decryption/consistency check
        let mut tampered = encrypt_keypair(&kp1, password).unwrap();
        tampered.public_key_hex = hex_encode(&kp2.public_key.bytes);
        assert!(decrypt_keystore(&tampered, password).is_err());

        // Short 1-byte nonce must return Err instead of panicking in Nonce::from_slice
        let mut bad_nonce = encrypt_keypair(&kp1, password).unwrap();
        bad_nonce.crypto.nonce_hex = "aa".into();
        assert!(decrypt_keystore(&bad_nonce, password).is_err());

        // Non-ASCII hex in keystore fields must return Err without panic
        let mut bad_utf8 = encrypt_keypair(&kp1, password).unwrap();
        bad_utf8.crypto.kdf_params.salt_hex = "中文测试".into();
        assert!(decrypt_keystore(&bad_utf8, password).is_err());
    }
}
