//! BIP-340 Schnorr signatures over secp256k1, via the audited `k256` crate.
//!
//! Required for real P2MR spends: the BIP-360 spec-form leaf script is
//! `<x-only pubkey> OP_CHECKSIG`, and in tapscript (BIP-342) `OP_CHECKSIG`
//! verifies BIP-340 Schnorr signatures — not ECDSA.

use k256::PublicKey as Secp256k1PublicKey;
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;
use qw_common::types::SecretKey;

/// Sign a 32-byte pre-hashed message (e.g. a BIP-341 sighash) with BIP-340.
///
/// Accepts an ECDSA secp256k1 secret key, or the ECDSA component of a hybrid
/// key (layout: `[ecdsa_sk (32B)][ml_dsa_sk …]`, see
/// `qw_crypto::provider::hybrid`). Fresh `aux_rand` is drawn from `OsRng`
/// (CSPRNG) on every call.
///
/// # Errors
/// Returns `CryptoError::InvalidKeyMaterial` for unsupported algorithms or
/// malformed key bytes, and `CryptoError::Signing` if signing fails.
pub fn schnorr_sign_prehash(
    secret_key: &SecretKey,
    msg32: &[u8; 32],
) -> Result<[u8; 64], CryptoError> {
    let sk_bytes = secp256k1_secret_bytes(secret_key)?;
    let signing_key = SigningKey::from_bytes(sk_bytes)
        .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid secp256k1 secret: {e}")))?;

    let mut aux_rand = [0u8; 32];
    OsRng.fill_bytes(&mut aux_rand);

    let signature = signing_key
        .sign_prehash_with_aux_rand(msg32, &aux_rand)
        .map_err(|e| CryptoError::Signing(format!("schnorr signing failed: {e}")))?;
    let bytes: [u8; 64] = signature.to_bytes();
    aux_rand.zeroize();
    Ok(bytes)
}

/// Verify a BIP-340 Schnorr signature against a 32-byte x-only public key
/// and a 32-byte pre-hashed message.
///
/// Returns `false` (never an error) for invalid keys or signatures — a
/// verification failure is a boolean outcome, not an exceptional one.
#[must_use]
pub fn schnorr_verify_prehash(
    xonly_pubkey: &[u8; 32],
    msg32: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(xonly_pubkey) else {
        return false;
    };
    let Ok(sig) = Signature::try_from(&signature[..]) else {
        return false;
    };
    verifying_key.verify_raw(msg32, &sig).is_ok()
}

/// Validate a 33-byte compressed SEC1 secp256k1 public key on the curve and
/// return its 32-byte BIP-340 x-only representation.
///
/// # Errors
/// Returns `CryptoError::InvalidKeyMaterial` if the slice is not a valid
/// 33-byte compressed on-curve secp256k1 point.
pub fn validate_compressed_secp256k1_pubkey(compressed: &[u8]) -> Result<[u8; 32], CryptoError> {
    if compressed.len() != 33 {
        return Err(CryptoError::InvalidKeyMaterial(format!(
            "expected 33-byte compressed secp256k1 public key, got {}",
            compressed.len()
        )));
    }
    if compressed[0] != 0x02 && compressed[0] != 0x03 {
        return Err(CryptoError::InvalidKeyMaterial(format!(
            "invalid compressed secp256k1 public key prefix: {:#04x}",
            compressed[0]
        )));
    }
    Secp256k1PublicKey::from_sec1_bytes(compressed).map_err(|e| {
        CryptoError::InvalidKeyMaterial(format!("invalid secp256k1 curve point: {e}"))
    })?;
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&compressed[1..33]);
    Ok(xonly)
}

/// Derive the 32-byte BIP-340 x-only secp256k1 public key corresponding to
/// `secret_key` (`EcdsaSecp256k1` or the ECDSA component of `HybridEcdsaMlDsa65`).
///
/// # Errors
/// Returns `CryptoError::InvalidKeyMaterial` if the key is unsupported or not
/// a valid secp256k1 scalar.
pub fn derive_xonly_pubkey(secret_key: &SecretKey) -> Result<[u8; 32], CryptoError> {
    let sk_bytes = secp256k1_secret_bytes(secret_key)?;
    let signing_key = SigningKey::from_bytes(sk_bytes)
        .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid secp256k1 secret: {e}")))?;
    Ok(signing_key.verifying_key().to_bytes().into())
}

/// Extract the 32-byte secp256k1 secret scalar from a supported secret key.
fn secp256k1_secret_bytes(secret_key: &SecretKey) -> Result<&[u8], CryptoError> {
    const SECRET_LEN: usize = 32;
    let bytes = match secret_key.algorithm() {
        Algorithm::EcdsaSecp256k1 => secret_key.bytes.as_slice(),
        // Hybrid layout: `[ecdsa_sk (32B)][ml_dsa_sk …]` — the ECDSA component
        // is the only one that can produce Schnorr signatures.
        Algorithm::HybridEcdsaMlDsa65 => secret_key.bytes.get(..SECRET_LEN).ok_or_else(|| {
            CryptoError::InvalidKeyMaterial(format!(
                "malformed hybrid secret key: expected at least {SECRET_LEN} bytes, got {}",
                secret_key.bytes.len()
            ))
        })?,
        other => {
            return Err(CryptoError::InvalidKeyMaterial(format!(
                "algorithm {other} cannot produce BIP-340 Schnorr signatures (secp256k1 only)"
            )));
        }
    };
    if bytes.len() != SECRET_LEN {
        return Err(CryptoError::InvalidKeyMaterial(format!(
            "expected {SECRET_LEN}-byte secp256k1 secret key, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    //! Test vectors from the official BIP-340 spec:
    //! <https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv>
    //! (retrieved 2026-07-21).
    use super::*;

    struct SignVector {
        secret: &'static str,
        pubkey: &'static str,
        aux_rand: &'static str,
        msg: &'static str,
        sig: &'static str,
    }

    const SIGN_VECTORS: &[SignVector] = &[
        SignVector {
            secret: "0000000000000000000000000000000000000000000000000000000000000003",
            pubkey: "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            aux_rand: "0000000000000000000000000000000000000000000000000000000000000000",
            msg: "0000000000000000000000000000000000000000000000000000000000000000",
            sig: "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        },
        SignVector {
            secret: "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
            pubkey: "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            aux_rand: "0000000000000000000000000000000000000000000000000000000000000001",
            msg: "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            sig: "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        },
        SignVector {
            secret: "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
            pubkey: "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
            aux_rand: "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
            msg: "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
            sig: "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
        },
    ];

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn hex64(s: &str) -> [u8; 64] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn bip340_signing_vectors_match() {
        for (i, v) in SIGN_VECTORS.iter().enumerate() {
            let signing_key = SigningKey::from_bytes(&hex32(v.secret)).unwrap();
            let sig = signing_key
                .sign_prehash_with_aux_rand(&hex32(v.msg), &hex32(v.aux_rand))
                .unwrap();
            let bytes: [u8; 64] = sig.to_bytes();
            assert_eq!(bytes, hex64(v.sig), "signing vector {i} mismatch");
            // The vector's x-only pubkey must verify the signature.
            assert!(
                schnorr_verify_prehash(&hex32(v.pubkey), &hex32(v.msg), &bytes),
                "vector {i} must verify"
            );
        }
    }

    #[test]
    fn bip340_verify_false_vectors_are_rejected() {
        // Vector 7: negated message — must NOT verify.
        let pubkey = hex32("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659");
        let msg = hex32("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        let bad_sig = hex64(
            "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
        );
        assert!(!schnorr_verify_prehash(&pubkey, &msg, &bad_sig));

        // Vector 5: public key not on the curve — must NOT verify (and must
        // not error or panic).
        let off_curve = hex32("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34");
        let any_sig = hex64(
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        );
        assert!(!schnorr_verify_prehash(&off_curve, &msg, &any_sig));
    }

    #[test]
    fn sign_verify_roundtrip_with_osrng_aux() {
        let secret = SecretKey::new(Algorithm::EcdsaSecp256k1, vec![0x07; 32]);
        let msg = [0xAB; 32];
        let sig = schnorr_sign_prehash(&secret, &msg).unwrap();
        let signing_key = SigningKey::from_bytes(&[0x07; 32]).unwrap();
        let xonly: [u8; 32] = signing_key.verifying_key().to_bytes().into();
        assert!(schnorr_verify_prehash(&xonly, &msg, &sig));
        // Wrong message must not verify.
        assert!(!schnorr_verify_prehash(&xonly, &[0xAC; 32], &sig));
    }

    #[test]
    fn hybrid_secret_uses_ecdsa_component() {
        // Hybrid secret layout: [ecdsa_sk (32B)][ml_dsa_sk …]
        let mut bytes = vec![0x07; 32];
        bytes.extend_from_slice(&[0x99; 100]);
        let hybrid = SecretKey::new(Algorithm::HybridEcdsaMlDsa65, bytes);
        let pure = SecretKey::new(Algorithm::EcdsaSecp256k1, vec![0x07; 32]);
        let msg = [0x42; 32];
        let sig_hybrid = schnorr_sign_prehash(&hybrid, &msg).unwrap();
        let signing_key = SigningKey::from_bytes(&[0x07; 32]).unwrap();
        let xonly: [u8; 32] = signing_key.verifying_key().to_bytes().into();
        assert!(schnorr_verify_prehash(&xonly, &msg, &sig_hybrid));
        // Same ECDSA component → verifies against the same x-only key.
        let sig_pure = schnorr_sign_prehash(&pure, &msg).unwrap();
        assert!(schnorr_verify_prehash(&xonly, &msg, &sig_pure));
    }

    #[test]
    fn pqc_secret_is_rejected() {
        let secret = SecretKey::new(Algorithm::MlDsa65, vec![0x07; 32]);
        assert!(schnorr_sign_prehash(&secret, &[0xAB; 32]).is_err());
    }
}
