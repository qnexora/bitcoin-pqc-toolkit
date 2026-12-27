use serde::{Deserialize, Serialize};
use std::fmt;

/// Supported cryptographic algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    /// Classic ECDSA with secp256k1 curve (Bitcoin/Ethereum compatible).
    EcdsaSecp256k1,
    /// Classic `EdDSA` with Ed25519 curve (Solana compatible).
    Ed25519,
    /// NIST FIPS 204 - ML-DSA (Dilithium) security level 2.
    MlDsa44,
    /// NIST FIPS 204 - ML-DSA (Dilithium) security level 3.
    MlDsa65,
    /// NIST FIPS 204 - ML-DSA (Dilithium) security level 5.
    MlDsa87,
    /// NIST FIPS 206 draft - FN-DSA (Falcon) 512.
    FnDsa512,
    /// NIST FIPS 206 draft - FN-DSA (Falcon) 1024.
    FnDsa1024,
    /// NIST FIPS 205 - SLH-DSA (SPHINCS+) SHA2 128s.
    SlhDsaSha2128s,
    /// NIST FIPS 205 - SLH-DSA (SPHINCS+) SHA2 256s.
    SlhDsaSha2256s,
    /// Hybrid: ECDSA secp256k1 + ML-DSA-65 dual signature.
    HybridEcdsaMlDsa65,
}

impl Algorithm {
    /// Returns whether this algorithm is post-quantum resistant.
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::FnDsa512
                | Self::FnDsa1024
                | Self::SlhDsaSha2128s
                | Self::SlhDsaSha2256s
                | Self::HybridEcdsaMlDsa65
        )
    }

    /// Returns whether this is a hybrid (classic + PQC) algorithm.
    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::HybridEcdsaMlDsa65)
    }

    /// Returns whether this is a classic (non-PQC) algorithm.
    #[must_use]
    pub const fn is_classic(&self) -> bool {
        matches!(self, Self::EcdsaSecp256k1 | Self::Ed25519)
    }

    /// NIST security level (1-5). Returns `None` for classic algorithms.
    #[must_use]
    pub const fn nist_security_level(&self) -> Option<u8> {
        match self {
            Self::EcdsaSecp256k1 | Self::Ed25519 => None,
            Self::MlDsa44 => Some(2),
            Self::MlDsa65 | Self::HybridEcdsaMlDsa65 => Some(3),
            Self::MlDsa87 | Self::FnDsa1024 | Self::SlhDsaSha2256s => Some(5),
            Self::FnDsa512 | Self::SlhDsaSha2128s => Some(1),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EcdsaSecp256k1 => write!(f, "ECDSA-secp256k1"),
            Self::Ed25519 => write!(f, "Ed25519"),
            Self::MlDsa44 => write!(f, "ML-DSA-44"),
            Self::MlDsa65 => write!(f, "ML-DSA-65"),
            Self::MlDsa87 => write!(f, "ML-DSA-87"),
            Self::FnDsa512 => write!(f, "FN-DSA-512"),
            Self::FnDsa1024 => write!(f, "FN-DSA-1024"),
            Self::SlhDsaSha2128s => write!(f, "SLH-DSA-SHA2-128s"),
            Self::SlhDsaSha2256s => write!(f, "SLH-DSA-SHA2-256s"),
            Self::HybridEcdsaMlDsa65 => write!(f, "Hybrid-ECDSA+ML-DSA-65"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_algorithms_are_not_post_quantum() {
        assert!(!Algorithm::EcdsaSecp256k1.is_post_quantum());
        assert!(!Algorithm::Ed25519.is_post_quantum());
    }

    #[test]
    fn pqc_algorithms_are_post_quantum() {
        assert!(Algorithm::MlDsa44.is_post_quantum());
        assert!(Algorithm::MlDsa65.is_post_quantum());
        assert!(Algorithm::MlDsa87.is_post_quantum());
        assert!(Algorithm::FnDsa512.is_post_quantum());
        assert!(Algorithm::FnDsa1024.is_post_quantum());
        assert!(Algorithm::SlhDsaSha2128s.is_post_quantum());
        assert!(Algorithm::SlhDsaSha2256s.is_post_quantum());
    }

    #[test]
    fn hybrid_is_both_pqc_and_hybrid() {
        assert!(Algorithm::HybridEcdsaMlDsa65.is_post_quantum());
        assert!(Algorithm::HybridEcdsaMlDsa65.is_hybrid());
        assert!(!Algorithm::HybridEcdsaMlDsa65.is_classic());
    }

    #[test]
    fn nist_security_levels_correct() {
        assert_eq!(Algorithm::EcdsaSecp256k1.nist_security_level(), None);
        assert_eq!(Algorithm::FnDsa512.nist_security_level(), Some(1));
        assert_eq!(Algorithm::MlDsa44.nist_security_level(), Some(2));
        assert_eq!(Algorithm::MlDsa65.nist_security_level(), Some(3));
        assert_eq!(Algorithm::MlDsa87.nist_security_level(), Some(5));
    }

    #[test]
    fn display_formatting() {
        assert_eq!(Algorithm::MlDsa65.to_string(), "ML-DSA-65");
        assert_eq!(
            Algorithm::HybridEcdsaMlDsa65.to_string(),
            "Hybrid-ECDSA+ML-DSA-65"
        );
    }

    #[test]
    fn serde_roundtrip() {
        let algo = Algorithm::MlDsa65;
        let json = serde_json::to_string(&algo).unwrap();
        let deserialized: Algorithm = serde_json::from_str(&json).unwrap();
        assert_eq!(algo, deserialized);
    }

    #[test]
    fn serde_all_variants_roundtrip() {
        let all = [
            Algorithm::EcdsaSecp256k1,
            Algorithm::Ed25519,
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
            Algorithm::FnDsa512,
            Algorithm::FnDsa1024,
            Algorithm::SlhDsaSha2128s,
            Algorithm::SlhDsaSha2256s,
            Algorithm::HybridEcdsaMlDsa65,
        ];
        for algo in all {
            let json = serde_json::to_string(&algo).unwrap();
            let deserialized: Algorithm = serde_json::from_str(&json).unwrap();
            assert_eq!(algo, deserialized, "roundtrip failed for {algo}");
        }
    }
}
