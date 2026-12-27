use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::algorithm::Algorithm;

/// Bitcoin network address abstraction.
///
/// Represents a Bitcoin address carrying its network context so that
/// address formats can be validated and displayed correctly.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    /// The Bitcoin network this address belongs to.
    pub chain: ChainId,
    /// The human-readable address string (e.g. `bc1q...`, `bc1p...`, `bc1z...`).
    pub address: String,
}

impl Address {
    /// Create a new address.
    #[must_use]
    pub fn new(chain: ChainId, address: String) -> Self {
        Self { chain, address }
    }

    /// Returns the raw address string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.address
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.address)
    }
}

/// Supported Bitcoin networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChainId {
    BitcoinMainnet,
    BitcoinTestnet,
    BitcoinQuantumTestnet,
}

impl ChainId {
    /// Whether this is a testnet/regtest network.
    #[must_use]
    pub const fn is_testnet(&self) -> bool {
        matches!(self, Self::BitcoinTestnet | Self::BitcoinQuantumTestnet)
    }
}

/// A public key with its associated algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    pub algorithm: Algorithm,
    pub bytes: Vec<u8>,
}

/// A secret key with its associated algorithm. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    #[zeroize(skip)]
    pub algorithm: Algorithm,
    pub bytes: Vec<u8>,
}

// Intentionally do NOT derive Debug/Display/Clone for SecretKey
// to prevent accidental leaking of key material.
impl SecretKey {
    #[must_use]
    pub fn new(algorithm: Algorithm, bytes: Vec<u8>) -> Self {
        Self { algorithm, bytes }
    }

    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A key pair (public + secret key).
pub struct KeyPair {
    pub public_key: PublicKey,
    pub secret_key: SecretKey,
}

/// A cryptographic signature with its associated algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub algorithm: Algorithm,
    pub bytes: Vec<u8>,
}

/// A hybrid signature containing both classic and PQC components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub classic: Signature,
    pub pqc: Signature,
}

impl HybridSignature {
    /// Serialize to bytes: `[classic_len(4B BE)][classic_sig][pqc_sig]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        #[allow(clippy::cast_possible_truncation)]
        let classic_len = self.classic.bytes.len() as u32;
        let mut buf = Vec::with_capacity(4 + self.classic.bytes.len() + self.pqc.bytes.len());
        buf.extend_from_slice(&classic_len.to_be_bytes());
        buf.extend_from_slice(&self.classic.bytes);
        buf.extend_from_slice(&self.pqc.bytes);
        buf
    }

    /// Deserialize from bytes.
    ///
    /// # Errors
    /// Returns an error if the byte slice is too short or malformed.
    pub fn from_bytes(
        bytes: &[u8],
        classic_algorithm: Algorithm,
        pqc_algorithm: Algorithm,
    ) -> Result<Self, &'static str> {
        if bytes.len() < 4 {
            return Err("input too short for hybrid signature");
        }
        let classic_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if bytes.len() < 4 + classic_len {
            return Err("input too short for classic signature component");
        }
        let classic_bytes = bytes[4..4 + classic_len].to_vec();
        let pqc_bytes = bytes[4 + classic_len..].to_vec();
        if pqc_bytes.is_empty() {
            return Err("PQC signature component is empty");
        }
        Ok(Self {
            classic: Signature {
                algorithm: classic_algorithm,
                bytes: classic_bytes,
            },
            pqc: Signature {
                algorithm: pqc_algorithm,
                bytes: pqc_bytes,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_id_testnet_detection() {
        assert!(ChainId::BitcoinTestnet.is_testnet());
        assert!(ChainId::BitcoinQuantumTestnet.is_testnet());
        assert!(!ChainId::BitcoinMainnet.is_testnet());
    }

    #[test]
    fn secret_key_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SecretKey>();

        let mut sk = SecretKey::new(Algorithm::MlDsa65, vec![0xAB; 32]);
        assert_eq!(sk.as_bytes(), &[0xAB; 32]);
        sk.zeroize();
        assert!(sk.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn secret_key_does_not_implement_debug_or_clone() {
        // Genuine compile-time negative trait assertions (same mechanism as
        // `static_assertions::assert_not_impl_any!`): if `SecretKey` ever gains
        // `Debug` or `Clone`, both impls match and compilation fails with E0283.
        trait NotDebug<A> {
            fn assert() {}
        }
        impl<T: ?Sized> NotDebug<()> for T {}
        impl<T: ?Sized + fmt::Debug> NotDebug<u8> for T {}

        trait NotClone<A> {
            fn assert() {}
        }
        impl<T: ?Sized> NotClone<()> for T {}
        impl<T: Clone> NotClone<u8> for T {}

        <SecretKey as NotDebug<_>>::assert();
        <SecretKey as NotClone<_>>::assert();
    }

    #[test]
    fn hybrid_signature_roundtrip() {
        let sig = HybridSignature {
            classic: Signature {
                algorithm: Algorithm::EcdsaSecp256k1,
                bytes: vec![1, 2, 3, 4, 5],
            },
            pqc: Signature {
                algorithm: Algorithm::MlDsa65,
                bytes: vec![10, 20, 30],
            },
        };
        let bytes = sig.to_bytes();
        let restored =
            HybridSignature::from_bytes(&bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .unwrap();
        assert_eq!(sig, restored);
    }

    #[test]
    fn hybrid_signature_from_bytes_too_short() {
        assert!(
            HybridSignature::from_bytes(&[0, 0], Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .is_err()
        );
    }

    #[test]
    fn hybrid_signature_from_bytes_missing_pqc() {
        // classic_len = 3, classic = [1,2,3], pqc = empty
        let bytes = [0, 0, 0, 3, 1, 2, 3];
        assert!(
            HybridSignature::from_bytes(&bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .is_err()
        );
    }

    #[test]
    fn hybrid_signature_from_bytes_truncated_classic() {
        // classic_len = 10 but only 3 bytes of data
        let bytes = [0, 0, 0, 10, 1, 2, 3];
        assert!(
            HybridSignature::from_bytes(&bytes, Algorithm::EcdsaSecp256k1, Algorithm::MlDsa65)
                .is_err()
        );
    }

    #[test]
    fn public_key_serde_roundtrip() {
        let pk = PublicKey {
            algorithm: Algorithm::MlDsa65,
            bytes: vec![1, 2, 3, 4, 5],
        };
        let json = serde_json::to_string(&pk).unwrap();
        let restored: PublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(pk, restored);
    }

    #[test]
    fn address_creation_and_display() {
        let addr = Address::new(ChainId::BitcoinQuantumTestnet, "bc1qtest123".to_string());
        assert_eq!(addr.chain, ChainId::BitcoinQuantumTestnet);
        assert_eq!(addr.as_str(), "bc1qtest123");
        assert_eq!(addr.to_string(), "bc1qtest123");
    }

    #[test]
    fn address_serde_roundtrip() {
        let addr = Address::new(
            ChainId::BitcoinTestnet,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        );
        let json = serde_json::to_string(&addr).unwrap();
        let restored: Address = serde_json::from_str(&json).unwrap();
        assert_eq!(addr, restored);
    }

    #[test]
    fn address_equality() {
        let a = Address::new(ChainId::BitcoinMainnet, "bc1qxyz".to_string());
        let b = Address::new(ChainId::BitcoinMainnet, "bc1qxyz".to_string());
        let c = Address::new(ChainId::BitcoinTestnet, "bc1qxyz".to_string());
        assert_eq!(a, b);
        assert_ne!(a, c); // same string, different network
    }
}
