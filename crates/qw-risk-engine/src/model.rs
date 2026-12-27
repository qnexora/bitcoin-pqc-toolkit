use serde::{Deserialize, Serialize};

use crate::bip362::Bip362ExposureClass;

/// Bitcoin address types, ordered by quantum vulnerability (most to least).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressType {
    /// Pay-to-Public-Key — public key directly in output, most vulnerable.
    P2pk,
    /// Pay-to-Public-Key-Hash — public key exposed on spend.
    P2pkh,
    /// Pay-to-Script-Hash — depends on redeem script.
    P2sh,
    /// Pay-to-Witness-Script-Hash — `SegWit`, key exposed on spend.
    P2wsh,
    /// Pay-to-Taproot — key-path spend exposes public key.
    P2tr,
    /// Pay-to-Merkle-Root (BIP-360) — quantum resistant.
    P2mr,
    /// Unknown address type.
    Unknown,
}

impl AddressType {
    /// Whether this output type exposes an ECC public key on-chain from
    /// creation, even without an observed outgoing spend.
    ///
    /// Aligned with BIP-360 / BIP-362 exposure classification: P2PK and P2TR
    /// embed public keys directly in outputs.
    #[must_use]
    pub const fn exposes_pubkey_at_creation(&self) -> bool {
        matches!(self, Self::P2pk | Self::P2tr)
    }

    /// Quantum vulnerability score (0-100). Higher = more vulnerable.
    ///
    /// Aligned with the BIP-360 / BIP-362 long-exposure vulnerability table:
    /// output types that expose an ECC public key on-chain from creation
    /// (P2PK, P2TR) are fundamentally vulnerable; hash-commitment types
    /// (P2PKH/P2SH/P2WPKH/P2WSH) are protected until a spend reveals the key —
    /// that later exposure is captured by the public-key-exposure and reuse
    /// dimensions, not by this type score.
    #[must_use]
    pub const fn vulnerability_score(&self) -> u32 {
        match self {
            Self::P2pk => 100,   // pubkey directly in the output script
            Self::P2tr => 80,    // tweaked pubkey committed in the output — exposed ECC key
            Self::Unknown => 70, // unrecognized format
            // Hash-commitment types: key hidden until first spend.
            Self::P2pkh | Self::P2sh | Self::P2wsh => 30,
            Self::P2mr => 0, // Merkle-root commitment, no key on-chain
        }
    }
}

/// Risk level derived from the composite score (and data completeness).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
    /// On-chain history was unavailable (format-only fallback) and the address
    /// type alone cannot confirm whether the public key has been exposed.
    /// Never downgrade missing data to `Safe`.
    Unknown,
}

impl RiskLevel {
    /// Map a score (0-100) to a risk level.
    #[must_use]
    pub const fn from_score(score: u32) -> Self {
        match score {
            0..=20 => Self::Safe,
            21..=40 => Self::Low,
            41..=60 => Self::Medium,
            61..=80 => Self::High,
            _ => Self::Critical,
        }
    }
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Safe => write!(f, "Safe"),
            Self::Low => write!(f, "Low Risk"),
            Self::Medium => write!(f, "Medium Risk"),
            Self::High => write!(f, "High Risk"),
            Self::Critical => write!(f, "Critical"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

const fn default_data_complete() -> bool {
    false
}

/// Raw analysis data collected for an address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressAnalysis {
    /// The analyzed address string.
    pub address: String,
    /// Detected address type.
    pub address_type: AddressType,
    /// Whether the public key has been exposed on-chain (directly in output or via spending).
    pub public_key_exposed: bool,
    /// Number of prior outgoing spends / reuse events observed for this address.
    pub reuse_count: u32,
    /// Total balance in satoshis.
    pub balance_sats: u64,
    /// Days since last transaction (0 if active today).
    pub dormancy_days: u64,
    /// Total number of transactions.
    pub tx_count: u32,
    /// Number of associated `DeFi` contract interactions (staking, LP, locks).
    pub defi_interaction_count: u32,
    /// Whether this address has funds locked in `DeFi` protocols.
    pub has_locked_defi_funds: bool,
    /// Whether this analysis includes live on-chain transaction/balance data.
    /// `false` indicates an address-format-only fallback with missing on-chain history.
    #[serde(default = "default_data_complete")]
    pub data_complete: bool,
}

/// The complete risk assessment report for an address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskReport {
    /// The analyzed address.
    pub address: String,
    /// Composite risk score (0-100).
    pub score: u32,
    /// Risk level category.
    pub level: RiskLevel,
    /// Standard BIP-362 output public-key exposure class (Bitcoin outputs;
    /// `Undetermined` for non-Bitcoin accounts or incomplete hash outputs).
    pub bip362_class: Bip362ExposureClass,
    /// Breakdown of individual dimension scores.
    pub dimensions: ScoreDimensions,
    /// Actionable security recommendations.
    pub recommendations: Vec<String>,
}

/// Individual dimension scores contributing to the composite score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDimensions {
    pub public_key_exposure: u32,
    pub address_reuse: u32,
    pub address_type: u32,
    pub asset_value: u32,
    pub dormancy: u32,
    pub defi_exposure: u32,
}

/// Configurable weights for the scoring model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringWeights {
    pub public_key_exposure: f64,
    pub address_reuse: f64,
    pub address_type: f64,
    pub asset_value: f64,
    pub dormancy: f64,
    pub defi_exposure: f64,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            public_key_exposure: 0.25,
            address_reuse: 0.20,
            address_type: 0.20,
            asset_value: 0.15,
            dormancy: 0.10,
            defi_exposure: 0.10,
        }
    }
}

impl ScoringWeights {
    /// Validate that every weight is finite and non-negative and that the sum
    /// is approximately 1.0.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let weights = [
            self.public_key_exposure,
            self.address_reuse,
            self.address_type,
            self.asset_value,
            self.dormancy,
            self.defi_exposure,
        ];
        if weights.iter().any(|w| !w.is_finite() || *w < 0.0) {
            return false;
        }
        let sum: f64 = weights.iter().sum();
        (sum - 1.0).abs() < 0.01
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_level_boundaries() {
        assert_eq!(RiskLevel::from_score(0), RiskLevel::Safe);
        assert_eq!(RiskLevel::from_score(20), RiskLevel::Safe);
        assert_eq!(RiskLevel::from_score(21), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(40), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(41), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(60), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(61), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(80), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(81), RiskLevel::Critical);
        assert_eq!(RiskLevel::from_score(100), RiskLevel::Critical);
    }

    #[test]
    fn address_type_vulnerability_order() {
        // Per the BIP-360 long-exposure table: types exposing an ECC key
        // on-chain (P2PK, P2TR) outrank hash-commitment types.
        assert!(AddressType::P2pk.vulnerability_score() > AddressType::P2tr.vulnerability_score());
        assert!(AddressType::P2tr.vulnerability_score() > AddressType::P2pkh.vulnerability_score());
        assert!(AddressType::P2pkh.vulnerability_score() > AddressType::P2mr.vulnerability_score());
        assert_eq!(AddressType::P2mr.vulnerability_score(), 0);
    }

    #[test]
    fn address_type_scores_match_bip360_vulnerability_table() {
        // Fundamentally vulnerable (key exposed in the output from creation):
        assert_eq!(AddressType::P2pk.vulnerability_score(), 100);
        assert_eq!(AddressType::P2tr.vulnerability_score(), 80);
        // Hash-commitment types ("No*" in the BIP-360 table — vulnerable only
        // once a spend reveals the key):
        for t in [AddressType::P2pkh, AddressType::P2sh, AddressType::P2wsh] {
            assert!(
                t.vulnerability_score() <= 30,
                "{t:?} is a hash-commitment type and must score low, got {}",
                t.vulnerability_score()
            );
        }
    }

    #[test]
    fn default_weights_are_valid() {
        assert!(ScoringWeights::default().is_valid());
    }

    #[test]
    fn invalid_weights_detected() {
        let bad = ScoringWeights {
            public_key_exposure: 0.5,
            address_reuse: 0.5,
            address_type: 0.5,
            asset_value: 0.0,
            dormancy: 0.0,
            defi_exposure: 0.0,
        };
        assert!(!bad.is_valid());

        // Negative weights summing to 1.0 must also be rejected.
        let negative = ScoringWeights {
            public_key_exposure: 1.5,
            address_reuse: -0.5,
            address_type: 0.0,
            asset_value: 0.0,
            dormancy: 0.0,
            defi_exposure: 0.0,
        };
        assert!(!negative.is_valid());

        // Non-finite weights must be rejected.
        let nan_weights = ScoringWeights {
            public_key_exposure: f64::NAN,
            ..ScoringWeights::default()
        };
        assert!(!nan_weights.is_valid());
    }

    #[test]
    fn missing_data_complete_defaults_fail_closed_to_false() {
        let json = r#"{
            "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "address_type": "P2pkh",
            "public_key_exposed": false,
            "reuse_count": 0,
            "balance_sats": 0,
            "dormancy_days": 0,
            "tx_count": 0,
            "defi_interaction_count": 0,
            "has_locked_defi_funds": false
        }"#;
        let parsed: AddressAnalysis = serde_json::from_str(json).unwrap();
        assert!(!parsed.data_complete);
    }

    #[test]
    fn risk_level_display() {
        assert_eq!(RiskLevel::Safe.to_string(), "Safe");
        assert_eq!(RiskLevel::Critical.to_string(), "Critical");
    }

    #[test]
    fn address_analysis_serde_roundtrip() {
        let analysis = AddressAnalysis {
            address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: true,
            reuse_count: 100,
            balance_sats: 6_800_000_000,
            dormancy_days: 5600,
            tx_count: 3400,
            defi_interaction_count: 5,
            has_locked_defi_funds: true,
            data_complete: true,
        };
        let json = serde_json::to_string(&analysis).unwrap();
        let restored: AddressAnalysis = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.address, analysis.address);
        assert_eq!(restored.balance_sats, analysis.balance_sats);
    }

    #[test]
    fn risk_report_serde_roundtrip() {
        let report = RiskReport {
            address: "test".into(),
            score: 75,
            level: RiskLevel::High,
            bip362_class: Bip362ExposureClass::ExposedAtRest,
            dimensions: ScoreDimensions {
                public_key_exposure: 100,
                address_reuse: 80,
                address_type: 80,
                asset_value: 50,
                dormancy: 40,
                defi_exposure: 30,
            },
            recommendations: vec!["Migrate to Taproot".into()],
        };
        let json = serde_json::to_string(&report).unwrap();
        let restored: RiskReport = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.score, 75);
    }
}
