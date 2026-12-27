use crate::bip362::Bip362ExposureClass;
use crate::model::{
    AddressAnalysis, AddressType, RiskLevel, RiskReport, ScoreDimensions, ScoringWeights,
};

/// Quantum risk scorer using a weighted rule-based model.
pub struct RiskScorer {
    weights: ScoringWeights,
}

impl RiskScorer {
    /// Create a scorer with custom weights.
    ///
    /// # Panics
    /// Panics if weights don't sum to ~1.0 (use `try_new` for fallible construction).
    #[must_use]
    pub fn new(weights: ScoringWeights) -> Self {
        assert!(weights.is_valid(), "scoring weights must sum to ~1.0");
        Self { weights }
    }

    /// Create a scorer with custom weights, returning an error if invalid.
    ///
    /// # Errors
    /// Returns an error string if weights don't sum to ~1.0.
    pub fn try_new(weights: ScoringWeights) -> Result<Self, &'static str> {
        if !weights.is_valid() {
            return Err("scoring weights must sum to approximately 1.0");
        }
        Ok(Self { weights })
    }

    /// Create a scorer with default weights.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            weights: ScoringWeights::default(),
        }
    }

    /// Compute a full risk report from an address analysis under current
    /// Bitcoin mainnet rules (`bip360_active = false`).
    #[must_use]
    pub fn score(&self, analysis: &AddressAnalysis) -> RiskReport {
        self.score_with_bip360(analysis, false)
    }

    /// Compute a full risk report with an explicit `bip360_active` consensus
    /// flag for `SegWit` v2 P2MR outputs.
    ///
    /// Guarantees internal consistency between `bip362_class`, `level`, and
    /// `recommendations`:
    /// - If `bip362_class == EXPOSED_AT_REST`, the address is always scored as
    ///   exposed (never `Safe` with "key hidden" messaging).
    /// - If `!data_complete` or `bip362_class == UNDETERMINED` (including
    ///   pre-activation P2MR) and not already known exposed, `level` is
    ///   `RiskLevel::Unknown` (never downgraded to `Safe`).
    #[must_use]
    pub fn score_with_bip360(&self, analysis: &AddressAnalysis, bip360_active: bool) -> RiskReport {
        let bip362_class =
            crate::bip362::classify_address_analysis_with_bip360(analysis, bip360_active).class;
        // Types that embed/publish an ECC key on creation (P2PK, P2TR) or any
        // address whose BIP-362 class is EXPOSED_AT_REST must be scored as exposed.
        let effective_exposed = analysis.public_key_exposed
            || analysis.address_type.exposes_pubkey_at_creation()
            || bip362_class == Bip362ExposureClass::ExposedAtRest;
        let dims = self.compute_dimensions(analysis, effective_exposed);
        let composite = self.compute_composite(&dims);
        let level = if !effective_exposed
            && (!analysis.data_complete || bip362_class == Bip362ExposureClass::Undetermined)
        {
            // Missing on-chain history or unactivated/unverified protocol status
            // must NEVER be downgraded to Safe/Low.
            RiskLevel::Unknown
        } else {
            RiskLevel::from_score(composite)
        };
        let recommendations = self.generate_recommendations(
            analysis,
            &dims,
            effective_exposed,
            bip362_class,
            bip360_active,
        );

        RiskReport {
            address: analysis.address.clone(),
            score: composite,
            level,
            bip362_class,
            dimensions: dims,
            recommendations,
        }
    }

    #[allow(clippy::unused_self)]
    fn compute_dimensions(&self, a: &AddressAnalysis, effective_exposed: bool) -> ScoreDimensions {
        ScoreDimensions {
            public_key_exposure: if effective_exposed { 100 } else { 0 },
            address_reuse: compute_reuse_score(a.reuse_count),
            address_type: a.address_type.vulnerability_score(),
            asset_value: compute_value_score(a.balance_sats),
            dormancy: compute_dormancy_score(a.dormancy_days, effective_exposed),
            defi_exposure: compute_defi_score(a.defi_interaction_count, a.has_locked_defi_funds),
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    fn compute_composite(&self, d: &ScoreDimensions) -> u32 {
        let raw = self.weights.public_key_exposure * f64::from(d.public_key_exposure)
            + self.weights.address_reuse * f64::from(d.address_reuse)
            + self.weights.address_type * f64::from(d.address_type)
            + self.weights.asset_value * f64::from(d.asset_value)
            + self.weights.dormancy * f64::from(d.dormancy)
            + self.weights.defi_exposure * f64::from(d.defi_exposure);
        (raw.round() as u32).min(100)
    }

    #[allow(clippy::unused_self)]
    fn generate_recommendations(
        &self,
        analysis: &AddressAnalysis,
        dims: &ScoreDimensions,
        effective_exposed: bool,
        bip362_class: Bip362ExposureClass,
        bip360_active: bool,
    ) -> Vec<String> {
        let mut recs = Vec::new();

        if !analysis.data_complete {
            recs.push(
                "INCOMPLETE DATA: Live on-chain transaction history and balance were unavailable \
                 (address-format-only fallback). Unobserved spends or address reuse \
                 cannot be ruled out — do NOT treat a low numeric score as confirmation of safety."
                    .into(),
            );
        }

        if analysis.address_type == AddressType::P2mr && !bip360_active {
            recs.push(
                "UNACTIVATED PROTOCOL: BIP-360 P2MR (SegWit v2) is not activated on Bitcoin \
                 mainnet yet (anyone-can-spend under current consensus). Do NOT send real funds \
                 or treat pre-activation P2MR outputs as Safe."
                    .into(),
            );
        } else if !effective_exposed
            && analysis.data_complete
            && bip362_class == Bip362ExposureClass::Undetermined
        {
            recs.push(
                "VERIFY: BIP-362 exposure class is UNDETERMINED — inspect revealed scripts or \
                 full-chain history before assuming this output is safe."
                    .into(),
            );
        }

        if effective_exposed {
            recs.push(exposed_key_rec());
        }

        if dims.address_reuse > 50 {
            recs.push(format!(
                "ADDRESS REUSE: This address has been used {} times. \
                 Stop reusing this address and generate a new one for each transaction.",
                analysis.reuse_count
            ));
        }

        if let Some(type_rec) =
            address_type_rec(analysis.address_type, effective_exposed, dims.address_type)
        {
            recs.push(type_rec);
        }

        // BIP-361 legacy-sunset scenario (a proposal, NOT activated consensus):
        // surfaced for BTC fundamentally vulnerable types and exposed keys.
        if effective_exposed
            || matches!(analysis.address_type, AddressType::P2pk | AddressType::P2tr)
        {
            recs.push(sunset_scenario_rec());
        }

        if dims.asset_value > 70 {
            recs.push(high_value_rec(analysis.balance_sats));
        }

        if dims.dormancy > 70 && effective_exposed {
            recs.push(format!(
                "DORMANT + EXPOSED: This address has been inactive for {} days with an \
                 exposed public key. It cannot defend itself against future quantum attacks. \
                 Move funds to a new address now.",
                analysis.dormancy_days
            ));
        }

        if dims.defi_exposure > 40 {
            recs.push(format!(
                "DEFI EXPOSURE: This address has {} DeFi contract interactions{}. \
                 Funds locked in DeFi protocols may be harder to migrate to quantum-safe \
                 addresses. Review locked positions and plan exit strategies.",
                analysis.defi_interaction_count,
                if analysis.has_locked_defi_funds {
                    " with locked funds"
                } else {
                    ""
                }
            ));
        }

        if recs.is_empty() {
            recs.push("No immediate action required. Continue monitoring.".into());
        }

        recs
    }
}

fn exposed_key_rec() -> String {
    "PUBLIC KEY EXPOSED: This address has an exposed ECC public key on-chain \
     (either directly in the output script or via a past spend). No \
     quantum-resistant address type exists on mainnet yet (BIP-360 is a draft) \
     — the actionable step TODAY is to move funds to a FRESH, never-spent \
     hash-protected address (e.g. P2WPKH/P2WSH, NOT Taproot) and stop using \
     this one. Migrate to P2MR once activated."
        .into()
}

fn address_type_rec(
    address_type: AddressType,
    effective_exposed: bool,
    type_score: u32,
) -> Option<String> {
    match address_type {
        AddressType::P2pk => Some(
            "CRITICAL: P2PK address — public key is directly in the output script. \
             This is the most quantum-vulnerable address type. Migrate immediately."
                .into(),
        ),
        AddressType::P2pkh => Some(p2pkh_rec(effective_exposed)),
        AddressType::P2tr => Some(
            "P2TR (Taproot) address — the tweaked public key is exposed in the output \
             itself, so this address is vulnerable to long-exposure quantum attacks \
             even if it is never spent (BIP-360 / BIP-362 classification). Move to a \
             fresh hash-protected address if reducing long-exposure risk today, and \
             migrate to P2MR when available on mainnet."
                .into(),
        ),
        AddressType::P2mr => None,
        _ => {
            if type_score > 40 {
                Some("Consider migrating to a quantum-resistant address type (P2MR).".into())
            } else {
                None
            }
        }
    }
}

fn high_value_rec(balance_sats: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let btc_amount = balance_sats as f64 / 100_000_000.0;
    format!(
        "HIGH VALUE: This address holds {btc_amount:.4} BTC. High-value addresses \
         are priority targets for quantum attackers. Distribute across fresh, \
         never-spent hash-protected addresses today; migrate to P2MR once mainnet \
         activates.",
    )
}

/// P2PKH recommendation, honest about whether the hash still protects.
fn p2pkh_rec(public_key_exposed: bool) -> String {
    if public_key_exposed {
        "P2PKH address with an already-exposed public key — the hash no \
         longer protects this address. Treat it like a bare-key address: \
         move funds to a fresh, never-spent address."
            .into()
    } else {
        "P2PKH address — the public key stays hidden behind the hash until the \
         first spend. Avoid address reuse (spending reveals the key) and plan \
         migration to P2MR when available on mainnet."
            .into()
    }
}

/// BIP-361 legacy-sunset proposal note, with sourced exposure statistics.
/// A proposal under discussion — NOT activated consensus.
fn sunset_scenario_rec() -> String {
    "LEGACY SUNSET SCENARIO (proposal, not activated): BIP-361 (April 2026, Lopp \
     et al.) proposes a phased sunset of quantum-vulnerable outputs — if ever \
     adopted, unmigrated funds could become unspendable (frozen), in addition to \
     the theft risk. Scale of exposure: ~34% of BTC (~6.5-6.9M BTC) have exposed \
     public keys (BIP-361, data as of March 2026); ~1.7M BTC sit in legacy P2PK \
     outputs (Coinbase Quantum Advisory Council, June 2026)."
        .into()
}

/// Score address reuse (0-100). More reuse = higher risk.
fn compute_reuse_score(reuse_count: u32) -> u32 {
    match reuse_count {
        0 => 0,
        1 => 10,
        2..=5 => 30,
        6..=20 => 50,
        21..=100 => 70,
        _ => 90,
    }
}

/// Score BTC asset value (0-100). Higher value = more attractive target.
fn compute_value_score(balance_sats: u64) -> u32 {
    #[allow(clippy::cast_precision_loss)]
    let btc = balance_sats as f64 / 100_000_000.0;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    match () {
        () if btc < 0.001 => 0,
        () if btc < 0.01 => 10,
        () if btc < 0.1 => 20,
        () if btc < 1.0 => 40,
        () if btc < 10.0 => 60,
        () if btc < 100.0 => 80,
        () => 100,
    }
}

/// Score dormancy (0-100). Dormant + exposed = very high risk.
fn compute_dormancy_score(dormancy_days: u64, public_key_exposed: bool) -> u32 {
    if !public_key_exposed {
        return 0; // Dormancy only matters if public key is exposed
    }
    match dormancy_days {
        0..=30 => 10,
        31..=180 => 30,
        181..=365 => 50,
        366..=1095 => 70,
        _ => 90, // >3 years dormant with exposed key = very high risk
    }
}

/// Score `DeFi` contract exposure (0-100). More interactions + locked funds = higher risk.
fn compute_defi_score(interaction_count: u32, has_locked_funds: bool) -> u32 {
    let base = match interaction_count {
        0 => 0,
        1..=2 => 10,
        3..=10 => 30,
        11..=50 => 50,
        _ => 70,
    };
    // Locked funds add extra risk — harder to migrate quickly
    if has_locked_funds { base + 20 } else { base }.min(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn safe_address() -> AddressAnalysis {
        AddressAnalysis {
            address: "bc1z_safe_p2mr_address".into(),
            address_type: AddressType::P2mr,
            public_key_exposed: false,
            reuse_count: 0,
            balance_sats: 50_000,
            dormancy_days: 0,
            tx_count: 1,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        }
    }

    fn critical_address() -> AddressAnalysis {
        AddressAnalysis {
            address: "1SatoshiGenesis".into(),
            address_type: AddressType::P2pk,
            public_key_exposed: true,
            reuse_count: 3400,
            balance_sats: 6_800_000_000,
            dormancy_days: 5600,
            tx_count: 3400,
            defi_interaction_count: 20,
            has_locked_defi_funds: true,
            data_complete: true,
        }
    }

    fn medium_address() -> AddressAnalysis {
        AddressAnalysis {
            address: "1TypicalP2PKH".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: true,
            reuse_count: 5,
            balance_sats: 5_000_000,
            dormancy_days: 90,
            tx_count: 10,
            defi_interaction_count: 3,
            has_locked_defi_funds: false,
            data_complete: true,
        }
    }

    // ── Safe address scores near 0 ──────────────────────────────────

    #[test]
    fn safe_address_scores_near_zero() {
        let scorer = RiskScorer::with_defaults();
        // Pre-activation P2MR on today's mainnet must be Unknown (not Safe).
        let pre = scorer.score(&safe_address());
        assert_eq!(pre.level, RiskLevel::Unknown);
        assert_eq!(pre.bip362_class, Bip362ExposureClass::Undetermined);
        assert!(
            pre.recommendations
                .iter()
                .any(|r| r.contains("UNACTIVATED PROTOCOL"))
        );

        // Post-activation P2MR with complete history scores near zero and is Safe.
        let active = scorer.score_with_bip360(&safe_address(), true);
        assert!(
            active.score <= 10,
            "activated safe P2MR score should be ≤10, got {}",
            active.score
        );
        assert_eq!(active.level, RiskLevel::Safe);
        assert_eq!(active.bip362_class, Bip362ExposureClass::ExposedOnSpend);
    }

    #[test]
    fn p2pkh_with_reuse_count_never_contradicts_bip362_as_safe() {
        let scorer = RiskScorer::with_defaults();
        let analysis = AddressAnalysis {
            address: "1ReusedP2PKH".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: false,
            reuse_count: 1,
            balance_sats: 100_000,
            dormancy_days: 0,
            tx_count: 2,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        };
        let report = scorer.score(&analysis);
        assert_eq!(report.bip362_class, Bip362ExposureClass::ExposedAtRest);
        assert_ne!(report.level, RiskLevel::Safe);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("PUBLIC KEY EXPOSED"))
        );
        assert!(
            !report
                .recommendations
                .iter()
                .any(|r| r.contains("stays hidden"))
        );
    }

    // ── Critical address scores near 100 ────────────────────────────

    #[test]
    fn critical_address_scores_near_100() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score(&critical_address());
        assert!(
            report.score >= 85,
            "critical address should score ≥85, got {}",
            report.score
        );
        assert_eq!(report.level, RiskLevel::Critical);
    }

    // ── Medium address in middle range ──────────────────────────────

    #[test]
    fn medium_address_scores_middle() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score(&medium_address());
        assert!(
            report.score >= 30 && report.score <= 70,
            "medium address should score 30-70, got {}",
            report.score
        );
    }

    // ── Weight regression tests ─────────────────────────────────────

    #[test]
    fn higher_exposure_weight_increases_score_for_exposed() {
        let default_scorer = RiskScorer::with_defaults();
        let high_exposure_scorer = RiskScorer::new(ScoringWeights {
            public_key_exposure: 0.50,
            address_reuse: 0.10,
            address_type: 0.15,
            asset_value: 0.10,
            dormancy: 0.10,
            defi_exposure: 0.05,
        });

        let analysis = medium_address();
        let default_report = default_scorer.score(&analysis);
        let high_report = high_exposure_scorer.score(&analysis);
        assert!(
            high_report.score >= default_report.score,
            "higher exposure weight should increase score for exposed key"
        );
    }

    // ── Boundary value tests ────────────────────────────────────────

    #[test]
    fn score_boundary_safe_to_low() {
        let scorer = RiskScorer::with_defaults();
        // Unspent hash-commitment P2PKH address with live data (zero spends) → Safe range.
        let analysis = AddressAnalysis {
            address: "boundary_test".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: false,
            reuse_count: 0,
            balance_sats: 100_000,
            dormancy_days: 0,
            tx_count: 1,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        };
        let report = scorer.score(&analysis);
        // type=30*0.2=6, reuse=0, value=10*0.15=1.5 → ~8
        assert!(
            report.score <= 20,
            "unspent hash-commitment P2PKH should be Safe range, got {}",
            report.score
        );
        assert_eq!(report.level, RiskLevel::Safe);
        assert_eq!(report.bip362_class, Bip362ExposureClass::ExposedOnSpend);
    }

    #[test]
    fn p2tr_format_only_fallback_is_never_safe() {
        let scorer = RiskScorer::with_defaults();
        // Even with missing on-chain history and public_key_exposed=false,
        // P2TR embeds its tweaked pubkey in the output — MUST NOT be Safe.
        let analysis = AddressAnalysis {
            address: "bc1p92aslsnseq786wxfk3ekra90ds9ku47qttupfjsqmmj4z82xdq4q3rr58u".into(),
            address_type: AddressType::P2tr,
            public_key_exposed: false,
            reuse_count: 0,
            balance_sats: 0,
            dormancy_days: 0,
            tx_count: 0,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: false,
        };
        let report = scorer.score(&analysis);
        assert!(
            report.score >= 41,
            "P2TR fallback must score at least Medium (≥41), got {}",
            report.score
        );
        assert_ne!(report.level, RiskLevel::Safe);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("INCOMPLETE DATA"))
        );
    }

    #[test]
    fn incomplete_hash_address_is_unknown_not_safe() {
        let scorer = RiskScorer::with_defaults();
        for addr_type in [
            AddressType::P2pkh,
            AddressType::P2sh,
            AddressType::P2wsh,
            AddressType::P2mr,
        ] {
            let analysis = AddressAnalysis {
                address: format!("incomplete_{addr_type:?}"),
                address_type: addr_type,
                public_key_exposed: false,
                reuse_count: 0,
                balance_sats: 10_000,
                dormancy_days: 0,
                tx_count: 0,
                defi_interaction_count: 0,
                has_locked_defi_funds: false,
                data_complete: false,
            };
            let report = scorer.score(&analysis);
            assert_eq!(
                report.level,
                RiskLevel::Unknown,
                "missing on-chain data for {addr_type:?} must be Unknown, never Safe"
            );
            assert_eq!(
                report.bip362_class,
                crate::bip362::Bip362ExposureClass::Undetermined
            );
            assert!(
                report
                    .recommendations
                    .iter()
                    .any(|r| r.contains("INCOMPLETE DATA")),
                "{addr_type:?} must include INCOMPLETE DATA verification recommendation"
            );
        }
    }

    // ── Recommendations coverage ────────────────────────────────────

    #[test]
    fn exposed_key_gets_migration_recommendation() {
        let scorer = RiskScorer::with_defaults();
        let mut analysis = medium_address();
        analysis.public_key_exposed = true;
        let report = scorer.score(&analysis);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("PUBLIC KEY EXPOSED")),
            "should recommend migration for exposed key"
        );
    }

    #[test]
    fn p2pk_gets_critical_recommendation() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score(&critical_address());
        assert!(
            report.recommendations.iter().any(|r| r.contains("P2PK")),
            "should warn about P2PK"
        );
    }

    #[test]
    fn high_value_gets_distribution_recommendation() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score(&critical_address());
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("HIGH VALUE")),
            "should recommend distribution for high-value address"
        );
    }

    #[test]
    fn safe_address_gets_no_action_recommendation() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score_with_bip360(&safe_address(), true);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("No immediate action")),
            "activated safe P2MR address should get 'no action' recommendation"
        );
    }

    #[test]
    fn dormant_exposed_gets_dormancy_warning() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score(&critical_address());
        assert!(
            report.recommendations.iter().any(|r| r.contains("DORMANT")),
            "dormant + exposed should get dormancy warning"
        );
    }

    #[test]
    fn address_reuse_recommendation() {
        let scorer = RiskScorer::with_defaults();
        let mut analysis = medium_address();
        analysis.reuse_count = 50;
        let report = scorer.score(&analysis);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("ADDRESS REUSE")),
            "high reuse should get reuse warning"
        );
    }

    // ── Scoring helper functions ────────────────────────────────────

    #[test]
    fn reuse_score_ranges() {
        assert_eq!(compute_reuse_score(0), 0);
        assert_eq!(compute_reuse_score(1), 10);
        assert_eq!(compute_reuse_score(3), 30);
        assert_eq!(compute_reuse_score(10), 50);
        assert_eq!(compute_reuse_score(50), 70);
        assert_eq!(compute_reuse_score(500), 90);
    }

    #[test]
    fn value_score_ranges() {
        assert_eq!(compute_value_score(0), 0);
        assert_eq!(compute_value_score(50_000), 0); // 0.0005 BTC
        assert_eq!(compute_value_score(5_000_000), 20); // 0.05 BTC
        assert_eq!(compute_value_score(50_000_000), 40); // 0.5 BTC
        assert_eq!(compute_value_score(500_000_000), 60); // 5 BTC
        assert_eq!(compute_value_score(5_000_000_000), 80); // 50 BTC
        assert_eq!(compute_value_score(50_000_000_000), 100); // 500 BTC
    }

    #[test]
    fn dormancy_score_zero_if_not_exposed() {
        assert_eq!(compute_dormancy_score(10000, false), 0);
    }

    #[test]
    fn dormancy_score_increases_when_exposed() {
        assert!(compute_dormancy_score(365, true) < compute_dormancy_score(3000, true));
    }

    // ── DeFi scoring ─────────────────────────────────────────────────

    #[test]
    fn defi_score_ranges() {
        assert_eq!(compute_defi_score(0, false), 0);
        assert_eq!(compute_defi_score(1, false), 10);
        assert_eq!(compute_defi_score(5, false), 30);
        assert_eq!(compute_defi_score(20, false), 50);
        assert_eq!(compute_defi_score(100, false), 70);
    }

    #[test]
    fn defi_score_locked_funds_adds_risk() {
        let without = compute_defi_score(5, false);
        let with = compute_defi_score(5, true);
        assert!(with > without, "locked funds should increase score");
        assert_eq!(with, without + 20);
    }

    #[test]
    fn defi_score_capped_at_max() {
        // Max: base=70 (>50 interactions) + 20 (locked) = 90, capped at 100
        let score = compute_defi_score(200, true);
        assert_eq!(score, 90);
        assert!(score <= 100);
    }

    #[test]
    fn defi_exposure_recommendation() {
        let scorer = RiskScorer::with_defaults();
        let analysis = AddressAnalysis {
            address: "defi_test".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: false,
            reuse_count: 0,
            balance_sats: 100_000,
            dormancy_days: 0,
            tx_count: 20,
            defi_interaction_count: 30,
            has_locked_defi_funds: true,
            data_complete: true,
        };
        let report = scorer.score(&analysis);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("DEFI EXPOSURE")),
            "should warn about DeFi exposure"
        );
    }

    // ── BIP-360/361 alignment (2026-07) ─────────────────────────────

    #[test]
    fn p2tr_gets_long_exposure_warning() {
        let scorer = RiskScorer::with_defaults();
        let mut analysis = safe_address();
        analysis.address_type = AddressType::P2tr;
        let report = scorer.score(&analysis);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("long-exposure") && r.contains("P2TR")),
            "P2TR must get a long-exposure warning per the BIP-360 table, got {:?}",
            report.recommendations
        );
    }

    #[test]
    fn p2pkh_is_not_sent_to_taproot() {
        // Regression: the old text recommended migrating P2PKH → Taproot,
        // which is itself fundamentally vulnerable (BIP-360 table).
        let scorer = RiskScorer::with_defaults();
        let mut analysis = safe_address();
        analysis.address_type = AddressType::P2pkh;
        let report = scorer.score(&analysis);
        assert!(
            !report
                .recommendations
                .iter()
                .any(|r| r.contains("migrate to Taproot")),
            "must not recommend Taproot as a destination, got {:?}",
            report.recommendations
        );
    }

    #[test]
    fn sunset_scenario_cited_for_vulnerable_addresses() {
        let scorer = RiskScorer::with_defaults();
        for mut analysis in [safe_address(), medium_address()] {
            // safe_address switched to P2tr (fundamentally vulnerable);
            // medium_address has an exposed key — both must see the scenario.
            if analysis.address_type == AddressType::P2mr {
                analysis.address_type = AddressType::P2tr;
            }
            let report = scorer.score(&analysis);
            let sunset = report
                .recommendations
                .iter()
                .find(|r| r.contains("LEGACY SUNSET SCENARIO"));
            let text = sunset.unwrap_or_else(|| {
                panic!(
                    "expected a BIP-361 sunset recommendation for {:?}, got {:?}",
                    analysis.address_type, report.recommendations
                )
            });
            // Proposal honesty + source attribution for the statistics.
            assert!(text.contains("proposal, not activated"), "{text}");
            assert!(text.contains("BIP-361"), "{text}");
            assert!(text.contains("Coinbase Quantum Advisory Council"), "{text}");
        }
    }

    #[test]
    fn no_sunset_scenario_for_safe_p2mr() {
        let scorer = RiskScorer::with_defaults();
        let report = scorer.score(&safe_address());
        assert!(
            !report.recommendations.iter().any(|r| r.contains("BIP-361")),
            "safe unexposed P2MR should not get the sunset scenario"
        );
    }

    // ── Invalid weights ─────────────────────────────────────────────

    #[test]
    fn try_new_rejects_invalid_weights() {
        let bad = ScoringWeights {
            public_key_exposure: 0.9,
            ..ScoringWeights::default()
        };
        assert!(RiskScorer::try_new(bad).is_err());
    }

    #[test]
    #[should_panic(expected = "scoring weights must sum")]
    fn new_panics_on_invalid_weights() {
        let bad = ScoringWeights {
            public_key_exposure: 0.9,
            ..ScoringWeights::default()
        };
        let _ = RiskScorer::new(bad);
    }
}
