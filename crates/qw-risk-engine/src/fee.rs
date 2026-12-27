//! Mempool fee-rate estimation.
//!
//! [`parse_fee_estimates`] turns an esplora `/fee-estimates` response
//! (confirmation-target-in-blocks → sat/vB) into three user-facing tiers.
//! The HTTP fetch lives on [`crate::analyzer::AddressAnalyzer::fetch_fee_rates`];
//! this module holds the pure, offline-testable mapping.

use std::collections::HashMap;
use std::hash::BuildHasher;

use serde::{Deserialize, Serialize};

/// Mempool fee-rate tiers in sat/vB, derived from a fee-estimate feed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct FeeRates {
    /// Lowest tier (≈ next-day confirmation).
    pub economy_sat_vb: f64,
    /// Typical tier (≈ within the hour).
    pub standard_sat_vb: f64,
    /// Fastest tier (≈ next block).
    pub priority_sat_vb: f64,
}

/// Map an esplora `/fee-estimates` response (confirmation-target-in-blocks →
/// sat/vB) onto Economy / Standard / Priority tiers.
///
/// Targets used: 144 blocks → Economy, 6 → Standard, 1 → Priority. When a
/// target is missing it falls back to the nearest available estimate, then to
/// conservative constants, always keeping the tiers positive.
#[must_use]
pub fn parse_fee_estimates<S: BuildHasher>(estimates: &HashMap<String, f64, S>) -> FeeRates {
    let get = |target: &str| {
        estimates
            .get(target)
            .copied()
            .filter(|r| r.is_finite() && *r > 0.0)
    };

    let economy_raw = get("144").or_else(|| get("504")).or_else(|| get("1008"));
    let standard_raw = get("6").or_else(|| get("3")).or_else(|| get("10"));
    let priority_raw = get("1").or_else(|| get("2"));

    let economy_base = economy_raw.unwrap_or(1.0);
    let standard = standard_raw.unwrap_or(10.0).max(economy_base);
    let priority = priority_raw.unwrap_or(20.0).max(standard);
    let economy = economy_base.min(standard);

    FeeRates {
        economy_sat_vb: economy,
        standard_sat_vb: standard,
        priority_sat_vb: priority,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn esplora_sample() -> HashMap<String, f64> {
        // Shape mirrors a real esplora /fee-estimates response (subset).
        HashMap::from([
            ("1".to_string(), 50.0),
            ("2".to_string(), 45.0),
            ("3".to_string(), 30.0),
            ("6".to_string(), 12.0),
            ("10".to_string(), 8.0),
            ("144".to_string(), 1.5),
            ("504".to_string(), 1.0),
        ])
    }

    #[test]
    fn parse_picks_tier_targets() {
        let rates = parse_fee_estimates(&esplora_sample());
        assert!((rates.priority_sat_vb - 50.0).abs() < f64::EPSILON); // 1-block
        assert!((rates.standard_sat_vb - 12.0).abs() < f64::EPSILON); // 6-block
        assert!((rates.economy_sat_vb - 1.5).abs() < f64::EPSILON); // 144-block
    }

    #[test]
    fn tiers_are_cost_ordered() {
        let r = parse_fee_estimates(&esplora_sample());
        assert!(r.economy_sat_vb < r.standard_sat_vb);
        assert!(r.standard_sat_vb < r.priority_sat_vb);
    }

    #[test]
    fn missing_targets_fall_back() {
        // Only a single coarse estimate available.
        let sparse = HashMap::from([("3".to_string(), 7.0)]);
        let r = parse_fee_estimates(&sparse);
        // Standard falls back to the 3-block estimate when 6 is absent.
        assert!((r.standard_sat_vb - 7.0).abs() < f64::EPSILON);
        // Priority/economy still produce positive, ordered defaults.
        assert!(r.priority_sat_vb >= r.standard_sat_vb);
        assert!(r.economy_sat_vb > 0.0);
    }

    #[test]
    fn sparse_high_standard_keeps_priority_monotonic() {
        // Sparse feed with only a 6-block estimate of 50 sat/vB must never
        // produce Priority (fallback 20) < Standard (50).
        let sparse = HashMap::from([("6".to_string(), 50.0)]);
        let r = parse_fee_estimates(&sparse);
        assert!((r.standard_sat_vb - 50.0).abs() < f64::EPSILON);
        assert!(r.priority_sat_vb >= r.standard_sat_vb);
        assert!(r.economy_sat_vb <= r.standard_sat_vb);
        assert!(r.economy_sat_vb > 0.0);
    }

    #[test]
    fn empty_map_yields_positive_defaults() {
        let r = parse_fee_estimates(&HashMap::new());
        assert!(r.economy_sat_vb > 0.0);
        assert!(r.standard_sat_vb >= r.economy_sat_vb);
        assert!(r.priority_sat_vb >= r.standard_sat_vb);
    }
}
