use serde::{Deserialize, Serialize};

use crate::fee::FeeRates;
use crate::model::{AddressType, RiskLevel};

// ── Migration plan types ────────────────────────────────────────────

/// A single step in a migration plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationStep {
    /// Step number (1-based).
    pub step: u32,
    /// Action to take.
    pub action: MigrationAction,
    /// Source address.
    pub from_address: String,
    /// Destination address (PQC-safe).
    pub to_address: Option<String>,
    /// Estimated cost in the chain's native unit (sats or wei).
    pub estimated_cost: u64,
    /// Risk if this step is NOT taken.
    pub risk_if_skipped: RiskLevel,
    /// Step numbers (1-based) that must complete before this one — the
    /// ordering constraints from dependency analysis.
    pub depends_on: Vec<u32>,
    /// Human-readable description.
    pub description: String,
}

/// Types of migration actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MigrationAction {
    /// Generate a new PQC keypair and P2MR address.
    GeneratePqcAddress,
    /// Transfer funds from vulnerable address to PQC address.
    TransferFunds,
    /// Unstake/unlock funds from a `DeFi` protocol before transfer.
    UnstakeDeFi,
    /// Revoke token approvals that could be exploited.
    RevokeApprovals,
    /// Stop reusing the source address.
    StopAddressReuse,
}

/// A network-fee tier the user can choose when executing the migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeeTier {
    /// Lowest fee; confirmation may take longer.
    Economy,
    /// Typical fee and confirmation time.
    Standard,
    /// Higher fee for faster confirmation.
    Priority,
}

/// An estimated total migration cost at a given fee tier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeOption {
    pub tier: FeeTier,
    /// Estimated total cost across all steps at this tier, in the chain's
    /// native unit (sats or wei).
    pub total_estimated_cost: u64,
    /// The live mempool fee rate (sat/vB) this tier was derived from, when the
    /// estimate came from a live feed; `None` for the offline heuristic.
    pub fee_rate_sat_vb: Option<f64>,
    /// Human-readable explanation of the tier's trade-off.
    pub description: String,
}

/// Where a plan's fee estimate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeeSource {
    /// Derived from a live mempool fee-rate feed.
    LiveMempool,
    /// Offline heuristic (multipliers on a base estimate).
    OfflineEstimate,
}

/// A complete migration plan for an address or set of addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPlan {
    /// Source addresses being migrated.
    pub source_addresses: Vec<String>,
    /// The Bitcoin network label (e.g. `BTC`).
    pub chain: String,
    /// Ordered steps to execute.
    pub steps: Vec<MigrationStep>,
    /// Total estimated cost (equal to the Standard fee tier).
    pub total_estimated_cost: u64,
    /// Tiered fee estimates (Economy / Standard / Priority). These are offline
    /// estimates and do NOT reflect live mempool congestion.
    pub fee_options: Vec<FeeOption>,
    /// Recommended fee tier for this plan's urgency.
    pub recommended_fee_tier: FeeTier,
    /// Whether `fee_options` came from a live mempool feed or the offline
    /// heuristic.
    pub fee_source: FeeSource,
    /// Overall urgency.
    pub urgency: RiskLevel,
    /// Whether this is a simulation (true) or ready to execute (false).
    pub is_simulation: bool,
}

// ── Migration planner ───────────────────────────────────────────────

/// Input data for generating a migration plan.
pub struct MigrationInput {
    pub address: String,
    pub chain: String,
    pub address_type: AddressType,
    pub balance: u64,
    pub public_key_exposed: bool,
    pub has_defi_positions: bool,
    pub risk_level: RiskLevel,
    /// Live mempool fee rates (BTC sat/vB). When present, BTC fee tiers are
    /// computed from real rates; otherwise the offline heuristic is used.
    pub fee_rates: Option<FeeRates>,
}

/// Generate a simulated migration plan for a vulnerable address.
///
/// This does NOT execute any transactions — it only produces a plan
/// showing the steps needed. Actual execution requires user confirmation
/// and will be implemented when chain protocols are activated.
#[must_use]
pub fn generate_migration_plan(input: &MigrationInput) -> MigrationPlan {
    let (steps, btc_step_vsizes) = build_migration_steps(input);
    let base_total: u64 = steps.iter().map(|s| s.estimated_cost).sum();
    let (fee_options, fee_source) = build_fee_options(
        &input.chain,
        base_total,
        &btc_step_vsizes,
        input.fee_rates.as_ref(),
    );
    // The headline total tracks the Standard tier (matching the sum of steps).
    let total_estimated_cost = fee_options
        .iter()
        .find(|o| o.tier == FeeTier::Standard)
        .map_or(base_total, |o| o.total_estimated_cost);

    MigrationPlan {
        source_addresses: vec![input.address.clone()],
        chain: input.chain.clone(),
        steps,
        total_estimated_cost,
        fee_options,
        fee_source,
        recommended_fee_tier: recommend_fee_tier(input.risk_level),
        urgency: input.risk_level,
        is_simulation: true,
    }
}

fn build_migration_steps(input: &MigrationInput) -> (Vec<MigrationStep>, Vec<u64>) {
    let base_tx_fee = estimate_base_fee(&input.chain);
    let live_btc_rates = if input.chain == "BTC" {
        input.fee_rates.as_ref()
    } else {
        None
    };

    let mut steps: Vec<MigrationStep> = Vec::new();
    let mut step_num = 0u32;
    let mut add = |action, to_address, estimated_cost, risk_if_skipped, depends_on, description| {
        step_num += 1;
        steps.push(MigrationStep {
            step: step_num,
            action,
            from_address: input.address.clone(),
            to_address,
            estimated_cost,
            risk_if_skipped,
            depends_on,
            description,
        });
        step_num
    };

    // 1: the PQC destination address — the migration root.
    let gen_step = add(
        MigrationAction::GeneratePqcAddress,
        None,
        0,
        RiskLevel::Critical,
        vec![],
        format!(
            "Generate a fresh, never-spent hash-protected Bitcoin address today, or a {} destination once activated.",
            pqc_address_type(&input.chain)
        ),
    );

    // 2: unlock any timelocked or protocol-locked Bitcoin positions before transfer.
    let mut unstake_step = None;
    let mut btc_step_vsizes = Vec::new();
    if input.has_defi_positions {
        let unlock_cost = live_btc_rates.map_or_else(
            || base_tx_fee.saturating_mul(3),
            |r| cost_from_vsize(BTC_UNLOCK_TX_VSIZE, r.standard_sat_vb),
        );
        if input.chain == "BTC" {
            btc_step_vsizes.push(BTC_UNLOCK_TX_VSIZE);
        }
        unstake_step = Some(add(
            MigrationAction::UnstakeDeFi,
            None,
            unlock_cost,
            RiskLevel::High,
            vec![],
            "Unlock or close any timelocked/channel/vault positions before sweeping UTXOs.".into(),
        ));
    }

    // 3: transfer — needs the new address, and unstaked funds if any.
    let mut transfer_deps = vec![gen_step];
    if let Some(u) = unstake_step {
        transfer_deps.push(u);
    }
    let transfer_cost = if let Some(r) = live_btc_rates {
        btc_step_vsizes.push(BTC_MIGRATION_TX_VSIZE);
        cost_from_vsize(BTC_MIGRATION_TX_VSIZE, r.standard_sat_vb)
    } else if input.chain == "BTC" {
        btc_step_vsizes.push(BTC_MIGRATION_TX_VSIZE);
        base_tx_fee.saturating_mul(10) // PQC signatures are ~50x larger
    } else {
        base_tx_fee.saturating_mul(2)
    };
    let transfer_step = add(
        MigrationAction::TransferFunds,
        Some(format!("(new {} PQC address)", input.chain)),
        transfer_cost,
        input.risk_level,
        transfer_deps,
        format!(
            "Transfer all {} ({} units) from vulnerable address to the new PQC address.",
            input.chain, input.balance
        ),
    );

    // 4: stop reusing the old address (only meaningful after funds have left).
    if input.public_key_exposed {
        add(
            MigrationAction::StopAddressReuse,
            None,
            0,
            RiskLevel::High,
            vec![transfer_step],
            "IMPORTANT: Never send funds TO or FROM the old address again. \
             The public key is permanently exposed on-chain."
                .into(),
        );
    }

    (steps, btc_step_vsizes)
}

/// Representative virtual size (vbytes) of a single-input P2MR migration
/// transfer with an ML-DSA-65 witness. Turns a sat/vB rate into a total fee.
/// It is an estimate, not the exact size for any particular UTXO set.
const BTC_MIGRATION_TX_VSIZE: u64 = 1300;

/// Representative virtual size (vbytes) of an unlock/close transaction for a
/// timelocked/channel/vault position prior to the P2MR sweep.
const BTC_UNLOCK_TX_VSIZE: u64 = 390;

/// Turn a sat/vB rate into a total fee for a representative vsize.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn cost_from_vsize(vsize: u64, rate_sat_vb: f64) -> u64 {
    (rate_sat_vb * vsize as f64).round().max(0.0) as u64
}

fn sum_step_costs(vsizes: &[u64], rate_sat_vb: f64) -> u64 {
    vsizes.iter().fold(0u64, |acc, &v| {
        acc.saturating_add(cost_from_vsize(v, rate_sat_vb))
    })
}

/// Build the three fee tiers and report their provenance.
///
/// BTC with live mempool rates → sum of per-step rounded fees (keeping tier
/// totals strictly equal to the sum of step estimates even for fractional
/// sat/vB rates); otherwise an offline multiplier heuristic on the base estimate.
fn build_fee_options(
    chain: &str,
    base_total: u64,
    btc_step_vsizes: &[u64],
    rates: Option<&FeeRates>,
) -> (Vec<FeeOption>, FeeSource) {
    if chain == "BTC" {
        if let Some(r) = rates {
            let opts = vec![
                FeeOption {
                    tier: FeeTier::Economy,
                    total_estimated_cost: sum_step_costs(btc_step_vsizes, r.economy_sat_vb),
                    fee_rate_sat_vb: Some(r.economy_sat_vb),
                    description: "Economy — lowest fee; confirmation may take longer.".into(),
                },
                FeeOption {
                    tier: FeeTier::Standard,
                    total_estimated_cost: sum_step_costs(btc_step_vsizes, r.standard_sat_vb),
                    fee_rate_sat_vb: Some(r.standard_sat_vb),
                    description: "Standard — typical fee and confirmation time.".into(),
                },
                FeeOption {
                    tier: FeeTier::Priority,
                    total_estimated_cost: sum_step_costs(btc_step_vsizes, r.priority_sat_vb),
                    fee_rate_sat_vb: Some(r.priority_sat_vb),
                    description: "Priority — higher fee for faster confirmation.".into(),
                },
            ];
            return (opts, FeeSource::LiveMempool);
        }
    }

    let opts = vec![
        FeeOption {
            tier: FeeTier::Economy,
            total_estimated_cost: base_total / 2,
            fee_rate_sat_vb: None,
            description: "Economy — lowest fee; confirmation may take longer.".into(),
        },
        FeeOption {
            tier: FeeTier::Standard,
            total_estimated_cost: base_total,
            fee_rate_sat_vb: None,
            description: "Standard — typical fee and confirmation time.".into(),
        },
        FeeOption {
            tier: FeeTier::Priority,
            total_estimated_cost: base_total.saturating_mul(2),
            fee_rate_sat_vb: None,
            description: "Priority — higher fee for faster confirmation.".into(),
        },
    ];
    (opts, FeeSource::OfflineEstimate)
}

/// Recommend a fee tier from the plan's urgency: more urgent migrations should
/// pay for faster confirmation.
const fn recommend_fee_tier(urgency: RiskLevel) -> FeeTier {
    match urgency {
        RiskLevel::Critical | RiskLevel::High => FeeTier::Priority,
        RiskLevel::Medium | RiskLevel::Unknown => FeeTier::Standard,
        RiskLevel::Low | RiskLevel::Safe => FeeTier::Economy,
    }
}

fn estimate_base_fee(chain: &str) -> u64 {
    match chain {
        "BTC" => 5_000, // ~5000 sats base fee
        _ => 10_000,
    }
}

fn pqc_address_type(chain: &str) -> &str {
    match chain {
        "BTC" => "BIP-360 P2MR",
        _ => "quantum-resistant",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn btc_vulnerable_input() -> MigrationInput {
        MigrationInput {
            address: "1VulnerableP2PKH".into(),
            chain: "BTC".into(),
            address_type: AddressType::P2pkh,
            balance: 5_000_000,
            public_key_exposed: true,
            has_defi_positions: false,
            risk_level: RiskLevel::High,
            fee_rates: None,
        }
    }

    fn btc_locked_critical_input() -> MigrationInput {
        MigrationInput {
            address: "1LockedVaultBitcoinAddress".into(),
            chain: "BTC".into(),
            address_type: AddressType::P2pk,
            balance: 10_000_000,
            public_key_exposed: true,
            has_defi_positions: true,
            risk_level: RiskLevel::Critical,
            fee_rates: None,
        }
    }

    // ── BTC migration plan ──────────────────────────────────────────

    #[test]
    fn btc_migration_plan_structure() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        assert!(plan.is_simulation);
        assert_eq!(plan.chain, "BTC");
        assert!(!plan.steps.is_empty());

        // First step should always be generating PQC address
        assert_eq!(plan.steps[0].action, MigrationAction::GeneratePqcAddress);
        assert_eq!(plan.steps[0].estimated_cost, 0);

        // Should include transfer step
        assert!(
            plan.steps
                .iter()
                .any(|s| s.action == MigrationAction::TransferFunds)
        );

        // Should include stop reuse (public key exposed)
        assert!(
            plan.steps
                .iter()
                .any(|s| s.action == MigrationAction::StopAddressReuse)
        );
    }

    #[test]
    fn btc_migration_has_reasonable_cost() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        assert!(plan.total_estimated_cost > 0);
        assert!(
            plan.total_estimated_cost < 1_000_000,
            "migration cost should be reasonable"
        );
    }

    // ── Locked-position BTC migration ───────────────────────────────

    #[test]
    fn locked_btc_migration_includes_unlock() {
        let plan = generate_migration_plan(&btc_locked_critical_input());

        assert!(
            plan.steps
                .iter()
                .any(|s| s.action == MigrationAction::UnstakeDeFi)
        );
        assert!(
            plan.steps
                .iter()
                .any(|s| s.action == MigrationAction::TransferFunds)
        );
    }

    #[test]
    fn locked_btc_migration_order_correct() {
        let plan = generate_migration_plan(&btc_locked_critical_input());

        let unstake_step = plan
            .steps
            .iter()
            .find(|s| s.action == MigrationAction::UnstakeDeFi)
            .unwrap()
            .step;
        let transfer_step = plan
            .steps
            .iter()
            .find(|s| s.action == MigrationAction::TransferFunds)
            .unwrap()
            .step;

        assert!(
            unstake_step < transfer_step,
            "must unstake before transferring"
        );
    }

    // ── No DeFi, no exposure ────────────────────────────────────────

    #[test]
    fn safe_address_minimal_plan() {
        let input = MigrationInput {
            address: "bc1z_safe".into(),
            chain: "BTC".into(),
            address_type: AddressType::P2mr,
            balance: 100_000,
            public_key_exposed: false,
            has_defi_positions: false,
            risk_level: RiskLevel::Safe,
            fee_rates: None,
        };
        let plan = generate_migration_plan(&input);

        // Should only have generate + transfer (no unstake, no stop-reuse)
        assert_eq!(plan.steps.len(), 2);
        assert!(
            !plan
                .steps
                .iter()
                .any(|s| s.action == MigrationAction::StopAddressReuse)
        );
    }

    // ── Urgency matches input ───────────────────────────────────────

    #[test]
    fn urgency_matches_risk_level() {
        let plan = generate_migration_plan(&btc_locked_critical_input());
        assert_eq!(plan.urgency, RiskLevel::Critical);
    }

    // ── Serialization ───────────────────────────────────────────────

    #[test]
    fn plan_serde_roundtrip() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        let json = serde_json::to_string_pretty(&plan).unwrap();
        let restored: MigrationPlan = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.chain, "BTC");
        assert_eq!(restored.steps.len(), plan.steps.len());
        assert!(restored.is_simulation);
    }

    // ── Step descriptions are meaningful ─────────────────────────────

    #[test]
    fn descriptions_contain_useful_info() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        for step in &plan.steps {
            assert_ne!(step.description, "");
            assert!(
                step.description.len() > 20,
                "descriptions should be informative, got: {}",
                step.description
            );
        }
    }

    // ── Dependency analysis (step ordering edges) ────────────────────

    fn step_num_of(plan: &MigrationPlan, action: &MigrationAction) -> u32 {
        plan.steps
            .iter()
            .find(|s| &s.action == action)
            .unwrap_or_else(|| panic!("missing step {action:?}"))
            .step
    }

    #[test]
    fn generate_pqc_address_has_no_dependencies() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        assert_eq!(plan.steps[0].action, MigrationAction::GeneratePqcAddress);
        assert!(
            plan.steps[0].depends_on.is_empty(),
            "the root step depends on nothing"
        );
    }

    #[test]
    fn transfer_depends_on_pqc_address_and_unstake() {
        let plan = generate_migration_plan(&btc_locked_critical_input());
        let gen_step = step_num_of(&plan, &MigrationAction::GeneratePqcAddress);
        let unstake = step_num_of(&plan, &MigrationAction::UnstakeDeFi);
        let transfer = plan
            .steps
            .iter()
            .find(|s| s.action == MigrationAction::TransferFunds)
            .unwrap();
        assert!(
            transfer.depends_on.contains(&gen_step),
            "transfer needs the new PQC destination address"
        );
        assert!(
            transfer.depends_on.contains(&unstake),
            "funds must be unstaked before they can be transferred"
        );
    }

    #[test]
    fn stop_reuse_depends_on_transfer() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        let transfer = step_num_of(&plan, &MigrationAction::TransferFunds);
        let stop = plan
            .steps
            .iter()
            .find(|s| s.action == MigrationAction::StopAddressReuse)
            .unwrap();
        assert_eq!(stop.depends_on, vec![transfer]);
    }

    // ── Fee optimization (tiered estimates) ──────────────────────────

    #[test]
    fn fee_options_have_three_ordered_tiers() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        assert_eq!(plan.fee_options.len(), 3);

        let cost = |t: FeeTier| {
            plan.fee_options
                .iter()
                .find(|o| o.tier == t)
                .unwrap()
                .total_estimated_cost
        };
        let eco = cost(FeeTier::Economy);
        let std = cost(FeeTier::Standard);
        let prio = cost(FeeTier::Priority);
        assert!(eco < std && std < prio, "tiers must be cost-ordered");
        // Standard tier equals the plan's base total estimate.
        assert_eq!(std, plan.total_estimated_cost);
    }

    #[test]
    fn recommended_tier_matches_urgency() {
        // Critical urgency -> pay for speed.
        let critical = generate_migration_plan(&btc_locked_critical_input());
        assert_eq!(critical.urgency, RiskLevel::Critical);
        assert_eq!(critical.recommended_fee_tier, FeeTier::Priority);

        // Safe urgency -> no rush, save on fees.
        let safe = generate_migration_plan(&MigrationInput {
            address: "bc1z_safe".into(),
            chain: "BTC".into(),
            address_type: AddressType::P2mr,
            balance: 100_000,
            public_key_exposed: false,
            has_defi_positions: false,
            risk_level: RiskLevel::Safe,
            fee_rates: None,
        });
        assert_eq!(safe.recommended_fee_tier, FeeTier::Economy);
    }

    // ── Live mempool fee rates ───────────────────────────────────────

    fn sample_rates() -> crate::fee::FeeRates {
        crate::fee::FeeRates {
            economy_sat_vb: 1.0,
            standard_sat_vb: 10.0,
            priority_sat_vb: 50.0,
        }
    }

    fn opt(plan: &MigrationPlan, tier: FeeTier) -> &FeeOption {
        plan.fee_options.iter().find(|o| o.tier == tier).unwrap()
    }

    #[test]
    fn live_fee_rates_drive_tier_costs() {
        let mut input = btc_vulnerable_input();
        input.fee_rates = Some(sample_rates());
        let plan = generate_migration_plan(&input);

        assert_eq!(plan.fee_source, FeeSource::LiveMempool);
        // cost = rate (sat/vB) * representative migration tx vsize (1300 vB).
        assert_eq!(opt(&plan, FeeTier::Economy).total_estimated_cost, 1_300);
        assert_eq!(opt(&plan, FeeTier::Standard).total_estimated_cost, 13_000);
        assert_eq!(opt(&plan, FeeTier::Priority).total_estimated_cost, 65_000);
        // the actual sat/vB rate is surfaced per tier.
        assert_eq!(opt(&plan, FeeTier::Standard).fee_rate_sat_vb, Some(10.0));
        // headline total tracks the Standard tier.
        assert_eq!(
            plan.total_estimated_cost,
            opt(&plan, FeeTier::Standard).total_estimated_cost
        );
    }

    #[test]
    fn live_fee_rates_include_unlock_step_and_match_step_sum() {
        let mut input = btc_locked_critical_input();
        input.fee_rates = Some(sample_rates());
        let plan = generate_migration_plan(&input);

        let step_sum: u64 = plan.steps.iter().map(|s| s.estimated_cost).sum();
        assert_eq!(plan.total_estimated_cost, step_sum);
        assert_eq!(plan.total_estimated_cost, 16_900); // (390 + 1300) * 10 sat/vB
        assert_eq!(opt(&plan, FeeTier::Economy).total_estimated_cost, 1_690);
        assert_eq!(opt(&plan, FeeTier::Priority).total_estimated_cost, 84_500);

        // Fractional fee rate (1.001 sat/vB) must also keep headline total == sum of rounded steps.
        input.fee_rates = Some(crate::fee::FeeRates {
            economy_sat_vb: 1.0,
            standard_sat_vb: 1.001,
            priority_sat_vb: 2.0,
        });
        let frac_plan = generate_migration_plan(&input);
        let frac_sum: u64 = frac_plan.steps.iter().map(|s| s.estimated_cost).sum();
        assert_eq!(frac_plan.total_estimated_cost, frac_sum);
        assert_eq!(frac_plan.total_estimated_cost, 1_691);
    }

    #[test]
    fn offline_when_no_rates() {
        let plan = generate_migration_plan(&btc_vulnerable_input());
        assert_eq!(plan.fee_source, FeeSource::OfflineEstimate);
        assert!(plan.fee_options.iter().all(|o| o.fee_rate_sat_vb.is_none()));
    }
}
