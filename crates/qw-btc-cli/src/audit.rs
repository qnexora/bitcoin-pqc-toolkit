//! Offline Bitcoin portfolio auditing under BIP-362 (Draft PR #2294).
//!
//! Reads a local list of Bitcoin addresses or raw `scriptPubKey` hex strings
//! without making any network requests or touching private keys, classifies
//! each entry under BIP-362 (fail-closed), and estimates transitional
//! migration vsize and fee budgets.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use serde::Serialize;

use qw_risk_engine::analyzer::{address_to_script_pubkey, detect_address_type};
use qw_risk_engine::bip362::{
    BIP362_OUT_OF_BAND_NOTICE, BIP362_SPEC_REF, Bip362Classification, Bip362ExposureClass,
    classify_address_analysis_with_bip360, classify_script_pubkey_with_bip360,
    exposed_pubkey_hash160s_from_pubkey_bytes, exposed_pubkey_hash160s_from_script,
    extract_keyhash_from_script,
};
use qw_risk_engine::model::{AddressAnalysis, AddressType};

use crate::descriptor::{contains_private_key_material, redact_private_keys};

/// Representative virtual size (vB) of a 1-in-1-out transitional consolidation
/// spend to a fresh, never-spent P2WPKH output.
pub const TRANSITIONAL_P2WPKH_SWEEP_VBYTES: u64 = 110;

/// Representative virtual size (vB) of a 1-in-1-out BIP-360 depth-1 P2MR spend
/// using a classical BIP-340 Schnorr leaf (34B script + 33B control block + 64B sig).
pub const BIP360_SCHNORR_P2MR_VBYTES: u64 = 152;

/// Parsed line from an offline address/script inventory file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditInputRow {
    /// Address string or `script:<hex>` entry.
    pub target: String,
    /// Optional known spend status from the user's local node/ledger export.
    pub spent_before: Option<bool>,
}

/// Per-entry offline audit result.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub target: String,
    pub detected_type: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub contains_private_key_warning: bool,
    pub bip362: Bip362Classification,
}

/// Fee budget estimate for sweeping all `EXPOSED_AT_REST` entries.
#[derive(Debug, Clone, Serialize)]
pub struct SweepCostEstimate {
    pub exposed_at_rest_count: usize,
    pub undetermined_count: usize,
    pub transitional_p2wpkh_total_vbytes: u64,
    pub fee_rates_sat_vb: [u64; 3],
    pub transitional_fees_sats: [u64; 3],
    pub bip360_schnorr_total_vbytes: u64,
    pub bip360_schnorr_fees_sats: [u64; 3],
}

/// Complete offline portfolio audit summary.
#[derive(Debug, Clone, Serialize)]
pub struct OfflineAuditReport {
    pub spec_version: &'static str,
    pub total_entries: usize,
    pub counts_by_class: BTreeMap<String, usize>,
    pub sweep_estimate: SweepCostEstimate,
    pub entries: Vec<AuditEntry>,
}

/// Parse an offline inventory file.
///
/// Format: one entry per line; blank lines and `#` comments are ignored.
/// Optional second comma-separated column: `spent` / `true` or `unspent` / `false`.
/// Raw scripts may be prefixed with `script:`.
#[must_use]
pub fn parse_inventory(input: &str) -> Vec<AuditInputRow> {
    let mut rows = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, ',');
        let target = parts.next().unwrap_or("").trim();
        if target.is_empty() {
            continue;
        }
        // Skip common CSV header rows.
        if target.eq_ignore_ascii_case("address") || target.eq_ignore_ascii_case("target") {
            continue;
        }
        let spent_before = parts.next().and_then(|flag| {
            let f = flag.trim().to_ascii_lowercase();
            match f.as_str() {
                "spent" | "true" | "1" | "yes" | "exposed" => Some(true),
                "unspent" | "false" | "0" | "no" => Some(false),
                _ => None,
            }
        });
        rows.push(AuditInputRow {
            target: target.to_string(),
            spent_before,
        });
    }
    rows
}

/// Classify a single address or raw `script:<hex>` target offline under
/// current Bitcoin mainnet rules (`bip360_active = false`).
///
/// # Errors
/// Returns an error if a `script:` target contains invalid hex bytes.
pub fn classify_single_target(
    target: &str,
    spent_before: Option<bool>,
) -> Result<AuditEntry, String> {
    classify_single_target_with_bip360(target, spent_before, false)
}

/// Classify a single address or raw `script:<hex>` target offline with an
/// explicit `bip360_active` consensus flag for `SegWit` v2 (`5220{32}`) outputs.
///
/// # Errors
/// Returns an error if a `script:` target contains invalid hex bytes.
pub fn classify_single_target_with_bip360(
    target: &str,
    spent_before: Option<bool>,
    bip360_active: bool,
) -> Result<AuditEntry, String> {
    let contains_priv = contains_private_key_material(target);
    let safe_target = redact_private_keys(target);

    if let Some(hex_str) = target
        .strip_prefix("script:")
        .or_else(|| target.strip_prefix("SCRIPT:"))
    {
        let cleaned = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
        let bytes = hex::decode(cleaned)
            .map_err(|e| format!("invalid scriptPubKey hex '{safe_target}': {e}"))?;
        let mut bip362 = classify_script_pubkey_with_bip360(&bytes, spent_before, bip360_active);
        if contains_priv {
            bip362.evidence.push(
                "SECURITY WARNING: input contained private key material and was redacted".into(),
            );
        }
        return Ok(AuditEntry {
            target: safe_target,
            detected_type: format!("RawScript({}B)", bytes.len()),
            contains_private_key_warning: contains_priv,
            bip362,
        });
    }

    let address_type = if contains_priv {
        AddressType::Unknown
    } else {
        detect_address_type(target)
    };
    let data_complete = spent_before.is_some();
    // Per BIP-362 (ref v0.9.0): a positive spend count alone establishes key
    // exposure for P2PKH/P2WPKH only, not for P2SH/P2WSH/P2MR.
    let public_key_exposed = address_type.exposes_pubkey_at_creation()
        || (address_type == AddressType::P2pkh && spent_before == Some(true));
    let analysis = AddressAnalysis {
        address: safe_target.clone(),
        address_type,
        public_key_exposed,
        reuse_count: u32::from(spent_before == Some(true)),
        balance_sats: 0,
        dormancy_days: 0,
        tx_count: u32::from(spent_before == Some(true)),
        defi_interaction_count: 0,
        has_locked_defi_funds: false,
        data_complete,
    };
    let mut bip362 = classify_address_analysis_with_bip360(&analysis, bip360_active);
    if contains_priv {
        bip362.evidence.push(
            "SECURITY WARNING: private key material detected in input and redacted; pass watch-only addresses or xpub descriptors instead".into(),
        );
    }
    Ok(AuditEntry {
        target: safe_target,
        detected_type: format!("{address_type:?}"),
        contains_private_key_warning: contains_priv,
        bip362,
    })
}

/// Audit a batch of offline rows and compute fee/vsize sweep estimates.
///
/// Performs in-batch cross-script public-key linkage (BIP-362 ref `v0.9.0`):
/// if any row in the batch exposes a raw secp256k1 public key (P2PK or bare
/// multisig), matching P2PKH/P2WPKH rows in the same batch are upgraded to
/// `EXPOSED_AT_REST` even if marked `unspent`.
///
/// # Errors
/// Returns an error if any `script:` row has invalid hex.
pub fn run_offline_audit(
    rows: &[AuditInputRow],
    fee_rates: [u64; 3],
) -> Result<OfflineAuditReport, String> {
    let mut batch_exposed_hashes: HashSet<[u8; 20]> = HashSet::new();
    for row in rows {
        let target = row.target.trim();
        if let Some(hex_str) = target
            .strip_prefix("script:")
            .or_else(|| target.strip_prefix("SCRIPT:"))
        {
            let cleaned = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
            if let Ok(bytes) = hex::decode(cleaned) {
                batch_exposed_hashes.extend(exposed_pubkey_hash160s_from_script(&bytes));
            }
        } else if (target.len() == 66 || target.len() == 130)
            && !contains_private_key_material(target)
        {
            if let Ok(bytes) = hex::decode(target) {
                batch_exposed_hashes.extend(exposed_pubkey_hash160s_from_pubkey_bytes(&bytes));
            }
        }
    }

    let mut entries = Vec::with_capacity(rows.len());
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut exposed_at_rest_count = 0usize;
    let mut undetermined_count = 0usize;

    for row in rows {
        let mut entry = classify_single_target(&row.target, row.spent_before)?;
        let target_keyhash = row_keyhash(&row.target);
        if let Some(kh) = target_keyhash {
            if batch_exposed_hashes.contains(&kh)
                && entry.bip362.class != Bip362ExposureClass::ExposedAtRest
            {
                entry.bip362.class = Bip362ExposureClass::ExposedAtRest;
                entry.bip362.action_today = "Sweep funds to a fresh, never-spent P2WPKH/P2WSH output immediately; the underlying public key is already exposed in another output in this batch.";
                entry.bip362.evidence.push(
                    "cross-script key exposure: matching raw secp256k1 public key appears in another output in this batch (BIP-362 ref v0.9.0)"
                        .into(),
                );
            }
        }
        match entry.bip362.class {
            Bip362ExposureClass::ExposedAtRest => exposed_at_rest_count += 1,
            Bip362ExposureClass::Undetermined => undetermined_count += 1,
            Bip362ExposureClass::ExposedOnSpend | Bip362ExposureClass::NotExposed => {}
        }
        *counts
            .entry(entry.bip362.class.as_str().to_string())
            .or_insert(0) += 1;
        entries.push(entry);
    }

    let n = exposed_at_rest_count as u64;
    let transitional_vbytes = n.saturating_mul(TRANSITIONAL_P2WPKH_SWEEP_VBYTES);
    let bip360_vbytes = n.saturating_mul(BIP360_SCHNORR_P2MR_VBYTES);

    let sweep_estimate = SweepCostEstimate {
        exposed_at_rest_count,
        undetermined_count,
        transitional_p2wpkh_total_vbytes: transitional_vbytes,
        fee_rates_sat_vb: fee_rates,
        transitional_fees_sats: [
            transitional_vbytes.saturating_mul(fee_rates[0]),
            transitional_vbytes.saturating_mul(fee_rates[1]),
            transitional_vbytes.saturating_mul(fee_rates[2]),
        ],
        bip360_schnorr_total_vbytes: bip360_vbytes,
        bip360_schnorr_fees_sats: [
            bip360_vbytes.saturating_mul(fee_rates[0]),
            bip360_vbytes.saturating_mul(fee_rates[1]),
            bip360_vbytes.saturating_mul(fee_rates[2]),
        ],
    };

    Ok(OfflineAuditReport {
        spec_version: BIP362_SPEC_REF,
        total_entries: entries.len(),
        counts_by_class: counts,
        sweep_estimate,
        entries,
    })
}

fn row_keyhash(target: &str) -> Option<[u8; 20]> {
    let trimmed = target.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("script:")
        .or_else(|| trimmed.strip_prefix("SCRIPT:"))
    {
        let cleaned = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
        let bytes = hex::decode(cleaned).ok()?;
        return extract_keyhash_from_script(&bytes);
    }
    let spk = address_to_script_pubkey(trimmed)?;
    extract_keyhash_from_script(&spk)
}

/// Render an [`OfflineAuditReport`] as a self-contained Markdown report.
#[must_use]
pub fn render_audit_markdown(report: &OfflineAuditReport) -> String {
    let mut md = String::with_capacity(2048);
    let _ = writeln!(md, "# Offline Bitcoin BIP-362 Exposure Audit");
    let _ = writeln!(md);
    let _ = writeln!(md, "- Classification standard: `{}`", report.spec_version);
    let _ = writeln!(
        md,
        "- Mode: **100% offline** (no network calls, no private keys)"
    );
    let _ = writeln!(md, "- Total entries audited: **{}**", report.total_entries);
    let _ = writeln!(md);
    let _ = writeln!(md, "## Summary by BIP-362 Exposure Class");
    let _ = writeln!(md);
    let _ = writeln!(md, "| BIP-362 Class | Count |");
    let _ = writeln!(md, "|---|---:|");
    for (class, count) in &report.counts_by_class {
        let _ = writeln!(md, "| `{class}` | {count} |");
    }
    let _ = writeln!(md);

    let est = &report.sweep_estimate;
    let _ = writeln!(md, "## Migration Cost Estimate (`EXPOSED_AT_REST` Entries)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- Immediate sweep candidates (`EXPOSED_AT_REST`): **{}**",
        est.exposed_at_rest_count
    );
    let _ = writeln!(
        md,
        "- Needs local node/history check (`UNDETERMINED`): **{}**",
        est.undetermined_count
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Target Path | Total vBytes | Economy ({} sat/vB) | Standard ({} sat/vB) | Priority ({} sat/vB) |",
        est.fee_rates_sat_vb[0], est.fee_rates_sat_vb[1], est.fee_rates_sat_vb[2]
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|");
    let _ = writeln!(
        md,
        "| Transitional fresh P2WPKH (~{} vB/input, executable TODAY) | {} | {} sats | {} sats | {} sats |",
        TRANSITIONAL_P2WPKH_SWEEP_VBYTES,
        est.transitional_p2wpkh_total_vbytes,
        est.transitional_fees_sats[0],
        est.transitional_fees_sats[1],
        est.transitional_fees_sats[2],
    );
    let _ = writeln!(
        md,
        "| Future BIP-360 v0.12.1 P2MR Schnorr (~{} vB/input, awaits activation) | {} | {} sats | {} sats | {} sats |",
        BIP360_SCHNORR_P2MR_VBYTES,
        est.bip360_schnorr_total_vbytes,
        est.bip360_schnorr_fees_sats[0],
        est.bip360_schnorr_fees_sats[1],
        est.bip360_schnorr_fees_sats[2],
    );
    let _ = writeln!(md);

    let _ = writeln!(md, "## Per-Entry Classification");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Target | Detected Type | BIP-362 Class | Action Today |"
    );
    let _ = writeln!(md, "|---|---|---|---|");
    for e in &report.entries {
        let _ = writeln!(
            md,
            "| `{}` | {} | `{}` | {} |",
            e.target, e.detected_type, e.bip362.class, e.bip362.action_today
        );
    }
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "> **Honest boundary:** Offline classification only inspects address/script format \
         and caller-supplied spend flags. Hash-commitment outputs without a spend flag are \
         reported fail-closed as `UNDETERMINED`. BIP-360 / BIP-362 are draft proposals. \
         {BIP362_OUT_OF_BAND_NOTICE}"
    );
    md
}
