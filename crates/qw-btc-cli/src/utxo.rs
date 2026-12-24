//! Offline Bitcoin Core `listunspent` JSON UTXO-set auditor under BIP-362 (ref `v0.9.0`).
//!
//! Parses standard Bitcoin Core `bitcoin-cli listunspent` JSON arrays locally
//! (zero network calls, zero private keys), validates unique outpoints and exact
//! fixed-point satoshi amounts, aggregates positive per-script reuse evidence
//! before computing totals, classifies each UTXO under fail-closed BIP-362
//! (ref `v0.9.0`) rules, and detects same-script cross-output linkage clusters.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use qw_risk_engine::bip362::{
    BIP362_OUT_OF_BAND_NOTICE, BIP362_SPEC_REF, Bip362Classification, Bip362ExposureClass,
    classify_script_pubkey,
};

use crate::audit::{
    BIP360_SCHNORR_P2MR_VBYTES, SweepCostEstimate, TRANSITIONAL_P2WPKH_SWEEP_VBYTES,
};

const SATS_PER_BTC_U64: u64 = 100_000_000;
const MAX_BTC_SUPPLY_SATS: u64 = 2_100_000_000_000_000;

/// Raw entry matching Bitcoin Core's `listunspent` JSON output schema.
#[derive(Debug, Clone, Deserialize)]
pub struct CoreListUnspentEntry {
    pub txid: String,
    pub vout: u32,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: String,
    /// BTC amount parsed as exact fixed-point decimal (number or string; max 8 decimal places).
    pub amount: serde_json::Value,
    #[serde(default)]
    pub confirmations: Option<u64>,
    #[serde(default)]
    pub reused: Option<bool>,
    #[serde(default)]
    pub desc: Option<String>,
}

/// Audited UTXO entry with satoshi balance and BIP-362 classification.
#[derive(Debug, Clone, Serialize)]
pub struct AuditedUtxo {
    pub outpoint: String,
    pub address: Option<String>,
    pub script_pubkey: String,
    pub amount_sats: u64,
    pub confirmations: Option<u64>,
    pub reused_flag: Option<bool>,
    pub bip362: Bip362Classification,
}

/// Group of 2+ UTXOs locked to the exact same `scriptPubKey`.
///
/// Spending any single UTXO in a hash-commitment cluster exposes the underlying
/// public key and upgrades every remaining sibling UTXO to `EXPOSED_AT_REST`.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptLinkageCluster {
    pub script_pubkey: String,
    pub address: Option<String>,
    pub utxo_count: usize,
    pub total_sats: u64,
    pub worst_bip362_class: Bip362ExposureClass,
    pub outpoints: Vec<String>,
    pub linkage_note: String,
}

/// Complete offline BIP-362 audit report for a Bitcoin Core `listunspent` JSON export.
#[derive(Debug, Clone, Serialize)]
pub struct UtxoAuditReport {
    pub spec_version: &'static str,
    pub input_format: &'static str,
    pub total_utxos: usize,
    pub total_sats: u64,
    pub counts_by_class: BTreeMap<String, usize>,
    pub sats_by_class: BTreeMap<String, u64>,
    pub linked_clusters: Vec<ScriptLinkageCluster>,
    pub sweep_estimate: SweepCostEstimate,
    pub utxos: Vec<AuditedUtxo>,
}

/// Returns `true` if the raw file content looks like a JSON array (`listunspent`).
#[must_use]
pub fn looks_like_listunspent_json(input: &str) -> bool {
    input.trim_start().starts_with('[')
}

/// Parse a Bitcoin Core `listunspent` JSON array.
///
/// # Errors
/// Returns an error if the JSON is malformed or contains invalid entries.
pub fn parse_listunspent_json(input: &str) -> Result<Vec<CoreListUnspentEntry>, String> {
    let entries: Vec<CoreListUnspentEntry> = serde_json::from_str(input)
        .map_err(|e| format!("failed to parse Bitcoin Core listunspent JSON: {e}"))?;
    if entries.is_empty() {
        return Err("listunspent JSON array is empty".into());
    }
    Ok(entries)
}

/// Parse a JSON BTC amount (number or string) using exact fixed-point base-10
/// arithmetic with at most 8 fractional digits (rejecting sub-satoshi values,
/// scientific notation, negatives, and values exceeding 21M BTC).
fn parse_btc_amount_to_sats(val: &serde_json::Value, outpoint: &str) -> Result<u64, String> {
    let raw = match val {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.trim().to_string(),
        other => {
            return Err(format!(
                "invalid BTC amount type '{other}' for {outpoint}: expected decimal number or string"
            ));
        }
    };
    parse_btc_decimal_str(&raw, outpoint)
}

fn parse_btc_decimal_str(raw: &str, outpoint: &str) -> Result<u64, String> {
    if raw.is_empty() || raw.starts_with('-') || raw.contains(['e', 'E', '+']) {
        return Err(format!(
            "invalid BTC amount '{raw}' for {outpoint}: expected non-negative fixed-point decimal"
        ));
    }

    let (whole_str, frac_str) = match raw.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err(format!("malformed BTC amount '{raw}' for {outpoint}"));
            }
            (w, f)
        }
        None => (raw, ""),
    };

    if whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("malformed BTC amount '{raw}' for {outpoint}"));
    }

    if frac_str.len() > 8 {
        return Err(format!(
            "sub-satoshi precision in BTC amount '{raw}' for {outpoint}: at most 8 decimal places allowed"
        ));
    }

    let whole: u64 = whole_str
        .parse()
        .map_err(|_| format!("BTC amount '{raw}' overflows u64 for {outpoint}"))?;

    let mut frac_sats: u64 = 0;
    if !frac_str.is_empty() {
        let mut padded = [b'0'; 8];
        padded[..frac_str.len()].copy_from_slice(frac_str.as_bytes());
        let padded_str = std::str::from_utf8(&padded).map_err(|e| e.to_string())?;
        frac_sats = padded_str
            .parse()
            .map_err(|_| format!("invalid fractional BTC amount '{raw}' for {outpoint}"))?;
    }

    let sats = whole
        .checked_mul(SATS_PER_BTC_U64)
        .and_then(|v| v.checked_add(frac_sats))
        .ok_or_else(|| format!("satoshi overflow for BTC amount '{raw}' ({outpoint})"))?;

    if sats > MAX_BTC_SUPPLY_SATS {
        return Err(format!(
            "amount '{raw}' BTC exceeds maximum Bitcoin supply for {outpoint}"
        ));
    }
    Ok(sats)
}

fn validate_txid(txid: &str) -> Result<(), String> {
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid txid '{txid}': expected 64 hexadecimal characters"
        ));
    }
    Ok(())
}

struct ParsedEntry {
    outpoint: String,
    address: Option<String>,
    spk_clean: String,
    spk_bytes: Vec<u8>,
    sats: u64,
    confirmations: Option<u64>,
    reused: Option<bool>,
}

#[derive(Default)]
struct ScriptEvidence {
    any_reused_true: bool,
    any_reused_false: bool,
}

/// Audit a slice of Bitcoin Core `listunspent` UTXOs offline under BIP-362 (ref `v0.9.0`).
///
/// Enforces unique outpoints, exact fixed-point satoshi parsing, and consistent
/// per-script positive-evidence aggregation before computing totals.
///
/// # Errors
/// Returns an error if any entry has a duplicate outpoint, invalid `txid`,
/// invalid `scriptPubKey` hex, or invalid/overflowing amount.
pub fn audit_listunspent(
    entries: &[CoreListUnspentEntry],
    fee_rates: [u64; 3],
) -> Result<UtxoAuditReport, String> {
    let mut parsed = Vec::with_capacity(entries.len());
    let mut seen_outpoints: HashSet<String> = HashSet::with_capacity(entries.len());
    let mut script_evidence: BTreeMap<String, ScriptEvidence> = BTreeMap::new();

    for entry in entries {
        validate_txid(&entry.txid)?;
        let outpoint = format!("{}:{}", entry.txid.to_ascii_lowercase(), entry.vout);
        if !seen_outpoints.insert(outpoint.clone()) {
            return Err(format!(
                "duplicate outpoint '{outpoint}' in listunspent input; deduplicate before auditing"
            ));
        }

        let sats = parse_btc_amount_to_sats(&entry.amount, &outpoint)?;
        let spk_clean = entry
            .script_pubkey
            .trim()
            .strip_prefix("0x")
            .unwrap_or(entry.script_pubkey.trim())
            .to_ascii_lowercase();
        let spk_bytes = hex::decode(&spk_clean)
            .map_err(|e| format!("invalid scriptPubKey hex for {outpoint}: {e}"))?;

        let ev = script_evidence.entry(spk_clean.clone()).or_default();
        if entry.reused == Some(true) {
            ev.any_reused_true = true;
        } else if entry.reused == Some(false) {
            ev.any_reused_false = true;
        }

        parsed.push(ParsedEntry {
            outpoint,
            address: entry.address.clone(),
            spk_clean,
            spk_bytes,
            sats,
            confirmations: entry.confirmations,
            reused: entry.reused,
        });
    }

    build_report_from_parsed(parsed, &script_evidence, fee_rates)
}

fn build_report_from_parsed(
    parsed: Vec<ParsedEntry>,
    script_evidence: &BTreeMap<String, ScriptEvidence>,
    fee_rates: [u64; 3],
) -> Result<UtxoAuditReport, String> {
    let mut utxos = Vec::with_capacity(parsed.len());
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut sats_by_class: BTreeMap<String, u64> = BTreeMap::new();
    let mut clusters_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    let mut total_sats = 0u64;
    let mut exposed_at_rest_count = 0usize;
    let mut undetermined_count = 0usize;

    for item in parsed {
        let ev = script_evidence.get(&item.spk_clean).copied_or_default_ref();
        // Per BIP-362 (ref v0.9.0):
        // - Positive `reused: true` on ANY UTXO sharing this script establishes a
        //   confirmed script spend across every sibling UTXO (keeping totals consistent;
        //   P2PKH/P2WPKH upgrade to EXPOSED_AT_REST while P2SH/P2WSH/P2MR stay
        //   UNDETERMINED until revealed scripts/leaves are inspected).
        // - Wallet-local `reused: false` cannot prove absence of cross-script key
        //   publication (e.g., key exposed earlier in P2PK) or unindexed history, so
        //   it fails closed to `None` (UNDETERMINED) for hash-commitment scripts.
        let effective_spent = if ev.0 { Some(true) } else { None };
        let mut bip362 = classify_script_pubkey(&item.spk_bytes, effective_spent);

        if ev.0 && ev.1 {
            bip362.evidence.push(
                "conflicting wallet `reused` flags across UTXOs sharing this scriptPubKey; \
                 upgraded all siblings fail-closed using positive reuse evidence"
                    .into(),
            );
        } else if !ev.0
            && item.reused == Some(false)
            && bip362.class == Bip362ExposureClass::Undetermined
        {
            bip362.evidence.push(
                "Bitcoin Core `reused: false` is wallet-local and does not rule out cross-script \
                 key publication or external chain history (fail-closed per BIP-362 ref v0.9.0)"
                    .into(),
            );
        }

        match bip362.class {
            Bip362ExposureClass::ExposedAtRest => exposed_at_rest_count += 1,
            Bip362ExposureClass::Undetermined => undetermined_count += 1,
            Bip362ExposureClass::ExposedOnSpend | Bip362ExposureClass::NotExposed => {}
        }

        let class_key = bip362.class.as_str().to_string();
        *counts.entry(class_key.clone()).or_insert(0) += 1;
        let bucket = sats_by_class.entry(class_key).or_insert(0);
        *bucket = bucket
            .checked_add(item.sats)
            .ok_or_else(|| "total balance overflow in class summary".to_string())?;
        total_sats = total_sats
            .checked_add(item.sats)
            .ok_or_else(|| "total balance overflow across audited UTXOs".to_string())?;

        let idx = utxos.len();
        clusters_map
            .entry(item.spk_clean.clone())
            .or_default()
            .push(idx);

        utxos.push(AuditedUtxo {
            outpoint: item.outpoint,
            address: item.address,
            script_pubkey: item.spk_clean,
            amount_sats: item.sats,
            confirmations: item.confirmations,
            reused_flag: item.reused,
            bip362,
        });
    }

    let linked_clusters = build_linkage_clusters(&utxos, clusters_map);
    let sweep_estimate = build_sweep_estimate(exposed_at_rest_count, undetermined_count, fee_rates);

    Ok(UtxoAuditReport {
        spec_version: BIP362_SPEC_REF,
        input_format: "bitcoin-core-listunspent-json",
        total_utxos: utxos.len(),
        total_sats,
        counts_by_class: counts,
        sats_by_class,
        linked_clusters,
        sweep_estimate,
        utxos,
    })
}

trait ScriptEvidenceExt {
    fn copied_or_default_ref(self) -> (bool, bool);
}

impl ScriptEvidenceExt for Option<&ScriptEvidence> {
    fn copied_or_default_ref(self) -> (bool, bool) {
        self.map_or((false, false), |e| (e.any_reused_true, e.any_reused_false))
    }
}

fn build_linkage_clusters(
    utxos: &[AuditedUtxo],
    clusters_map: BTreeMap<String, Vec<usize>>,
) -> Vec<ScriptLinkageCluster> {
    let mut linked_clusters = Vec::new();
    for (spk, indices) in clusters_map {
        if indices.len() < 2 {
            continue;
        }
        let mut cluster_sats = 0u64;
        let mut worst = Bip362ExposureClass::NotExposed;
        let mut outpoints = Vec::with_capacity(indices.len());
        let mut address = None;

        for &i in &indices {
            let u = &utxos[i];
            cluster_sats = cluster_sats.saturating_add(u.amount_sats);
            worst = worst.merge_fail_closed(u.bip362.class);
            outpoints.push(u.outpoint.clone());
            if address.is_none() {
                address.clone_from(&u.address);
            }
        }

        let linkage_note = match worst {
            Bip362ExposureClass::ExposedAtRest => {
                "Shared scriptPubKey is already EXPOSED_AT_REST; coordinate migration of all linked \
                 UTXOs while preserving custody policy and privacy boundaries."
                    .into()
            }
            Bip362ExposureClass::ExposedOnSpend | Bip362ExposureClass::Undetermined => {
                "Same-script reuse across multiple UTXOs: spending ANY single UTXO reveals the \
                 shared public key/script and turns remaining sibling UTXOs into EXPOSED_AT_REST. \
                 Plan to spend all UTXOs in this cluster together when moving funds."
                    .into()
            }
            Bip362ExposureClass::NotExposed => "Shared unspendable scriptPubKey.".into(),
        };

        linked_clusters.push(ScriptLinkageCluster {
            script_pubkey: spk,
            address,
            utxo_count: indices.len(),
            total_sats: cluster_sats,
            worst_bip362_class: worst,
            outpoints,
            linkage_note,
        });
    }
    linked_clusters
}

fn build_sweep_estimate(
    exposed_at_rest_count: usize,
    undetermined_count: usize,
    fee_rates: [u64; 3],
) -> SweepCostEstimate {
    let n = exposed_at_rest_count as u64;
    let transitional_vbytes = n.saturating_mul(TRANSITIONAL_P2WPKH_SWEEP_VBYTES);
    let bip360_vbytes = n.saturating_mul(BIP360_SCHNORR_P2MR_VBYTES);

    SweepCostEstimate {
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
    }
}

/// Format satoshis as BTC with 8 decimal places.
fn format_btc(sats: u64) -> String {
    let whole = sats / SATS_PER_BTC_U64;
    let frac = sats % SATS_PER_BTC_U64;
    format!("{whole}.{frac:08} BTC")
}

/// Render a [`UtxoAuditReport`] as a self-contained Markdown report.
#[must_use]
pub fn render_utxo_audit_markdown(report: &UtxoAuditReport) -> String {
    let mut md = String::with_capacity(3072);
    let _ = writeln!(md, "# Offline Bitcoin Core `listunspent` BIP-362 Audit");
    let _ = writeln!(md);
    let _ = writeln!(md, "- Classification standard: `{}`", report.spec_version);
    let _ = writeln!(md, "- Input format: `{}`", report.input_format);
    let _ = writeln!(
        md,
        "- Mode: **100% offline** (no network calls, no private keys)"
    );
    let _ = writeln!(
        md,
        "- Total UTXOs audited: **{}** ({})",
        report.total_utxos,
        format_btc(report.total_sats)
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## Exposure Breakdown by BIP-362 Class");
    let _ = writeln!(md);
    let _ = writeln!(md, "| BIP-362 Class | UTXOs | Total Balance |");
    let _ = writeln!(md, "|---|---:|---:|");
    for (class, count) in &report.counts_by_class {
        let sats = report.sats_by_class.get(class).copied().unwrap_or(0);
        let _ = writeln!(md, "| `{class}` | {count} | {} |", format_btc(sats));
    }
    let _ = writeln!(md);

    write_sweep_section(&mut md, &report.sweep_estimate);
    write_clusters_section(&mut md, &report.linked_clusters);

    let _ = writeln!(md, "## Per-UTXO Classification");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Outpoint | Address | Balance | BIP-362 Class | Notes / Guidance |"
    );
    let _ = writeln!(md, "|---|---|---:|---|---|");
    for u in &report.utxos {
        let addr = u.address.as_deref().unwrap_or("(raw script)");
        let _ = writeln!(
            md,
            "| `{}` | `{addr}` | {} | `{}` | {} |",
            u.outpoint,
            format_btc(u.amount_sats),
            u.bip362.class,
            u.bip362.action_today
        );
    }
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "> **Honest boundary:** Positive `reused: true` flags propagate across all UTXOs sharing \
         the same `scriptPubKey`. Wallet-local `reused: false` flags cannot rule out cross-script \
         key exposure or unindexed chain history, so hash-commitment UTXOs fail closed as \
         `UNDETERMINED` until verified against a complete chain history index. Do not collapse \
         multisig or timelocked custody policies into single-sig outputs when planning migrations. \
         {BIP362_OUT_OF_BAND_NOTICE}"
    );
    md
}

fn write_sweep_section(md: &mut String, est: &SweepCostEstimate) {
    let _ = writeln!(
        md,
        "## Rough Single-Input Sweep Estimate (`EXPOSED_AT_REST` UTXOs)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- Confirmed `EXPOSED_AT_REST` UTXOs: **{}**",
        est.exposed_at_rest_count
    );
    let _ = writeln!(
        md,
        "- `UNDETERMINED` UTXOs (fail-closed; verify full-chain history): **{}**",
        est.undetermined_count
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Target Path (rough 1-in-1-out baseline) | Total vBytes | Economy ({} sat/vB) | Standard ({} sat/vB) | Priority ({} sat/vB) |",
        est.fee_rates_sat_vb[0], est.fee_rates_sat_vb[1], est.fee_rates_sat_vb[2]
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|");
    let _ = writeln!(
        md,
        "| Transitional single-sig P2WPKH (~{} vB/tx; multisig/P2WSH costs more) | {} | {} sats | {} sats | {} sats |",
        TRANSITIONAL_P2WPKH_SWEEP_VBYTES,
        est.transitional_p2wpkh_total_vbytes,
        est.transitional_fees_sats[0],
        est.transitional_fees_sats[1],
        est.transitional_fees_sats[2],
    );
    let _ = writeln!(
        md,
        "| Future BIP-360 P2MR Schnorr (~{} vB/tx; NOT active on mainnet) | {} | {} sats | {} sats | {} sats |",
        BIP360_SCHNORR_P2MR_VBYTES,
        est.bip360_schnorr_total_vbytes,
        est.bip360_schnorr_fees_sats[0],
        est.bip360_schnorr_fees_sats[1],
        est.bip360_schnorr_fees_sats[2],
    );
    let _ = writeln!(md);
}

fn write_clusters_section(md: &mut String, clusters: &[ScriptLinkageCluster]) {
    if clusters.is_empty() {
        return;
    }
    let _ = writeln!(md, "## Same-Script Cross-Output Linkage Clusters");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Address / scriptPubKey | Linked UTXOs | Combined Balance | Worst Class | Warning |"
    );
    let _ = writeln!(md, "|---|---:|---:|---|---|");
    for c in clusters {
        let label = c.address.as_deref().unwrap_or(c.script_pubkey.as_str());
        let _ = writeln!(
            md,
            "| `{label}` | {} | {} | `{}` | {} |",
            c.utxo_count,
            format_btc(c.total_sats),
            c.worst_bip362_class,
            c.linkage_note
        );
    }
    let _ = writeln!(md);
}
