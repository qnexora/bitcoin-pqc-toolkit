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

use qw_chain_btc::rpc::{parse_btc_value_to_sats, parse_raw_json_btc_to_sats};
use qw_risk_engine::analyzer::address_to_script_pubkey;
use qw_risk_engine::bip362::{
    BIP362_OUT_OF_BAND_NOTICE, BIP362_SPEC_REF, Bip362Classification, Bip362ExposureClass,
    classify_script_pubkey, exposed_pubkey_hash160s_from_script, extract_keyhash_from_script,
};

use crate::audit::{
    BIP360_SCHNORR_P2MR_VBYTES, SweepCostEstimate, TRANSITIONAL_P2WPKH_SWEEP_VBYTES,
};
use crate::descriptor::redact_private_keys;

const SATS_PER_BTC_U64: u64 = 100_000_000;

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

/// Parse a Bitcoin Core `listunspent` JSON array while preserving exact raw
/// JSON number text for `amount` (avoiding `f64` rounding on extreme precision
/// inputs such as `1.00000000000000001` or `1e-400`).
///
/// # Errors
/// Returns an error if the JSON is malformed or contains invalid entries.
pub fn parse_listunspent_json(input: &str) -> Result<Vec<CoreListUnspentEntry>, String> {
    #[derive(Deserialize)]
    struct WireEntry {
        txid: String,
        vout: u32,
        #[serde(default)]
        address: Option<String>,
        #[serde(rename = "scriptPubKey")]
        script_pubkey: String,
        amount: Box<serde_json::value::RawValue>,
        #[serde(default)]
        confirmations: Option<u64>,
        #[serde(default)]
        reused: Option<bool>,
        #[serde(default)]
        desc: Option<String>,
    }

    let wire: Vec<WireEntry> = serde_json::from_str(input).map_err(|e| {
        redact_private_keys(&format!(
            "failed to parse Bitcoin Core listunspent JSON: {e}"
        ))
    })?;
    if wire.is_empty() {
        return Err("listunspent JSON array is empty".into());
    }

    let mut entries = Vec::with_capacity(wire.len());
    for w in wire {
        let raw_amount = w.amount.get().trim();
        let amount = if raw_amount.starts_with('"') {
            let s: String = serde_json::from_str(raw_amount)
                .map_err(|_| "invalid BTC amount string in listunspent JSON".to_string())?;
            serde_json::Value::String(s)
        } else if raw_amount.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
            // Preserve exact decimal/scientific text so parse_btc_decimal_to_sats
            // sees every digit without intermediate f64 loss.
            serde_json::Value::String(raw_amount.to_string())
        } else {
            serde_json::from_str(raw_amount).unwrap_or(serde_json::Value::Null)
        };
        entries.push(CoreListUnspentEntry {
            txid: w.txid,
            vout: w.vout,
            address: w.address,
            script_pubkey: w.script_pubkey,
            amount,
            confirmations: w.confirmations,
            reused: w.reused,
            desc: w.desc,
        });
    }
    Ok(entries)
}

/// Parse a JSON BTC amount (number or string) using the shared exact
/// base-10 integer parser (accepting small JSON scientific notation such as
/// `1e-8` / `5.46e-6` while rejecting negatives, sub-satoshis, and > 21M BTC).
fn parse_btc_amount_to_sats(val: &serde_json::Value, outpoint: &str) -> Result<u64, String> {
    let safe_outpoint = redact_private_keys(outpoint);
    match val {
        serde_json::Value::String(s) => parse_raw_json_btc_to_sats(
            &serde_json::to_string(s).unwrap_or_default(),
            &safe_outpoint,
        ),
        _ => parse_btc_value_to_sats(val, &safe_outpoint),
    }
    .map_err(|e| redact_private_keys(&e))
}

/// Verify that an optional `address` field decodes to the exact `scriptPubKey`
/// bytes supplied in the same `listunspent` entry.
fn verify_address_matches_script_pubkey(
    address: &str,
    spk_bytes: &[u8],
    outpoint: &str,
) -> Result<(), String> {
    let safe_addr = redact_private_keys(address);
    let safe_outpoint = redact_private_keys(outpoint);
    let Some(expected_spk) = address_to_script_pubkey(address) else {
        return Err(format!(
            "invalid or unrecognized address '{safe_addr}' for {safe_outpoint}"
        ));
    };
    if expected_spk != spk_bytes {
        return Err(format!(
            "address/scriptPubKey mismatch for {safe_outpoint}: address '{safe_addr}' decodes to '{}', but entry specifies '{}'",
            hex::encode(expected_spk),
            hex::encode(spk_bytes)
        ));
    }
    Ok(())
}

fn validate_txid(txid: &str) -> Result<(), String> {
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid txid '{}': expected 64 hexadecimal characters",
            redact_private_keys(txid)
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
    let mut batch_exposed_hashes: HashSet<[u8; 20]> = HashSet::new();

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
        let spk_bytes = hex::decode(&spk_clean).map_err(|e| {
            format!(
                "invalid scriptPubKey hex for {}: {e}",
                redact_private_keys(&outpoint)
            )
        })?;
        if let Some(addr) = entry.address.as_deref() {
            verify_address_matches_script_pubkey(addr, &spk_bytes, &outpoint)?;
        }

        batch_exposed_hashes.extend(exposed_pubkey_hash160s_from_script(&spk_bytes));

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

    build_report_from_parsed(parsed, &script_evidence, &batch_exposed_hashes, fee_rates)
}

fn build_report_from_parsed(
    parsed: Vec<ParsedEntry>,
    script_evidence: &BTreeMap<String, ScriptEvidence>,
    batch_exposed_hashes: &HashSet<[u8; 20]>,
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
        let cross_script_exposed = extract_keyhash_from_script(&item.spk_bytes)
            .is_some_and(|kh| batch_exposed_hashes.contains(&kh));
        // Per BIP-362 (ref v0.9.0):
        // - Positive `reused: true` on ANY UTXO sharing this script establishes a
        //   confirmed script spend across every sibling UTXO (keeping totals consistent;
        //   P2PKH/P2WPKH upgrade to EXPOSED_AT_REST while P2SH/P2WSH/P2MR stay
        //   UNDETERMINED until revealed scripts/leaves are inspected).
        // - A matching raw secp256k1 public key in another confirmed output in the
        //   same batch (e.g., P2PK + P2PKH sharing the same key) also establishes
        //   cross-script EXPOSED_AT_REST.
        // - Wallet-local `reused: false` cannot prove absence of cross-script key
        //   publication or unindexed history, so it fails closed to `None` (UNDETERMINED).
        let effective_spent = if ev.0 || cross_script_exposed {
            Some(true)
        } else {
            None
        };
        let mut bip362 = classify_script_pubkey(&item.spk_bytes, effective_spent);

        if cross_script_exposed {
            bip362.evidence.push(
                "cross-script key exposure: matching raw secp256k1 public key appears in another UTXO in this batch (BIP-362 ref v0.9.0)"
                    .into(),
            );
        } else if ev.0 && ev.1 {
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
