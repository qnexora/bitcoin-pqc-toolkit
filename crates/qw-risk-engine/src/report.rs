//! Compliance-friendly quantum-risk audit report rendering.
//!
//! Produces a self-contained Markdown document for the "quantum risk audit
//! report" deliverable (institutional `PoC` / compliance reading). The report
//! is an assessment based on public on-chain data — never a security
//! guarantee — and says so itself.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::RiskReport;

/// Metadata describing how the underlying analyses were produced.
#[derive(Debug, Clone, Copy)]
pub struct ReportMeta {
    /// Data source(s) behind the analyses: `"blockstream"`, `"offline"`, etc.
    /// `"address_format_only"`, or a comma-joined mix.
    pub data_source: &'static str,
    /// Unix seconds when the report was generated (serving time, NOT on-chain
    /// block time — analyzers may cache).
    pub generated_at_unix: u64,
}

/// Format Unix seconds as `YYYY-MM-DD HH:MM UTC` (no external date crate).
///
/// Uses Howard Hinnant's civil-from-days algorithm; valid for the full
/// `u64` unix range we will ever see.
#[must_use]
#[allow(clippy::cast_possible_wrap, clippy::cast_possible_truncation)]
pub fn format_unix_utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (hh, mm) = (secs / 3600, (secs % 3600) / 60);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

/// Per-level counts plus the addresses sorted by descending score.
#[derive(Debug)]
pub struct ReportSummary {
    /// Total addresses in the report.
    pub total: usize,
    /// Count per risk level label (e.g. `"Critical" → 2`), ordered by label.
    pub by_level: BTreeMap<String, usize>,
    /// Arithmetic mean of composite scores, rounded to one decimal.
    pub average_score: f64,
    /// Addresses sorted by descending score (migration priority order).
    pub priority_order: Vec<(String, u32)>,
}

/// Aggregate a set of scored reports into a summary.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn summarize(reports: &[RiskReport]) -> ReportSummary {
    let mut by_level: BTreeMap<String, usize> = BTreeMap::new();
    let mut priority_order: Vec<(String, u32)> = Vec::with_capacity(reports.len());
    let mut sum: u64 = 0;
    for r in reports {
        *by_level.entry(r.level.to_string()).or_insert(0) += 1;
        priority_order.push((r.address.clone(), r.score));
        sum += u64::from(r.score);
    }
    priority_order.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let average_score = if reports.is_empty() {
        0.0
    } else {
        ((sum as f64 / reports.len() as f64) * 10.0).round() / 10.0
    };
    ReportSummary {
        total: reports.len(),
        by_level,
        average_score,
        priority_order,
    }
}

/// Render the full Markdown audit report.
#[must_use]
pub fn render_markdown_audit(reports: &[RiskReport], meta: &ReportMeta) -> String {
    let summary = summarize(reports);
    let mut md = String::with_capacity(4096);

    let _ = writeln!(md, "# Quantum Risk Assessment Report");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- Generated at: {} (unix {})",
        format_unix_utc(meta.generated_at_unix),
        meta.generated_at_unix
    );
    let _ = writeln!(md, "- Data source: {}", meta.data_source);
    let _ = writeln!(
        md,
        "- Addresses assessed: {} | Average score: {}",
        summary.total, summary.average_score
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "> **Disclaimer.** This report is an automated assessment based on public on-chain \
         data and a rule-based model. It does not constitute a security audit, financial \
         advice, or any guarantee of safety. Statistics about network-wide quantum exposure \
         are cited with their sources and dates; treat them as estimates."
    );
    let _ = writeln!(md);

    // ── Executive summary ──
    let _ = writeln!(md, "## Executive Summary");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Risk level | Addresses |");
    let _ = writeln!(md, "|---|---:|");
    for (level, count) in &summary.by_level {
        let _ = writeln!(md, "| {level} | {count} |");
    }
    let _ = writeln!(md);
    let _ = writeln!(md, "### Migration priority (highest risk first)");
    let _ = writeln!(md);
    for (i, (addr, score)) in summary.priority_order.iter().enumerate() {
        let _ = writeln!(md, "{}. `{addr}` — score {score}", i + 1);
    }
    let _ = writeln!(md);

    // ── Methodology ──
    let _ = writeln!(md, "## Methodology");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "Scores (0-100) combine six weighted dimensions: public-key exposure, address reuse, \
         address type, asset value, dormancy, and DeFi exposure. Bitcoin output exposure \
         classification follows BIP-360 (Draft v0.12.1) and BIP-362 (Output Public Key Exposure \
         Classification, fail-closed): outputs exposing an ECC public key at rest (P2PK, P2TR, \
         bare multisig, or reused hash outputs) are classified as `EXPOSED_AT_REST`; unspent \
         hash-commitment outputs are `EXPOSED_ON_SPEND`; missing spend history is `UNDETERMINED`."
    );
    let _ = writeln!(md);

    // ── Per-address detail ──
    let _ = writeln!(md, "## Address Details");
    for r in reports {
        let _ = writeln!(md);
        let _ = writeln!(md, "### `{}`", r.address);
        let _ = writeln!(md);
        let _ = writeln!(md, "- Score: **{}** ({})", r.score, r.level);
        let _ = writeln!(md, "- BIP-362 exposure class: `{}`", r.bip362_class);
        let d = &r.dimensions;
        let _ = writeln!(
            md,
            "- Dimensions: key exposure {}, reuse {}, type {}, value {}, dormancy {}, DeFi {}",
            d.public_key_exposure,
            d.address_reuse,
            d.address_type,
            d.asset_value,
            d.dormancy,
            d.defi_exposure
        );
        if !r.recommendations.is_empty() {
            let _ = writeln!(md, "- Recommendations:");
            for rec in &r.recommendations {
                // Skip the sunset-scenario note here: it is covered once, in
                // full, by the dedicated section below (deduplication).
                if rec.starts_with("LEGACY SUNSET SCENARIO") {
                    continue;
                }
                let _ = writeln!(md, "  - {rec}");
            }
        }
    }
    let _ = writeln!(md);

    // ── Proposal-scenario disclaimer ──
    let _ = writeln!(md, "## Legacy Sunset Scenario (Proposal — Not Activated)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "BIP-361 (April 2026, Lopp et al.) *proposes* a phased sunset of quantum-vulnerable \
         outputs. If ever adopted, unmigrated funds could become unspendable (frozen), in \
         addition to the theft risk. This is a draft proposal under discussion, **not** \
         activated consensus. Scale of exposure: ~34% of BTC (~6.5-6.9M BTC) have exposed \
         public keys (BIP-361, data as of March 2026); ~1.7M BTC sit in legacy P2PK outputs \
         (Coinbase Quantum Advisory Council, June 2026)."
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "---");
    let _ = writeln!(
        md,
        "*Generated by QNexora risk engine. Serving time is reported in Unix \
         seconds; upstream chain data may be cached.*"
    );

    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AddressAnalysis, AddressType};
    use crate::scorer::RiskScorer;

    fn report_for(address: &str, ty: AddressType, exposed: bool, balance: u64) -> RiskReport {
        let analysis = AddressAnalysis {
            address: address.into(),
            address_type: ty,
            public_key_exposed: exposed,
            reuse_count: 0,
            balance_sats: balance,
            dormancy_days: 0,
            tx_count: 1,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        };
        RiskScorer::with_defaults().score(&analysis)
    }

    fn meta() -> ReportMeta {
        ReportMeta {
            data_source: "address_format_only",
            generated_at_unix: 1_784_860_800,
        }
    }

    #[test]
    fn summary_counts_levels_and_orders_by_score() {
        let reports = vec![
            report_for("safe", AddressType::P2mr, false, 1),
            report_for("risky", AddressType::P2pk, true, 10_000_000_000),
        ];
        let s = summarize(&reports);
        assert_eq!(s.total, 2);
        assert_eq!(s.priority_order[0].0, "risky", "highest risk first");
        assert_eq!(s.by_level.values().sum::<usize>(), 2);
    }

    #[test]
    fn markdown_contains_required_compliance_elements() {
        let reports = vec![
            report_for(
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                AddressType::P2pk,
                true,
                100,
            ),
            report_for("bc1zsafe", AddressType::P2mr, false, 1),
        ];
        let md = render_markdown_audit(&reports, &meta());

        // Generation time + data source.
        assert!(md.contains("1784860800"), "missing generation time");
        assert!(md.contains("address_format_only"), "missing data source");
        // Proposal-scenario honesty + statistics with sources.
        assert!(md.contains("Proposal — Not Activated"), "{md}");
        assert!(md.contains("BIP-361"), "{md}");
        assert!(md.contains("Coinbase Quantum Advisory Council"), "{md}");
        // Honest disclaimer.
        assert!(md.contains("does not constitute a security audit"), "{md}");
        // Per-address sections.
        assert!(
            md.contains("### `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`"),
            "{md}"
        );
        assert!(md.contains("### `bc1zsafe`"), "{md}");
        // Priority ordering: P2PK first.
        let p2pk_pos = md.find("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
        let safe_pos = md.find("bc1zsafe").unwrap();
        assert!(p2pk_pos < safe_pos, "highest risk must come first");
    }

    #[test]
    fn summary_of_empty_is_zero() {
        let s = summarize(&[]);
        assert_eq!(s.total, 0);
        assert!((s.average_score - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn format_unix_utc_matches_system_date() {
        // Reference values verified with `date -u -d @<unix>` (2026-07-25).
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_unix_utc(1_784_984_147), "2026-07-25 12:55 UTC");
        assert_eq!(format_unix_utc(1_784_860_800), "2026-07-24 02:40 UTC");
    }

    #[test]
    fn markdown_dedupes_sunset_scenario_in_address_details() {
        // An exposed key produces the LEGACY SUNSET SCENARIO recommendation;
        // the markdown must carry it only in the dedicated bottom section,
        // not duplicated inside the per-address recommendations.
        let reports = vec![report_for("exposed", AddressType::P2pkh, true, 100)];
        let md = render_markdown_audit(&reports, &meta());
        assert!(
            !md.contains("LEGACY SUNSET SCENARIO"),
            "uppercase sunset recommendation must be deduped out of address details"
        );
        assert!(
            md.contains("## Legacy Sunset Scenario (Proposal — Not Activated)"),
            "dedicated section must remain"
        );
    }

    #[test]
    fn markdown_has_human_readable_time() {
        let reports = vec![report_for("a", AddressType::P2mr, false, 1)];
        let md = render_markdown_audit(&reports, &meta());
        assert!(md.contains("2026-07-24 02:40 UTC"), "{md}");
    }
}
