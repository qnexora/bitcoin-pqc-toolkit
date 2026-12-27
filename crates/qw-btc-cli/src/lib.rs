//! Offline Bitcoin Post-Quantum Toolkit (`qw-btc-cli`).
//!
//! Zero-network, zero-private-key-upload command-line toolkit for:
//! - BIP-362 (ref `v0.9.0`) output/address exposure classification (`classify`, `audit-file`)
//! - BIP-360 (`v0.12.1` / `v0.13.0`) P2MR address/tree verification (`p2mr`)
//! - Reproducible NIST PQC signature & Bitcoin migration benchmarks (`benchmark`)

pub mod audit;
pub mod bench;
pub mod descriptor;
pub mod utxo;

use std::fs;
use std::io::Write;

use qw_chain_btc::address::{
    build_p2mr_script_pubkey, decode_p2mr_address, default_p2mr_tree,
    generate_p2mr_address_from_merkle_root, verify_merkle_proof,
};
use qw_common::algorithm::Algorithm;
use qw_common::types::PublicKey;
use qw_risk_engine::bip362::BIP362_OUT_OF_BAND_NOTICE;

use crate::audit::{
    classify_single_target_with_bip360, parse_inventory, render_audit_markdown, run_offline_audit,
};
use crate::bench::{render_benchmark_markdown, run_benchmarks};
use crate::descriptor::{
    DescriptorInputRow, audit_descriptors, audit_single_descriptor_with_bip360,
    looks_like_descriptor, looks_like_descriptor_file, looks_like_listdescriptors_json,
    parse_descriptor_lines, parse_listdescriptors_json, render_descriptor_audit_markdown,
};
use crate::utxo::{
    audit_listunspent, looks_like_listunspent_json, parse_listunspent_json,
    render_utxo_audit_markdown,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
qw-btc-cli — Offline Bitcoin Post-Quantum Audit (BIP-362 ref v0.9.0), BIP-360 v0.13.0 & PQC Benchmark Toolkit

USAGE:
  qw-btc-cli classify <address | script:<hex> | descriptor> [--spent | --unspent] [--bip360-active] [--json]
  qw-btc-cli audit-file <csv|txt|listunspent.json|listdescriptors.json|descriptors.txt> [--fee-rates <eco,std,pri>] [--json] [--out <file>]
  qw-btc-cli p2mr check-addr <tb1z... | bc1z...>
  qw-btc-cli p2mr build-tree <33-byte-compressed-secp256k1-pubkey-hex> [--network testnet|mainnet]
  qw-btc-cli benchmark [--iterations <N>] [--slow-iterations <M>] [--json | --markdown]
  qw-btc-cli --version
  qw-btc-cli help
";

/// Execute the CLI with explicit arguments and output sink (for testability).
///
/// # Errors
/// Returns a human-readable error message on invalid usage or I/O failure.
pub fn run<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        writeln!(out, "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(());
    };

    let res = match cmd {
        "help" | "-h" | "--help" => {
            writeln!(out, "{USAGE}").map_err(|e| e.to_string())?;
            Ok(())
        }
        "version" | "-V" | "--version" => {
            writeln!(out, "qw-btc-cli {VERSION}").map_err(|e| e.to_string())?;
            Ok(())
        }
        "classify" => cmd_classify(&args[1..], out),
        "audit-file" => cmd_audit_file(&args[1..], out),
        "p2mr" => cmd_p2mr(&args[1..], out),
        "benchmark" => cmd_benchmark(&args[1..], out),
        other => Err(format!(
            "unknown subcommand '{other}'. Run `qw-btc-cli help` for usage."
        )),
    };
    res.map_err(|e| crate::descriptor::redact_private_keys(&e))
}

fn cmd_classify<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    let Some(target) = args.first() else {
        return Err("missing target: usage `qw-btc-cli classify <address|script:<hex>> [--spent|--unspent] [--json]`".into());
    };

    let mut seen_spent = false;
    let mut seen_unspent = false;
    let mut bip360_active = false;
    let mut as_json = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "--spent" => seen_spent = true,
            "--unspent" => seen_unspent = true,
            "--bip360-active" => bip360_active = true,
            "--json" => as_json = true,
            other => return Err(format!("unknown flag '{other}' for classify")),
        }
    }
    if seen_spent && seen_unspent {
        return Err("conflicting flags: cannot combine --spent and --unspent".into());
    }
    let spent_before = if seen_spent {
        Some(true)
    } else if seen_unspent {
        Some(false)
    } else {
        None
    };

    if looks_like_descriptor(target) {
        let audited = audit_single_descriptor_with_bip360(
            &DescriptorInputRow {
                descriptor: target.clone(),
                active: None,
                internal: None,
                spent_before,
            },
            bip360_active,
        )?;
        if as_json {
            let s = serde_json::to_string_pretty(&audited).map_err(|e| e.to_string())?;
            writeln!(out, "{s}").map_err(|e| e.to_string())?;
        } else {
            write_classify_text(
                out,
                &audited.descriptor_redacted,
                &format!("Descriptor({})", audited.descriptor_kind),
                audited.contains_private_key_warning,
                &audited.bip362,
            )?;
        }
        return Ok(());
    }

    let entry = classify_single_target_with_bip360(target, spent_before, bip360_active)?;
    if as_json {
        let s = serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?;
        writeln!(out, "{s}").map_err(|e| e.to_string())?;
    } else {
        write_classify_text(
            out,
            &entry.target,
            &entry.detected_type,
            entry.contains_private_key_warning,
            &entry.bip362,
        )?;
    }
    Ok(())
}

fn write_classify_text<W: Write>(
    out: &mut W,
    target: &str,
    detected_type: &str,
    has_priv_warning: bool,
    bip362: &qw_risk_engine::bip362::Bip362Classification,
) -> Result<(), String> {
    writeln!(out, "Target:        {target}").map_err(|e| e.to_string())?;
    if has_priv_warning {
        writeln!(
            out,
            "Warning:       PRIVATE KEY MATERIAL DETECTED AND REDACTED (export watch-only xpub/address instead)"
        )
        .map_err(|e| e.to_string())?;
    }
    writeln!(out, "Detected type: {detected_type}").map_err(|e| e.to_string())?;
    writeln!(out, "BIP-362 class: {}", bip362.class).map_err(|e| e.to_string())?;
    writeln!(
        out,
        "Action key:    {}",
        bip362.class.recommended_action_key()
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "Spec version:  {}", bip362.spec_version).map_err(|e| e.to_string())?;
    writeln!(out, "Action today:  {}", bip362.action_today).map_err(|e| e.to_string())?;
    writeln!(out, "Evidence:").map_err(|e| e.to_string())?;
    for ev in &bip362.evidence {
        writeln!(out, "  - {ev}").map_err(|e| e.to_string())?;
    }
    writeln!(out, "{BIP362_OUT_OF_BAND_NOTICE}").map_err(|e| e.to_string())?;
    Ok(())
}

fn cmd_audit_file<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    let Some(path) = args.first() else {
        return Err("missing file path: usage `qw-btc-cli audit-file <path> [--fee-rates eco,std,pri] [--json] [--out file]`".into());
    };

    let mut fee_rates = [5u64, 20, 50];
    let mut as_json = false;
    let mut out_path: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--fee-rates" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --fee-rates".to_string())?;
                fee_rates = parse_fee_rates_arg(raw)?;
                i += 2;
            }
            "--out" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --out".to_string())?;
                out_path = Some(p.clone());
                i += 2;
            }
            other => return Err(format!("unknown flag '{other}' for audit-file")),
        }
    }

    let content = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let (entry_count, rendered) = if looks_like_listunspent_json(&content) {
        let entries = parse_listunspent_json(&content)?;
        let report = audit_listunspent(&entries, fee_rates)?;
        let out_str = if as_json {
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        } else {
            render_utxo_audit_markdown(&report)
        };
        (report.total_utxos, out_str)
    } else if looks_like_listdescriptors_json(&content) {
        let (wallet_name, rows) = parse_listdescriptors_json(&content)?;
        let report = audit_descriptors(wallet_name, "bitcoin-core-listdescriptors-json", &rows)?;
        let out_str = if as_json {
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        } else {
            render_descriptor_audit_markdown(&report)
        };
        (report.total_descriptors, out_str)
    } else if looks_like_descriptor_file(&content) {
        let rows = parse_descriptor_lines(&content);
        let report = audit_descriptors(None, "output-descriptors-txt", &rows)?;
        let out_str = if as_json {
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        } else {
            render_descriptor_audit_markdown(&report)
        };
        (report.total_descriptors, out_str)
    } else {
        let rows = parse_inventory(&content);
        if rows.is_empty() {
            return Err(format!("no addresses or scripts found in '{path}'"));
        }
        let report = run_offline_audit(&rows, fee_rates)?;
        let out_str = if as_json {
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        } else {
            render_audit_markdown(&report)
        };
        (report.total_entries, out_str)
    };

    if let Some(dest) = out_path {
        fs::write(&dest, &rendered).map_err(|e| format!("failed to write '{dest}': {e}"))?;
        writeln!(
            out,
            "Wrote BIP-362 audit report ({entry_count} entries) to {dest}"
        )
        .map_err(|e| e.to_string())?;
    } else {
        writeln!(out, "{rendered}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn parse_fee_rates_arg(raw: &str) -> Result<[u64; 3], String> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 3 {
        return Err("--fee-rates expects 3 comma-separated integers, e.g. 5,20,50".into());
    }
    let a = parts[0]
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid economy fee rate: {}", parts[0]))?;
    let b = parts[1]
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid standard fee rate: {}", parts[1]))?;
    let c = parts[2]
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid priority fee rate: {}", parts[2]))?;
    Ok([a, b, c])
}

fn cmd_p2mr<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err("missing p2mr subcommand: expected `check-addr` or `build-tree`".into());
    };
    match sub {
        "check-addr" => {
            let addr_str = args
                .get(1)
                .ok_or_else(|| "missing P2MR address for `p2mr check-addr`".to_string())?;
            let decoded = decode_p2mr_address(addr_str).map_err(|e| e.to_string())?;
            let spk = build_p2mr_script_pubkey(&decoded.merkle_root);
            writeln!(
                out,
                "Status:       VALID FORMAT — EXPERIMENTAL BIP-360 P2MR (SegWit v2)"
            )
            .map_err(|e| e.to_string())?;
            writeln!(
                out,
                "Warning:      NOT activated on Bitcoin mainnet; do NOT send real funds to SegWit v2 outputs."
            )
            .map_err(|e| e.to_string())?;
            writeln!(out, "HRP:          {}", decoded.hrp).map_err(|e| e.to_string())?;
            writeln!(out, "Merkle root:  {}", hex::encode(decoded.merkle_root))
                .map_err(|e| e.to_string())?;
            writeln!(out, "scriptPubKey: {}", hex::encode(spk)).map_err(|e| e.to_string())?;
            Ok(())
        }
        "build-tree" => {
            let pk_hex = args.get(1).ok_or_else(|| {
                "missing compressed 33-byte pubkey hex for `p2mr build-tree`".to_string()
            })?;
            // Default to testnet (`tb`) to avoid generating unactivated mainnet `bc1z...` addresses by default.
            let mut hrp = "tb";
            if args.get(2).map(String::as_str) == Some("--network") {
                hrp = match args.get(3).map(String::as_str) {
                    Some("mainnet") => "bc",
                    Some("testnet") => "tb",
                    Some(other) => {
                        return Err(format!(
                            "unknown network '{other}' (use testnet or mainnet)"
                        ));
                    }
                    None => return Err("missing value for --network".into()),
                };
            }
            let bytes = hex::decode(pk_hex.trim().strip_prefix("0x").unwrap_or(pk_hex.trim()))
                .map_err(|e| format!("invalid pubkey hex: {e}"))?;
            let pk = PublicKey {
                algorithm: Algorithm::EcdsaSecp256k1,
                bytes,
            };
            let (root, proof) = default_p2mr_tree(&pk).map_err(|e| e.to_string())?;
            let addr =
                generate_p2mr_address_from_merkle_root(root, hrp).map_err(|e| e.to_string())?;
            let verified = verify_merkle_proof(&proof, &root);
            writeln!(
                out,
                "Spec:           BIP-360 v0.13.0 (depth-1 default wallet policy)"
            )
            .map_err(|e| e.to_string())?;
            writeln!(
                out,
                "Warning:        EXPERIMENTAL — SegWit v2 P2MR is NOT activated on mainnet; do NOT send real funds."
            )
            .map_err(|e| e.to_string())?;
            writeln!(out, "Address:        {}", addr.address).map_err(|e| e.to_string())?;
            writeln!(out, "Merkle root:    {}", hex::encode(root)).map_err(|e| e.to_string())?;
            writeln!(out, "Leaf hash:      {}", hex::encode(proof.leaf_hash))
                .map_err(|e| e.to_string())?;
            writeln!(
                out,
                "Proof depth:    {} (sibling: {})",
                proof.path.len(),
                hex::encode(proof.path[0])
            )
            .map_err(|e| e.to_string())?;
            writeln!(out, "Proof verified: {verified}").map_err(|e| e.to_string())?;
            Ok(())
        }
        other => Err(format!(
            "unknown p2mr subcommand '{other}' (expected `check-addr` or `build-tree`)"
        )),
    }
}

fn cmd_benchmark<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    let mut iterations_fast = 10usize;
    let mut iterations_slow = 2usize;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--markdown" => {
                as_json = false;
                i += 1;
            }
            "--iterations" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --iterations".to_string())?;
                iterations_fast = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iterations value: {v}"))?;
                i += 2;
            }
            "--slow-iterations" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --slow-iterations".to_string())?;
                iterations_slow = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --slow-iterations value: {v}"))?;
                i += 2;
            }
            other => return Err(format!("unknown flag '{other}' for benchmark")),
        }
    }

    let report = run_benchmarks(iterations_fast, iterations_slow)?;
    let rendered = if as_json {
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    } else {
        render_benchmark_markdown(&report)
    };
    writeln!(out, "{rendered}").map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_str(args: &[&str]) -> Result<String, String> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut buf = Vec::new();
        run(&owned, &mut buf)?;
        String::from_utf8(buf).map_err(|e| e.to_string())
    }

    #[test]
    fn version_flags_print_package_version() {
        let expected = format!("qw-btc-cli {}", env!("CARGO_PKG_VERSION"));
        for flag in ["--version", "-V", "version"] {
            let out = run_str(&[flag]).unwrap();
            assert_eq!(out.trim(), expected);
        }
    }

    #[test]
    fn classify_p2tr_reports_exposed_at_rest() {
        let out = run_str(&[
            "classify",
            "bc1p92aslsnseq786wxfk3ekra90ds9ku47qttupfjsqmmj4z82xdq4q3rr58u",
        ])
        .unwrap();
        assert!(out.contains("EXPOSED_AT_REST"), "{out}");
    }

    #[test]
    fn classify_unspent_vs_spent_p2wpkh_raw_script() {
        let script = format!("script:0014{}", "33".repeat(20));
        let unspent = run_str(&["classify", &script, "--unspent", "--json"]).unwrap();
        assert!(unspent.contains("\"EXPOSED_ON_SPEND\""), "{unspent}");

        let spent = run_str(&["classify", &script, "--spent", "--json"]).unwrap();
        assert!(spent.contains("\"EXPOSED_AT_REST\""), "{spent}");

        let unknown = run_str(&["classify", &script, "--json"]).unwrap();
        assert!(unknown.contains("\"UNDETERMINED\""), "{unknown}");
    }

    #[test]
    fn p2mr_build_tree_and_check_addr_roundtrip() {
        let pk_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let built = run_str(&["p2mr", "build-tree", pk_hex]).unwrap();
        assert!(built.contains("Proof depth:    1"), "{built}");
        assert!(built.contains("Proof verified: true"), "{built}");
        assert!(built.contains("NOT activated on mainnet"), "{built}");

        let addr_line = built
            .lines()
            .find(|l| l.starts_with("Address:"))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap();
        // Defaults to testnet `tb1z...`
        assert!(addr_line.starts_with("tb1z"), "{addr_line}");
        let checked = run_str(&["p2mr", "check-addr", addr_line]).unwrap();
        assert!(checked.contains("EXPERIMENTAL BIP-360 P2MR"), "{checked}");
        assert!(
            checked.contains("NOT activated on Bitcoin mainnet"),
            "{checked}"
        );
    }

    #[test]
    fn audit_inventory_parser_and_markdown_output() {
        let csv = "\
# Sample inventory
address,status
1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa,spent
bc1p92aslsnseq786wxfk3ekra90ds9ku47qttupfjsqmmj4z82xdq4q3rr58u
bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4,unspent
bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
";
        let rows = parse_inventory(csv);
        assert_eq!(rows.len(), 4);
        let report = run_offline_audit(&rows, [10, 50, 100]).unwrap();
        assert_eq!(report.sweep_estimate.exposed_at_rest_count, 2);
        assert_eq!(report.sweep_estimate.undetermined_count, 1);
        let md = render_audit_markdown(&report);
        assert!(md.contains("EXPOSED_AT_REST"), "{md}");
        assert!(md.contains("UNDETERMINED"), "{md}");
    }

    #[test]
    fn csv_audit_upgrades_unspent_p2wpkh_when_matching_p2pk_in_same_batch() {
        let csv = "\
script:210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac,unspent
bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4,unspent
";
        let rows = parse_inventory(csv);
        let report = run_offline_audit(&rows, [5, 20, 50]).unwrap();
        assert_eq!(report.sweep_estimate.exposed_at_rest_count, 2);
        assert_eq!(
            report.entries[1].bip362.class,
            qw_risk_engine::bip362::Bip362ExposureClass::ExposedAtRest
        );
    }

    #[test]
    fn classify_rejects_conflicting_spent_and_unspent_flags() {
        let err = run_str(&[
            "classify",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "--spent",
            "--unspent",
        ])
        .unwrap_err();
        assert!(err.contains("conflicting flags"), "{err}");
    }

    #[test]
    fn classify_redacts_unknown_descriptor_and_wif_across_formats() {
        let out_text = run_str(&["classify", "rawtr(xprvDummyNonSecret)"]).unwrap();
        assert!(!out_text.contains("xprvDummyNonSecret"), "{out_text}");
        assert!(out_text.contains("<REDACTED_EXT_PRIVKEY>"), "{out_text}");

        let out_json = run_str(&["classify", "rawtr(xprvDummyNonSecret)", "--json"]).unwrap();
        assert!(!out_json.contains("xprvDummyNonSecret"), "{out_json}");
        assert!(out_json.contains("<REDACTED_EXT_PRIVKEY>"), "{out_json}");

        // Public BIP-380 WIF test vector
        let wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";
        let out_wif = run_str(&["classify", &format!("pkh({wif})"), "--json"]).unwrap();
        assert!(!out_wif.contains(wif), "{out_wif}");
        assert!(out_wif.contains("<REDACTED_WIF_PRIVKEY>"), "{out_wif}");
        assert!(
            out_wif.contains("\"contains_private_key_warning\": true"),
            "{out_wif}"
        );
    }

    #[test]
    fn classify_raw_p2mr_descriptor_matches_script_path_with_bip360_active() {
        let hex_script = format!("5220{}", "11".repeat(32));
        let script_out = run_str(&[
            "classify",
            &format!("script:{hex_script}"),
            "--unspent",
            "--bip360-active",
            "--json",
        ])
        .unwrap();
        let raw_out = run_str(&[
            "classify",
            &format!("raw({hex_script})"),
            "--unspent",
            "--bip360-active",
            "--json",
        ])
        .unwrap();
        assert!(script_out.contains("\"EXPOSED_ON_SPEND\""), "{script_out}");
        assert!(raw_out.contains("\"EXPOSED_ON_SPEND\""), "{raw_out}");
    }

    #[test]
    fn benchmark_smoke_runs_fast_schemes() {
        let out = run_str(&[
            "benchmark",
            "--iterations",
            "1",
            "--slow-iterations",
            "0",
            "--markdown",
        ])
        .unwrap();
        assert!(out.contains("BIP-340 Schnorr"), "{out}");
        assert!(out.contains("ML-DSA-65"), "{out}");
        assert!(out.contains("FN-DSA-512"), "{out}");
        assert!(out.contains("Hybrid ECDSA + ML-DSA-65"), "{out}");
    }
}
