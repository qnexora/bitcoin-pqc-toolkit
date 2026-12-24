//! Offline Bitcoin Output Descriptor (BIP-380..386) auditor under BIP-362 (ref `v0.9.0`).
//!
//! Parses watch-only Bitcoin Core `listdescriptors` JSON exports or line-delimited
//! output descriptor files locally (zero network calls, zero private-key exposure),
//! validates BIP-380 checksums when present, redacts accidentally supplied private
//! key material (`xprv`/`tprv`), and classifies each descriptor's output exposure
//! under fail-closed BIP-362 (ref `v0.9.0`) rules.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use qw_risk_engine::bip362::{
    BIP362_OUT_OF_BAND_NOTICE, BIP362_SPEC_REF, Bip362Classification, Bip362ExposureClass,
    classify_script_pubkey,
};

use crate::audit::classify_single_target;

/// BIP-380 input character set (95 printable ASCII characters).
const INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
/// BIP-380 checksum character set (Bech32 alphabet).
const CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Raw descriptor object matching Bitcoin Core `listdescriptors` JSON output.
#[derive(Debug, Clone, Deserialize)]
pub struct CoreDescriptorEntry {
    pub desc: String,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub internal: Option<bool>,
    #[serde(default)]
    pub timestamp: Option<serde_json::Value>,
}

/// Top-level JSON object returned by `bitcoin-cli listdescriptors`.
#[derive(Debug, Clone, Deserialize)]
pub struct CoreListDescriptors {
    #[serde(default)]
    pub wallet_name: Option<String>,
    pub descriptors: Vec<CoreDescriptorEntry>,
}

/// Input descriptor row ready for offline auditing.
#[derive(Debug, Clone)]
pub struct DescriptorInputRow {
    pub descriptor: String,
    pub active: Option<bool>,
    pub internal: Option<bool>,
    pub spent_before: Option<bool>,
}

/// Audited descriptor record with BIP-380 checksum status and BIP-362 class.
#[derive(Debug, Clone, Serialize)]
pub struct AuditedDescriptor {
    /// Display string with any accidentally supplied private key material redacted.
    pub descriptor_redacted: String,
    pub descriptor_kind: String,
    pub is_ranged: bool,
    pub has_checksum: bool,
    pub checksum_verified: Option<bool>,
    pub contains_private_key_warning: bool,
    pub active: Option<bool>,
    pub internal: Option<bool>,
    pub bip362: Bip362Classification,
}

/// Complete offline BIP-362 audit report for a set of Output Descriptors.
#[derive(Debug, Clone, Serialize)]
pub struct DescriptorAuditReport {
    pub spec_version: &'static str,
    pub input_format: &'static str,
    pub wallet_name: Option<String>,
    pub total_descriptors: usize,
    pub private_key_warnings: usize,
    pub counts_by_class: BTreeMap<String, usize>,
    pub descriptors: Vec<AuditedDescriptor>,
}

/// Compute the 8-character BIP-380 descriptor checksum for a descriptor body
/// (without `#checksum`).
///
/// # Errors
/// Returns an error if the descriptor contains a character outside the BIP-380
/// input alphabet.
pub fn compute_descriptor_checksum(body: &str) -> Result<String, String> {
    let mut c: u64 = 1;
    let mut cls: u64 = 0;
    let mut clscount: u8 = 0;

    for ch in body.chars() {
        let Some(pos) = INPUT_CHARSET.find(ch) else {
            return Err(format!("invalid BIP-380 descriptor character '{ch}'"));
        };
        let pos_u64 = pos as u64;
        c = descriptor_polymod(c, pos_u64 & 31);
        cls = cls * 3 + (pos_u64 >> 5);
        clscount += 1;
        if clscount == 3 {
            c = descriptor_polymod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = descriptor_polymod(c, cls);
    }
    for _ in 0..8 {
        c = descriptor_polymod(c, 0);
    }
    c ^= 1;

    let mut out = String::with_capacity(8);
    for j in 0..8 {
        let idx = ((c >> (5 * (7 - j))) & 31) as usize;
        out.push(char::from(CHECKSUM_CHARSET[idx]));
    }
    Ok(out)
}

const fn descriptor_polymod(mut c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x0007_FFFF_FFFF) << 5) ^ val;
    if c0 & 1 != 0 {
        c ^= 0x00F5_DEE5_1989;
    }
    if c0 & 2 != 0 {
        c ^= 0x00A9_FDCA_3312;
    }
    if c0 & 4 != 0 {
        c ^= 0x001B_AB10_E32D;
    }
    if c0 & 8 != 0 {
        c ^= 0x0037_06B1_677A;
    }
    if c0 & 16 != 0 {
        c ^= 0x0064_4D62_6FFD;
    }
    c
}

/// Returns `true` if `input` looks like a Bitcoin Core `listdescriptors` JSON object.
#[must_use]
pub fn looks_like_listdescriptors_json(input: &str) -> bool {
    let trimmed = input.trim_start();
    trimmed.starts_with('{') && trimmed.contains("\"descriptors\"")
}

/// Returns `true` if `line` looks like an output descriptor expression.
#[must_use]
pub fn looks_like_descriptor(line: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "pk(",
        "pkh(",
        "wpkh(",
        "sh(",
        "wsh(",
        "tr(",
        "multi(",
        "sortedmulti(",
        "combo(",
        "raw(",
        "addr(",
    ];
    let s = line.trim();
    PREFIXES.iter().any(|p| s.starts_with(p))
}

/// Returns `true` if a plain-text file contains output descriptor lines.
#[must_use]
pub fn looks_like_descriptor_file(input: &str) -> bool {
    input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .take(5)
        .any(looks_like_descriptor)
}

/// Parse a Bitcoin Core `listdescriptors` JSON export.
///
/// # Errors
/// Returns an error on malformed JSON or empty `descriptors` array.
pub fn parse_listdescriptors_json(
    input: &str,
) -> Result<(Option<String>, Vec<DescriptorInputRow>), String> {
    let parsed: CoreListDescriptors = serde_json::from_str(input)
        .map_err(|e| format!("failed to parse Bitcoin Core listdescriptors JSON: {e}"))?;
    if parsed.descriptors.is_empty() {
        return Err("listdescriptors JSON contains no descriptors".into());
    }
    let rows = parsed
        .descriptors
        .into_iter()
        .map(|d| DescriptorInputRow {
            descriptor: d.desc,
            active: d.active,
            internal: d.internal,
            spent_before: None,
        })
        .collect();
    Ok((parsed.wallet_name, rows))
}

/// Parse a plain-text newline-delimited list of output descriptors.
#[must_use]
pub fn parse_descriptor_lines(input: &str) -> Vec<DescriptorInputRow> {
    input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| DescriptorInputRow {
            descriptor: l.to_string(),
            active: None,
            internal: None,
            spent_before: None,
        })
        .collect()
}

/// Audit a single output descriptor offline under BIP-362 (ref `v0.9.0`).
///
/// # Errors
/// Returns an error if a supplied `#checksum` does not match BIP-380 or if
/// descriptor parentheses are unbalanced.
pub fn audit_single_descriptor(row: &DescriptorInputRow) -> Result<AuditedDescriptor, String> {
    let raw = row.descriptor.trim();
    let contains_priv = contains_private_key_material(raw);
    let redacted = redact_private_keys(raw);

    let (body, has_checksum, checksum_verified) = split_and_verify_checksum(raw)?;
    if !parentheses_balanced(body) {
        return Err(format!("unbalanced parentheses in descriptor '{redacted}'"));
    }

    let is_ranged = body.contains("/*");
    let (kind, bip362) = classify_descriptor_body(body, row.spent_before, is_ranged)?;

    Ok(AuditedDescriptor {
        descriptor_redacted: redacted,
        descriptor_kind: kind,
        is_ranged,
        has_checksum,
        checksum_verified,
        contains_private_key_warning: contains_priv,
        active: row.active,
        internal: row.internal,
        bip362,
    })
}

/// Audit a batch of output descriptors offline.
///
/// # Errors
/// Returns an error if any descriptor has an invalid BIP-380 checksum or syntax error.
pub fn audit_descriptors(
    wallet_name: Option<String>,
    input_format: &'static str,
    rows: &[DescriptorInputRow],
) -> Result<DescriptorAuditReport, String> {
    let mut audited = Vec::with_capacity(rows.len());
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut priv_warnings = 0usize;

    for row in rows {
        let entry = audit_single_descriptor(row)?;
        if entry.contains_private_key_warning {
            priv_warnings += 1;
        }
        *counts
            .entry(entry.bip362.class.as_str().to_string())
            .or_insert(0) += 1;
        audited.push(entry);
    }

    Ok(DescriptorAuditReport {
        spec_version: BIP362_SPEC_REF,
        input_format,
        wallet_name,
        total_descriptors: audited.len(),
        private_key_warnings: priv_warnings,
        counts_by_class: counts,
        descriptors: audited,
    })
}

/// Render a Markdown report for an offline descriptor audit.
#[must_use]
pub fn render_descriptor_audit_markdown(report: &DescriptorAuditReport) -> String {
    let mut md = String::new();
    md.push_str("# Offline Bitcoin Output Descriptor Audit Report (BIP-362 ref v0.9.0)\n\n");
    if let Some(wallet) = &report.wallet_name {
        let _ = writeln!(md, "- **Wallet name:** `{wallet}`");
    }
    let _ = writeln!(md, "- **Spec:** {}", report.spec_version);
    let _ = writeln!(md, "- **Input format:** `{}`", report.input_format);
    let _ = writeln!(md, "- **Total descriptors:** {}", report.total_descriptors);
    if report.private_key_warnings > 0 {
        let _ = writeln!(
            md,
            "- **SECURITY WARNING:** {} descriptor(s) contained private key material (`xprv`/`tprv`) and were redacted below. Export watch-only descriptors (`xpub`/`tpub`) for auditing.",
            report.private_key_warnings
        );
    }
    md.push('\n');

    md.push_str("## Summary by BIP-362 Exposure Class\n\n");
    md.push_str("| BIP-362 Class | Descriptors |\n|---|---:|\n");
    for (cls, count) in &report.counts_by_class {
        let _ = writeln!(md, "| `{cls}` | {count} |");
    }

    md.push_str("\n## Descriptor Details\n\n");
    md.push_str(
        "| Kind | Ranged | Checksum | BIP-362 Class | Descriptor (Redacted) | Action Today |\n",
    );
    md.push_str("|---|---|---|---|---|---|\n");
    for d in &report.descriptors {
        let csum = match d.checksum_verified {
            Some(true) => "valid",
            Some(false) => "INVALID",
            None => "none",
        };
        let ranged = if d.is_ranged { "yes" } else { "no" };
        let short = truncate_display(&d.descriptor_redacted, 48);
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | `{}` | `{}` | {} |",
            d.descriptor_kind, ranged, csum, d.bip362.class, short, d.bip362.action_today
        );
    }
    let _ = writeln!(md, "\n> {BIP362_OUT_OF_BAND_NOTICE}");
    md
}

fn split_and_verify_checksum(raw: &str) -> Result<(&str, bool, Option<bool>), String> {
    if let Some((body, provided)) = raw.rsplit_once('#') {
        if provided.len() != 8 {
            return Err(format!(
                "invalid BIP-380 checksum length (expected 8 chars, got {})",
                provided.len()
            ));
        }
        let expected = compute_descriptor_checksum(body)?;
        if provided != expected {
            return Err(format!(
                "BIP-380 descriptor checksum mismatch: provided '#{provided}', expected '#{expected}'"
            ));
        }
        Ok((body, true, Some(true)))
    } else {
        Ok((raw, false, None))
    }
}

fn parentheses_balanced(s: &str) -> bool {
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn contains_private_key_material(s: &str) -> bool {
    s.contains("xprv") || s.contains("tprv") || s.contains("yprv") || s.contains("zprv")
}

fn redact_private_keys(s: &str) -> String {
    if !contains_private_key_material(s) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while !rest.is_empty() {
        let next_match = ["xprv", "tprv", "yprv", "zprv"]
            .iter()
            .filter_map(|p| rest.find(p))
            .min();
        let Some(idx) = next_match else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let key_len = after
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(after.len());
        out.push_str("<REDACTED_EXT_PRIVKEY>");
        rest = &after[key_len..];
    }
    out
}

fn unwrap_call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let inner = s.strip_prefix(name)?.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner)
}

fn classify_descriptor_body(
    body: &str,
    spent_before: Option<bool>,
    is_ranged: bool,
) -> Result<(String, Bip362Classification), String> {
    if let Some(hex_str) = unwrap_call(body, "raw") {
        let bytes = hex::decode(hex_str.trim())
            .map_err(|e| format!("invalid hex inside raw(...) descriptor: {e}"))?;
        return Ok(("raw".into(), classify_script_pubkey(&bytes, spent_before)));
    }
    if let Some(addr) = unwrap_call(body, "addr") {
        let entry = classify_single_target(addr.trim(), spent_before)?;
        return Ok(("addr".into(), entry.bip362));
    }
    if let Some(inner) = unwrap_call(body, "tr") {
        let has_tree = has_top_level_comma(inner);
        let note = if has_tree {
            "Taproot tr(...) descriptor with script tree still exposes a tweaked x-only key-path public key at rest in every derived scriptPubKey"
        } else {
            "Taproot tr(...) descriptor exposes a tweaked x-only secp256k1 public key at rest in every derived scriptPubKey"
        };
        return Ok((
            "tr".into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![note.into()],
                action_today: "Avoid receiving new long-term funds to tr(...) if eliminating at-rest exposure today; prefer fresh wpkh/wsh until P2MR activates.",
            },
        ));
    }
    if unwrap_call(body, "pk").is_some() {
        return Ok((
            "pk".into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![
                    "bare P2PK pk(...) descriptor embeds a raw secp256k1 public key directly in every derived scriptPubKey"
                        .into(),
                ],
                action_today: "Sweep funds to a fresh, never-spent wpkh/wsh descriptor immediately.",
            },
        ));
    }
    if unwrap_call(body, "multi").is_some() || unwrap_call(body, "sortedmulti").is_some() {
        let kind = if body.starts_with("sortedmulti(") {
            "sortedmulti"
        } else {
            "multi"
        };
        return Ok((
            kind.into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![format!(
                    "bare {kind}(...) descriptor embeds raw secp256k1 public keys directly in scriptPubKey"
                )],
                action_today: "Migrate bare multisig to wsh(sortedmulti(...)) to hide keys behind a 32-byte script hash at rest.",
            },
        ));
    }
    if unwrap_call(body, "combo").is_some() {
        return Ok((
            "combo".into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![
                    "combo(...) expands to P2PK + P2PKH + P2WPKH + P2SH-P2WPKH; fail-closed merges to EXPOSED_AT_REST due to the P2PK branch"
                        .into(),
                ],
                action_today: "Replace combo(...) with an explicit wpkh(...) descriptor and audit active UTXOs via listunspent.json.",
            },
        ));
    }

    if let Some(kind) = detect_hash_descriptor_kind(body) {
        return Ok((
            kind,
            classify_hash_descriptor(body, spent_before, is_ranged),
        ));
    }

    Ok((
        "unknown".into(),
        Bip362Classification {
            class: Bip362ExposureClass::Undetermined,
            spec_version: BIP362_SPEC_REF,
            evidence: vec!["unrecognized or custom output descriptor expression".into()],
            action_today: "Inspect descriptor script semantics manually before assuming quantum safety.",
        },
    ))
}

fn detect_hash_descriptor_kind(body: &str) -> Option<String> {
    if unwrap_call(body, "wpkh").is_some() {
        return Some("wpkh".into());
    }
    if unwrap_call(body, "pkh").is_some() {
        return Some("pkh".into());
    }
    if let Some(inner) = unwrap_call(body, "wsh") {
        if unwrap_call(inner, "sortedmulti").is_some() {
            return Some("wsh(sortedmulti)".into());
        }
        if unwrap_call(inner, "multi").is_some() {
            return Some("wsh(multi)".into());
        }
        return Some("wsh".into());
    }
    if let Some(inner) = unwrap_call(body, "sh") {
        if unwrap_call(inner, "wpkh").is_some() {
            return Some("sh(wpkh)".into());
        }
        if unwrap_call(inner, "wsh").is_some() {
            return Some("sh(wsh)".into());
        }
        return Some("sh".into());
    }
    None
}

fn classify_hash_descriptor(
    body: &str,
    spent_before: Option<bool>,
    is_ranged: bool,
) -> Bip362Classification {
    let kind = body.split('(').next().unwrap_or("hash");
    if is_ranged && spent_before.is_none() {
        return Bip362Classification {
            class: Bip362ExposureClass::Undetermined,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![format!(
                "ranged {kind}(...) hash-commitment descriptor hides keys at rest on fresh addresses, but offline descriptor inspection cannot verify per-address reuse (fail-closed)"
            )],
            action_today: "VERIFY: export active UTXOs (`bitcoin-cli listunspent`) and run `qw-btc-cli audit-file` to separate fresh EXPOSED_ON_SPEND outputs from reused EXPOSED_AT_REST outputs.",
        };
    }

    // Per BIP-362 (ref v0.9.0): a positive spend count establishes EXPOSED_AT_REST
    // for key-hash descriptors (wpkh/pkh) and script-hash descriptors whose inner
    // script is explicitly known to contain a key reference (sh(wpkh), wsh(multi),
    // wsh(sortedmulti)). Opaque sh(...)/wsh(...) without an inspected key reference
    // stays UNDETERMINED.
    let known_key_reference = unwrap_call(body, "wpkh").is_some()
        || unwrap_call(body, "pkh").is_some()
        || unwrap_call(body, "sh").is_some_and(|i| unwrap_call(i, "wpkh").is_some())
        || unwrap_call(body, "wsh").is_some_and(|i| {
            unwrap_call(i, "multi").is_some() || unwrap_call(i, "sortedmulti").is_some()
        });

    match spent_before {
        Some(true) if known_key_reference => Bip362Classification {
            class: Bip362ExposureClass::ExposedAtRest,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![format!(
                "{kind}(...) descriptor with key reference marked as previously spent/reused"
            )],
            action_today: "Sweep funds to a fresh, never-spent wpkh/wsh output and stop reusing derived addresses.",
        },
        Some(true) => Bip362Classification {
            class: Bip362ExposureClass::Undetermined,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![format!(
                "opaque {kind}(...) descriptor marked spent without confirming a key reference inside the revealed script (fail-closed per BIP-362 ref v0.9.0)"
            )],
            action_today: "VERIFY: inspect the inner redeem/witness script for key references before migrating.",
        },
        Some(false) => Bip362Classification {
            class: Bip362ExposureClass::ExposedOnSpend,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![format!(
                "verified-unspent {kind}(...) hash-commitment descriptor hides public keys behind a hash at rest"
            )],
            action_today: "Keep outputs unspent without address reuse; plan future P2MR migration once activated.",
        },
        None => Bip362Classification {
            class: Bip362ExposureClass::Undetermined,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![format!(
                "{kind}(...) hash-commitment descriptor without on-chain spend history (fail-closed)"
            )],
            action_today: "VERIFY: audit active UTXOs via `listunspent.json` or a full node to verify zero prior spends.",
        },
    }
}

fn has_top_level_comma(s: &str) -> bool {
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            ',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip380_checksum_matches_official_spec_vectors() {
        // Official BIP-380 reference vectors
        assert_eq!(
            compute_descriptor_checksum("raw(deadbeef)").unwrap(),
            "89f8spxm"
        );
        assert_eq!(
            compute_descriptor_checksum(
                "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)"
            )
            .unwrap(),
            "8zl0zxma"
        );
    }

    #[test]
    fn tampered_checksum_is_rejected_fail_closed() {
        let row = DescriptorInputRow {
            descriptor: "raw(deadbeef)#00000000".into(),
            active: None,
            internal: None,
            spent_before: None,
        };
        let err = audit_single_descriptor(&row).unwrap_err();
        assert!(err.contains("checksum mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn private_extended_keys_are_detected_and_redacted() {
        let secret = "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/84'/0'/0'/0/*)";
        let row = DescriptorInputRow {
            descriptor: secret.into(),
            active: Some(true),
            internal: Some(false),
            spent_before: None,
        };
        let res = audit_single_descriptor(&row).unwrap();
        assert!(res.contains_private_key_warning);
        assert!(!res.descriptor_redacted.contains("xprv"));
        assert!(res.descriptor_redacted.contains("<REDACTED_EXT_PRIVKEY>"));
        assert_eq!(res.bip362.class, Bip362ExposureClass::Undetermined);
    }
}
