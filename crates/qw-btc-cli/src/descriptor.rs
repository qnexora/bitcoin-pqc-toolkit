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

use qw_risk_engine::analyzer::{
    is_valid_bitcoin_wif, is_valid_secp256k1_pubkey_bytes, validate_bip32_extended_key,
};
use qw_risk_engine::bip362::{
    BIP362_OUT_OF_BAND_NOTICE, BIP362_SPEC_REF, Bip362Classification, Bip362ExposureClass,
    classify_script_pubkey_with_bip360,
};

use crate::audit::classify_single_target_with_bip360;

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
    let safe_wallet_name = parsed.wallet_name.map(|w| redact_private_keys(&w));
    Ok((safe_wallet_name, rows))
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

/// Audit a single output descriptor offline under BIP-362 (ref `v0.9.0`)
/// assuming `bip360_active = false`.
///
/// # Errors
/// Returns an error if a supplied `#checksum` does not match BIP-380, if
/// descriptor parentheses are unbalanced, or if syntax/key validation fails.
pub fn audit_single_descriptor(row: &DescriptorInputRow) -> Result<AuditedDescriptor, String> {
    audit_single_descriptor_with_bip360(row, false)
}

/// Audit a single output descriptor offline under BIP-362 (ref `v0.9.0`) with
/// an explicit `bip360_active` consensus flag for `raw(...)` and `addr(...)`
/// `SegWit` v2 outputs.
///
/// # Errors
/// Returns an error if a supplied `#checksum` does not match BIP-380, if
/// descriptor parentheses are unbalanced, or if syntax/key validation fails.
pub fn audit_single_descriptor_with_bip360(
    row: &DescriptorInputRow,
    bip360_active: bool,
) -> Result<AuditedDescriptor, String> {
    let raw = row.descriptor.trim();
    let contains_priv = contains_private_key_material(raw);
    let redacted = redact_private_keys(raw);

    let (body, has_checksum, checksum_verified) =
        split_and_verify_checksum(raw).map_err(|e| redact_private_keys(&e))?;
    if !parentheses_balanced(body) {
        return Err(format!("unbalanced parentheses in descriptor '{redacted}'"));
    }

    let is_ranged = body.contains("/*");
    let (kind, bip362) = classify_descriptor_body(body, row.spent_before, is_ranged, bip360_active)
        .map_err(|e| redact_private_keys(&e))?;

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
    let safe_wallet_name = wallet_name.map(|w| {
        if contains_private_key_material(&w) {
            priv_warnings += 1;
        }
        redact_private_keys(&w)
    });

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
        wallet_name: safe_wallet_name,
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
            "- **SECURITY WARNING:** {} descriptor(s) contained private key material (`xprv`/`tprv`/WIF) and were redacted below. Export watch-only descriptors (`xpub`/`tpub`) for auditing.",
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
        if body.contains('#') {
            return Err("unexpected '#' character inside descriptor body".into());
        }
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

const EXT_PRIV_PREFIXES: &[&str] = &[
    "xprv", "tprv", "yprv", "zprv", "Yprv", "Zprv", "uprv", "vprv",
];

const EXT_PUB_PREFIXES: &[&str] = &[
    "xpub", "tpub", "ypub", "zpub", "Ypub", "Zpub", "upub", "vpub",
];

fn is_ext_priv_token(token: &str) -> bool {
    EXT_PRIV_PREFIXES
        .iter()
        .any(|prefix| token.starts_with(prefix))
}

/// Returns `true` if `s` contains any Bitcoin extended private key
/// (`xprv`/`tprv`/`yprv`/`zprv`/`Yprv`/`Zprv`/`uprv`/`vprv`) or valid
/// `Base58Check` WIF private key.
#[must_use]
pub fn contains_private_key_material(s: &str) -> bool {
    let mut start: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        if ch.is_ascii_alphanumeric() {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(tok_start) = start.take() {
            let tok = &s[tok_start..idx];
            if is_ext_priv_token(tok) || is_valid_bitcoin_wif(tok) {
                return true;
            }
        }
    }
    if let Some(tok_start) = start {
        let tok = &s[tok_start..];
        if is_ext_priv_token(tok) || is_valid_bitcoin_wif(tok) {
            return true;
        }
    }
    false
}

/// Redact all Bitcoin extended private keys and `Base58Check` WIF private keys
/// anywhere in `s`, replacing them with `<REDACTED_EXT_PRIVKEY>` or
/// `<REDACTED_WIF_PRIVKEY>`.
#[must_use]
pub fn redact_private_keys(s: &str) -> String {
    if !contains_private_key_material(s) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut start: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        if ch.is_ascii_alphanumeric() {
            if start.is_none() {
                start = Some(idx);
            }
        } else {
            if let Some(tok_start) = start.take() {
                let tok = &s[tok_start..idx];
                push_redacted_token(&mut out, tok);
            }
            out.push(ch);
        }
    }
    if let Some(tok_start) = start {
        let tok = &s[tok_start..];
        push_redacted_token(&mut out, tok);
    }
    out
}

fn push_redacted_token(out: &mut String, tok: &str) {
    if is_ext_priv_token(tok) {
        out.push_str("<REDACTED_EXT_PRIVKEY>");
    } else if is_valid_bitcoin_wif(tok) {
        out.push_str("<REDACTED_WIF_PRIVKEY>");
    } else {
        out.push_str(tok);
    }
}

fn unwrap_call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let inner = s.strip_prefix(name)?.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner)
}

fn split_top_level_args(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(s[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(s[start..].trim());
    parts
}

const MAX_BIP32_CHILD_INDEX: u32 = 0x7FFF_FFFF; // 2^31 - 1

fn parse_derivation_step(step: &str, allow_wildcard: bool) -> Result<(), String> {
    if step.is_empty() {
        return Err("empty derivation step in descriptor".into());
    }
    // Per BIP-380: only `'` and lowercase `h` are valid hardened indicators (uppercase `H` is invalid).
    let core = step
        .strip_suffix('\'')
        .or_else(|| step.strip_suffix('h'))
        .unwrap_or(step);
    if core == "*" {
        if allow_wildcard {
            return Ok(());
        }
        return Err(
            "wildcard '*' is only permitted as the final derivation step of an extended key".into(),
        );
    }
    if core.is_empty() || !core.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid derivation index in descriptor".into());
    }
    let idx: u32 = core
        .parse()
        .map_err(|_| "derivation index overflows u32 in descriptor".to_string())?;
    if idx > MAX_BIP32_CHILD_INDEX {
        return Err("derivation index exceeds BIP-32 maximum (2^31 - 1)".into());
    }
    Ok(())
}

fn validate_key_origin(origin: &str) -> Result<(), String> {
    if origin.contains('[') || origin.contains(']') {
        return Err("nested brackets in key origin".into());
    }
    let mut parts = origin.split('/');
    let Some(fingerprint) = parts.next() else {
        return Err("missing master key fingerprint in key origin".into());
    };
    if fingerprint.len() != 8 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid key origin fingerprint (expected 8 hex characters)".into());
    }
    for step in parts {
        parse_derivation_step(step, false)?;
    }
    Ok(())
}

fn validate_key_expression(expr: &str, allow_xonly: bool) -> Result<(), String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("empty key expression in descriptor".into());
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("whitespace is not permitted inside a BIP-380 key expression".into());
    }

    // Strip and strictly validate optional BIP-380 key origin prefix `[fingerprint/path]`.
    let after_origin = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((origin, key_part)) = rest.split_once(']') else {
            return Err("unclosed key origin '[' in descriptor".into());
        };
        validate_key_origin(origin)?;
        key_part
    } else {
        if trimmed.contains('[') || trimmed.contains(']') {
            return Err("unexpected key origin bracket in descriptor".into());
        }
        trimmed
    };

    if after_origin.is_empty() || after_origin.starts_with('/') {
        return Err("empty key body in descriptor".into());
    }

    let mut path_iter = after_origin.split('/');
    let key_core = path_iter.next().unwrap_or("");
    let deriv_steps: Vec<&str> = path_iter.collect();

    if EXT_PUB_PREFIXES.iter().any(|p| key_core.starts_with(p))
        || EXT_PRIV_PREFIXES.iter().any(|p| key_core.starts_with(p))
    {
        if validate_bip32_extended_key(key_core).is_none() {
            return Err("malformed BIP-32 extended key in descriptor".into());
        }
        for (idx, step) in deriv_steps.iter().enumerate() {
            let is_last = idx + 1 == deriv_steps.len();
            parse_derivation_step(step, is_last)?;
        }
        return Ok(());
    }

    // Non-extended keys (WIF or raw hex pubkeys) MUST NOT carry a derivation path.
    if !deriv_steps.is_empty() {
        return Err("derivation path is only permitted on BIP-32 extended keys".into());
    }

    if is_valid_bitcoin_wif(key_core) {
        return Ok(());
    }

    if key_core.len() == 66 || key_core.len() == 130 || (allow_xonly && key_core.len() == 64) {
        if let Ok(bytes) = hex::decode(key_core) {
            if is_valid_secp256k1_pubkey_bytes(&bytes, allow_xonly) {
                return Ok(());
            }
        }
    }

    Err(format!(
        "invalid key expression '{}' in descriptor",
        redact_private_keys(key_core)
    ))
}

fn validate_multisig_args(kind: &str, inner: &str) -> Result<(), String> {
    let args = split_top_level_args(inner);
    if args.len() < 2 {
        return Err(format!(
            "{kind}(...) requires a threshold and at least one key"
        ));
    }
    let threshold = args[0].parse::<usize>().map_err(|_| {
        format!(
            "invalid {kind}(...) threshold '{}'",
            redact_private_keys(args[0])
        )
    })?;
    let key_count = args.len() - 1;
    if threshold == 0 || threshold > key_count {
        return Err(format!(
            "invalid {kind}(...) threshold {threshold} for {key_count} key(s)"
        ));
    }
    for key in &args[1..] {
        validate_key_expression(key, false)?;
    }
    Ok(())
}

fn classify_descriptor_body(
    body: &str,
    spent_before: Option<bool>,
    is_ranged: bool,
    bip360_active: bool,
) -> Result<(String, Bip362Classification), String> {
    if let Some(hex_str) = unwrap_call(body, "raw") {
        let cleaned = hex_str.trim();
        if cleaned.is_empty() {
            return Err("empty raw() descriptor".into());
        }
        let bytes = hex::decode(cleaned)
            .map_err(|e| format!("invalid hex inside raw(...) descriptor: {e}"))?;
        return Ok((
            "raw".into(),
            classify_script_pubkey_with_bip360(&bytes, spent_before, bip360_active),
        ));
    }
    if let Some(addr) = unwrap_call(body, "addr") {
        let cleaned = addr.trim();
        if cleaned.is_empty() {
            return Err("empty addr() descriptor".into());
        }
        let entry = classify_single_target_with_bip360(cleaned, spent_before, bip360_active)?;
        return Ok(("addr".into(), entry.bip362));
    }
    if let Some(exposed) = classify_exposed_at_rest_descriptor(body)? {
        return Ok(exposed);
    }
    if let Some(kind) = detect_and_validate_hash_descriptor(body)? {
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

fn classify_exposed_at_rest_descriptor(
    body: &str,
) -> Result<Option<(String, Bip362Classification)>, String> {
    if let Some(inner) = unwrap_call(body, "tr") {
        let args = split_top_level_args(inner);
        let Some(internal_key) = args.first() else {
            return Err("empty tr() descriptor".into());
        };
        if internal_key.is_empty() {
            return Err("empty tr() descriptor".into());
        }
        validate_key_expression(internal_key, true)?;
        let has_tree = has_top_level_comma(inner);
        if has_tree && args.get(1).is_none_or(|tree| tree.is_empty()) {
            return Err("empty script tree in tr(...) descriptor".into());
        }
        let note = if has_tree {
            "Taproot tr(...) descriptor with script tree still exposes a tweaked x-only key-path public key at rest in every derived scriptPubKey"
        } else {
            "Taproot tr(...) descriptor exposes a tweaked x-only secp256k1 public key at rest in every derived scriptPubKey"
        };
        return Ok(Some((
            "tr".into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![note.into()],
                action_today: "Avoid receiving new long-term funds to tr(...) if eliminating at-rest exposure today; prefer fresh wpkh/wsh until P2MR activates.",
            },
        )));
    }
    if let Some(inner) = unwrap_call(body, "pk") {
        validate_key_expression(inner, false)?;
        return Ok(Some((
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
        )));
    }
    if let Some(inner) = unwrap_call(body, "multi") {
        validate_multisig_args("multi", inner)?;
        return Ok(Some((
            "multi".into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![
                    "bare multi(...) descriptor embeds raw secp256k1 public keys directly in scriptPubKey"
                        .into(),
                ],
                action_today: "Migrate bare multisig to wsh(sortedmulti(...)) to hide keys behind a 32-byte script hash at rest.",
            },
        )));
    }
    if let Some(inner) = unwrap_call(body, "sortedmulti") {
        validate_multisig_args("sortedmulti", inner)?;
        return Ok(Some((
            "sortedmulti".into(),
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![
                    "bare sortedmulti(...) descriptor embeds raw secp256k1 public keys directly in scriptPubKey"
                        .into(),
                ],
                action_today: "Migrate bare multisig to wsh(sortedmulti(...)) to hide keys behind a 32-byte script hash at rest.",
            },
        )));
    }
    if let Some(inner) = unwrap_call(body, "combo") {
        validate_key_expression(inner, false)?;
        return Ok(Some((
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
        )));
    }
    Ok(None)
}

fn validate_wsh_inner(inner: &str) -> Result<String, String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Err("empty wsh() descriptor".into());
    }
    if unwrap_call(trimmed, "wsh").is_some()
        || unwrap_call(trimmed, "sh").is_some()
        || unwrap_call(trimmed, "tr").is_some()
        || unwrap_call(trimmed, "wpkh").is_some()
    {
        return Err("illegal nested script wrapper inside wsh(...)".into());
    }
    if let Some(m) = unwrap_call(trimmed, "sortedmulti") {
        validate_multisig_args("sortedmulti", m)?;
        return Ok("wsh(sortedmulti)".into());
    }
    if let Some(m) = unwrap_call(trimmed, "multi") {
        validate_multisig_args("multi", m)?;
        return Ok("wsh(multi)".into());
    }
    if let Some(k) = unwrap_call(trimmed, "pk") {
        validate_key_expression(k, false)?;
    } else if let Some(k) = unwrap_call(trimmed, "pkh") {
        validate_key_expression(k, false)?;
    }
    Ok("wsh".into())
}

fn detect_and_validate_hash_descriptor(body: &str) -> Result<Option<String>, String> {
    if let Some(inner) = unwrap_call(body, "wpkh") {
        validate_key_expression(inner, false)?;
        return Ok(Some("wpkh".into()));
    }
    if let Some(inner) = unwrap_call(body, "pkh") {
        validate_key_expression(inner, false)?;
        return Ok(Some("pkh".into()));
    }
    if let Some(inner) = unwrap_call(body, "wsh") {
        return Ok(Some(validate_wsh_inner(inner)?));
    }
    if let Some(inner) = unwrap_call(body, "sh") {
        let trimmed = inner.trim();
        if trimmed.is_empty() {
            return Err("empty sh() descriptor".into());
        }
        if unwrap_call(trimmed, "sh").is_some() || unwrap_call(trimmed, "tr").is_some() {
            return Err("illegal nested script wrapper inside sh(...)".into());
        }
        if let Some(k) = unwrap_call(trimmed, "wpkh") {
            validate_key_expression(k, false)?;
            return Ok(Some("sh(wpkh)".into()));
        }
        if let Some(w) = unwrap_call(trimmed, "wsh") {
            let _ = validate_wsh_inner(w)?;
            return Ok(Some("sh(wsh)".into()));
        }
        if let Some(m) = unwrap_call(trimmed, "sortedmulti") {
            validate_multisig_args("sortedmulti", m)?;
        } else if let Some(m) = unwrap_call(trimmed, "multi") {
            validate_multisig_args("multi", m)?;
        } else if let Some(k) = unwrap_call(trimmed, "pk") {
            validate_key_expression(k, false)?;
        } else if let Some(k) = unwrap_call(trimmed, "pkh") {
            validate_key_expression(k, false)?;
        }
        return Ok(Some("sh".into()));
    }
    Ok(None)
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

    #[test]
    fn wif_private_key_in_descriptor_is_detected_and_redacted() {
        // Public BIP-380 WIF test vector
        let wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";
        let row = DescriptorInputRow {
            descriptor: format!("pkh({wif})"),
            active: None,
            internal: None,
            spent_before: None,
        };
        let res = audit_single_descriptor(&row).unwrap();
        assert!(res.contains_private_key_warning);
        assert!(!res.descriptor_redacted.contains(wif));
        assert_eq!(res.descriptor_redacted, "pkh(<REDACTED_WIF_PRIVKEY>)");
    }

    #[test]
    fn empty_tr_and_invalid_pk_descriptors_are_rejected() {
        for bad in [
            "tr()",
            "pk()",
            "pk(not-a-valid-key)",
            "multi(3,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
        ] {
            let row = DescriptorInputRow {
                descriptor: bad.into(),
                active: None,
                internal: None,
                spent_before: None,
            };
            assert!(
                audit_single_descriptor(&row).is_err(),
                "expected error for malformed descriptor: {bad}"
            );
        }
    }

    #[test]
    fn raw_p2mr_descriptor_respects_bip360_active_flag() {
        let row = DescriptorInputRow {
            descriptor: format!("raw(5220{})", "11".repeat(32)),
            active: None,
            internal: None,
            spent_before: Some(false),
        };
        let pre = audit_single_descriptor_with_bip360(&row, false).unwrap();
        assert_eq!(pre.bip362.class, Bip362ExposureClass::Undetermined);

        let active = audit_single_descriptor_with_bip360(&row, true).unwrap();
        assert_eq!(active.bip362.class, Bip362ExposureClass::ExposedOnSpend);
    }

    #[test]
    fn bip380_all_official_key_and_checksum_vectors_match_spec() {
        // Official BIP-380 checksum/charset vectors
        for valid_desc in ["raw(deadbeef)#89f8spxm", "raw(deadbeef)"] {
            let row = DescriptorInputRow {
                descriptor: valid_desc.into(),
                active: None,
                internal: None,
                spent_before: None,
            };
            assert!(
                audit_single_descriptor(&row).is_ok(),
                "expected valid BIP-380 checksum vector: {valid_desc}"
            );
        }
        for bad_desc in [
            "raw(deadbeef)#",
            "raw(deadbeef)#89f8spxmx",
            "raw(deadbeef)#89f8spx",
            "raw(deedbeef)#89f8spxm",
            "raw(deedbeef)##9f8spxm",
            "raw(Ü)#00000000",
        ] {
            let row = DescriptorInputRow {
                descriptor: bad_desc.into(),
                active: None,
                internal: None,
                spent_before: None,
            };
            assert!(
                audit_single_descriptor(&row).is_err(),
                "expected invalid BIP-380 checksum vector to fail: {bad_desc}"
            );
        }

        // All 21 official BIP-380 valid key expressions
        let valid_keys = [
            "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
            "[deadbeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/0'/0'/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/0'/0h/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
            "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1",
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
            "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
            "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5",
            "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5/*",
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3h/4h/5h/*",
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3h/4h/5h/*h",
            "[deadbeef/0h/1h/2]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3h/4h/5h/*h",
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
            "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
            "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5",
            "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5/*",
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*",
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*h",
            "[deadbeef/0h/1h/2]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*h",
        ];
        for key in valid_keys {
            let row = DescriptorInputRow {
                descriptor: format!("pk({key})"),
                active: None,
                internal: None,
                spent_before: None,
            };
            assert!(
                audit_single_descriptor(&row).is_ok(),
                "expected official BIP-380 valid key to pass: {key}"
            );
        }

        // All 16 official BIP-380 invalid key expressions
        let invalid_keys = [
            "[deadbeef/0h/0h/0h/*]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/0h/0h/0h/]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/0f/0f/0f]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/-0/-0/-0]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/0H/0H/0H]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
            "[deadbeef/0h/1h/2]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3H/4h/5h/*H",
            "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/0",
            "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/*",
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483648",
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/1aa",
            "[aaaaaaaa][aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
            "aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
            "[gaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
            "[deadbeef]",
        ];
        for key in invalid_keys {
            let row = DescriptorInputRow {
                descriptor: format!("pk({key})"),
                active: None,
                internal: None,
                spent_before: None,
            };
            assert!(
                audit_single_descriptor(&row).is_err(),
                "expected official BIP-380 invalid key to fail: {key}"
            );
        }
    }

    #[test]
    fn bip380_invalid_key_expressions_and_nested_errors_are_rejected() {
        let valid_pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let valid_xpub = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
        let invalid_cases = [
            // Origin fingerprint too short / too long / non-hex
            format!("pk([deadbee]{valid_pk})"),
            format!("pk([deadbeef0]{valid_pk})"),
            format!("pk([deadbeeg]{valid_pk})"),
            // Uppercase H hardened indicator is invalid per BIP-380
            format!("pk([deadbeef/0H]{valid_pk})"),
            format!("pk({valid_xpub}/*H)"),
            // Out-of-range child index (>= 2^31)
            format!("pk([deadbeef/2147483648]{valid_pk})"),
            format!("pk({valid_xpub}/2147483648)"),
            // Wildcard in non-final position or in origin
            format!("pk({valid_xpub}/*/0)"),
            format!("pk([deadbeef/*]{valid_xpub})"),
            // Trailing slash / empty step
            format!("pk({valid_xpub}/0/)"),
            format!("pk({valid_xpub}//0)"),
            // Derivation path on raw hex pubkey
            format!("pk({valid_pk}/0)"),
            // Corrupted xpub checksum
            "pk(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsR)".to_string(),
            // Nested sh(wsh(multi(...))) with threshold > key count
            format!("sh(wsh(multi(2,{valid_pk})))"),
        ];
        for bad in &invalid_cases {
            let row = DescriptorInputRow {
                descriptor: bad.clone(),
                active: None,
                internal: None,
                spent_before: None,
            };
            assert!(
                audit_single_descriptor(&row).is_err(),
                "expected BIP-380 validation failure for: {bad}"
            );
        }
    }

    #[test]
    fn error_paths_and_wallet_name_redact_private_key_material() {
        let wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";
        let pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

        // Missing threshold in multi(...) where WIF lands in threshold slot must redact error
        let row = DescriptorInputRow {
            descriptor: format!("multi({wif},{pk})"),
            active: None,
            internal: None,
            spent_before: None,
        };
        let err = audit_single_descriptor(&row).unwrap_err();
        assert!(!err.contains(wif), "error leaked WIF: {err}");
        assert!(err.contains("<REDACTED_WIF_PRIVKEY>"), "{err}");

        // wallet_name containing xprv must be redacted in parsed & audited reports
        let json = format!(
            r#"{{"wallet_name":"backup-xprvDummyWalletSecret","descriptors":[{{"desc":"pk({pk})"}}]}}"#
        );
        let (wallet, rows) = parse_listdescriptors_json(&json).unwrap();
        assert!(!wallet.as_deref().unwrap().contains("xprvDummyWalletSecret"));
        let report = audit_descriptors(
            Some("backup-xprvDummyWalletSecret".into()),
            "bitcoin-core-listdescriptors-json",
            &rows,
        )
        .unwrap();
        assert!(report.private_key_warnings >= 1);
        assert!(
            !report
                .wallet_name
                .as_deref()
                .unwrap()
                .contains("xprvDummyWalletSecret")
        );
    }
}
