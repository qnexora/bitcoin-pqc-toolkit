//! BIP-362 v0.8.1: Output Public Key Exposure Classification.
//!
//! Deterministic taxonomy classifying Bitcoin outputs and addresses by how
//! their public keys are exposed to a future Cryptographically Relevant
//! Quantum Computer (CRQC), independent of subjective numeric risk scores.
//!
//! Four standard classes:
//! - `EXPOSED_AT_REST`: public key is permanently visible on-chain (e.g. P2PK
//!   with a valid secp256k1 point, bare multisig containing at least one valid
//!   secp256k1 point, P2TR with a valid x-only secp256k1 output key, or any
//!   reused/previously-spent hash-commitment output).
//! - `EXPOSED_ON_SPEND`: key/script stays behind a hash commitment at rest and
//!   is only revealed briefly in the mempool when spent (verified-unspent
//!   P2PKH, P2SH, P2WPKH, P2WSH; or verified-unspent BIP-360 P2MR).
//! - `NOT_EXPOSED`: reserved in BIP-362 v0.8.1 (currently an empty class until
//!   spendable pure-PQ output types are activated).
//! - `UNDETERMINED`: unrecognized/unspendable script (including `OP_RETURN`),
//!   off-curve or malformed public keys, or hash-based / P2MR outputs whose
//!   spend history is missing or unexamined.
//!
//! Fail-closed rule: whenever multiple pieces of evidence apply or automated
//! tooling cannot rule out a worse exposure class, merge toward the higher
//! exposure category.

use k256::PublicKey as Secp256k1PublicKey;
use k256::schnorr::VerifyingKey as SchnorrVerifyingKey;
use serde::{Deserialize, Serialize};

use crate::model::{AddressAnalysis, AddressType};

/// Specification reference tag recorded in structured outputs.
pub const BIP362_SPEC_REF: &str = "BIP-362 v0.8.1";

/// Standard BIP-362 output public-key exposure classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Bip362ExposureClass {
    /// Long-term exposure: ECC public key is already visible on-chain.
    ExposedAtRest,
    /// Short-term exposure: ECC public key is hidden at rest behind a hash
    /// commitment and is only revealed upon spending.
    ExposedOnSpend,
    /// No ECC public key exposure on any spend path (pure-PQ output or
    /// provably unspendable `OP_RETURN`).
    NotExposed,
    /// Automated tooling cannot reliably determine exposure (unknown script,
    /// missing spend history for a hash output, or non-Bitcoin account).
    Undetermined,
}

impl Bip362ExposureClass {
    /// Numeric conservatism rank used by [`Self::merge_fail_closed`].
    /// Higher value = more exposed / more conservative under fail-closed rules.
    #[must_use]
    pub const fn fail_closed_rank(self) -> u8 {
        match self {
            Self::NotExposed => 0,
            Self::ExposedOnSpend => 1,
            Self::Undetermined => 2,
            Self::ExposedAtRest => 3,
        }
    }

    /// Combine two exposure classes under the BIP-362 fail-closed principle:
    /// always select the more conservative / more exposed class.
    #[must_use]
    pub const fn merge_fail_closed(self, other: Self) -> Self {
        if self.fail_closed_rank() >= other.fail_closed_rank() {
            self
        } else {
            other
        }
    }

    /// Canonical uppercase string matching the BIP-362 taxonomy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExposedAtRest => "EXPOSED_AT_REST",
            Self::ExposedOnSpend => "EXPOSED_ON_SPEND",
            Self::NotExposed => "NOT_EXPOSED",
            Self::Undetermined => "UNDETERMINED",
        }
    }
}

impl std::fmt::Display for Bip362ExposureClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured, auditable BIP-362 classification result with traceable evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip362Classification {
    /// Standard BIP-362 exposure class.
    pub class: Bip362ExposureClass,
    /// Specification version tag.
    pub spec_version: &'static str,
    /// Deterministic factual reasons that produced `class`.
    pub evidence: Vec<String>,
    /// Honest action guidance executable on today's Bitcoin mainnet.
    pub action_today: &'static str,
}

fn bip362_result(
    class: Bip362ExposureClass,
    evidence: Vec<String>,
    action_today: &'static str,
) -> Bip362Classification {
    Bip362Classification {
        class,
        spec_version: BIP362_SPEC_REF,
        evidence,
        action_today,
    }
}

/// Classify a [`AddressAnalysis`] record into the BIP-362 taxonomy.
#[must_use]
pub fn classify_address_analysis(analysis: &AddressAnalysis) -> Bip362Classification {
    match analysis.address_type {
        AddressType::P2pk => bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            vec!["output script is P2PK (raw ECC public key in scriptPubKey)".into()],
            "Move funds to a fresh, never-spent P2WPKH/P2WSH address (not P2TR) today; migrate to P2MR once activated.",
        ),
        AddressType::P2tr => bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            vec![
                "output is P2TR (SegWit v1); tweaked 32-byte x-only ECC key is committed directly in scriptPubKey"
                    .into(),
            ],
            "Move funds to a fresh, never-spent P2WPKH/P2WSH address if eliminating long-exposure risk today; migrate to P2MR once activated.",
        ),
        AddressType::P2pkh | AddressType::P2sh | AddressType::P2wsh => {
            classify_hash_address_analysis(analysis)
        }
        AddressType::P2mr => classify_p2mr_address_analysis(analysis),
        AddressType::Unknown => bip362_result(
            Bip362ExposureClass::Undetermined,
            vec!["unrecognized address or output format".into()],
            "Inspect raw scriptPubKey manually before classifying exposure.",
        ),
    }
}

fn classify_hash_address_analysis(analysis: &AddressAnalysis) -> Bip362Classification {
    if analysis.public_key_exposed || analysis.reuse_count > 0 {
        let mut evidence = Vec::new();
        if analysis.public_key_exposed {
            evidence.push("prior spend revealed public key/script on-chain".into());
        }
        if analysis.reuse_count > 0 {
            evidence.push(format!(
                "address reused {} time(s) after initial use",
                analysis.reuse_count
            ));
        }
        bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            evidence,
            "Sweep funds to a fresh, never-spent hash-protected address (P2WPKH/P2WSH) and discontinue address reuse.",
        )
    } else if !analysis.data_complete {
        bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "hash-commitment output type, but live on-chain spend history was unavailable (fail-closed)"
                    .into(),
            ],
            "Verify on-chain spend history via a full node or explorer before assuming key is unexposed.",
        )
    } else {
        bip362_result(
            Bip362ExposureClass::ExposedOnSpend,
            vec![
                "hash-commitment output with zero observed outgoing spends; key hidden at rest"
                    .into(),
            ],
            "Keep unspent (no address reuse); key stays hash-protected at rest until spend or future PQC upgrade.",
        )
    }
}

fn classify_p2mr_address_analysis(analysis: &AddressAnalysis) -> Bip362Classification {
    if analysis.public_key_exposed || analysis.reuse_count > 0 {
        bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "BIP-360 P2MR script has prior spends whose witness scripts were not inspected (fail-closed per BIP-362 v0.8.1 H19)"
                    .into(),
            ],
            "Inspect prior P2MR spend witnesses to verify whether a classical leaf key was revealed.",
        )
    } else if !analysis.data_complete {
        bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "BIP-360 P2MR output, but live on-chain spend history was unavailable (fail-closed)"
                    .into(),
            ],
            "Verify on-chain spend history via a full node or explorer before assuming P2MR leaves remain unexposed.",
        )
    } else {
        bip362_result(
            Bip362ExposureClass::ExposedOnSpend,
            vec![
                "unspent BIP-360 P2MR (SegWit v2) removes key-path exposure at rest; short-exposure safety depends on whether leaf scripts use PQ opcodes"
                    .into(),
            ],
            "No key exposed at rest; full NOT_EXPOSED status requires post-quantum leaf opcodes once activated.",
        )
    }
}

/// Classify a raw Bitcoin `scriptPubKey` byte slice per BIP-362 v0.8.1.
///
/// `spent_before`:
/// - `Some(true)` if the same script/address is known to have been spent previously
/// - `Some(false)` if verified unspent on-chain
/// - `None` if spend history was not checked (fail-closed → `UNDETERMINED` for
///   hash-commitment and P2MR scripts)
#[must_use]
pub fn classify_script_pubkey(
    script_pubkey: &[u8],
    spent_before: Option<bool>,
) -> Bip362Classification {
    // 1. Provably unspendable OP_RETURN (0x6a ...) → UNDETERMINED per BIP-362 v0.8.1 (C45)
    if script_pubkey.first() == Some(&0x6A) {
        return bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "OP_RETURN unspendable data output (BIP-362 v0.8.1 classifies non-spendable outputs as UNDETERMINED and reserves NOT_EXPOSED)"
                    .into(),
            ],
            "No migration action required (provably unspendable OP_RETURN output).",
        );
    }

    // 2. P2PK (<push> OP_CHECKSIG, including OP_PUSHDATA1/2/4 pushes)
    if let Some(pushed) = extract_p2pk_push(script_pubkey) {
        return classify_p2pk_push(pushed);
    }

    // 3. Bare multisig (OP_m <push_1> ... <push_n> OP_n OP_CHECKMULTISIG)
    if let Some(valid_keys) = count_valid_bare_multisig_keys(script_pubkey) {
        return classify_bare_multisig(valid_keys);
    }

    // 4. P2TR (SegWit v1: OP_1 OP_PUSHBYTES_32 <32B x-only key>)
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x51 && script_pubkey[1] == 0x20 {
        return classify_p2tr_program(&script_pubkey[2..34]);
    }

    // 5. P2MR (SegWit v2: OP_2 OP_PUSHBYTES_32 <32B Merkle root>)
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x52 && script_pubkey[1] == 0x20 {
        return classify_p2mr_script(spent_before);
    }

    // 6. Hash-commitment outputs: P2PKH, P2SH, P2WPKH, P2WSH
    if let Some(kind) = detect_hash_commitment_script(script_pubkey) {
        return classify_hash_commitment_script(kind, spent_before);
    }

    // 7. Anything else → fail-closed UNDETERMINED
    bip362_result(
        Bip362ExposureClass::Undetermined,
        vec![format!(
            "non-standard or unrecognized scriptPubKey ({} bytes)",
            script_pubkey.len()
        )],
        "Audit custom script manually for embedded public keys.",
    )
}

fn classify_p2pk_push(pushed: &[u8]) -> Bip362Classification {
    if is_valid_secp256k1_pubkey(pushed) {
        bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            vec!["bare P2PK scriptPubKey exposes a valid secp256k1 public key at rest".into()],
            "Sweep to a fresh, never-spent P2WPKH/P2WSH output immediately.",
        )
    } else {
        bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "P2PK-shaped scriptPubKey holds no valid secp256k1 public key (off-curve or invalid hybrid parity)"
                    .into(),
            ],
            "Inspect raw scriptPubKey manually; no valid secp256k1 public key is present.",
        )
    }
}

fn classify_bare_multisig(valid_keys: usize) -> Bip362Classification {
    if valid_keys > 0 {
        bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            vec![format!(
                "bare OP_CHECKMULTISIG scriptPubKey embeds {valid_keys} valid secp256k1 public key(s) on-chain"
            )],
            "Migrate funds to a fresh P2WSH multisig output.",
        )
    } else {
        bip362_result(
            Bip362ExposureClass::Undetermined,
            vec!["bare OP_CHECKMULTISIG scriptPubKey holds no valid secp256k1 public keys".into()],
            "Inspect raw scriptPubKey manually; embedded slots are not valid secp256k1 keys.",
        )
    }
}

fn classify_p2tr_program(program: &[u8]) -> Bip362Classification {
    if is_valid_xonly_secp256k1_pubkey(program) {
        bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            vec![
                "P2TR (SegWit v1) commits a valid 32-byte tweaked x-only secp256k1 public key directly in scriptPubKey"
                    .into(),
            ],
            "Move to a fresh P2WPKH/P2WSH output if avoiding at-rest exposure today; plan P2MR migration.",
        )
    } else {
        bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "P2TR (SegWit v1) witness program is not a valid secp256k1 x-only public key (off-curve)"
                    .into(),
            ],
            "No valid secp256k1 output key present; verify whether output is provably unspendable.",
        )
    }
}

fn classify_p2mr_script(spent_before: Option<bool>) -> Bip362Classification {
    match spent_before {
        Some(false) => bip362_result(
            Bip362ExposureClass::ExposedOnSpend,
            vec![
                "unspent P2MR (SegWit v2 / BIP-360) commits a 32-byte Merkle root with no key-path exposure at rest"
                    .into(),
            ],
            "No at-rest exposure; short-exposure protection completes once PQ leaf opcodes activate.",
        ),
        Some(true) => bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "P2MR (SegWit v2) has prior spends whose witness scripts were not inspected (fail-closed per BIP-362 v0.8.1 H19)"
                    .into(),
            ],
            "Inspect prior P2MR spend witnesses to verify whether a classical leaf key was exposed.",
        ),
        None => bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![
                "P2MR (SegWit v2) script, but prior spend history was not supplied (fail-closed)"
                    .into(),
            ],
            "Check spend history on-chain before assuming P2MR leaves remain unexposed.",
        ),
    }
}

fn classify_hash_commitment_script(
    kind: &'static str,
    spent_before: Option<bool>,
) -> Bip362Classification {
    match spent_before {
        Some(true) => bip362_result(
            Bip362ExposureClass::ExposedAtRest,
            vec![format!(
                "{kind} script reused after a prior spend; public key already exposed on-chain"
            )],
            "Sweep funds to a fresh, never-spent P2WPKH/P2WSH output and stop reusing this script.",
        ),
        Some(false) => bip362_result(
            Bip362ExposureClass::ExposedOnSpend,
            vec![format!(
                "unspent {kind} hash-commitment script; public key hidden at rest"
            )],
            "Keep unspent until needed; avoid reuse.",
        ),
        None => bip362_result(
            Bip362ExposureClass::Undetermined,
            vec![format!(
                "{kind} hash-commitment script, but prior spend history was not supplied (fail-closed)"
            )],
            "Check spend history on-chain to distinguish EXPOSED_ON_SPEND vs EXPOSED_AT_REST.",
        ),
    }
}

/// Detect standard hash-commitment script types from raw `scriptPubKey` bytes.
fn detect_hash_commitment_script(s: &[u8]) -> Option<&'static str> {
    // P2PKH: OP_DUP OP_HASH160 PUSH20 <20B> OP_EQUALVERIFY OP_CHECKSIG
    if s.len() == 25
        && s[0] == 0x76
        && s[1] == 0xA9
        && s[2] == 0x14
        && s[23] == 0x88
        && s[24] == 0xAC
    {
        return Some("P2PKH");
    }
    // P2SH: OP_HASH160 PUSH20 <20B> OP_EQUAL
    if s.len() == 23 && s[0] == 0xA9 && s[1] == 0x14 && s[22] == 0x87 {
        return Some("P2SH");
    }
    // P2WPKH: OP_0 PUSH20 <20B>
    if s.len() == 22 && s[0] == 0x00 && s[1] == 0x14 {
        return Some("P2WPKH");
    }
    // P2WSH: OP_0 PUSH32 <32B>
    if s.len() == 34 && s[0] == 0x00 && s[1] == 0x20 {
        return Some("P2WSH");
    }
    None
}

/// Validate whether `bytes` is a genuine secp256k1 SEC1 public key:
/// - 33-byte compressed (`0x02`/`0x03`) point on curve
/// - 65-byte uncompressed (`0x04`) point on curve
/// - 65-byte hybrid (`0x06`/`0x07`) point on curve whose `y` parity matches
///   `0x06` (even) or `0x07` (odd)
fn is_valid_secp256k1_pubkey(bytes: &[u8]) -> bool {
    match bytes.len() {
        33 if matches!(bytes[0], 0x02 | 0x03) => Secp256k1PublicKey::from_sec1_bytes(bytes).is_ok(),
        65 if bytes[0] == 0x04 => Secp256k1PublicKey::from_sec1_bytes(bytes).is_ok(),
        65 if matches!(bytes[0], 0x06 | 0x07) => {
            let y_is_odd = (bytes[64] & 1) == 1;
            let expected_odd = bytes[0] == 0x07;
            if y_is_odd != expected_odd {
                return false;
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..].copy_from_slice(&bytes[1..]);
            Secp256k1PublicKey::from_sec1_bytes(&uncompressed).is_ok()
        }
        _ => false,
    }
}

/// Validate whether `bytes` is a genuine 32-byte BIP-340 x-only secp256k1 point.
fn is_valid_xonly_secp256k1_pubkey(bytes: &[u8]) -> bool {
    bytes.len() == 32 && SchnorrVerifyingKey::from_bytes(bytes).is_ok()
}

/// Read one Bitcoin script data push (`0x01..=0x4B`, `OP_PUSHDATA1`,
/// `OP_PUSHDATA2`, or `OP_PUSHDATA4`) starting at `pos` within `s[..end]`.
fn read_data_push(s: &[u8], pos: usize, end: usize) -> Option<(&[u8], usize)> {
    if pos >= end {
        return None;
    }
    let op = s[pos];
    let (data_start, len) = match op {
        0x01..=0x4B => (pos + 1, usize::from(op)),
        0x4C => {
            if pos + 2 > end {
                return None;
            }
            (pos + 2, usize::from(s[pos + 1]))
        }
        0x4D => {
            if pos + 3 > end {
                return None;
            }
            let n = u16::from_le_bytes([s[pos + 1], s[pos + 2]]);
            (pos + 3, usize::from(n))
        }
        0x4E => {
            if pos + 5 > end {
                return None;
            }
            let n = u32::from_le_bytes([s[pos + 1], s[pos + 2], s[pos + 3], s[pos + 4]]);
            (pos + 5, usize::try_from(n).ok()?)
        }
        _ => return None,
    };
    let next = data_start.checked_add(len)?;
    if next > end {
        return None;
    }
    Some((&s[data_start..next], next))
}

/// If `s` has exact P2PK shape `<data_push> OP_CHECKSIG`, return the pushed bytes.
fn extract_p2pk_push(s: &[u8]) -> Option<&[u8]> {
    if s.len() < 3 || s[s.len() - 1] != 0xAC {
        return None;
    }
    let end = s.len() - 1;
    let (pushed, next) = read_data_push(s, 0, end)?;
    if next == end { Some(pushed) } else { None }
}

/// If `s` has bare `OP_CHECKMULTISIG` shape `OP_m <push_1> ... <push_n> OP_n OP_CHECKMULTISIG`
/// with `1 <= m <= n <= 16`, return `Some(valid_secp256k1_key_count)`.
fn count_valid_bare_multisig_keys(s: &[u8]) -> Option<usize> {
    if s.len() < 4 || s[s.len() - 1] != 0xAE {
        return None;
    }
    let m_op = s[0];
    let n_op = s[s.len() - 2];
    // OP_1..OP_16 are 0x51..=0x60
    if !(0x51..=0x60).contains(&m_op) || !(0x51..=0x60).contains(&n_op) {
        return None;
    }
    let m = usize::from(m_op - 0x50);
    let n = usize::from(n_op - 0x50);
    if m == 0 || m > n {
        return None;
    }

    let mut pos = 1usize;
    let end = s.len() - 2;
    let mut slot_count = 0usize;
    let mut valid_key_count = 0usize;
    while pos < end {
        let (pushed, next) = read_data_push(s, pos, end)?;
        pos = next;
        slot_count += 1;
        if is_valid_secp256k1_pubkey(pushed) {
            valid_key_count += 1;
        }
    }

    if slot_count == n {
        Some(valid_key_count)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_analysis(
        ty: AddressType,
        exposed: bool,
        reuse: u32,
        data_complete: bool,
    ) -> AddressAnalysis {
        AddressAnalysis {
            address: "test".into(),
            address_type: ty,
            public_key_exposed: exposed,
            reuse_count: reuse,
            balance_sats: 100_000,
            dormancy_days: 0,
            tx_count: if exposed { 2 } else { 1 },
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete,
        }
    }

    #[test]
    fn serde_uses_canonical_bip362_screaming_snake_case() {
        assert_eq!(
            serde_json::to_string(&Bip362ExposureClass::ExposedAtRest).unwrap(),
            "\"EXPOSED_AT_REST\""
        );
        assert_eq!(
            serde_json::to_string(&Bip362ExposureClass::ExposedOnSpend).unwrap(),
            "\"EXPOSED_ON_SPEND\""
        );
        assert_eq!(
            serde_json::to_string(&Bip362ExposureClass::NotExposed).unwrap(),
            "\"NOT_EXPOSED\""
        );
        assert_eq!(
            serde_json::to_string(&Bip362ExposureClass::Undetermined).unwrap(),
            "\"UNDETERMINED\""
        );
    }

    #[test]
    fn fail_closed_merge_always_picks_more_conservative_class() {
        use Bip362ExposureClass::{ExposedAtRest, ExposedOnSpend, NotExposed, Undetermined};
        assert_eq!(NotExposed.merge_fail_closed(ExposedOnSpend), ExposedOnSpend);
        assert_eq!(ExposedOnSpend.merge_fail_closed(Undetermined), Undetermined);
        assert_eq!(Undetermined.merge_fail_closed(ExposedAtRest), ExposedAtRest);
        assert_eq!(ExposedAtRest.merge_fail_closed(NotExposed), ExposedAtRest);
    }

    #[test]
    fn address_classification_matches_bip362_rules() {
        // P2PK and P2TR are always EXPOSED_AT_REST, even when data_complete=false
        assert_eq!(
            classify_address_analysis(&sample_analysis(AddressType::P2pk, false, 0, false)).class,
            Bip362ExposureClass::ExposedAtRest
        );
        assert_eq!(
            classify_address_analysis(&sample_analysis(AddressType::P2tr, false, 0, false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // Unspent hash-commitment with live data → EXPOSED_ON_SPEND
        assert_eq!(
            classify_address_analysis(&sample_analysis(AddressType::P2pkh, false, 0, true)).class,
            Bip362ExposureClass::ExposedOnSpend
        );
        // Reused/spent hash-commitment → EXPOSED_AT_REST
        assert_eq!(
            classify_address_analysis(&sample_analysis(AddressType::P2pkh, true, 1, true)).class,
            Bip362ExposureClass::ExposedAtRest
        );
        // Hash-commitment without live spend history → fail-closed UNDETERMINED
        assert_eq!(
            classify_address_analysis(&sample_analysis(AddressType::P2pkh, false, 0, false)).class,
            Bip362ExposureClass::Undetermined
        );
    }

    #[test]
    fn raw_script_pubkey_classification_covers_all_standard_types() {
        // Valid secp256k1 generator G (compressed 33B: 0x02 || G.x)
        const GEN_X: [u8; 32] = [
            0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87,
            0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B,
            0x16, 0xF8, 0x17, 0x98,
        ];

        // OP_RETURN → UNDETERMINED per BIP-362 v0.8.1 (C45)
        assert_eq!(
            classify_script_pubkey(&[0x6A, 0x04, 1, 2, 3, 4], None).class,
            Bip362ExposureClass::Undetermined
        );

        // P2PK compressed valid on-curve (35 bytes) → EXPOSED_AT_REST
        let mut p2pk = vec![0x21, 0x02];
        p2pk.extend_from_slice(&GEN_X);
        p2pk.push(0xAC);
        assert_eq!(
            classify_script_pubkey(&p2pk, Some(false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // P2PK off-curve point (0x42..) → UNDETERMINED
        let mut bad_p2pk = vec![0x21, 0x02];
        bad_p2pk.extend_from_slice(&[0x42; 32]);
        bad_p2pk.push(0xAC);
        assert_eq!(
            classify_script_pubkey(&bad_p2pk, Some(false)).class,
            Bip362ExposureClass::Undetermined
        );

        // Bare 1-of-1 multisig with valid key → EXPOSED_AT_REST
        let mut bare_ms = vec![0x51, 0x21, 0x02];
        bare_ms.extend_from_slice(&GEN_X);
        bare_ms.extend_from_slice(&[0x51, 0xAE]);
        assert_eq!(
            classify_script_pubkey(&bare_ms, Some(false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // P2TR (SegWit v1) with valid on-curve x-only key → EXPOSED_AT_REST
        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend_from_slice(&[0xAA; 32]);
        assert_eq!(
            classify_script_pubkey(&p2tr, Some(false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // P2TR with off-curve all-zero program → UNDETERMINED
        let mut bad_p2tr = vec![0x51, 0x20];
        bad_p2tr.extend_from_slice(&[0x00; 32]);
        assert_eq!(
            classify_script_pubkey(&bad_p2tr, Some(false)).class,
            Bip362ExposureClass::Undetermined
        );

        // P2MR (SegWit v2 / BIP-360): unspent → EXPOSED_ON_SPEND, spent/unknown → UNDETERMINED
        let mut p2mr_script = vec![0x52, 0x20];
        p2mr_script.extend_from_slice(&[0xBB; 32]);
        assert_eq!(
            classify_script_pubkey(&p2mr_script, Some(false)).class,
            Bip362ExposureClass::ExposedOnSpend
        );
        assert_eq!(
            classify_script_pubkey(&p2mr_script, Some(true)).class,
            Bip362ExposureClass::Undetermined
        );
        assert_eq!(
            classify_script_pubkey(&p2mr_script, None).class,
            Bip362ExposureClass::Undetermined
        );

        // P2WPKH unspent vs spent vs unknown
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x33; 20]);
        assert_eq!(
            classify_script_pubkey(&p2wpkh, Some(false)).class,
            Bip362ExposureClass::ExposedOnSpend
        );
        assert_eq!(
            classify_script_pubkey(&p2wpkh, Some(true)).class,
            Bip362ExposureClass::ExposedAtRest
        );
        assert_eq!(
            classify_script_pubkey(&p2wpkh, None).class,
            Bip362ExposureClass::Undetermined
        );

        // Non-standard script → UNDETERMINED
        assert_eq!(
            classify_script_pubkey(&[0x51, 0x52, 0x93], None).class,
            Bip362ExposureClass::Undetermined
        );
    }
}
