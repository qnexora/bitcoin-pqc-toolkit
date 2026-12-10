//! BIP-362 (Draft PR #2294): Output Public Key Exposure Classification.
//!
//! Deterministic taxonomy classifying Bitcoin outputs and addresses by how
//! their public keys are exposed to a future Cryptographically Relevant
//! Quantum Computer (CRQC), independent of subjective numeric risk scores.
//!
//! Four standard classes:
//! - `EXPOSED_AT_REST`: public key is permanently visible on-chain (e.g. P2PK,
//!   bare multisig, P2TR tweaked output key, or any reused/previously-spent
//!   hash-commitment output).
//! - `EXPOSED_ON_SPEND`: key/script stays behind a hash commitment at rest and
//!   is only revealed briefly in the mempool when spent (unspent P2PKH, P2SH,
//!   P2WPKH, P2WSH; or BIP-360 P2MR containing classical Schnorr leaves).
//! - `NOT_EXPOSED`: provably unspendable (`OP_RETURN`) or restricted strictly
//!   to post-quantum signature leaves with no ECC key path.
//! - `UNDETERMINED`: unrecognized script, non-Bitcoin output, or hash-based
//!   output whose prior spend history was not observed.
//!
//! Fail-closed rule: whenever multiple pieces of evidence apply or automated
//! tooling cannot rule out a worse exposure class, merge toward the higher
//! exposure category.

use serde::{Deserialize, Serialize};

use crate::model::{AddressAnalysis, AddressType};

/// Specification reference tag recorded in structured outputs.
pub const BIP362_SPEC_REF: &str = "BIP-362 (draft PR #2294)";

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

/// Classify a [`AddressAnalysis`] record into the BIP-362 taxonomy.
#[must_use]
pub fn classify_address_analysis(analysis: &AddressAnalysis) -> Bip362Classification {
    let mut evidence = Vec::new();

    match analysis.address_type {
        AddressType::P2pk => {
            evidence.push("output script is P2PK (raw ECC public key in scriptPubKey)".into());
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence,
                action_today: "Move funds to a fresh, never-spent P2WPKH/P2WSH address (not P2TR) today; migrate to P2MR once activated.",
            }
        }
        AddressType::P2tr => {
            evidence.push(
                "output is P2TR (SegWit v1); tweaked 32-byte x-only ECC key is committed directly in scriptPubKey"
                    .into(),
            );
            Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence,
                action_today: "Move funds to a fresh, never-spent P2WPKH/P2WSH address if eliminating long-exposure risk today; migrate to P2MR once activated.",
            }
        }
        AddressType::P2pkh | AddressType::P2sh | AddressType::P2wsh => {
            if analysis.public_key_exposed || analysis.reuse_count > 0 {
                if analysis.public_key_exposed {
                    evidence.push("prior spend revealed public key/script on-chain".into());
                }
                if analysis.reuse_count > 0 {
                    evidence.push(format!(
                        "address reused {} time(s) after initial use",
                        analysis.reuse_count
                    ));
                }
                Bip362Classification {
                    class: Bip362ExposureClass::ExposedAtRest,
                    spec_version: BIP362_SPEC_REF,
                    evidence,
                    action_today: "Sweep funds to a fresh, never-spent hash-protected address (P2WPKH/P2WSH) and discontinue address reuse.",
                }
            } else if !analysis.data_complete {
                evidence.push(
                    "hash-commitment output type, but live on-chain spend history was unavailable (fail-closed)"
                        .into(),
                );
                Bip362Classification {
                    class: Bip362ExposureClass::Undetermined,
                    spec_version: BIP362_SPEC_REF,
                    evidence,
                    action_today: "Verify on-chain spend history via a full node or explorer before assuming key is unexposed.",
                }
            } else {
                evidence.push(
                    "hash-commitment output with zero observed outgoing spends; key hidden at rest"
                        .into(),
                );
                Bip362Classification {
                    class: Bip362ExposureClass::ExposedOnSpend,
                    spec_version: BIP362_SPEC_REF,
                    evidence,
                    action_today: "Keep unspent (no address reuse); key stays hash-protected at rest until spend or future PQC upgrade.",
                }
            }
        }
        AddressType::P2mr => {
            // Honest boundary: BIP-360 P2MR eliminates key-path long-exposure,
            // but until Bitcoin activates PQ signature opcodes, spending a
            // classical Schnorr leaf still exposes that leaf's key at spend time.
            evidence.push(
                "BIP-360 P2MR (SegWit v2) removes key-path exposure at rest; short-exposure safety depends on whether leaf scripts use PQ opcodes"
                    .into(),
            );
            Bip362Classification {
                class: Bip362ExposureClass::ExposedOnSpend,
                spec_version: BIP362_SPEC_REF,
                evidence,
                action_today: "No key exposed at rest; full NOT_EXPOSED status requires post-quantum leaf opcodes once activated.",
            }
        }
        AddressType::Unknown => {
            evidence.push("unrecognized address or output format".into());
            Bip362Classification {
                class: Bip362ExposureClass::Undetermined,
                spec_version: BIP362_SPEC_REF,
                evidence,
                action_today: "Inspect raw scriptPubKey manually before classifying exposure.",
            }
        }
    }
}

/// Classify a raw Bitcoin `scriptPubKey` byte slice per BIP-362.
///
/// `spent_before`:
/// - `Some(true)` if the same script/address is known to have been spent previously
/// - `Some(false)` if verified unspent on-chain
/// - `None` if spend history was not checked (fail-closed → `UNDETERMINED` for
///   hash-commitment scripts)
#[must_use]
pub fn classify_script_pubkey(
    script_pubkey: &[u8],
    spent_before: Option<bool>,
) -> Bip362Classification {
    // 1. Provably unspendable OP_RETURN (0x6a ...)
    if script_pubkey.first() == Some(&0x6A) {
        return Bip362Classification {
            class: Bip362ExposureClass::NotExposed,
            spec_version: BIP362_SPEC_REF,
            evidence: vec!["OP_RETURN provably unspendable data output".into()],
            action_today: "No action required (unspendable output).",
        };
    }

    // 2. P2PK (compressed: 0x21 <33B SEC1> 0xAC, or uncompressed: 0x41 <65B SEC1> 0xAC)
    let is_p2pk_compressed = script_pubkey.len() == 35
        && script_pubkey[0] == 0x21
        && matches!(script_pubkey[1], 0x02 | 0x03)
        && script_pubkey[34] == 0xAC;
    let is_p2pk_uncompressed = script_pubkey.len() == 67
        && script_pubkey[0] == 0x41
        && matches!(script_pubkey[1], 0x04 | 0x06 | 0x07)
        && script_pubkey[66] == 0xAC;
    if is_p2pk_compressed || is_p2pk_uncompressed {
        return Bip362Classification {
            class: Bip362ExposureClass::ExposedAtRest,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![
                "bare P2PK scriptPubKey exposes raw secp256k1 public key at rest".into(),
            ],
            action_today: "Sweep to a fresh, never-spent P2WPKH/P2WSH output immediately.",
        };
    }

    // 3. Bare multisig (OP_1..OP_16 ... OP_1..OP_16 OP_CHECKMULTISIG)
    if is_bare_multisig(script_pubkey) {
        return Bip362Classification {
            class: Bip362ExposureClass::ExposedAtRest,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![
                "bare OP_CHECKMULTISIG scriptPubKey embeds raw public keys directly on-chain"
                    .into(),
            ],
            action_today: "Migrate funds to a fresh P2WSH multisig output.",
        };
    }

    // 4. P2TR (SegWit v1: OP_1 OP_PUSHBYTES_32 <32B>)
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x51 && script_pubkey[1] == 0x20 {
        return Bip362Classification {
            class: Bip362ExposureClass::ExposedAtRest,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![
                "P2TR (SegWit v1) commits a 32-byte tweaked x-only public key directly in scriptPubKey"
                    .into(),
            ],
            action_today: "Move to a fresh P2WPKH/P2WSH output if avoiding at-rest exposure today; plan P2MR migration.",
        };
    }

    // 5. P2MR (SegWit v2: OP_2 OP_PUSHBYTES_32 <32B>)
    if script_pubkey.len() == 34 && script_pubkey[0] == 0x52 && script_pubkey[1] == 0x20 {
        return Bip362Classification {
            class: Bip362ExposureClass::ExposedOnSpend,
            spec_version: BIP362_SPEC_REF,
            evidence: vec![
                "P2MR (SegWit v2 / BIP-360) commits a 32-byte Merkle root with no key-path exposure at rest"
                    .into(),
            ],
            action_today: "No at-rest exposure; short-exposure protection completes once PQ leaf opcodes activate.",
        };
    }

    // 6. Hash-commitment outputs: P2PKH, P2SH, P2WPKH, P2WSH
    let hash_kind = detect_hash_commitment_script(script_pubkey);
    if let Some(kind) = hash_kind {
        return match spent_before {
            Some(true) => Bip362Classification {
                class: Bip362ExposureClass::ExposedAtRest,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![format!(
                    "{kind} script reused after a prior spend; public key already exposed on-chain"
                )],
                action_today: "Sweep funds to a fresh, never-spent P2WPKH/P2WSH output and stop reusing this script.",
            },
            Some(false) => Bip362Classification {
                class: Bip362ExposureClass::ExposedOnSpend,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![format!(
                    "unspent {kind} hash-commitment script; public key hidden at rest"
                )],
                action_today: "Keep unspent until needed; avoid reuse.",
            },
            None => Bip362Classification {
                class: Bip362ExposureClass::Undetermined,
                spec_version: BIP362_SPEC_REF,
                evidence: vec![format!(
                    "{kind} hash-commitment script, but prior spend history was not supplied (fail-closed)"
                )],
                action_today: "Check spend history on-chain to distinguish EXPOSED_ON_SPEND vs EXPOSED_AT_REST.",
            },
        };
    }

    // 7. Anything else → fail-closed UNDETERMINED
    Bip362Classification {
        class: Bip362ExposureClass::Undetermined,
        spec_version: BIP362_SPEC_REF,
        evidence: vec![format!(
            "non-standard or unrecognized scriptPubKey ({} bytes)",
            script_pubkey.len()
        )],
        action_today: "Audit custom script manually for embedded public keys.",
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

/// Check whether `s` is a structurally valid bare `OP_CHECKMULTISIG` script:
/// `OP_m <pk_1> ... <pk_n> OP_n OP_CHECKMULTISIG` with `1 <= m <= n <= 16`,
/// where every pushed key is a valid 33-byte compressed (`0x02`/`0x03`) or
/// 65-byte uncompressed/hybrid (`0x04`/`0x06`/`0x07`) SEC1 public key.
fn is_bare_multisig(s: &[u8]) -> bool {
    if s.len() < 37 || s[s.len() - 1] != 0xAE {
        return false;
    }
    let m_op = s[0];
    let n_op = s[s.len() - 2];
    // OP_1..OP_16 are 0x51..=0x60
    if !(0x51..=0x60).contains(&m_op) || !(0x51..=0x60).contains(&n_op) {
        return false;
    }
    let m = usize::from(m_op - 0x50);
    let n = usize::from(n_op - 0x50);
    if m == 0 || m > n {
        return false;
    }

    let mut pos = 1usize;
    let end = s.len() - 2;
    let mut key_count = 0usize;
    while pos < end {
        let push_len = s[pos];
        pos += 1;
        match push_len {
            0x21 => {
                if pos + 33 > end || !matches!(s[pos], 0x02 | 0x03) {
                    return false;
                }
                pos += 33;
                key_count += 1;
            }
            0x41 => {
                if pos + 65 > end || !matches!(s[pos], 0x04 | 0x06 | 0x07) {
                    return false;
                }
                pos += 65;
                key_count += 1;
            }
            _ => return false,
        }
    }

    key_count == n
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
        // OP_RETURN → NOT_EXPOSED
        assert_eq!(
            classify_script_pubkey(&[0x6A, 0x04, 1, 2, 3, 4], None).class,
            Bip362ExposureClass::NotExposed
        );

        // P2PK compressed (35 bytes) → EXPOSED_AT_REST
        let mut p2pk = vec![0x21, 0x02];
        p2pk.extend_from_slice(&[0x42; 32]);
        p2pk.push(0xAC);
        assert_eq!(
            classify_script_pubkey(&p2pk, Some(false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // Bare 1-of-1 multisig → EXPOSED_AT_REST
        let mut bare_ms = vec![0x51, 0x21, 0x02];
        bare_ms.extend_from_slice(&[0x11; 32]);
        bare_ms.extend_from_slice(&[0x51, 0xAE]);
        assert_eq!(
            classify_script_pubkey(&bare_ms, Some(false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // P2TR (SegWit v1) → EXPOSED_AT_REST
        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend_from_slice(&[0xAA; 32]);
        assert_eq!(
            classify_script_pubkey(&p2tr, Some(false)).class,
            Bip362ExposureClass::ExposedAtRest
        );

        // P2MR (SegWit v2 / BIP-360) → EXPOSED_ON_SPEND (until PQ opcodes)
        let mut p2mr_script = vec![0x52, 0x20];
        p2mr_script.extend_from_slice(&[0xBB; 32]);
        assert_eq!(
            classify_script_pubkey(&p2mr_script, Some(false)).class,
            Bip362ExposureClass::ExposedOnSpend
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
