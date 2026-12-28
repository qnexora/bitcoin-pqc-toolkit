//! Pure-Rust BIP-174 Partially Signed Bitcoin Transaction (PSBT v0) codec.
//!
//! Zero-unsafe binary and `Base64` encoder/decoder for air-gapped Bitcoin
//! migration sweeps and hardware-wallet handoff (`decodepsbt` / `finalizepsbt`).
//!
//! Security and interoperability invariants:
//! - Enforces the exact 5-byte BIP-174 magic prefix (`psbt\xff`).
//! - Requires `PSBT_GLOBAL_UNSIGNED_TX` (`0x00`) serialized in non-witness
//!   (legacy) format with an empty `scriptSig` on every input.
//! - Rejects duplicate keys within any global, input, or output map.
//! - Rejects non-canonical `CompactSize` integers and trailing garbage bytes.
//! - Preserves all unknown and proprietary (`0xFC`) key-value entries across
//!   roundtrips so future BIP-371 Taproot, BIP-360 P2MR, and hybrid PQC PSBT
//!   extensions (such as Delving Bitcoin `#3864` all-or-none multi-method
//!   signing hints) pass through intact.

use std::collections::{BTreeMap, BTreeSet};

use qw_common::error::ChainError;

use crate::transaction::{
    Transaction, TxOutput, WireReader, deserialize_transaction, deserialize_unsigned_legacy_tx,
    encode_varint, encode_varint_u64, serialize_tx_legacy,
};

/// 5-byte BIP-174 magic prefix (`"psbt"` + `0xff` separator).
pub const PSBT_MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xFF];

// ── BIP-174 key type constants ──────────────────────────────────────

/// Global: unsigned transaction (non-witness serialization, empty `scriptSig`s).
pub const PSBT_GLOBAL_UNSIGNED_TX: u64 = 0x00;
/// Global: extended public key (`keydata = 78B BIP-32 xpub`, `val = key origin`).
pub const PSBT_GLOBAL_XPUB: u64 = 0x01;
/// Global: PSBT version number (4-byte LE `u32`; absent implies version 0).
pub const PSBT_GLOBAL_VERSION: u64 = 0xFB;
/// Global/Input/Output: proprietary extension key type (`<len><prefix><subtype><keydata>`).
pub const PSBT_PROPRIETARY_TYPE: u64 = 0xFC;

/// Input: full previous transaction bytes (required for legacy non-SegWit inputs).
pub const PSBT_IN_NON_WITNESS_UTXO: u64 = 0x00;
/// Input: `SegWit` UTXO being spent (`8B LE value || CompactSize || scriptPubKey`).
pub const PSBT_IN_WITNESS_UTXO: u64 = 0x01;
/// Input: partial signature (`keydata = 33B/65B pubkey`, `val = DER sig`).
pub const PSBT_IN_PARTIAL_SIG: u64 = 0x02;
/// Input: sighash type (4-byte LE `u32`).
pub const PSBT_IN_SIGHASH_TYPE: u64 = 0x03;
/// Input: `P2SH` redeem script.
pub const PSBT_IN_REDEEM_SCRIPT: u64 = 0x04;
/// Input: `P2WSH` witness script.
pub const PSBT_IN_WITNESS_SCRIPT: u64 = 0x05;
/// Input: BIP-32 derivation path (`keydata = 33B/65B pubkey`, `val = 4B fingerprint || path`).
pub const PSBT_IN_BIP32_DERIVATION: u64 = 0x06;
/// Input: finalized `scriptSig` (empty key data).
pub const PSBT_IN_FINAL_SCRIPTSIG: u64 = 0x07;
/// Input: finalized witness stack (empty key data).
pub const PSBT_IN_FINAL_SCRIPTWITNESS: u64 = 0x08;
/// Input: proof-of-reserves commitment (empty key data).
pub const PSBT_IN_POR_COMMITMENT: u64 = 0x09;
/// Input: `RIPEMD160` preimage (`keydata = 20B hash`).
pub const PSBT_IN_RIPEMD160: u64 = 0x0A;
/// Input: `SHA256` preimage (`keydata = 32B hash`).
pub const PSBT_IN_SHA256: u64 = 0x0B;
/// Input: `HASH160` preimage (`keydata = 20B hash`).
pub const PSBT_IN_HASH160: u64 = 0x0C;
/// Input: `HASH256` preimage (`keydata = 32B hash`).
pub const PSBT_IN_HASH256: u64 = 0x0D;

/// Output: `P2SH` redeem script.
pub const PSBT_OUT_REDEEM_SCRIPT: u64 = 0x00;
/// Output: `P2WSH` witness script.
pub const PSBT_OUT_WITNESS_SCRIPT: u64 = 0x01;
/// Output: BIP-32 derivation path (`keydata = 33B/65B pubkey`, `val = 4B fingerprint || path`).
pub const PSBT_OUT_BIP32_DERIVATION: u64 = 0x02;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ── Data types ──────────────────────────────────────────────────────

/// Raw BIP-174 map key (`CompactSize` `key_type` + optional `key_data`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PsbtKey {
    /// Leading canonical `CompactSize` key type integer.
    pub key_type: u64,
    /// Trailing key-specific data bytes (empty for singleton keys such as `0x00`).
    pub key_data: Vec<u8>,
}

impl PsbtKey {
    /// Create a new PSBT map key.
    #[must_use]
    pub fn new(key_type: u64, key_data: Vec<u8>) -> Self {
        Self { key_type, key_data }
    }

    /// Construct a BIP-174 proprietary (`0xFC`) key:
    /// `CompactSize(prefix.len()) || prefix || CompactSize(subtype) || key_data`.
    #[must_use]
    pub fn proprietary(prefix: &[u8], subtype: u64, extra_key_data: &[u8]) -> Self {
        let mut key_data = Vec::with_capacity(prefix.len() + extra_key_data.len() + 6);
        encode_varint(&mut key_data, prefix.len());
        key_data.extend_from_slice(prefix);
        encode_varint_u64(&mut key_data, subtype);
        key_data.extend_from_slice(extra_key_data);
        Self {
            key_type: PSBT_PROPRIETARY_TYPE,
            key_data,
        }
    }
}

/// BIP-32 key origin metadata (`4-byte master fingerprint || u32 derivation path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bip32KeySource {
    /// First 4 bytes of `HASH160` of the master public key.
    pub master_fingerprint: [u8; 4],
    /// Child derivation indices (bit 31 set for hardened steps).
    pub derivation_path: Vec<u32>,
}

impl Bip32KeySource {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.derivation_path.len() * 4);
        out.extend_from_slice(&self.master_fingerprint);
        for index in &self.derivation_path {
            out.extend_from_slice(&index.to_le_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, ChainError> {
        if bytes.len() < 4 || (bytes.len() - 4) % 4 != 0 {
            return Err(ChainError::TransactionBuild(format!(
                "invalid BIP-32 key source length {} (expected 4 + 4*k bytes)",
                bytes.len()
            )));
        }
        let mut master_fingerprint = [0u8; 4];
        master_fingerprint.copy_from_slice(&bytes[..4]);
        let mut derivation_path = Vec::with_capacity((bytes.len() - 4) / 4);
        for chunk in bytes[4..].chunks_exact(4) {
            derivation_path.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(Self {
            master_fingerprint,
            derivation_path,
        })
    }
}

/// Per-input BIP-174 metadata map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsbtInput {
    /// Full serialized previous transaction (`PSBT_IN_NON_WITNESS_UTXO`, `0x00`).
    pub non_witness_utxo: Option<Vec<u8>>,
    /// Spent `SegWit` UTXO (`PSBT_IN_WITNESS_UTXO`, `0x01`).
    pub witness_utxo: Option<TxOutput>,
    /// Requested sighash type (`PSBT_IN_SIGHASH_TYPE`, `0x03`).
    pub sighash_type: Option<u32>,
    /// `P2SH` redeem script (`PSBT_IN_REDEEM_SCRIPT`, `0x04`).
    pub redeem_script: Option<Vec<u8>>,
    /// `P2WSH` witness script (`PSBT_IN_WITNESS_SCRIPT`, `0x05`).
    pub witness_script: Option<Vec<u8>>,
    /// Public key -> BIP-32 derivation metadata (`PSBT_IN_BIP32_DERIVATION`, `0x06`).
    pub bip32_derivation: BTreeMap<Vec<u8>, Bip32KeySource>,
    /// Preserved unknown / partial-sig / Taproot / proprietary (`0xFC`) fields.
    pub unknown: BTreeMap<PsbtKey, Vec<u8>>,
}

/// Per-output BIP-174 metadata map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsbtOutput {
    /// `P2SH` redeem script (`PSBT_OUT_REDEEM_SCRIPT`, `0x00`).
    pub redeem_script: Option<Vec<u8>>,
    /// `P2WSH` witness script (`PSBT_OUT_WITNESS_SCRIPT`, `0x01`).
    pub witness_script: Option<Vec<u8>>,
    /// Public key -> BIP-32 derivation metadata (`PSBT_OUT_BIP32_DERIVATION`, `0x02`).
    pub bip32_derivation: BTreeMap<Vec<u8>, Bip32KeySource>,
    /// Preserved unknown / Taproot / proprietary (`0xFC`) fields.
    pub unknown: BTreeMap<PsbtKey, Vec<u8>>,
}

/// A BIP-174 Partially Signed Bitcoin Transaction (PSBT v0).
#[derive(Debug, Clone)]
pub struct Psbt {
    /// Unsigned transaction (`PSBT_GLOBAL_UNSIGNED_TX`, `0x00`).
    pub unsigned_tx: Transaction,
    /// Optional explicit PSBT version (`PSBT_GLOBAL_VERSION`, `0xFB`; `None` => v0).
    pub version: Option<u32>,
    /// Preserved global unknown / proprietary (`0xFC`) / future PQC fields.
    pub unknown: BTreeMap<PsbtKey, Vec<u8>>,
    /// One metadata map per input in `unsigned_tx.inputs`.
    pub inputs: Vec<PsbtInput>,
    /// One metadata map per output in `unsigned_tx.outputs`.
    pub outputs: Vec<PsbtOutput>,
}

impl Psbt {
    /// Construct a fresh unsigned BIP-174 PSBT v0 from an unsigned [`Transaction`].
    ///
    /// Permits zero-input / zero-output construction-state transactions per
    /// BIP-174, while rejecting any input that already contains a non-empty
    /// `script_sig` or witness stack.
    ///
    /// # Errors
    /// Returns `ChainError::TransactionBuild` if any input has a non-empty
    /// `script_sig` or witness stack.
    pub fn from_unsigned_tx(unsigned_tx: Transaction) -> Result<Self, ChainError> {
        validate_unsigned_tx_invariants(&unsigned_tx)?;

        let input_count = unsigned_tx.inputs.len();
        let output_count = unsigned_tx.outputs.len();
        Ok(Self {
            unsigned_tx,
            version: None,
            unknown: BTreeMap::new(),
            inputs: vec![PsbtInput::default(); input_count],
            outputs: vec![PsbtOutput::default(); output_count],
        })
    }

    /// Attach or overwrite a global unknown/proprietary extension entry.
    pub fn set_global_unknown(&mut self, key: PsbtKey, value: Vec<u8>) {
        self.unknown.insert(key, value);
    }

    /// Serialize this PSBT to canonical BIP-174 binary bytes (`psbt\xff ...`).
    ///
    /// Re-validates unsigned transaction invariants, defined key formats, and
    /// key uniqueness across structured fields and `unknown` maps before writing.
    ///
    /// # Errors
    /// Returns `ChainError::TransactionBuild` if map lengths do not match
    /// `unsigned_tx`, if `unsigned_tx` has non-empty `script_sig` or witness
    /// data, if any key is duplicated or malformed, or if serialization fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ChainError> {
        validate_unsigned_tx_invariants(&self.unsigned_tx)?;

        if self.inputs.len() != self.unsigned_tx.inputs.len() {
            return Err(ChainError::TransactionBuild(format!(
                "PSBT input map count ({}) does not match unsigned_tx inputs ({})",
                self.inputs.len(),
                self.unsigned_tx.inputs.len()
            )));
        }
        if self.outputs.len() != self.unsigned_tx.outputs.len() {
            return Err(ChainError::TransactionBuild(format!(
                "PSBT output map count ({}) does not match unsigned_tx outputs ({})",
                self.outputs.len(),
                self.unsigned_tx.outputs.len()
            )));
        }
        if let Some(ver) = self.version {
            if ver != 0 {
                return Err(ChainError::TransactionBuild(format!(
                    "unsupported PSBT version {ver} (only BIP-174 v0 is supported)"
                )));
            }
        }

        let mut buf = Vec::new();
        buf.extend_from_slice(&PSBT_MAGIC);

        // Global map (tracking written keys to forbid duplicates with `unknown`)
        let mut global_seen: BTreeSet<PsbtKey> = BTreeSet::new();
        let tx_bytes = serialize_tx_legacy(&self.unsigned_tx)?;
        write_unique_kv(
            &mut buf,
            &mut global_seen,
            &PsbtKey::new(PSBT_GLOBAL_UNSIGNED_TX, Vec::new()),
            &tx_bytes,
        )?;
        if let Some(ver) = self.version {
            write_unique_kv(
                &mut buf,
                &mut global_seen,
                &PsbtKey::new(PSBT_GLOBAL_VERSION, Vec::new()),
                &ver.to_le_bytes(),
            )?;
        }
        for (k, v) in &self.unknown {
            validate_global_unknown_entry(k, v, true)?;
            write_unique_kv(&mut buf, &mut global_seen, k, v)?;
        }
        buf.push(0x00); // end global map

        // Input maps
        for input in &self.inputs {
            encode_input_map(&mut buf, input)?;
        }

        // Output maps
        for output in &self.outputs {
            encode_output_map(&mut buf, output)?;
        }

        Ok(buf)
    }

    /// Deserialize a BIP-174 PSBT v0 from raw binary bytes.
    ///
    /// # Errors
    /// Returns `ChainError::TransactionBuild` on invalid magic, missing unsigned
    /// tx, non-empty `scriptSig`, witness-encoded unsigned tx, duplicate keys,
    /// truncated maps, or trailing bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ChainError> {
        let mut reader = WireReader::new(data);
        let magic = reader.read_exact(PSBT_MAGIC.len())?;
        if magic != PSBT_MAGIC {
            return Err(ChainError::TransactionBuild(
                "invalid PSBT magic bytes (expected 0x70736274ff)".into(),
            ));
        }

        let global = decode_global_map(&mut reader)?;

        let mut inputs = Vec::with_capacity(global.unsigned_tx.inputs.len());
        for _ in 0..global.unsigned_tx.inputs.len() {
            inputs.push(decode_input_map(&mut reader)?);
        }

        let mut outputs = Vec::with_capacity(global.unsigned_tx.outputs.len());
        for _ in 0..global.unsigned_tx.outputs.len() {
            outputs.push(decode_output_map(&mut reader)?);
        }

        if reader.remaining() != 0 {
            return Err(ChainError::TransactionBuild(format!(
                "unexpected {} trailing byte(s) after PSBT output maps",
                reader.remaining()
            )));
        }

        Ok(Self {
            unsigned_tx: global.unsigned_tx,
            version: global.version,
            unknown: global.unknown,
            inputs,
            outputs,
        })
    }

    /// Encode this PSBT as standard RFC 4648 `Base64` (the interchange format
    /// accepted by Bitcoin Core `decodepsbt`, Sparrow, and Coldcard).
    ///
    /// # Errors
    /// Returns `ChainError::TransactionBuild` if binary serialization fails.
    pub fn to_base64(&self) -> Result<String, ChainError> {
        Ok(base64_encode(&self.to_bytes()?))
    }

    /// Decode a BIP-174 PSBT from an RFC 4648 `Base64` string.
    ///
    /// # Errors
    /// Returns `ChainError::TransactionBuild` if the `Base64` encoding or
    /// underlying PSBT structure is invalid.
    pub fn from_base64(input: &str) -> Result<Self, ChainError> {
        let bytes = base64_decode(input.trim())?;
        Self::from_bytes(&bytes)
    }
}

// ── Shared BIP-174 validation & map encoding helpers ────────────────

fn validate_unsigned_tx_invariants(tx: &Transaction) -> Result<(), ChainError> {
    for (idx, input) in tx.inputs.iter().enumerate() {
        if !input.script_sig.is_empty() {
            return Err(ChainError::TransactionBuild(format!(
                "PSBT unsigned transaction input #{idx} must have an empty scriptSig (got {} bytes)",
                input.script_sig.len()
            )));
        }
        if !input.witness.is_empty() {
            return Err(ChainError::TransactionBuild(format!(
                "PSBT unsigned transaction input #{idx} must not carry witness data"
            )));
        }
    }
    Ok(())
}

/// Validate a BIP-174 SEC1 public key (33-byte compressed `0x02`/`0x03` or
/// 65-byte uncompressed `0x04`).
fn validate_bip174_pubkey(bytes: &[u8], field_name: &str) -> Result<(), ChainError> {
    let valid = match bytes.len() {
        33 => matches!(bytes[0], 0x02 | 0x03),
        65 => bytes[0] == 0x04,
        _ => false,
    };
    if !valid {
        return Err(ChainError::TransactionBuild(format!(
            "{field_name} requires a 33-byte compressed or 65-byte uncompressed public key in key_data (got {} bytes)",
            bytes.len()
        )));
    }
    Ok(())
}

fn validate_proprietary_key(key: &PsbtKey) -> Result<(), ChainError> {
    let mut reader = WireReader::new(&key.key_data);
    let _prefix = reader.read_var_bytes()?;
    let _subtype = reader.read_varint_u64()?;
    Ok(())
}

fn validate_final_witness_value(value: &[u8]) -> Result<(), ChainError> {
    let mut reader = WireReader::new(value);
    let count = reader.read_varint()?;
    for _ in 0..count {
        let _ = reader.read_var_bytes()?;
    }
    if reader.remaining() != 0 {
        return Err(ChainError::TransactionBuild(format!(
            "unexpected {} trailing byte(s) in PSBT_IN_FINAL_SCRIPTWITNESS",
            reader.remaining()
        )));
    }
    Ok(())
}

fn validate_global_unknown_entry(
    key: &PsbtKey,
    value: &[u8],
    forbid_structured: bool,
) -> Result<(), ChainError> {
    if forbid_structured && matches!(key.key_type, PSBT_GLOBAL_UNSIGNED_TX | PSBT_GLOBAL_VERSION) {
        return Err(ChainError::TransactionBuild(format!(
            "structured global PSBT key type {:#04x} must not be placed in global.unknown",
            key.key_type
        )));
    }
    match key.key_type {
        PSBT_GLOBAL_XPUB => {
            if key.key_data.len() != 78 {
                return Err(ChainError::TransactionBuild(format!(
                    "PSBT_GLOBAL_XPUB requires 78-byte serialized xpub key_data (got {} bytes)",
                    key.key_data.len()
                )));
            }
            let _ = Bip32KeySource::decode(value)?;
            Ok(())
        }
        PSBT_PROPRIETARY_TYPE => validate_proprietary_key(key),
        _ => Ok(()),
    }
}

fn validate_input_unknown_entry(
    key: &PsbtKey,
    value: &[u8],
    forbid_structured: bool,
) -> Result<(), ChainError> {
    if forbid_structured
        && matches!(
            key.key_type,
            PSBT_IN_NON_WITNESS_UTXO
                | PSBT_IN_WITNESS_UTXO
                | PSBT_IN_SIGHASH_TYPE
                | PSBT_IN_REDEEM_SCRIPT
                | PSBT_IN_WITNESS_SCRIPT
                | PSBT_IN_BIP32_DERIVATION
        )
    {
        return Err(ChainError::TransactionBuild(format!(
            "structured input PSBT key type {:#04x} must not be placed in input.unknown",
            key.key_type
        )));
    }
    match key.key_type {
        PSBT_IN_PARTIAL_SIG => validate_bip174_pubkey(&key.key_data, "PSBT_IN_PARTIAL_SIG"),
        PSBT_IN_FINAL_SCRIPTSIG => require_empty_key_data(key, "PSBT_IN_FINAL_SCRIPTSIG"),
        PSBT_IN_FINAL_SCRIPTWITNESS => {
            require_empty_key_data(key, "PSBT_IN_FINAL_SCRIPTWITNESS")?;
            validate_final_witness_value(value)
        }
        PSBT_IN_POR_COMMITMENT => require_empty_key_data(key, "PSBT_IN_POR_COMMITMENT"),
        PSBT_IN_RIPEMD160 | PSBT_IN_HASH160 => {
            if key.key_data.len() != 20 {
                return Err(ChainError::TransactionBuild(format!(
                    "PSBT input hash preimage key {:#04x} requires 20-byte hash (got {} bytes)",
                    key.key_type,
                    key.key_data.len()
                )));
            }
            Ok(())
        }
        PSBT_IN_SHA256 | PSBT_IN_HASH256 => {
            if key.key_data.len() != 32 {
                return Err(ChainError::TransactionBuild(format!(
                    "PSBT input hash preimage key {:#04x} requires 32-byte hash (got {} bytes)",
                    key.key_type,
                    key.key_data.len()
                )));
            }
            Ok(())
        }
        PSBT_PROPRIETARY_TYPE => validate_proprietary_key(key),
        _ => Ok(()),
    }
}

fn validate_output_unknown_entry(key: &PsbtKey, forbid_structured: bool) -> Result<(), ChainError> {
    if forbid_structured
        && matches!(
            key.key_type,
            PSBT_OUT_REDEEM_SCRIPT | PSBT_OUT_WITNESS_SCRIPT | PSBT_OUT_BIP32_DERIVATION
        )
    {
        return Err(ChainError::TransactionBuild(format!(
            "structured output PSBT key type {:#04x} must not be placed in output.unknown",
            key.key_type
        )));
    }
    if key.key_type == PSBT_PROPRIETARY_TYPE {
        return validate_proprietary_key(key);
    }
    Ok(())
}

fn write_unique_kv(
    buf: &mut Vec<u8>,
    seen: &mut BTreeSet<PsbtKey>,
    key: &PsbtKey,
    value: &[u8],
) -> Result<(), ChainError> {
    if !seen.insert(key.clone()) {
        return Err(ChainError::TransactionBuild(format!(
            "duplicate PSBT key on encode (type {:#04x}, {} data bytes)",
            key.key_type,
            key.key_data.len()
        )));
    }
    let mut full_key = Vec::with_capacity(9 + key.key_data.len());
    encode_varint_u64(&mut full_key, key.key_type);
    full_key.extend_from_slice(&key.key_data);
    encode_varint(buf, full_key.len());
    buf.extend_from_slice(&full_key);
    encode_varint(buf, value.len());
    buf.extend_from_slice(value);
    Ok(())
}

fn encode_witness_utxo(output: &TxOutput) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 5 + output.script_pubkey.len());
    out.extend_from_slice(&output.value.to_le_bytes());
    encode_varint(&mut out, output.script_pubkey.len());
    out.extend_from_slice(&output.script_pubkey);
    out
}

fn decode_witness_utxo(bytes: &[u8]) -> Result<TxOutput, ChainError> {
    let mut reader = WireReader::new(bytes);
    let value = reader.read_u64_le()?;
    let script_pubkey = reader.read_var_bytes()?;
    if reader.remaining() != 0 {
        return Err(ChainError::TransactionBuild(format!(
            "unexpected {} trailing byte(s) in PSBT_IN_WITNESS_UTXO",
            reader.remaining()
        )));
    }
    Ok(TxOutput {
        value,
        script_pubkey,
    })
}

fn encode_input_map(buf: &mut Vec<u8>, input: &PsbtInput) -> Result<(), ChainError> {
    let mut seen: BTreeSet<PsbtKey> = BTreeSet::new();
    if let Some(prev_tx) = &input.non_witness_utxo {
        // Verify previous tx bytes are structurally valid before emitting.
        let _ = deserialize_transaction(prev_tx)?;
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_IN_NON_WITNESS_UTXO, Vec::new()),
            prev_tx,
        )?;
    }
    if let Some(utxo) = &input.witness_utxo {
        let encoded = encode_witness_utxo(utxo);
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_IN_WITNESS_UTXO, Vec::new()),
            &encoded,
        )?;
    }
    if let Some(sighash) = input.sighash_type {
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_IN_SIGHASH_TYPE, Vec::new()),
            &sighash.to_le_bytes(),
        )?;
    }
    if let Some(redeem) = &input.redeem_script {
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_IN_REDEEM_SCRIPT, Vec::new()),
            redeem,
        )?;
    }
    if let Some(witness_script) = &input.witness_script {
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_IN_WITNESS_SCRIPT, Vec::new()),
            witness_script,
        )?;
    }
    for (pubkey, source) in &input.bip32_derivation {
        validate_bip174_pubkey(pubkey, "PSBT_IN_BIP32_DERIVATION")?;
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_IN_BIP32_DERIVATION, pubkey.clone()),
            &source.encode(),
        )?;
    }
    for (k, v) in &input.unknown {
        validate_input_unknown_entry(k, v, true)?;
        write_unique_kv(buf, &mut seen, k, v)?;
    }
    buf.push(0x00); // end input map
    Ok(())
}

fn encode_output_map(buf: &mut Vec<u8>, output: &PsbtOutput) -> Result<(), ChainError> {
    let mut seen: BTreeSet<PsbtKey> = BTreeSet::new();
    if let Some(redeem) = &output.redeem_script {
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_OUT_REDEEM_SCRIPT, Vec::new()),
            redeem,
        )?;
    }
    if let Some(witness_script) = &output.witness_script {
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_OUT_WITNESS_SCRIPT, Vec::new()),
            witness_script,
        )?;
    }
    for (pubkey, source) in &output.bip32_derivation {
        validate_bip174_pubkey(pubkey, "PSBT_OUT_BIP32_DERIVATION")?;
        write_unique_kv(
            buf,
            &mut seen,
            &PsbtKey::new(PSBT_OUT_BIP32_DERIVATION, pubkey.clone()),
            &source.encode(),
        )?;
    }
    for (k, v) in &output.unknown {
        validate_output_unknown_entry(k, true)?;
        write_unique_kv(buf, &mut seen, k, v)?;
    }
    buf.push(0x00); // end output map
    Ok(())
}

// ── Map decoding helpers ────────────────────────────────────────────

/// Read all key-value pairs in one BIP-174 map until the `0x00` separator,
/// parsing `key_type` as a strictly canonical `CompactSize` integer and
/// rejecting duplicate keys immediately.
fn read_raw_map(reader: &mut WireReader<'_>) -> Result<Vec<(PsbtKey, Vec<u8>)>, ChainError> {
    let mut entries = Vec::new();
    let mut seen: BTreeSet<PsbtKey> = BTreeSet::new();

    loop {
        let key_len = reader.read_varint()?;
        if key_len == 0 {
            break;
        }
        let key_bytes = reader.read_exact(key_len)?;
        let mut key_reader = WireReader::new(key_bytes);
        let key_type = key_reader.read_varint_u64()?;
        let rem = key_reader.remaining();
        let key_data = key_reader.read_exact(rem)?.to_vec();
        let key = PsbtKey { key_type, key_data };
        if !seen.insert(key.clone()) {
            return Err(ChainError::TransactionBuild(format!(
                "duplicate PSBT key (type {:#04x}, {} data bytes)",
                key.key_type,
                key.key_data.len()
            )));
        }
        let value = reader.read_var_bytes()?;
        entries.push((key, value));
    }

    Ok(entries)
}

fn require_empty_key_data(key: &PsbtKey, name: &str) -> Result<(), ChainError> {
    if !key.key_data.is_empty() {
        return Err(ChainError::TransactionBuild(format!(
            "{name} must have empty key data (got {} bytes)",
            key.key_data.len()
        )));
    }
    Ok(())
}

fn decode_u32_le_exact(bytes: &[u8], name: &str) -> Result<u32, ChainError> {
    let arr: [u8; 4] = bytes.try_into().map_err(|_| {
        ChainError::TransactionBuild(format!("{name} must be 4 bytes (got {})", bytes.len()))
    })?;
    Ok(u32::from_le_bytes(arr))
}

struct DecodedGlobal {
    unsigned_tx: Transaction,
    version: Option<u32>,
    unknown: BTreeMap<PsbtKey, Vec<u8>>,
}

fn decode_global_map(reader: &mut WireReader<'_>) -> Result<DecodedGlobal, ChainError> {
    let entries = read_raw_map(reader)?;
    let mut unsigned_tx: Option<Transaction> = None;
    let mut version: Option<u32> = None;
    let mut unknown = BTreeMap::new();

    for (key, value) in entries {
        match key.key_type {
            PSBT_GLOBAL_UNSIGNED_TX => {
                require_empty_key_data(&key, "PSBT_GLOBAL_UNSIGNED_TX")?;
                unsigned_tx = Some(deserialize_unsigned_legacy_tx(&value)?);
            }
            PSBT_GLOBAL_VERSION => {
                require_empty_key_data(&key, "PSBT_GLOBAL_VERSION")?;
                let ver = decode_u32_le_exact(&value, "PSBT_GLOBAL_VERSION")?;
                if ver != 0 {
                    return Err(ChainError::TransactionBuild(format!(
                        "unsupported PSBT version {ver} (only BIP-174 v0 is supported)"
                    )));
                }
                version = Some(ver);
            }
            _ => {
                validate_global_unknown_entry(&key, &value, false)?;
                unknown.insert(key, value);
            }
        }
    }

    let unsigned_tx = unsigned_tx.ok_or_else(|| {
        ChainError::TransactionBuild("missing required PSBT_GLOBAL_UNSIGNED_TX (0x00)".into())
    })?;
    Ok(DecodedGlobal {
        unsigned_tx,
        version,
        unknown,
    })
}

fn decode_input_map(reader: &mut WireReader<'_>) -> Result<PsbtInput, ChainError> {
    let entries = read_raw_map(reader)?;
    let mut input = PsbtInput::default();

    for (key, value) in entries {
        match key.key_type {
            PSBT_IN_NON_WITNESS_UTXO => {
                require_empty_key_data(&key, "PSBT_IN_NON_WITNESS_UTXO")?;
                let _ = deserialize_transaction(&value)?;
                input.non_witness_utxo = Some(value);
            }
            PSBT_IN_WITNESS_UTXO => {
                require_empty_key_data(&key, "PSBT_IN_WITNESS_UTXO")?;
                input.witness_utxo = Some(decode_witness_utxo(&value)?);
            }
            PSBT_IN_SIGHASH_TYPE => {
                require_empty_key_data(&key, "PSBT_IN_SIGHASH_TYPE")?;
                input.sighash_type = Some(decode_u32_le_exact(&value, "PSBT_IN_SIGHASH_TYPE")?);
            }
            PSBT_IN_REDEEM_SCRIPT => {
                require_empty_key_data(&key, "PSBT_IN_REDEEM_SCRIPT")?;
                input.redeem_script = Some(value);
            }
            PSBT_IN_WITNESS_SCRIPT => {
                require_empty_key_data(&key, "PSBT_IN_WITNESS_SCRIPT")?;
                input.witness_script = Some(value);
            }
            PSBT_IN_BIP32_DERIVATION => {
                validate_bip174_pubkey(&key.key_data, "PSBT_IN_BIP32_DERIVATION")?;
                let source = Bip32KeySource::decode(&value)?;
                input.bip32_derivation.insert(key.key_data, source);
            }
            _ => {
                validate_input_unknown_entry(&key, &value, false)?;
                input.unknown.insert(key, value);
            }
        }
    }

    Ok(input)
}

fn decode_output_map(reader: &mut WireReader<'_>) -> Result<PsbtOutput, ChainError> {
    let entries = read_raw_map(reader)?;
    let mut output = PsbtOutput::default();

    for (key, value) in entries {
        match key.key_type {
            PSBT_OUT_REDEEM_SCRIPT => {
                require_empty_key_data(&key, "PSBT_OUT_REDEEM_SCRIPT")?;
                output.redeem_script = Some(value);
            }
            PSBT_OUT_WITNESS_SCRIPT => {
                require_empty_key_data(&key, "PSBT_OUT_WITNESS_SCRIPT")?;
                output.witness_script = Some(value);
            }
            PSBT_OUT_BIP32_DERIVATION => {
                validate_bip174_pubkey(&key.key_data, "PSBT_OUT_BIP32_DERIVATION")?;
                let source = Bip32KeySource::decode(&value)?;
                output.bip32_derivation.insert(key.key_data, source);
            }
            _ => {
                validate_output_unknown_entry(&key, false)?;
                output.unknown.insert(key, value);
            }
        }
    }

    Ok(output)
}

// ── Pure-Rust RFC 4648 Base64 codec (zero extra dependencies) ───────

/// Encode raw bytes as standard padded RFC 4648 `Base64`.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(
            BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize],
        ));
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

const fn base64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode standard padded RFC 4648 `Base64`, rejecting invalid
/// characters, misplaced padding, and non-zero canonical padding bits.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` on malformed `Base64` input.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, ChainError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(ChainError::TransactionBuild(format!(
            "invalid Base64 length {} (must be a multiple of 4)",
            bytes.len()
        )));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_chunk_idx = (bytes.len() / 4) - 1;

    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx == last_chunk_idx;
        let pad_count = usize::from(chunk[2] == b'=') + usize::from(chunk[3] == b'=');
        if chunk[0] == b'=' || chunk[1] == b'=' || (chunk[2] == b'=' && chunk[3] != b'=') {
            return Err(ChainError::TransactionBuild(
                "invalid Base64 padding position".into(),
            ));
        }
        if pad_count > 0 && !is_last {
            return Err(ChainError::TransactionBuild(
                "Base64 padding '=' is only allowed in the final block".into(),
            ));
        }

        let v0 = base64_val(chunk[0])
            .ok_or_else(|| ChainError::TransactionBuild("invalid Base64 character".into()))?;
        let v1 = base64_val(chunk[1])
            .ok_or_else(|| ChainError::TransactionBuild("invalid Base64 character".into()))?;

        match pad_count {
            0 => {
                let v2 = base64_val(chunk[2]).ok_or_else(|| {
                    ChainError::TransactionBuild("invalid Base64 character".into())
                })?;
                let v3 = base64_val(chunk[3]).ok_or_else(|| {
                    ChainError::TransactionBuild("invalid Base64 character".into())
                })?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
            1 => {
                let v2 = base64_val(chunk[2]).ok_or_else(|| {
                    ChainError::TransactionBuild("invalid Base64 character".into())
                })?;
                if (v2 & 0x03) != 0 {
                    return Err(ChainError::TransactionBuild(
                        "non-canonical Base64 trailing padding bits".into(),
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            2 => {
                if (v1 & 0x0F) != 0 {
                    return Err(ChainError::TransactionBuild(
                        "non-canonical Base64 trailing padding bits".into(),
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            _ => unreachable!(),
        }
    }

    Ok(out)
}

// ── Tests (Official BIP-174 Valid & Invalid Vectors + Extensions) ───

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::TxInput;

    // Official BIP-174 valid vector #1:
    // "PSBT with one P2PKH input. Outputs are empty"
    const BIP174_VALID_P2PKH: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

    // Official BIP-174 valid vector #2:
    // "PSBT with one P2PKH input and one P2SH-P2WPKH input. First input is signed and finalized. Outputs are empty"
    const BIP174_VALID_MIXED_FINALIZED: &str = "cHNidP8BAKACAAAAAqsJSaCMWvfEm4IS9Bfi8Vqz9cM9zxU4IagTn4d6W3vkAAAAAAD+////qwlJoIxa98SbghL0F+LxWrP1wz3PFTghqBOfh3pbe+QBAAAAAP7///8CYDvqCwAAAAAZdqkUdopAu9dAy+gdmI5x3ipNXHE5ax2IrI4kAAAAAAAAGXapFG9GILVT+glechue4O/p+gOcykWXiKwAAAAAAAEHakcwRAIgR1lmF5fAGwNrJZKJSGhiGDR9iYZLcZ4ff89X0eURZYcCIFMJ6r9Wqk2Ikf/REf3xM286KdqGbX+EhtdVRs7tr5MZASEDXNxh/HupccC1AaZGoqg7ECy0OIEhfKaC3Ibi1z+ogpIAAQEgAOH1BQAAAAAXqRQ1RebjO4MsRwUPJNPuuTycA5SLx4cBBBYAFIXRNTfy4mVAWjTbr6nj3aAfuCMIAAAA";

    // Official BIP-174 invalid vector #1: Network transaction, not PSBT format
    const BIP174_INVALID_RAW_TX: &str = "AgAAAAEmgXE3Ht/yhek3re6ks3t4AAwFZsuzrWRkFxPKQhcb9gAAAABqRzBEAiBwsiRRI+a/R01gxbUMBD1MaRpdJDXwmjSnZiqdwlF5CgIgATKcqdrPKAvfMHQOwDkEIkIsgctFg5RXrrdvwS7dlbMBIQJlfRGNM1e44PTCzUbbezn22cONmnCry5st5dyNv+TOMf7///8C09/1BQAAAAAZdqkU0MWZA8W6woaHYOkP1SGkZlqnZSCIrADh9QUAAAAAF6kUNUXm4zuDLEcFDyTT7rk8nAOUi8eHsy4TAA==";

    // Official BIP-174 invalid vector #2: PSBT missing outputs
    const BIP174_INVALID_MISSING_OUTPUTS: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAA==";

    // Official BIP-174 invalid vector #3: Filled scriptSig in unsigned tx
    const BIP174_INVALID_FILLED_SCRIPTSIG: &str = "cHNidP8BAP0KAQIAAAACqwlJoIxa98SbghL0F+LxWrP1wz3PFTghqBOfh3pbe+QAAAAAakcwRAIgR1lmF5fAGwNrJZKJSGhiGDR9iYZLcZ4ff89X0eURZYcCIFMJ6r9Wqk2Ikf/REf3xM286KdqGbX+EhtdVRs7tr5MZASEDXNxh/HupccC1AaZGoqg7ECy0OIEhfKaC3Ibi1z+ogpL+////qwlJoIxa98SbghL0F+LxWrP1wz3PFTghqBOfh3pbe+QBAAAAAP7///8CYDvqCwAAAAAZdqkUdopAu9dAy+gdmI5x3ipNXHE5ax2IrI4kAAAAAAAAGXapFG9GILVT+glechue4O/p+gOcykWXiKwAAAAAAAABASAA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHhwEEFgAUhdE1N/LiZUBaNNuvqePdoB+4IwgAAAA=";

    // Official BIP-174 invalid vector #4: Missing unsigned tx
    const BIP174_INVALID_MISSING_UNSIGNED_TX: &str = "cHNidP8AAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAA==";

    // Official BIP-174 invalid vector #5: Duplicate key in input
    const BIP174_INVALID_DUPLICATE_KEY: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAQA/AgAAAAH//////////////////////////////////////////wAAAAAA/////wEAAAAAAAAAAANqAQAAAAAAAAAA";

    #[test]
    fn official_bip174_valid_p2pkh_vector_roundtrips_byte_for_byte() {
        let psbt = Psbt::from_base64(BIP174_VALID_P2PKH).expect("valid official BIP-174 vector");
        assert_eq!(psbt.unsigned_tx.version, 2);
        assert_eq!(psbt.unsigned_tx.inputs.len(), 1);
        assert_eq!(psbt.unsigned_tx.outputs.len(), 2);
        assert_eq!(psbt.inputs.len(), 1);
        assert_eq!(psbt.outputs.len(), 2);
        assert!(psbt.inputs[0].non_witness_utxo.is_some());
        assert!(psbt.inputs[0].witness_utxo.is_none());

        let reencoded = psbt.to_base64().expect("re-encode succeeds");
        assert_eq!(reencoded, BIP174_VALID_P2PKH);
    }

    #[test]
    fn official_bip174_valid_mixed_vector_preserves_unknown_and_roundtrips_exact() {
        let psbt = Psbt::from_base64(BIP174_VALID_MIXED_FINALIZED)
            .expect("valid official mixed BIP-174 vector");
        assert_eq!(psbt.unsigned_tx.inputs.len(), 2);
        assert_eq!(psbt.unsigned_tx.outputs.len(), 2);
        // Input 0 has finalized scriptSig (0x07) preserved in unknown
        assert!(
            psbt.inputs[0]
                .unknown
                .contains_key(&PsbtKey::new(0x07, Vec::new()))
        );
        // Input 1 has witness_utxo (1 BTC = 100_000_000 sats) + redeem_script (P2SH-P2WPKH)
        let wutxo = psbt.inputs[1].witness_utxo.as_ref().expect("witness_utxo");
        assert_eq!(wutxo.value, 100_000_000);
        assert_eq!(
            psbt.inputs[1].redeem_script.as_ref().map(Vec::len),
            Some(22)
        );

        let reencoded = psbt.to_base64().expect("re-encode succeeds");
        assert_eq!(reencoded, BIP174_VALID_MIXED_FINALIZED);
    }

    #[test]
    fn official_bip174_invalid_vectors_are_rejected() {
        let cases = [
            ("raw tx without psbt magic", BIP174_INVALID_RAW_TX),
            ("missing output maps", BIP174_INVALID_MISSING_OUTPUTS),
            ("non-empty scriptSig", BIP174_INVALID_FILLED_SCRIPTSIG),
            ("missing unsigned tx", BIP174_INVALID_MISSING_UNSIGNED_TX),
            ("duplicate input key", BIP174_INVALID_DUPLICATE_KEY),
        ];
        for (label, b64) in cases {
            let err = Psbt::from_base64(b64)
                .expect_err(&format!("invalid BIP-174 case '{label}' must fail"));
            assert!(!err.to_string().is_empty(), "empty error for {label}");
        }
    }

    #[test]
    fn builder_roundtrips_witness_utxo_bip32_and_proprietary_pqc_policy_key() {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "ab".repeat(32),
                vout: 1,
                script_sig: Vec::new(),
                witness: Vec::new(),
                sequence: 0xFFFF_FFFD, // RBF enabled
            }],
            outputs: vec![TxOutput {
                value: 99_500,
                script_pubkey: {
                    let mut s = vec![0x00, 0x14];
                    s.extend_from_slice(&[0x33; 20]);
                    s
                },
            }],
            locktime: 980_000,
        };

        let mut psbt = Psbt::from_unsigned_tx(tx).expect("valid unsigned tx");
        psbt.inputs[0].witness_utxo = Some(TxOutput {
            value: 100_000,
            script_pubkey: {
                let mut s = vec![0x51, 0x20];
                s.extend_from_slice(&[0xAA; 32]);
                s
            },
        });
        psbt.inputs[0].sighash_type = Some(0x01); // SIGHASH_ALL
        psbt.inputs[0].bip32_derivation.insert(
            hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
            Bip32KeySource {
                master_fingerprint: [0xDE, 0xAD, 0xBE, 0xEF],
                derivation_path: vec![0x8000_0056, 0x8000_0000, 0x8000_0000, 0, 7],
            },
        );

        // Proprietary 0xFC global key (e.g. Delving #3864 style all-or-none device fingerprint hint)
        let prop_key = PsbtKey::proprietary(b"qnexora", 0x01, &[0xDE, 0xAD, 0xBE, 0xEF]);
        psbt.set_global_unknown(prop_key.clone(), vec![0x01]);

        let b64 = psbt.to_base64().expect("encode base64");
        assert!(b64.starts_with("cHNidP8")); // exact Base64 of "psbt\xff"

        let decoded = Psbt::from_base64(&b64).expect("decode base64");
        assert_eq!(decoded.unsigned_tx.locktime, 980_000);
        assert_eq!(decoded.inputs[0], psbt.inputs[0]);
        assert_eq!(decoded.outputs[0], psbt.outputs[0]);
        assert_eq!(decoded.unknown.get(&prop_key), Some(&vec![0x01]));
    }

    #[test]
    fn base64_rejects_malformed_and_non_canonical_inputs() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"psbt\xff"), "cHNidP8=");
        assert_eq!(base64_decode("cHNidP8=").unwrap(), b"psbt\xff");

        // Bad length, bad character, non-zero trailing pad bits, mid-string padding
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("cHN!").is_err());
        assert!(base64_decode("Zh==").is_err()); // 'h' has non-zero low nibble
        assert!(base64_decode("Zg==Zg==").is_err());
    }

    #[test]
    fn bip174_zero_input_construction_states_and_strict_key_validation() {
        // 1. Zero-input, zero-output construction-state PSBT (valid per BIP-174)
        let empty_tx = Transaction {
            version: 2,
            inputs: vec![],
            outputs: vec![],
            locktime: 0,
        };
        let psbt_empty = Psbt::from_unsigned_tx(empty_tx).unwrap();
        let bytes_empty = psbt_empty.to_bytes().unwrap();
        let restored_empty = Psbt::from_bytes(&bytes_empty).unwrap();
        assert_eq!(restored_empty.unsigned_tx.inputs.len(), 0);
        assert_eq!(restored_empty.unsigned_tx.outputs.len(), 0);

        // 2. Zero-input, one-output construction-state PSBT (valid per BIP-174)
        let zero_in_one_out = Transaction {
            version: 2,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: 50_000,
                script_pubkey: vec![
                    0x00, 0x14, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
                    0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44,
                ],
            }],
            locktime: 0,
        };
        let psbt_out = Psbt::from_unsigned_tx(zero_in_one_out).unwrap();
        let bytes_out = psbt_out.to_bytes().unwrap();
        let restored_out = Psbt::from_bytes(&bytes_out).unwrap();
        assert_eq!(restored_out.unsigned_tx.inputs.len(), 0);
        assert_eq!(restored_out.unsigned_tx.outputs.len(), 1);

        // 3. Reject non-minimal CompactSize key type (0xFD 0x00 0x00 instead of 0x00)
        let mut non_minimal = PSBT_MAGIC.to_vec();
        non_minimal.push(0x03); // key_len = 3
        non_minimal.extend_from_slice(&[0xFD, 0x00, 0x00]); // non-canonical CompactSize(0)
        non_minimal.push(0x0A); // value_len = 10
        non_minimal.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        non_minimal.push(0x00);
        assert!(Psbt::from_bytes(&non_minimal).is_err());
    }

    #[test]
    fn bip174_encode_rejects_malformed_and_structured_unknown_keys() {
        // Reject invalid keydata on defined keys (partial sig, BIP32, final scriptSig/witness)
        let mut psbt = Psbt::from_base64(BIP174_VALID_P2PKH).unwrap();
        // Mutating witness after construction must be rejected on encode (never silently dropped)
        psbt.unsigned_tx.inputs[0].witness = vec![vec![0xAA]];
        assert!(psbt.to_bytes().is_err());
        psbt.unsigned_tx.inputs[0].witness.clear();

        // Duplicate known key inserted into unknown must be rejected on encode
        psbt.unknown
            .insert(PsbtKey::new(PSBT_GLOBAL_UNSIGNED_TX, vec![]), vec![0x00]);
        assert!(psbt.to_bytes().is_err());
        psbt.unknown.clear();

        // Non-empty keydata on PSBT_IN_FINAL_SCRIPTSIG (0x07) & FINAL_SCRIPTWITNESS (0x08) rejected
        psbt.inputs[0]
            .unknown
            .insert(PsbtKey::new(PSBT_IN_FINAL_SCRIPTSIG, vec![0x01]), vec![]);
        assert!(psbt.to_bytes().is_err());
        psbt.inputs[0].unknown.clear();

        psbt.inputs[0].unknown.insert(
            PsbtKey::new(PSBT_IN_FINAL_SCRIPTWITNESS, vec![0x01]),
            vec![],
        );
        assert!(psbt.to_bytes().is_err());
        psbt.inputs[0].unknown.clear();

        // Bad pubkey length on PSBT_IN_PARTIAL_SIG (0x02) & BIP32 derivation rejected
        psbt.inputs[0].unknown.insert(
            PsbtKey::new(PSBT_IN_PARTIAL_SIG, vec![0x02; 10]),
            vec![0x30],
        );
        assert!(psbt.to_bytes().is_err());
        psbt.inputs[0].unknown.clear();

        psbt.inputs[0].bip32_derivation.insert(
            vec![0x02; 10],
            Bip32KeySource {
                master_fingerprint: [0; 4],
                derivation_path: vec![0],
            },
        );
        assert!(psbt.to_bytes().is_err());
        psbt.inputs[0].bip32_derivation.clear();

        psbt.outputs[0].bip32_derivation.insert(
            vec![0x02; 10],
            Bip32KeySource {
                master_fingerprint: [0; 4],
                derivation_path: vec![0],
            },
        );
        assert!(psbt.to_bytes().is_err());
        psbt.outputs[0].bip32_derivation.clear();

        // Structured keys placed into `.unknown` must be rejected on encode
        psbt.unknown
            .insert(PsbtKey::new(PSBT_GLOBAL_UNSIGNED_TX, vec![0x01]), vec![]);
        assert!(psbt.to_bytes().is_err());
        psbt.unknown.clear();

        psbt.inputs[0]
            .unknown
            .insert(PsbtKey::new(PSBT_IN_WITNESS_UTXO, vec![0x01]), vec![]);
        assert!(psbt.to_bytes().is_err());
        psbt.inputs[0].unknown.clear();

        psbt.outputs[0]
            .unknown
            .insert(PsbtKey::new(PSBT_OUT_REDEEM_SCRIPT, vec![0x01]), vec![]);
        assert!(psbt.to_bytes().is_err());
        psbt.outputs[0].unknown.clear();

        // Malformed PSBT_IN_FINAL_SCRIPTWITNESS stack value & malformed 0xFC proprietary key rejected
        psbt.inputs[0].unknown.insert(
            PsbtKey::new(PSBT_IN_FINAL_SCRIPTWITNESS, vec![]),
            vec![0x02, 0x01, 0xAA], // claims 2 items but only 1 present
        );
        assert!(psbt.to_bytes().is_err());
        psbt.inputs[0].unknown.clear();

        psbt.unknown
            .insert(PsbtKey::new(PSBT_PROPRIETARY_TYPE, vec![]), vec![0x01]);
        assert!(psbt.to_bytes().is_err());
    }
}
