use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use qw_common::error::ChainError;
use qw_common::types::{PublicKey, SecretKey};

use crate::address::{MerkleProof, P2mrAddress, build_p2mr_script_pubkey, build_p2mr_witness};

// ── Transaction data structures ─────────────────────────────────────

/// An unspent transaction output reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Utxo {
    /// Transaction ID (32 bytes, big-endian hex).
    pub txid: String,
    /// Output index within the transaction.
    pub vout: u32,
    /// Value in satoshis.
    pub value: u64,
    /// The script pubkey locking this output.
    pub script_pubkey: Vec<u8>,
}

/// A transaction input referencing a UTXO.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxInput {
    /// Previous transaction ID.
    pub txid: String,
    /// Previous output index.
    pub vout: u32,
    /// Witness data (for P2MR spending).
    #[serde(skip)]
    pub witness: Vec<Vec<u8>>,
    /// Sequence number (default: 0xFFFFFFFF).
    pub sequence: u32,
}

/// A transaction output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxOutput {
    /// Value in satoshis.
    pub value: u64,
    /// The locking script.
    pub script_pubkey: Vec<u8>,
}

/// A raw Bitcoin transaction with P2MR support.
#[derive(Debug, Clone)]
pub struct Transaction {
    /// Transaction version (2 for P2MR).
    pub version: u32,
    /// Transaction inputs.
    pub inputs: Vec<TxInput>,
    /// Transaction outputs.
    pub outputs: Vec<TxOutput>,
    /// Lock time.
    pub locktime: u32,
}

/// Parameters for building a P2MR transaction.
pub struct P2mrTxParams<'a> {
    /// UTXOs to spend.
    pub utxos: &'a [Utxo],
    /// Destination P2MR address.
    pub destination: &'a P2mrAddress,
    /// Amount to send in satoshis.
    pub amount: u64,
    /// Change P2MR address (sender's address).
    pub change_address: &'a P2mrAddress,
    /// Fee rate in satoshis per virtual byte.
    pub fee_rate_sat_per_vbyte: u64,
}

// ── Fee estimation ──────────────────────────────────────────────────

/// Estimate transaction size for fee calculation.
///
/// P2MR transactions are larger than standard due to PQC signatures.
/// ML-DSA-65 signature: ~3309 bytes, public key hash in script: ~34 bytes.
fn estimate_tx_vsize(num_inputs: usize, num_outputs: usize, sig_size: usize) -> u64 {
    // Base transaction overhead (version + locktime + counts)
    let base: u64 = 10;
    // Each input: txid(32) + vout(4) + sequence(4) + empty scriptsig(1)
    let input_base: u64 = 41;
    // Each output: value(8) + script_pubkey(34)
    let output_size: u64 = 42;
    // Witness per input: signature + script + control_block
    // Script: ~34 bytes, control block: ~33 bytes minimum
    let witness_per_input = sig_size as u64 + 34 + 33 + 10; // +10 for varint overhead

    // SegWit vsize = (weight / 4), weight = base*4 + witness*1
    let non_witness = base + input_base * num_inputs as u64 + output_size * num_outputs as u64;
    let witness = witness_per_input * num_inputs as u64;
    let weight = non_witness * 4 + witness;
    weight.div_ceil(4)
}

/// Calculate the transaction fee.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if inputs don't cover the amount + fee.
pub fn calculate_fee(
    num_inputs: usize,
    num_outputs: usize,
    sig_size: usize,
    fee_rate_sat_per_vbyte: u64,
) -> u64 {
    let vsize = estimate_tx_vsize(num_inputs, num_outputs, sig_size);
    vsize * fee_rate_sat_per_vbyte
}

// ── Transaction construction ────────────────────────────────────────

/// Build an unsigned P2MR transaction.
///
/// # Errors
/// Returns `ChainError::InsufficientFunds` if UTXOs don't cover amount + fee.
/// Returns `ChainError::TransactionBuild` for other construction errors.
pub fn build_unsigned_transaction(params: &P2mrTxParams<'_>) -> Result<Transaction, ChainError> {
    if params.utxos.is_empty() {
        return Err(ChainError::TransactionBuild("no UTXOs provided".into()));
    }

    let total_input: u64 = params.utxos.iter().map(|u| u.value).sum();

    // Estimate fee (2 outputs: destination + change)
    let sig_size = 3309; // ML-DSA-65 signature size
    let fee = calculate_fee(
        params.utxos.len(),
        2,
        sig_size,
        params.fee_rate_sat_per_vbyte,
    );

    let required = params
        .amount
        .checked_add(fee)
        .ok_or_else(|| ChainError::TransactionBuild("amount overflow".into()))?;

    if total_input < required {
        return Err(ChainError::InsufficientFunds {
            required,
            available: total_input,
        });
    }

    let change = total_input - required;

    let inputs: Vec<TxInput> = params
        .utxos
        .iter()
        .map(|utxo| TxInput {
            txid: utxo.txid.clone(),
            vout: utxo.vout,
            witness: Vec::new(),
            sequence: 0xFFFF_FFFF,
        })
        .collect();

    let mut outputs = vec![TxOutput {
        value: params.amount,
        script_pubkey: build_p2mr_script_pubkey(&params.destination.merkle_root),
    }];

    // Only add change output if change is above dust threshold (546 sats)
    if change > 546 {
        outputs.push(TxOutput {
            value: change,
            script_pubkey: build_p2mr_script_pubkey(&params.change_address.merkle_root),
        });
    }

    Ok(Transaction {
        version: 2,
        inputs,
        outputs,
        locktime: 0,
    })
}

/// Compute the BIP-341/342 sighash for a P2MR script-path spend with
/// `SIGHASH_DEFAULT` (0x00).
///
/// `SigMsg` construction per BIP-341 (common signature message) with the
/// BIP-342 extension for script-path spends (tapleaf hash, key version,
/// code separator position). BIP-360 specifies the exact same procedure as
/// BIP-342 for P2MR outputs.
///
/// `spent_utxos` must contain the UTXO being spent by every input of `tx`,
/// in input order (BIP-341 commits to ALL input amounts and scriptPubKeys).
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if `input_index` is out of range,
/// `spent_utxos` does not match the input count, or an outpoint txid is
/// malformed.
pub fn compute_taproot_sighash(
    tx: &Transaction,
    input_index: usize,
    spent_utxos: &[Utxo],
    tapleaf_hash: &[u8; 32],
) -> Result<[u8; 32], ChainError> {
    if input_index >= tx.inputs.len() {
        return Err(ChainError::TransactionBuild(format!(
            "input index {input_index} out of range (tx has {} inputs)",
            tx.inputs.len()
        )));
    }
    if spent_utxos.len() != tx.inputs.len() {
        return Err(ChainError::TransactionBuild(format!(
            "BIP-341 sighash needs the spent UTXO of every input: {} inputs, {} UTXOs given",
            tx.inputs.len(),
            spent_utxos.len()
        )));
    }

    // sha_prevouts: all outpoints (txid in wire order || vout LE).
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    for input in &tx.inputs {
        prevouts.extend_from_slice(&outpoint_bytes(&input.txid)?);
        prevouts.extend_from_slice(&input.vout.to_le_bytes());
    }
    // sha_amounts: all spent output values (u64 LE).
    let mut amounts = Vec::with_capacity(spent_utxos.len() * 8);
    for utxo in spent_utxos {
        amounts.extend_from_slice(&utxo.value.to_le_bytes());
    }
    // sha_scriptpubkeys: compact_size(len) || scriptPubKey, per spent output.
    let mut spks = Vec::new();
    for utxo in spent_utxos {
        encode_varint(&mut spks, utxo.script_pubkey.len());
        spks.extend_from_slice(&utxo.script_pubkey);
    }
    // sha_sequences: all input sequences (u32 LE).
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for input in &tx.inputs {
        sequences.extend_from_slice(&input.sequence.to_le_bytes());
    }
    // sha_outputs: value LE || compact_size(len) || scriptPubKey, per output.
    let mut outputs = Vec::new();
    for output in &tx.outputs {
        outputs.extend_from_slice(&output.value.to_le_bytes());
        encode_varint(&mut outputs, output.script_pubkey.len());
        outputs.extend_from_slice(&output.script_pubkey);
    }

    let mut msg = Vec::with_capacity(206);
    msg.push(0x00); // epoch
    msg.push(0x00); // hash_type = SIGHASH_DEFAULT
    msg.extend_from_slice(&tx.version.to_le_bytes());
    msg.extend_from_slice(&tx.locktime.to_le_bytes());
    msg.extend_from_slice(&Sha256::digest(&prevouts));
    msg.extend_from_slice(&Sha256::digest(&amounts));
    msg.extend_from_slice(&Sha256::digest(&spks));
    msg.extend_from_slice(&Sha256::digest(&sequences));
    msg.extend_from_slice(&Sha256::digest(&outputs));
    msg.push(0x02); // spend_type: ext_flag 1 (script path), no annex
    #[allow(clippy::cast_possible_truncation)]
    msg.extend_from_slice(&(input_index as u32).to_le_bytes());
    // BIP-342 common signature message extension (script path).
    msg.extend_from_slice(tapleaf_hash);
    msg.push(0x00); // key_version
    msg.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // codesep_pos

    Ok(crate::address::tagged_hash(b"TapSighash", &msg))
}

/// Sign a P2MR transaction input with a BIP-340 Schnorr signature.
///
/// The spec-form leaf script is `<x-only pubkey> OP_CHECKSIG`, and in
/// tapscript `OP_CHECKSIG` verifies Schnorr signatures — the wallet's
/// secp256k1 secret key (or the ECDSA component of a hybrid key) signs the
/// BIP-341/342 sighash.
///
/// `spent_utxos` must contain the UTXO of every input, in input order.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if signing fails.
pub fn sign_p2mr_input(
    tx: &mut Transaction,
    input_index: usize,
    spent_utxos: &[Utxo],
    secret_key: &SecretKey,
    public_key: &PublicKey,
    merkle_proof: &MerkleProof,
) -> Result<(), ChainError> {
    let leaf_hash = crate::address::p2mr_leaf_hash(public_key)?;
    let sighash = compute_taproot_sighash(tx, input_index, spent_utxos, &leaf_hash)?;

    let signature = qw_crypto::schnorr::schnorr_sign_prehash(secret_key, &sighash)
        .map_err(|e| ChainError::TransactionBuild(format!("signing failed: {e}")))?;

    let witness = build_p2mr_witness(&signature, public_key, merkle_proof)?;

    // Flatten witness into the standard format: [stack items..., script, control_block]
    let mut witness_data: Vec<Vec<u8>> = witness.stack;
    witness_data.push(witness.script);
    witness_data.push(witness.control_block);

    tx.inputs[input_index].witness = witness_data;

    Ok(())
}

/// Double SHA-256, the hash used throughout Bitcoin (txid, sighash, …).
fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

/// Decode a display-order (big-endian) txid hex string into wire-order
/// (little-endian) 32 bytes, as required by the Bitcoin outpoint format.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if the string is not 32 bytes of hex.
fn outpoint_bytes(txid_hex: &str) -> Result<[u8; 32], ChainError> {
    let decoded = hex::decode(txid_hex)
        .map_err(|_| ChainError::TransactionBuild(format!("invalid txid hex: {txid_hex}")))?;
    let mut bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        ChainError::TransactionBuild(format!(
            "txid must be 32 bytes, got {}: {txid_hex}",
            decoded.len()
        ))
    })?;
    bytes.reverse(); // display (big-endian) -> wire (little-endian)
    Ok(bytes)
}

/// Write all inputs in wire format (outpoint + empty `scriptSig` + sequence).
///
/// `SegWit` spends carry their unlocking data in the witness, so the
/// `scriptSig` is always empty here. Shared by the legacy and full serializers.
fn write_inputs(buf: &mut Vec<u8>, inputs: &[TxInput]) -> Result<(), ChainError> {
    encode_varint(buf, inputs.len());
    for input in inputs {
        buf.extend_from_slice(&outpoint_bytes(&input.txid)?);
        buf.extend_from_slice(&input.vout.to_le_bytes());
        buf.push(0x00); // empty scriptSig (CompactSize 0)
        buf.extend_from_slice(&input.sequence.to_le_bytes());
    }
    Ok(())
}

/// Write all outputs in wire format (value + scriptPubKey).
fn write_outputs(buf: &mut Vec<u8>, outputs: &[TxOutput]) {
    encode_varint(buf, outputs.len());
    for output in outputs {
        buf.extend_from_slice(&output.value.to_le_bytes());
        encode_varint(buf, output.script_pubkey.len());
        buf.extend_from_slice(&output.script_pubkey);
    }
}

/// Serialize the legacy (non-witness) transaction encoding.
///
/// This is the exact byte sequence a transaction id commits to: version,
/// inputs (empty `scriptSig`), outputs and locktime — no marker/flag/witness.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if an input holds an invalid txid.
pub fn serialize_tx_legacy(tx: &Transaction) -> Result<Vec<u8>, ChainError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&tx.version.to_le_bytes());
    write_inputs(&mut buf, &tx.inputs)?;
    write_outputs(&mut buf, &tx.outputs);
    buf.extend_from_slice(&tx.locktime.to_le_bytes());
    Ok(buf)
}

/// Serialize the full transaction in BIP-144 `SegWit` wire format
/// (marker/flag + per-input witness stacks).
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if an input holds an invalid txid.
pub fn serialize_transaction(tx: &Transaction) -> Result<Vec<u8>, ChainError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&tx.version.to_le_bytes());
    buf.push(0x00); // SegWit marker
    buf.push(0x01); // SegWit flag
    write_inputs(&mut buf, &tx.inputs)?;
    write_outputs(&mut buf, &tx.outputs);
    // Witness: for each input, a CompactSize count then each item (len + bytes).
    for input in &tx.inputs {
        encode_varint(&mut buf, input.witness.len());
        for item in &input.witness {
            encode_varint(&mut buf, item.len());
            buf.extend_from_slice(item);
        }
    }
    buf.extend_from_slice(&tx.locktime.to_le_bytes());
    Ok(buf)
}

/// Compute the canonical transaction id: double-SHA256 of the legacy
/// serialization. The result is in internal byte order; use
/// [`txid_display_hex`] for the conventional reversed-hex string.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if an input holds an invalid txid.
pub fn compute_txid(tx: &Transaction) -> Result<[u8; 32], ChainError> {
    Ok(double_sha256(&serialize_tx_legacy(tx)?))
}

/// Format a txid digest as its conventional display string (reversed hex).
#[must_use]
pub fn txid_display_hex(txid: &[u8; 32]) -> String {
    let mut bytes = *txid;
    bytes.reverse();
    hex::encode(bytes)
}

/// Strict wire cursor for zero-unsafe Bitcoin transaction deserialization.
struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ChainError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ChainError::TransactionBuild("wire length overflow".into()))?;
        if end > self.data.len() {
            return Err(ChainError::TransactionBuild(format!(
                "unexpected EOF: need {len} bytes at offset {}, only {} remaining",
                self.pos,
                self.remaining()
            )));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, ChainError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16, ChainError> {
        let bytes: [u8; 2] = self
            .read_exact(2)?
            .try_into()
            .map_err(|_| ChainError::TransactionBuild("invalid u16 bytes".into()))?;
        Ok(u16::from_le_bytes(bytes))
    }

    fn read_u32_le(&mut self) -> Result<u32, ChainError> {
        let bytes: [u8; 4] = self
            .read_exact(4)?
            .try_into()
            .map_err(|_| ChainError::TransactionBuild("invalid u32 bytes".into()))?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_u64_le(&mut self) -> Result<u64, ChainError> {
        let bytes: [u8; 8] = self
            .read_exact(8)?
            .try_into()
            .map_err(|_| ChainError::TransactionBuild("invalid u64 bytes".into()))?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Read a strictly canonical Bitcoin `CompactSize` integer.
    fn read_varint(&mut self) -> Result<usize, ChainError> {
        let prefix = self.read_u8()?;
        let val: u64 = match prefix {
            0..=0xFC => u64::from(prefix),
            0xFD => {
                let v = u64::from(self.read_u16_le()?);
                if v < 0xFD {
                    return Err(ChainError::TransactionBuild(
                        "non-canonical CompactSize (0xFD prefix for value < 253)".into(),
                    ));
                }
                v
            }
            0xFE => {
                let v = u64::from(self.read_u32_le()?);
                if v <= 0xFFFF {
                    return Err(ChainError::TransactionBuild(
                        "non-canonical CompactSize (0xFE prefix for value <= 0xFFFF)".into(),
                    ));
                }
                v
            }
            0xFF => {
                let v = self.read_u64_le()?;
                if v <= 0xFFFF_FFFF {
                    return Err(ChainError::TransactionBuild(
                        "non-canonical CompactSize (0xFF prefix for value <= 0xFFFFFFFF)".into(),
                    ));
                }
                v
            }
        };
        let as_usize = usize::try_from(val)
            .map_err(|_| ChainError::TransactionBuild("CompactSize exceeds usize".into()))?;
        if as_usize > self.remaining() {
            return Err(ChainError::TransactionBuild(format!(
                "CompactSize length {as_usize} exceeds remaining {} wire bytes",
                self.remaining()
            )));
        }
        Ok(as_usize)
    }

    fn read_var_bytes(&mut self) -> Result<Vec<u8>, ChainError> {
        let len = self.read_varint()?;
        Ok(self.read_exact(len)?.to_vec())
    }
}

/// Deserialize a Bitcoin transaction from raw legacy or BIP-144 `SegWit` wire bytes.
///
/// Validates canonical `CompactSize` encodings, non-empty input/output lists,
/// `SegWit` marker/flag bytes, full input/output/witness structures, and rejects
/// trailing garbage bytes.
///
/// # Errors
/// Returns `ChainError::TransactionBuild` if the wire bytes are truncated,
/// non-canonical, or structurally malformed.
pub fn deserialize_transaction(data: &[u8]) -> Result<Transaction, ChainError> {
    if data.len() < 10 {
        return Err(ChainError::TransactionBuild("data too short".into()));
    }

    let mut reader = WireReader::new(data);
    let version = reader.read_u32_le()?;

    // Detect BIP-144 SegWit marker (0x00) + flag (0x01)
    let has_witness = if reader.peek() == Some(0x00) {
        let _marker = reader.read_u8()?;
        let flag = reader.read_u8()?;
        if flag != 0x01 {
            return Err(ChainError::TransactionBuild(format!(
                "invalid SegWit flag byte {flag:#04x} (expected 0x01)"
            )));
        }
        true
    } else {
        false
    };

    let input_count = reader.read_varint()?;
    if input_count == 0 {
        return Err(ChainError::TransactionBuild(
            "transaction must contain at least one input".into(),
        ));
    }
    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let mut txid_bytes: [u8; 32] = reader
            .read_exact(32)?
            .try_into()
            .map_err(|_| ChainError::TransactionBuild("invalid outpoint txid".into()))?;
        txid_bytes.reverse(); // wire (little-endian) -> display (big-endian)
        let vout = reader.read_u32_le()?;
        let _script_sig = reader.read_var_bytes()?;
        let sequence = reader.read_u32_le()?;
        inputs.push(TxInput {
            txid: hex::encode(txid_bytes),
            vout,
            witness: Vec::new(),
            sequence,
        });
    }

    let output_count = reader.read_varint()?;
    if output_count == 0 {
        return Err(ChainError::TransactionBuild(
            "transaction must contain at least one output".into(),
        ));
    }
    let mut outputs = Vec::with_capacity(output_count);
    for _ in 0..output_count {
        let value = reader.read_u64_le()?;
        let script_pubkey = reader.read_var_bytes()?;
        outputs.push(TxOutput {
            value,
            script_pubkey,
        });
    }

    if has_witness {
        for input in &mut inputs {
            let stack_len = reader.read_varint()?;
            let mut stack = Vec::with_capacity(stack_len);
            for _ in 0..stack_len {
                stack.push(reader.read_var_bytes()?);
            }
            input.witness = stack;
        }
    }

    let locktime = reader.read_u32_le()?;
    if reader.remaining() != 0 {
        return Err(ChainError::TransactionBuild(format!(
            "unexpected {} trailing byte(s) after transaction locktime",
            reader.remaining()
        )));
    }

    Ok(Transaction {
        version,
        inputs,
        outputs,
        locktime,
    })
}

/// Encode a Bitcoin `CompactSize` (varint) length prefix.
#[allow(clippy::cast_possible_truncation)]
fn encode_varint(buf: &mut Vec<u8>, value: usize) {
    let v = value as u64;
    if v < 0xFD {
        buf.push(v as u8);
    } else if v <= 0xFFFF {
        buf.push(0xFD);
        buf.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= 0xFFFF_FFFF {
        buf.push(0xFE);
        buf.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        buf.push(0xFF);
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::generate_p2mr_address;
    use qw_common::algorithm::Algorithm;
    use qw_common::types::PublicKey;
    use qw_crypto::provider::CryptoProvider;
    use qw_crypto::provider::ecdsa::EcdsaProvider;

    fn test_pubkey() -> PublicKey {
        // Compressed SEC1 secp256k1 key (only secp256k1-capable keys can back
        // a spendable P2MR leaf — see `p2mr_xonly_key`).
        let mut bytes = vec![0x02];
        bytes.extend_from_slice(&[0x42; 32]);
        PublicKey {
            algorithm: Algorithm::EcdsaSecp256k1,
            bytes,
        }
    }

    fn make_utxo(txid: &str, vout: u32, value: u64) -> Utxo {
        Utxo {
            txid: txid.to_string(),
            vout,
            value,
            script_pubkey: vec![0x52, 0x20, 0x00],
        }
    }

    // ── Transaction serialization roundtrip ──────────────────────────

    #[test]
    fn serialize_deserialize_preserves_version_and_locktime() {
        let dest = generate_p2mr_address(&test_pubkey(), "tb").unwrap();
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "ab".repeat(32),
                vout: 0,
                witness: vec![],
                sequence: 0xFFFF_FFFE,
            }],
            outputs: vec![TxOutput {
                value: 100_000,
                script_pubkey: build_p2mr_script_pubkey(&dest.merkle_root),
            }],
            locktime: 42,
        };
        let raw = serialize_transaction(&tx).unwrap();
        let restored = deserialize_transaction(&raw).unwrap();
        assert_eq!(restored.version, 2);
        assert_eq!(restored.locktime, 42);
        assert_eq!(restored.inputs.len(), 1);
        assert_eq!(restored.inputs[0].txid, tx.inputs[0].txid);
        assert_eq!(restored.outputs.len(), 1);
        assert_eq!(restored.outputs[0].value, 100_000);
    }

    // ── Exact wire serialization + canonical txid ────────────────────

    /// Reverse a hex string's bytes (display txid <-> wire txid).
    fn rev_hex(h: &str) -> String {
        let mut b = hex::decode(h).unwrap();
        b.reverse();
        hex::encode(b)
    }

    /// The two-input unsigned transaction worked example from BIP-143.
    /// `TxInput.txid` holds the display (big-endian) form, so we reverse the
    /// wire-order outpoint txids quoted in the BIP.
    fn bip143_unsigned_tx() -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![
                TxInput {
                    txid: rev_hex(
                        "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
                    ),
                    vout: 0,
                    witness: vec![],
                    sequence: 0xffff_ffee,
                },
                TxInput {
                    txid: rev_hex(
                        "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
                    ),
                    vout: 1,
                    witness: vec![],
                    sequence: 0xffff_ffff,
                },
            ],
            outputs: vec![
                TxOutput {
                    value: 112_340_000,
                    script_pubkey: hex::decode(
                        "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac",
                    )
                    .unwrap(),
                },
                TxOutput {
                    value: 223_450_000,
                    script_pubkey: hex::decode(
                        "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac",
                    )
                    .unwrap(),
                },
            ],
            locktime: 17,
        }
    }

    #[test]
    fn serialize_tx_legacy_matches_bip143_vector() {
        let raw = serialize_tx_legacy(&bip143_unsigned_tx()).unwrap();
        assert_eq!(
            hex::encode(raw),
            "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
        );
    }

    #[test]
    fn compute_txid_matches_independent_double_sha256() {
        // serialize_tx_legacy is verified byte-exact against the BIP-143 spec
        // above. The txid below was computed independently of this code with
        // `openssl dgst -sha256` applied twice to those exact bytes, then
        // byte-reversed. This pins compute_txid AND txid_display_hex.
        let txid = txid_display_hex(&compute_txid(&bip143_unsigned_tx()).unwrap());
        assert_eq!(
            txid,
            "3335ffae0df20c5407e8de12b49405c8e912371f00fe4132bfaf95ad49c40243"
        );
    }

    #[test]
    fn txid_ignores_witness_data() {
        // The defining property of a SegWit txid: it commits to the legacy
        // (non-witness) serialization only, so adding witness data must not
        // change it. This proves compute_txid uses serialize_tx_legacy.
        let mut tx = bip143_unsigned_tx();
        let before = compute_txid(&tx).unwrap();
        tx.inputs[0].witness = vec![vec![0xab; 72], vec![0xcd; 33]];
        let after = compute_txid(&tx).unwrap();
        assert_eq!(before, after, "txid must not commit to witness data");
    }

    #[test]
    fn serialize_rejects_invalid_txid() {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "not-hex".into(),
                vout: 0,
                witness: vec![],
                sequence: 0xffff_ffff,
            }],
            outputs: vec![],
            locktime: 0,
        };
        assert!(serialize_tx_legacy(&tx).is_err());
    }

    // ── Fee calculation ─────────────────────────────────────────────

    #[test]
    fn fee_calculation_increases_with_inputs() {
        let fee_1 = calculate_fee(1, 2, 3309, 10);
        let fee_2 = calculate_fee(2, 2, 3309, 10);
        assert!(fee_2 > fee_1, "more inputs should cost more");
    }

    #[test]
    fn fee_calculation_scales_with_rate() {
        let fee_low = calculate_fee(1, 2, 3309, 1);
        let fee_high = calculate_fee(1, 2, 3309, 100);
        assert!(fee_high > fee_low);
        // Should be approximately 100x
        assert!(fee_high >= fee_low * 90);
    }

    // ── Insufficient funds ──────────────────────────────────────────

    #[test]
    fn build_tx_insufficient_funds() {
        let pk = test_pubkey();
        let dest = generate_p2mr_address(&pk, "tb").unwrap();
        let change = generate_p2mr_address(&pk, "tb").unwrap();

        let utxos = vec![make_utxo(
            "0000000000000000000000000000000000000000000000000000000000000001",
            0,
            1000, // only 1000 sats
        )];

        let params = P2mrTxParams {
            utxos: &utxos,
            destination: &dest,
            amount: 1_000_000, // 0.01 BTC — way more than available
            change_address: &change,
            fee_rate_sat_per_vbyte: 10,
        };

        let result = build_unsigned_transaction(&params);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ChainError::InsufficientFunds { .. }
        ));
    }

    // ── No UTXOs ────────────────────────────────────────────────────

    #[test]
    fn build_tx_no_utxos() {
        let pk = test_pubkey();
        let dest = generate_p2mr_address(&pk, "tb").unwrap();
        let change = generate_p2mr_address(&pk, "tb").unwrap();

        let params = P2mrTxParams {
            utxos: &[],
            destination: &dest,
            amount: 100_000,
            change_address: &change,
            fee_rate_sat_per_vbyte: 10,
        };

        assert!(build_unsigned_transaction(&params).is_err());
    }

    // ── Successful transaction build ────────────────────────────────

    #[test]
    fn build_tx_with_change() {
        let pk = test_pubkey();
        let dest = generate_p2mr_address(&pk, "tb").unwrap();
        let change = generate_p2mr_address(&pk, "tb").unwrap();

        let utxos = vec![make_utxo(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0,
            10_000_000, // 0.1 BTC
        )];

        let params = P2mrTxParams {
            utxos: &utxos,
            destination: &dest,
            amount: 1_000_000,
            change_address: &change,
            fee_rate_sat_per_vbyte: 10,
        };

        let tx = build_unsigned_transaction(&params).unwrap();
        assert_eq!(tx.version, 2);
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 2); // destination + change
        assert_eq!(tx.outputs[0].value, 1_000_000);

        // Change should be total - amount - fee
        let fee = calculate_fee(1, 2, 3309, 10);
        assert_eq!(tx.outputs[1].value, 10_000_000 - 1_000_000 - fee);
    }

    // ── Dust change omitted ─────────────────────────────────────────

    #[test]
    fn build_tx_dust_change_omitted() {
        let pk = test_pubkey();
        let dest = generate_p2mr_address(&pk, "tb").unwrap();
        let change = generate_p2mr_address(&pk, "tb").unwrap();

        let fee = calculate_fee(1, 2, 3309, 1);
        // Set UTXO value so change would be exactly dust (< 546)
        let utxo_value = 100_000 + fee + 100; // 100 sats change (dust)

        let utxos = vec![make_utxo(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            0,
            utxo_value,
        )];

        let params = P2mrTxParams {
            utxos: &utxos,
            destination: &dest,
            amount: 100_000,
            change_address: &change,
            fee_rate_sat_per_vbyte: 1,
        };

        let tx = build_unsigned_transaction(&params).unwrap();
        assert_eq!(tx.outputs.len(), 1); // no change output
    }

    // ── Sighash determinism ─────────────────────────────────────────

    #[test]
    fn sighash_is_deterministic() {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "aa".repeat(32),
                vout: 0,
                witness: vec![],
                sequence: 0xFFFF_FFFF,
            }],
            outputs: vec![TxOutput {
                value: 100_000,
                script_pubkey: vec![0x52, 0x20],
            }],
            locktime: 0,
        };

        let utxo = Utxo {
            txid: "aa".repeat(32),
            vout: 0,
            value: 200_000,
            script_pubkey: vec![0x52, 0x20],
        };

        let hash1 =
            compute_taproot_sighash(&tx, 0, std::slice::from_ref(&utxo), &[0x42; 32]).unwrap();
        let hash2 =
            compute_taproot_sighash(&tx, 0, std::slice::from_ref(&utxo), &[0x42; 32]).unwrap();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn sighash_changes_with_different_values() {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "aa".repeat(32),
                vout: 0,
                witness: vec![],
                sequence: 0xFFFF_FFFF,
            }],
            outputs: vec![TxOutput {
                value: 100_000,
                script_pubkey: vec![0x52, 0x20],
            }],
            locktime: 0,
        };

        let utxo_a = Utxo {
            txid: "aa".repeat(32),
            vout: 0,
            value: 200_000,
            script_pubkey: vec![0x52, 0x20],
        };
        let utxo_b = Utxo {
            value: 300_000,
            ..utxo_a.clone()
        };

        let hash1 = compute_taproot_sighash(&tx, 0, &[utxo_a], &[0x42; 32]).unwrap();
        let hash2 = compute_taproot_sighash(&tx, 0, &[utxo_b], &[0x42; 32]).unwrap();
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn taproot_sighash_matches_independent_computation() {
        // Independently computed with python3 hashlib (2026-07-21) implementing
        // BIP-341 SigMsg (SIGHASH_DEFAULT, script path) + tagged TapSighash:
        //   tx: version 2, locktime 0; 1 input (txid "aa"*32, vout 0,
        //   sequence 0xFFFFFFFF); 1 output (100_000 sats, spk [0x52, 0x20]);
        //   spent UTXO (200_000 sats, spk [0x52, 0x20]); tapleaf [0x42; 32].
        // Result: bc78233339e0cd08fed1f9f9e67feb872745e2806c6138c46d488ce1ba54c9df
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "aa".repeat(32),
                vout: 0,
                witness: vec![],
                sequence: 0xFFFF_FFFF,
            }],
            outputs: vec![TxOutput {
                value: 100_000,
                script_pubkey: vec![0x52, 0x20],
            }],
            locktime: 0,
        };
        let utxo = Utxo {
            txid: "aa".repeat(32),
            vout: 0,
            value: 200_000,
            script_pubkey: vec![0x52, 0x20],
        };
        let sighash = compute_taproot_sighash(&tx, 0, &[utxo], &[0x42; 32]).unwrap();
        let expected: [u8; 32] =
            hex::decode("bc78233339e0cd08fed1f9f9e67feb872745e2806c6138c46d488ce1ba54c9df")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(sighash, expected);
    }

    // ── Sign and verify integration ─────────────────────────────────

    #[test]
    fn sign_p2mr_input_produces_witness() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();

        let addr = generate_p2mr_address(&kp.public_key, "tb").unwrap();

        let utxo = Utxo {
            txid: "cc".repeat(32),
            vout: 0,
            value: 1_000_000,
            script_pubkey: build_p2mr_script_pubkey(&addr.merkle_root),
        };

        let dest = generate_p2mr_address(&test_pubkey(), "tb").unwrap();

        let params = P2mrTxParams {
            utxos: std::slice::from_ref(&utxo),
            destination: &dest,
            amount: 500_000,
            change_address: &addr,
            fee_rate_sat_per_vbyte: 10,
        };

        let mut tx = build_unsigned_transaction(&params).unwrap();

        let (_root, proof) = crate::address::default_p2mr_tree(&kp.public_key).unwrap();

        sign_p2mr_input(
            &mut tx,
            0,
            std::slice::from_ref(&utxo),
            &kp.secret_key,
            &kp.public_key,
            &proof,
        )
        .unwrap();

        // Witness should have 3 items: [signature, script, control_block]
        assert_eq!(tx.inputs[0].witness.len(), 3);
        // BIP-340 Schnorr signature: exactly 64 bytes (SIGHASH_DEFAULT has no
        // sighash-type suffix).
        assert_eq!(tx.inputs[0].witness[0].len(), 64);
        assert_eq!(tx.inputs[0].witness[1].len(), 34); // leaf script
        assert_eq!(tx.inputs[0].witness[2].len(), 33); // control block (depth-1: 1B version + 32B sibling)

        // The Schnorr signature must verify against the wallet's x-only key
        // and an independently recomputed sighash.
        let leaf_hash = crate::address::p2mr_leaf_hash(&kp.public_key).unwrap();
        let sighash =
            compute_taproot_sighash(&tx, 0, std::slice::from_ref(&utxo), &leaf_hash).unwrap();
        let xonly = crate::address::p2mr_xonly_key(&kp.public_key).unwrap();
        let sig: [u8; 64] = tx.inputs[0].witness[0].clone().try_into().unwrap();
        assert!(qw_crypto::schnorr::schnorr_verify_prehash(
            &xonly, &sighash, &sig
        ));
    }

    // ── Sign with invalid input index ───────────────────────────────

    #[test]
    fn sign_invalid_input_index() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();

        let mut tx = Transaction {
            version: 2,
            inputs: vec![],
            outputs: vec![],
            locktime: 0,
        };

        let utxo = make_utxo("aa".repeat(32).as_str(), 0, 100_000);
        let (_root, proof) = crate::address::default_p2mr_tree(&kp.public_key).unwrap();

        let result = sign_p2mr_input(
            &mut tx,
            0, // no inputs exist
            &[utxo],
            &kp.secret_key,
            &kp.public_key,
            &proof,
        );
        assert!(result.is_err());
    }

    // ── Full wire deserialization roundtrip & malformed rejection ────

    #[test]
    fn deserialize_segwit_and_legacy_roundtrip_all_fields() {
        let provider = EcdsaProvider;
        let kp = provider.generate_keypair().unwrap();
        let addr = generate_p2mr_address(&kp.public_key, "tb").unwrap();
        let dest = generate_p2mr_address(&test_pubkey(), "tb").unwrap();

        let first_utxo = Utxo {
            txid: "11".repeat(32),
            vout: 0,
            value: 800_000,
            script_pubkey: build_p2mr_script_pubkey(&addr.merkle_root),
        };
        let second_utxo = Utxo {
            txid: "22".repeat(32),
            vout: 3,
            value: 400_000,
            script_pubkey: build_p2mr_script_pubkey(&addr.merkle_root),
        };
        let utxos = vec![first_utxo, second_utxo];
        let params = P2mrTxParams {
            utxos: &utxos,
            destination: &dest,
            amount: 900_000,
            change_address: &addr,
            fee_rate_sat_per_vbyte: 10,
        };
        let mut tx = build_unsigned_transaction(&params).unwrap();
        tx.locktime = 875_000;
        let (_root, proof) = crate::address::default_p2mr_tree(&kp.public_key).unwrap();
        sign_p2mr_input(&mut tx, 0, &utxos, &kp.secret_key, &kp.public_key, &proof).unwrap();
        sign_p2mr_input(&mut tx, 1, &utxos, &kp.secret_key, &kp.public_key, &proof).unwrap();

        // 1. Full BIP-144 SegWit roundtrip
        let wire = serialize_transaction(&tx).unwrap();
        let decoded = deserialize_transaction(&wire).unwrap();
        assert_eq!(decoded.version, tx.version);
        assert_eq!(decoded.locktime, tx.locktime);
        assert_eq!(decoded.inputs.len(), 2);
        assert_eq!(decoded.outputs.len(), tx.outputs.len());
        for (a, b) in decoded.inputs.iter().zip(tx.inputs.iter()) {
            assert_eq!(a.txid, b.txid);
            assert_eq!(a.vout, b.vout);
            assert_eq!(a.sequence, b.sequence);
            assert_eq!(a.witness, b.witness);
        }
        for (a, b) in decoded.outputs.iter().zip(tx.outputs.iter()) {
            assert_eq!(a.value, b.value);
            assert_eq!(a.script_pubkey, b.script_pubkey);
        }
        assert_eq!(serialize_transaction(&decoded).unwrap(), wire);
        assert_eq!(compute_txid(&decoded).unwrap(), compute_txid(&tx).unwrap());

        // 2. Legacy (non-witness) roundtrip
        let legacy = serialize_tx_legacy(&tx).unwrap();
        let decoded_legacy = deserialize_transaction(&legacy).unwrap();
        assert_eq!(decoded_legacy.inputs.len(), 2);
        assert!(decoded_legacy.inputs.iter().all(|i| i.witness.is_empty()));
        assert_eq!(
            compute_txid(&decoded_legacy).unwrap(),
            compute_txid(&tx).unwrap()
        );
    }

    #[test]
    fn deserialize_rejects_malformed_wire_inputs() {
        let addr = generate_p2mr_address(&test_pubkey(), "tb").unwrap();
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                txid: "aa".repeat(32),
                vout: 1,
                witness: vec![vec![0xDE, 0xAD]],
                sequence: 0xFFFF_FFFF,
            }],
            outputs: vec![TxOutput {
                value: 50_000,
                script_pubkey: build_p2mr_script_pubkey(&addr.merkle_root),
            }],
            locktime: 0,
        };
        let wire = serialize_transaction(&tx).unwrap();

        // 1. Truncated buffer
        assert!(deserialize_transaction(&wire[..wire.len() - 1]).is_err());

        // 2. Trailing garbage bytes
        let mut trailing = wire.clone();
        trailing.push(0x00);
        assert!(deserialize_transaction(&trailing).is_err());

        // 3. Invalid SegWit flag byte (0x00, 0x02 instead of 0x00, 0x01)
        let mut bad_flag = wire.clone();
        bad_flag[5] = 0x02;
        assert!(deserialize_transaction(&bad_flag).is_err());

        // 4. Non-canonical CompactSize (0xFD 0x01 0x00 for input count 1)
        let mut non_canonical = vec![0x02, 0x00, 0x00, 0x00, 0xFD, 0x01, 0x00];
        non_canonical.extend_from_slice(&[0u8; 60]);
        assert!(deserialize_transaction(&non_canonical).is_err());

        // 5. Absurd CompactSize claiming gigabytes (must fail without OOM)
        let mut huge_len = vec![0x02, 0x00, 0x00, 0x00, 0xFE, 0xFF, 0xFF, 0xFF, 0x7F];
        huge_len.extend_from_slice(&[0u8; 20]);
        assert!(deserialize_transaction(&huge_len).is_err());

        // 6. Zero outputs rejected
        let mut zero_outputs = vec![0x02, 0x00, 0x00, 0x00, 0x01];
        zero_outputs.extend_from_slice(&[0x11; 32]);
        zero_outputs.extend_from_slice(&0u32.to_le_bytes());
        zero_outputs.push(0x00); // empty scriptSig
        zero_outputs.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        zero_outputs.push(0x00); // 0 outputs
        zero_outputs.extend_from_slice(&0u32.to_le_bytes());
        assert!(deserialize_transaction(&zero_outputs).is_err());
    }
}
