//! Reproducible PQC signature & Bitcoin migration cost benchmarks.
//!
//! Runs real keygen/sign/verify operations across classical baselines (ECDSA,
//! BIP-340 Schnorr) and NIST post-quantum standards (ML-DSA / FIPS 204,
//! FN-DSA / FIPS 206 draft, SLH-DSA / FIPS 205, Hybrid ECDSA+ML-DSA-65), then
//! computes exact SegWit-discounted P2MR (depth-1) transaction virtual sizes,
//! fee budgets, per-block throughput, and full-network migration days.

use std::fmt::Write as _;
use std::time::Instant;

use serde::Serialize;

use qw_common::algorithm::Algorithm;
use qw_crypto::provider::CryptoProvider;
use qw_crypto::registry::ProviderRegistry;
use qw_crypto::schnorr::{schnorr_sign_prehash, schnorr_verify_prehash};

/// Non-witness base size (bytes) of a 1-in-2-out `SegWit` v2 P2MR transaction:
/// version (4) + input count (1) + outpoint (36) + scriptSig (1) + sequence (4)
/// + output count (1) + 2 * (value 8 + len 1 + P2MR scriptPubKey 34) + locktime (4) = 137 B.
const BASE_TX_BYTES: u64 = 137;

/// `SegWit` marker + flag + witness stack count overhead (bytes, discounted 1/4).
const WITNESS_HEADER_BYTES: u64 = 3;

/// BIP-360 Draft v0.12.1 depth-1 control block size: 1B `leaf_version` + 32B sibling.
const DEPTH1_CONTROL_BLOCK_BYTES: u64 = 33;

/// Max Bitcoin block virtual size (4,000,000 weight units / 4).
const BLOCK_MAX_VBYTES: u64 = 1_000_000;

/// Average Bitcoin blocks per day (144 blocks/day).
const BLOCKS_PER_DAY: f64 = 144.0;

/// Illustrative network-scale exposed UTXO count (10M outputs) for backlog projection.
const ILLUSTRATIVE_EXPOSED_UTXOS: f64 = 10_000_000.0;

/// Measured metrics for a single signature scheme.
#[derive(Debug, Clone, Serialize)]
pub struct AlgoBenchmarkRow {
    pub name: String,
    pub standard: String,
    pub family: String,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub estimated_p2mr_witness_bytes: u64,
    pub estimated_1in2out_vbytes: u64,
    pub fee_10_sat_vb: u64,
    pub fee_50_sat_vb: u64,
    pub fee_100_sat_vb: u64,
    pub max_tx_per_block: u64,
    pub days_for_10m_utxos_full_blocks: f64,
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
    pub iterations: usize,
}

/// Complete benchmark report.
#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub iterations_fast: usize,
    pub iterations_slow_hash: usize,
    pub base_tx_bytes: u64,
    pub control_block_bytes: u64,
    pub rows: Vec<AlgoBenchmarkRow>,
}

/// Compute SegWit-discounted 1-in-2-out P2MR (depth-1) vsize from witness size.
///
/// Bitcoin weight formula: `weight = base * 4 + witness`, `vsize = ceil(weight / 4)`.
#[must_use]
pub const fn estimate_p2mr_vbytes(pk_bytes: usize, sig_bytes: usize) -> (u64, u64) {
    // Leaf script commits to pubkey (or pubkey hash for large PQC keys; we include
    // the full pubkey in witness/script because verification requires the raw pubkey
    // bytes on-chain) + opcode overhead (~4B) + depth-1 control block (33B) + sig.
    let witness_bytes = WITNESS_HEADER_BYTES
        + DEPTH1_CONTROL_BLOCK_BYTES
        + (pk_bytes as u64)
        + (sig_bytes as u64)
        + 8; // varint length prefixes + leaf opcodes
    let weight = BASE_TX_BYTES * 4 + witness_bytes;
    let vbytes = weight.div_ceil(4);
    (witness_bytes, vbytes)
}

struct MeasuredTimings {
    pk_bytes: usize,
    sig_bytes: usize,
    keygen_ms: f64,
    sign_ms: f64,
    verify_ms: f64,
    iterations: usize,
}

#[allow(clippy::cast_precision_loss)]
fn build_row(name: &str, standard: &str, family: &str, m: &MeasuredTimings) -> AlgoBenchmarkRow {
    let (witness_bytes, vbytes) = estimate_p2mr_vbytes(m.pk_bytes, m.sig_bytes);
    let max_tx_per_block = BLOCK_MAX_VBYTES / vbytes.max(1);
    let days_for_10m = ILLUSTRATIVE_EXPOSED_UTXOS / (max_tx_per_block as f64 * BLOCKS_PER_DAY);

    AlgoBenchmarkRow {
        name: name.to_string(),
        standard: standard.to_string(),
        family: family.to_string(),
        public_key_bytes: m.pk_bytes,
        signature_bytes: m.sig_bytes,
        estimated_p2mr_witness_bytes: witness_bytes,
        estimated_1in2out_vbytes: vbytes,
        fee_10_sat_vb: vbytes * 10,
        fee_50_sat_vb: vbytes * 50,
        fee_100_sat_vb: vbytes * 100,
        max_tx_per_block,
        days_for_10m_utxos_full_blocks: (days_for_10m * 10.0).round() / 10.0,
        keygen_ms: (m.keygen_ms * 1000.0).round() / 1000.0,
        sign_ms: (m.sign_ms * 1000.0).round() / 1000.0,
        verify_ms: (m.verify_ms * 1000.0).round() / 1000.0,
        iterations: m.iterations,
    }
}

#[allow(clippy::cast_precision_loss)]
fn bench_provider(
    provider: &dyn CryptoProvider,
    name: &str,
    standard: &str,
    family: &str,
    iterations: usize,
) -> Result<AlgoBenchmarkRow, String> {
    let msg = b"QNexora BIP-360/BIP-362 benchmark sighash preimage (32 bytes)!!";
    let iters = iterations.max(1);

    let t0 = Instant::now();
    let mut kp = provider
        .generate_keypair()
        .map_err(|e| format!("{name} keygen failed: {e}"))?;
    for _ in 1..iters {
        kp = provider
            .generate_keypair()
            .map_err(|e| format!("{name} keygen failed: {e}"))?;
    }
    let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let t1 = Instant::now();
    let mut sig = provider
        .sign(&kp.secret_key, msg)
        .map_err(|e| format!("{name} sign failed: {e}"))?;
    for _ in 1..iters {
        sig = provider
            .sign(&kp.secret_key, msg)
            .map_err(|e| format!("{name} sign failed: {e}"))?;
    }
    let sign_ms = t1.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let t2 = Instant::now();
    for _ in 0..iters {
        let ok = provider
            .verify(&kp.public_key, msg, &sig)
            .map_err(|e| format!("{name} verify failed: {e}"))?;
        if !ok {
            return Err(format!("{name} self-verification failed"));
        }
    }
    let verify_ms = t2.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    Ok(build_row(
        name,
        standard,
        family,
        &MeasuredTimings {
            pk_bytes: kp.public_key.bytes.len(),
            sig_bytes: sig.bytes.len(),
            keygen_ms,
            sign_ms,
            verify_ms,
            iterations: iters,
        },
    ))
}

#[allow(clippy::cast_precision_loss)]
fn bench_bip340_schnorr(
    registry: &ProviderRegistry,
    iterations: usize,
) -> Result<AlgoBenchmarkRow, String> {
    let ecdsa = registry
        .get(Algorithm::EcdsaSecp256k1)
        .map_err(|e| e.to_string())?;
    let iters = iterations.max(1);
    let prehash = [0x42u8; 32];

    let t0 = Instant::now();
    let mut kp = ecdsa.generate_keypair().map_err(|e| e.to_string())?;
    for _ in 1..iters {
        kp = ecdsa.generate_keypair().map_err(|e| e.to_string())?;
    }
    let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let xonly: [u8; 32] = kp.public_key.bytes[1..33]
        .try_into()
        .map_err(|_| "invalid compressed secp256k1 key".to_string())?;

    let t1 = Instant::now();
    let mut sig = schnorr_sign_prehash(&kp.secret_key, &prehash).map_err(|e| e.to_string())?;
    for _ in 1..iters {
        sig = schnorr_sign_prehash(&kp.secret_key, &prehash).map_err(|e| e.to_string())?;
    }
    let sign_ms = t1.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let t2 = Instant::now();
    for _ in 0..iters {
        if !schnorr_verify_prehash(&xonly, &prehash, &sig) {
            return Err("BIP-340 Schnorr verify failed".into());
        }
    }
    let verify_ms = t2.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    Ok(build_row(
        "BIP-340 Schnorr (baseline)",
        "BIP-340 / BIP-360 v0.12.1",
        "Classic ECC",
        &MeasuredTimings {
            pk_bytes: 32,
            sig_bytes: 64,
            keygen_ms,
            sign_ms,
            verify_ms,
            iterations: iters,
        },
    ))
}

/// Run the benchmark suite across classical + NIST PQC + Hybrid schemes.
///
/// `iterations_fast`: iterations for fast algorithms (Schnorr, ECDSA, ML-DSA, FN-DSA, Hybrid).
/// `iterations_slow_hash`: iterations for SLH-DSA-s; pass `0` to skip slow
/// stateless hash signatures (useful for fast debug smoke tests).
///
/// # Errors
/// Returns an error if any crypto provider fails to initialize or self-verify.
pub fn run_benchmarks(
    iterations_fast: usize,
    iterations_slow_hash: usize,
) -> Result<BenchmarkReport, String> {
    let registry = ProviderRegistry::with_defaults().map_err(|e| e.to_string())?;
    let mut rows = Vec::new();

    rows.push(bench_bip340_schnorr(&registry, iterations_fast)?);

    let specs: &[(Algorithm, &str, &str, &str, usize)] = &[
        (
            Algorithm::EcdsaSecp256k1,
            "ECDSA secp256k1 (baseline)",
            "Legacy BTC",
            "Classic ECC",
            iterations_fast,
        ),
        (
            Algorithm::MlDsa44,
            "ML-DSA-44",
            "NIST FIPS 204 (L2)",
            "Lattice",
            iterations_fast,
        ),
        (
            Algorithm::MlDsa65,
            "ML-DSA-65",
            "NIST FIPS 204 (L3)",
            "Lattice",
            iterations_fast,
        ),
        (
            Algorithm::MlDsa87,
            "ML-DSA-87",
            "NIST FIPS 204 (L5)",
            "Lattice",
            iterations_fast,
        ),
        (
            Algorithm::FnDsa512,
            "FN-DSA-512 (Falcon)",
            "NIST FIPS 206 draft (L1)",
            "NTRU Lattice",
            iterations_fast,
        ),
        (
            Algorithm::FnDsa1024,
            "FN-DSA-1024 (Falcon)",
            "NIST FIPS 206 draft (L5)",
            "NTRU Lattice",
            iterations_fast,
        ),
        (
            Algorithm::SlhDsaSha2128s,
            "SLH-DSA-SHA2-128s",
            "NIST FIPS 205 (L1)",
            "Hash-Based",
            iterations_slow_hash,
        ),
        (
            Algorithm::SlhDsaSha2256s,
            "SLH-DSA-SHA2-256s",
            "NIST FIPS 205 (L5)",
            "Hash-Based",
            iterations_slow_hash,
        ),
        (
            Algorithm::HybridEcdsaMlDsa65,
            "Hybrid ECDSA + ML-DSA-65",
            "Transition Hybrid",
            "ECC + Lattice",
            iterations_fast,
        ),
    ];

    for &(algo, name, std_label, family, iters) in specs {
        if iters == 0 {
            continue;
        }
        let provider = registry.get(algo).map_err(|e| e.to_string())?;
        rows.push(bench_provider(provider, name, std_label, family, iters)?);
    }

    Ok(BenchmarkReport {
        iterations_fast: iterations_fast.max(1),
        iterations_slow_hash,
        base_tx_bytes: BASE_TX_BYTES,
        control_block_bytes: DEPTH1_CONTROL_BLOCK_BYTES,
        rows,
    })
}

/// Render a [`BenchmarkReport`] as Markdown tables suitable for technical posts
/// and grant applications.
#[must_use]
pub fn render_benchmark_markdown(report: &BenchmarkReport) -> String {
    let mut md = String::with_capacity(4096);
    let _ = writeln!(
        md,
        "# Bitcoin Post-Quantum Signature & Migration Cost Benchmark"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- Engine: QNexora `qw-crypto` (pure Rust, audited crate bindings: `k256`, `fips204`, `fips205`, `fn-dsa`)"
    );
    let _ = writeln!(
        md,
        "- Transaction model: 1-in-2-out SegWit v2 / BIP-360 Draft v0.12.1 depth-1 P2MR \
         (`base = {} B`, `control_block = {} B`, SegWit 1/4 witness discount)",
        report.base_tx_bytes, report.control_block_bytes
    );
    let _ = writeln!(
        md,
        "- Iterations: {} (fast schemes) / {} (SLH-DSA-s hash schemes)",
        report.iterations_fast, report.iterations_slow_hash
    );
    let _ = writeln!(md);

    let _ = writeln!(md, "## 1. Cryptographic Sizes & Local Latency");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Scheme | Standard | Family | PubKey (B) | Sig (B) | Keygen (ms) | Sign (ms) | Verify (ms) |"
    );
    let _ = writeln!(md, "|---|---|---|---:|---:|---:|---:|---:|");
    for r in &report.rows {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {:.3} | {:.3} | {:.3} |",
            r.name,
            r.standard,
            r.family,
            r.public_key_bytes,
            r.signature_bytes,
            r.keygen_ms,
            r.sign_ms,
            r.verify_ms
        );
    }
    let _ = writeln!(md);

    let _ = writeln!(
        md,
        "## 2. Bitcoin Block-Space & Migration Fee Impact (1-in-2-out P2MR)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Scheme | Witness (B) | Est. vsize (vB) | Fee @10 sat/vB | Fee @50 sat/vB | Fee @100 sat/vB | Max tx/block | Days for 10M UTXOs (100% blocks) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|");
    for r in &report.rows {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} sats | {} sats | {} sats | {} | {:.1} d |",
            r.name,
            r.estimated_p2mr_witness_bytes,
            r.estimated_1in2out_vbytes,
            r.fee_10_sat_vb,
            r.fee_50_sat_vb,
            r.fee_100_sat_vb,
            r.max_tx_per_block,
            r.days_for_10m_utxos_full_blocks
        );
    }
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "> **Notes:** (1) On-chain PQC spending requires future Bitcoin consensus opcodes; \
         the witness sizes above reflect raw public-key + signature reveal inside a BIP-360 \
         depth-1 script-path spend. (2) SLH-DSA-s trades larger witnesses and slower signing \
         for minimal hash-only mathematical assumptions (crypto-agility backup to lattices)."
    );
    md
}
