/// Performance benchmarks for cryptographic operations.
// Run with: cargo test -p qw-crypto --test crypto_bench -- --nocapture
use std::time::Instant;

use qw_common::algorithm::Algorithm;
use qw_crypto::provider::CryptoProvider;
use qw_crypto::provider::ecdsa::EcdsaProvider;
use qw_crypto::provider::ed25519::Ed25519Provider;
use qw_crypto::provider::hybrid::HybridProvider;
use qw_crypto::provider::ml_dsa::MlDsaProvider;

fn bench_provider(name: &str, provider: &dyn CryptoProvider, iterations: u32) {
    let msg = b"benchmark message for PQ wallet crypto performance testing";

    // Keygen benchmark
    let start = Instant::now();
    let mut kp = provider.generate_keypair().unwrap();
    for _ in 1..iterations {
        kp = provider.generate_keypair().unwrap();
    }
    let keygen_avg = start.elapsed() / iterations;

    // Sign benchmark
    let start = Instant::now();
    let mut sig = provider.sign(&kp.secret_key, msg).unwrap();
    for _ in 1..iterations {
        sig = provider.sign(&kp.secret_key, msg).unwrap();
    }
    let sign_avg = start.elapsed() / iterations;

    // Verify benchmark
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = provider.verify(&kp.public_key, msg, &sig).unwrap();
    }
    let verify_avg = start.elapsed() / iterations;

    println!(
        "{name:<30} keygen: {keygen_avg:>10?}  sign: {sign_avg:>10?}  verify: {verify_avg:>10?}  sig_size: {} bytes",
        sig.bytes.len()
    );
}

#[test]
fn performance_benchmarks() {
    println!("\n{}", "=".repeat(90));
    println!("QNexora Cryptographic Performance Benchmarks");
    println!("{}", "=".repeat(90));

    let iterations = 10;

    bench_provider("ECDSA secp256k1", &EcdsaProvider, iterations);
    bench_provider("Ed25519", &Ed25519Provider, iterations);
    bench_provider(
        "ML-DSA-44",
        &MlDsaProvider::new(Algorithm::MlDsa44).unwrap(),
        iterations,
    );
    bench_provider(
        "ML-DSA-65",
        &MlDsaProvider::new(Algorithm::MlDsa65).unwrap(),
        iterations,
    );
    bench_provider(
        "ML-DSA-87",
        &MlDsaProvider::new(Algorithm::MlDsa87).unwrap(),
        iterations,
    );
    bench_provider(
        "Hybrid (ECDSA+ML-DSA-65)",
        &HybridProvider::new().unwrap(),
        iterations,
    );

    println!("{}\n", "=".repeat(90));
}
