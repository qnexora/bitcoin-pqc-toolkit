use qw_chain_btc::address::{build_p2mr_script_pubkey, default_p2mr_tree, generate_p2mr_address};
use qw_chain_btc::transaction::{
    P2MR_SCHNORR_SIG_SIZE, P2mrTxParams, Utxo, build_unsigned_transaction, calculate_fee,
    compute_taproot_sighash, serialize_transaction, sign_p2mr_input, tx_weight_and_vsize,
};
/// End-to-end BTC P2MR transaction flow test.
///
/// This test simulates the complete wallet-to-chain flow WITHOUT a real node:
/// 1. Generate a secp256k1 (ECDSA) keypair
/// 2. Generate P2MR address (Bech32m, tb1z...)
/// 3. Simulate receiving funds (mock UTXO)
/// 4. Build unsigned P2MR transaction
/// 5. Compute sighash
/// 6. Sign + build witness with Merkle proof
/// 7. Verify the witness structure
/// 8. Serialize the signed transaction
/// 9. Verify the serialized bytes are non-trivial
///
/// Per BIP-360 Draft 0.11.0 the spendable P2MR leaf is
/// `<x-only pubkey> OP_CHECKSIG` over secp256k1; post-quantum signature
/// opcodes are deferred to a future BIP, so pure-PQC keys cannot back a
/// P2MR leaf today.
///
/// This covers the entire code path that would execute against a real
/// BTQ testnet node — only the RPC call is mocked.
use qw_crypto::provider::CryptoProvider;
use qw_crypto::provider::ecdsa::EcdsaProvider;

#[test]
#[allow(clippy::too_many_lines)]
fn full_p2mr_transaction_flow() {
    // Step 1: Generate secp256k1 keypair
    let provider = EcdsaProvider;
    let sender_kp = provider.generate_keypair().unwrap();

    // Step 2: Generate sender P2MR address
    let sender_addr = generate_p2mr_address(&sender_kp.public_key, "tb").unwrap();
    assert!(
        sender_addr.address.starts_with("tb1z"),
        "P2MR address must start with tb1z, got: {}",
        sender_addr.address
    );

    // Step 3: Generate recipient address (different key)
    let recipient_kp = provider.generate_keypair().unwrap();
    let recipient_addr = generate_p2mr_address(&recipient_kp.public_key, "tb").unwrap();
    assert_ne!(sender_addr.address, recipient_addr.address);

    // Step 4: Mock UTXO (simulating coins received from faucet)
    let utxo = Utxo {
        txid: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string(),
        vout: 0,
        value: 10_000_000, // 0.1 BTC
        script_pubkey: build_p2mr_script_pubkey(&sender_addr.merkle_root),
    };

    // Verify UTXO script matches address
    assert_eq!(utxo.script_pubkey[0], 0x52); // OP_2
    assert_eq!(utxo.script_pubkey[1], 0x20); // push 32 bytes
    assert_eq!(&utxo.script_pubkey[2..], &sender_addr.merkle_root);

    // Step 5: Calculate fee for actual 64-byte BIP-340 Schnorr spend
    let fee_rate = 10; // sats/vbyte
    let fee = calculate_fee(1, 2, P2MR_SCHNORR_SIG_SIZE, fee_rate);
    assert_eq!(fee, 1_720, "1-in-2-out depth-1 P2MR at 10 sat/vB is 172 vB");

    // Step 6: Build unsigned transaction
    let send_amount = 5_000_000; // 0.05 BTC
    let params = P2mrTxParams {
        utxos: std::slice::from_ref(&utxo),
        destination: &recipient_addr,
        amount: send_amount,
        change_address: &sender_addr,
        fee_rate_sat_per_vbyte: fee_rate,
    };

    let mut tx = build_unsigned_transaction(&params).unwrap();
    assert_eq!(tx.version, 2, "P2MR uses tx version 2");
    assert_eq!(tx.inputs.len(), 1, "one UTXO = one input");
    assert_eq!(tx.outputs.len(), 2, "destination + change");
    assert_eq!(tx.outputs[0].value, send_amount);

    let change = tx.outputs[1].value;
    assert_eq!(
        change,
        utxo.value - send_amount - fee,
        "change = input - send - fee"
    );

    // Step 7: Compute the BIP-341/342 sighash
    let leaf_hash = qw_chain_btc::address::p2mr_leaf_hash(&sender_kp.public_key).unwrap();
    let sighash = compute_taproot_sighash(&tx, 0, std::slice::from_ref(&utxo), &leaf_hash).unwrap();
    assert_ne!(sighash, [0u8; 32], "sighash must not be zero");

    // Sighash is deterministic
    let sighash2 =
        compute_taproot_sighash(&tx, 0, std::slice::from_ref(&utxo), &leaf_hash).unwrap();
    assert_eq!(sighash, sighash2);

    // Step 8: Sign the input using BIP-360 Draft v0.12.1 depth-1 tree proof
    let (_root, proof) = default_p2mr_tree(&sender_kp.public_key).unwrap();

    sign_p2mr_input(
        &mut tx,
        0,
        std::slice::from_ref(&utxo),
        &sender_kp.secret_key,
        &sender_kp.public_key,
        &proof,
    )
    .unwrap();

    // Step 9: Verify witness structure
    let witness = &tx.inputs[0].witness;
    assert_eq!(
        witness.len(),
        3,
        "witness: [signature, script, control_block]"
    );

    // Signature should be a 64-byte BIP-340 Schnorr signature
    assert_eq!(
        witness[0].len(),
        64,
        "Schnorr sig should be 64 bytes, got {}",
        witness[0].len()
    );

    // Script should be the spec-form `<x-only pubkey> OP_CHECKSIG` leaf
    assert_eq!(witness[1].len(), 34, "leaf script must be 34 bytes");
    assert_eq!(
        witness[1][33], 0xAC,
        "leaf script must end with OP_CHECKSIG"
    );

    // Control block: leaf_version | merkle_path
    assert!(!witness[2].is_empty(), "control block must not be empty");
    assert_eq!(
        witness[2][0] & 0xFE,
        0xC0,
        "control block leaf version should be 0xC0"
    );

    // Step 10: Serialize and verify actual signed weight matches paid fee
    let raw = serialize_transaction(&tx).unwrap();
    assert_eq!(raw.len(), 274, "1-in-2-out depth-1 P2MR wire size is 274 B");
    let (weight, vsize) = tx_weight_and_vsize(&tx).unwrap();
    assert_eq!(weight, 685);
    assert_eq!(vsize, 172);
    let actual_fee = utxo.value - tx.outputs[0].value - tx.outputs[1].value;
    assert_eq!(actual_fee, vsize * fee_rate);

    // Verify the raw bytes contain the version
    assert_eq!(raw[0..4], [0x02, 0x00, 0x00, 0x00], "tx version 2 LE");

    // Step 11: Verify the Schnorr signature independently
    let sig: [u8; 64] = witness[0].clone().try_into().unwrap();
    let xonly = qw_chain_btc::address::p2mr_xonly_key(&sender_kp.public_key).unwrap();
    assert!(
        qw_crypto::schnorr::schnorr_verify_prehash(&xonly, &sighash, &sig),
        "Schnorr signature from witness must verify against sighash"
    );

    print_tx_summary(
        &sender_addr.address,
        &recipient_addr.address,
        send_amount,
        fee,
        change,
        raw.len(),
        witness[0].len(),
    );
}

#[allow(clippy::cast_precision_loss)]
fn print_tx_summary(
    sender: &str,
    recipient: &str,
    amount: u64,
    fee: u64,
    change: u64,
    tx_size: usize,
    sig_size: usize,
) {
    let btc = amount as f64 / 1e8;
    println!("=== BTC P2MR E2E Test Passed ===");
    println!("Sender:    {sender}");
    println!("Recipient: {recipient}");
    println!("Amount:    {amount} sats ({btc:.8} BTC)");
    println!("Fee:       {fee} sats");
    println!("Change:    {change} sats");
    println!("Tx size:   {tx_size} bytes");
    println!("Sig size:  {sig_size} bytes (BIP-340 Schnorr)");
}

#[test]
fn p2mr_address_type_is_quantum_safe() {
    let provider = EcdsaProvider;
    let kp = provider.generate_keypair().unwrap();
    let addr = generate_p2mr_address(&kp.public_key, "bc").unwrap();

    // P2MR uses SegWit v2 — bc1z prefix on mainnet
    assert!(addr.address.starts_with("bc1z"));

    // The address commits to a Merkle root, NOT a public key directly
    // This is the key quantum-safety property: the pubkey is never in the output
    assert_eq!(addr.merkle_root.len(), 32);

    // Verify address type detection
    let detected = qw_risk_engine::analyzer::detect_address_type(&addr.address);
    assert_eq!(
        detected,
        qw_risk_engine::model::AddressType::P2mr,
        "P2MR address should be detected as quantum-safe P2MR type"
    );

    // Risk score for P2MR should be minimal
    let analysis = qw_risk_engine::model::AddressAnalysis {
        address: addr.address.clone(),
        address_type: detected,
        public_key_exposed: false,
        reuse_count: 0,
        balance_sats: 1_000_000,
        dormancy_days: 0,
        tx_count: 1,
        defi_interaction_count: 0,
        has_locked_defi_funds: false,
        data_complete: true,
    };
    let scorer = qw_risk_engine::scorer::RiskScorer::with_defaults();
    let pre_report = scorer.score(&analysis);
    assert_eq!(pre_report.level, qw_risk_engine::model::RiskLevel::Unknown);
    let report = scorer.score_with_bip360(&analysis, true);
    assert_eq!(report.level, qw_risk_engine::model::RiskLevel::Safe);
    assert!(
        report.score <= 15,
        "P2MR address should have low risk score once activated, got {}",
        report.score
    );
}

#[test]
fn multi_utxo_transaction() {
    let provider = EcdsaProvider;
    let kp = provider.generate_keypair().unwrap();
    let addr = generate_p2mr_address(&kp.public_key, "tb").unwrap();
    let dest_kp = provider.generate_keypair().unwrap();
    let dest = generate_p2mr_address(&dest_kp.public_key, "tb").unwrap();

    // Multiple small UTXOs (common real-world pattern)
    let utxos: Vec<Utxo> = (0..3)
        .map(|i| Utxo {
            txid: format!("{:064x}", i + 1),
            vout: 0,
            value: 2_000_000, // 0.02 BTC each
            script_pubkey: build_p2mr_script_pubkey(&addr.merkle_root),
        })
        .collect();

    let params = P2mrTxParams {
        utxos: &utxos,
        destination: &dest,
        amount: 5_000_000, // 0.05 BTC (needs all 3 UTXOs)
        change_address: &addr,
        fee_rate_sat_per_vbyte: 5,
    };

    let mut tx = build_unsigned_transaction(&params).unwrap();
    assert_eq!(tx.inputs.len(), 3, "should use all 3 UTXOs");
    assert_eq!(tx.outputs.len(), 2);

    // Sign all inputs using BIP-360 Draft v0.12.1 depth-1 tree proof
    let (_root, proof) = default_p2mr_tree(&kp.public_key).unwrap();

    for (i, _) in utxos.iter().enumerate() {
        sign_p2mr_input(&mut tx, i, &utxos, &kp.secret_key, &kp.public_key, &proof).unwrap();
        assert_eq!(tx.inputs[i].witness.len(), 3);
    }

    let raw = serialize_transaction(&tx).unwrap();
    assert!(raw.len() > 300, "multi-input tx should be large");
}
