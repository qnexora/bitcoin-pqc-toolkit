use qw_btc_cli::utxo::{
    CoreListUnspentEntry, audit_listunspent, looks_like_listunspent_json, parse_listunspent_json,
    render_utxo_audit_markdown,
};
use qw_risk_engine::bip362::Bip362ExposureClass;
use serde_json::json;

#[test]
fn sample_listunspent_json_end_to_end_audit_and_linkage_detection() {
    let raw = include_str!("../../../examples/sample-listunspent.json");
    assert!(looks_like_listunspent_json(raw));

    let entries = parse_listunspent_json(raw).expect("valid sample listunspent JSON");
    assert_eq!(entries.len(), 6);

    let report = audit_listunspent(&entries, [10, 50, 100]).expect("audit succeeds");
    assert_eq!(report.total_utxos, 6);
    // 1.50 + 0.75 + 0.40 + 0.60 + 2.00 + 0.25 = 5.50 BTC = 550_000_000 sats
    assert_eq!(report.total_sats, 550_000_000);

    // P2TR (1.50 BTC, even with reused=false) + reused P2PKH (0.75 BTC) -> 2 EXPOSED_AT_REST (2.25 BTC)
    assert_eq!(report.counts_by_class.get("EXPOSED_AT_REST"), Some(&2));
    assert_eq!(
        report.sats_by_class.get("EXPOSED_AT_REST"),
        Some(&225_000_000)
    );

    // Two P2WPKH (0.40 + 0.60, wallet-local reused=false) + P2WSH (2.00, reused=null)
    // + P2MR (0.25, wallet-local reused=false) -> 4 fail-closed UNDETERMINED (3.25 BTC)
    // because wallet-local `reused: false` cannot rule out cross-script publication.
    assert_eq!(report.counts_by_class.get("UNDETERMINED"), Some(&4));
    assert_eq!(report.sats_by_class.get("UNDETERMINED"), Some(&325_000_000));

    // Same-script linkage cluster detected for the two shared P2WPKH UTXOs
    assert_eq!(report.linked_clusters.len(), 1);
    let cluster = &report.linked_clusters[0];
    assert_eq!(cluster.utxo_count, 2);
    assert_eq!(cluster.total_sats, 100_000_000);
    assert_eq!(
        cluster.worst_bip362_class,
        Bip362ExposureClass::Undetermined
    );
    assert!(cluster.linkage_note.contains("EXPOSED_AT_REST"));

    // Markdown rendering contains key sections and balances
    let md = render_utxo_audit_markdown(&report);
    assert!(md.contains("5.50000000 BTC"), "{md}");
    assert!(
        md.contains("Same-Script Cross-Output Linkage Clusters"),
        "{md}"
    );
    assert!(md.contains("2.25000000 BTC"), "{md}");
}

#[test]
fn cli_audit_file_auto_detects_listunspent_json_and_outputs_json() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let sample_path = format!("{manifest_dir}/../../examples/sample-listunspent.json");
    let args: Vec<String> = ["audit-file", &sample_path, "--json"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut buf = Vec::new();
    qw_btc_cli::run(&args, &mut buf).expect("CLI audit-file succeeds on JSON");
    let out = String::from_utf8(buf).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid JSON output");
    assert_eq!(parsed["input_format"], "bitcoin-core-listunspent-json");
    assert_eq!(parsed["total_utxos"], 6);
    assert_eq!(parsed["total_sats"], 550_000_000);
    assert_eq!(parsed["linked_clusters"].as_array().unwrap().len(), 1);
}

#[test]
fn conflicting_reused_flags_on_same_script_propagate_consistently() {
    let shared_spk = "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_string();
    let entries = vec![
        CoreListUnspentEntry {
            txid: "1".repeat(64),
            vout: 0,
            address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into()),
            script_pubkey: shared_spk.clone(),
            amount: json!(0.40),
            confirmations: Some(10),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: "2".repeat(64),
            vout: 1,
            address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into()),
            script_pubkey: shared_spk,
            amount: json!(0.60),
            confirmations: Some(5),
            reused: Some(true),
            desc: None,
        },
    ];

    let report = audit_listunspent(&entries, [5, 20, 50]).expect("audit succeeds");
    // Both sibling UTXOs must be upgraded consistently to EXPOSED_AT_REST (1.00 BTC total)
    assert_eq!(report.counts_by_class.get("EXPOSED_AT_REST"), Some(&2));
    assert_eq!(
        report.sats_by_class.get("EXPOSED_AT_REST"),
        Some(&100_000_000)
    );
    assert_eq!(report.counts_by_class.get("UNDETERMINED"), None);
    assert!(
        report.utxos[0]
            .bip362
            .evidence
            .iter()
            .any(|e| e.contains("conflicting wallet `reused` flags"))
    );
}

#[test]
fn invalid_duplicate_and_subsatoshi_listunspent_entries_are_rejected() {
    let valid_spk = "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_string();

    // 1. Short/non-hex txid rejected
    let bad_txid = CoreListUnspentEntry {
        txid: "not-a-txid".into(),
        vout: 0,
        address: None,
        script_pubkey: valid_spk.clone(),
        amount: json!(0.1),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[bad_txid], [5, 20, 50]).is_err());

    // 2. Negative amount rejected
    let neg_amount = CoreListUnspentEntry {
        txid: "a".repeat(64),
        vout: 0,
        address: None,
        script_pubkey: valid_spk.clone(),
        amount: json!(-0.01),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[neg_amount], [5, 20, 50]).is_err());

    // 3. Sub-satoshi precision (0.000000009 BTC) rejected instead of silently rounding to 1 sat
    let subsat = CoreListUnspentEntry {
        txid: "a".repeat(64),
        vout: 0,
        address: None,
        script_pubkey: valid_spk.clone(),
        amount: json!("0.000000009"),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    let err = audit_listunspent(&[subsat], [5, 20, 50]).unwrap_err();
    assert!(err.contains("sub-satoshi"), "unexpected err: {err}");

    // 4. Overflowing (> 21M BTC) amount rejected
    let huge_amount = CoreListUnspentEntry {
        txid: "a".repeat(64),
        vout: 0,
        address: None,
        script_pubkey: valid_spk.clone(),
        amount: json!(22_000_000),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[huge_amount], [5, 20, 50]).is_err());

    // 5. Duplicate outpoint rejected instead of double-counting balance
    let dup = CoreListUnspentEntry {
        txid: "b".repeat(64),
        vout: 2,
        address: None,
        script_pubkey: valid_spk.clone(),
        amount: json!(0.4),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    let dup_err = audit_listunspent(&[dup.clone(), dup], [5, 20, 50]).unwrap_err();
    assert!(
        dup_err.contains("duplicate outpoint"),
        "unexpected err: {dup_err}"
    );

    // 6. Invalid scriptPubKey hex rejected
    let bad_spk = CoreListUnspentEntry {
        txid: "a".repeat(64),
        vout: 0,
        address: None,
        script_pubkey: "zzzz".into(),
        amount: json!(0.5),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[bad_spk], [5, 20, 50]).is_err());

    // 7. Mismatched address vs scriptPubKey rejected fail-closed
    let mismatched_addr = CoreListUnspentEntry {
        txid: "c".repeat(64),
        vout: 0,
        address: Some("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".into()),
        script_pubkey: valid_spk,
        amount: json!(0.1),
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    let mismatch_err = audit_listunspent(&[mismatched_addr], [5, 20, 50]).unwrap_err();
    assert!(
        mismatch_err.contains("mismatch"),
        "unexpected err: {mismatch_err}"
    );
}

#[test]
fn small_dust_json_float_utxos_and_decimal_precision_are_parsed_exactly() {
    let spk = "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_string();
    let addr = Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string());
    let entries = vec![
        CoreListUnspentEntry {
            txid: "1".repeat(64),
            vout: 0,
            address: addr.clone(),
            script_pubkey: spk.clone(),
            amount: json!(0.0000_0001),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: "2".repeat(64),
            vout: 0,
            address: addr.clone(),
            script_pubkey: spk.clone(),
            amount: json!(0.0000_0330),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: "3".repeat(64),
            vout: 0,
            address: addr.clone(),
            script_pubkey: spk.clone(),
            amount: json!(0.0000_0546),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: "4".repeat(64),
            vout: 0,
            address: addr,
            script_pubkey: spk,
            amount: json!(0.2900_0000),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
    ];

    let report = audit_listunspent(&entries, [5, 20, 50]).expect("small UTXOs parse cleanly");
    assert_eq!(report.utxos[0].amount_sats, 1);
    assert_eq!(report.utxos[1].amount_sats, 330);
    assert_eq!(report.utxos[2].amount_sats, 546);
    assert_eq!(report.utxos[3].amount_sats, 29_000_000);
    assert_eq!(report.total_sats, 29_000_877);
}

#[test]
fn raw_json_extreme_precision_and_secret_error_redaction() {
    let spk = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
    let txid = "1".repeat(64);

    // Extreme JSON numbers must not be silently rounded via f64.
    for bad_num in ["1.00000000000000001", "21000000.000000001", "1e-400"] {
        let raw =
            format!(r#"[{{"txid":"{txid}","vout":0,"scriptPubKey":"{spk}","amount":{bad_num}}}]"#);
        let entries = parse_listunspent_json(&raw).expect("JSON parses raw token");
        assert!(
            audit_listunspent(&entries, [5, 20, 50]).is_err(),
            "expected extreme raw JSON number {bad_num} to be rejected"
        );
    }

    // WIF placed in txid / address / amount must never appear verbatim in errors.
    let wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";
    for bad_entry in [
        CoreListUnspentEntry {
            txid: wif.into(),
            vout: 0,
            address: None,
            script_pubkey: spk.into(),
            amount: json!(0.1),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: txid.clone(),
            vout: 0,
            address: Some(wif.into()),
            script_pubkey: spk.into(),
            amount: json!(0.1),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: txid.clone(),
            vout: 0,
            address: None,
            script_pubkey: spk.into(),
            amount: json!(wif),
            confirmations: Some(1),
            reused: Some(false),
            desc: None,
        },
    ] {
        let err = audit_listunspent(&[bad_entry], [5, 20, 50]).unwrap_err();
        assert!(!err.contains(wif), "error leaked WIF: {err}");
    }
}

#[test]
fn in_batch_cross_script_p2pk_upgrades_matching_p2pkh_to_exposed_at_rest() {
    // Same secp256k1 generator point (1*G) appears as P2PK and P2WPKH in the same batch:
    // HASH160(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)
    //   = 751e76e8199196d454941c45d1b3a323f1433bd6 (bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)
    let p2pk_spk = "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac";
    let p2wpkh_spk = "0014751e76e8199196d454941c45d1b3a323f1433bd6";

    let entries = vec![
        CoreListUnspentEntry {
            txid: "a".repeat(64),
            vout: 0,
            address: None,
            script_pubkey: p2pk_spk.into(),
            amount: json!(0.5),
            confirmations: Some(10),
            reused: Some(false),
            desc: None,
        },
        CoreListUnspentEntry {
            txid: "b".repeat(64),
            vout: 0,
            address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into()),
            script_pubkey: p2wpkh_spk.into(),
            amount: json!(0.5),
            confirmations: Some(10),
            reused: Some(false),
            desc: None,
        },
    ];
    let report = audit_listunspent(&entries, [5, 20, 50]).unwrap();
    assert_eq!(report.counts_by_class.get("EXPOSED_AT_REST"), Some(&2));
    assert_eq!(
        report.utxos[1].bip362.class,
        Bip362ExposureClass::ExposedAtRest
    );
}
