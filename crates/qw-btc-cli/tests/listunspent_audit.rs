use qw_btc_cli::utxo::{
    CoreListUnspentEntry, audit_listunspent, looks_like_listunspent_json, parse_listunspent_json,
    render_utxo_audit_markdown,
};
use qw_risk_engine::bip362::Bip362ExposureClass;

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

    // Two unspent P2WPKH (0.40 + 0.60) + unspent BIP-360 P2MR (0.25) -> 3 EXPOSED_ON_SPEND (1.25 BTC)
    assert_eq!(report.counts_by_class.get("EXPOSED_ON_SPEND"), Some(&3));
    assert_eq!(
        report.sats_by_class.get("EXPOSED_ON_SPEND"),
        Some(&125_000_000)
    );

    // P2WSH omitting `reused` (2.00 BTC) -> fail-closed UNDETERMINED
    assert_eq!(report.counts_by_class.get("UNDETERMINED"), Some(&1));
    assert_eq!(report.sats_by_class.get("UNDETERMINED"), Some(&200_000_000));

    // Same-script linkage cluster detected for the two shared P2WPKH UTXOs
    assert_eq!(report.linked_clusters.len(), 1);
    let cluster = &report.linked_clusters[0];
    assert_eq!(cluster.utxo_count, 2);
    assert_eq!(cluster.total_sats, 100_000_000);
    assert_eq!(
        cluster.worst_bip362_class,
        Bip362ExposureClass::ExposedOnSpend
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
fn invalid_listunspent_entries_are_rejected() {
    let valid_spk = "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_string();

    // 1. Short/non-hex txid rejected
    let bad_txid = CoreListUnspentEntry {
        txid: "not-a-txid".into(),
        vout: 0,
        address: None,
        script_pubkey: valid_spk.clone(),
        amount: 0.1,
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
        amount: -0.01,
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[neg_amount], [5, 20, 50]).is_err());

    // 3. Overflowing (> 21M BTC) amount rejected
    let huge_amount = CoreListUnspentEntry {
        txid: "a".repeat(64),
        vout: 0,
        address: None,
        script_pubkey: valid_spk,
        amount: 22_000_000.0,
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[huge_amount], [5, 20, 50]).is_err());

    // 4. Invalid scriptPubKey hex rejected
    let bad_spk = CoreListUnspentEntry {
        txid: "a".repeat(64),
        vout: 0,
        address: None,
        script_pubkey: "zzzz".into(),
        amount: 0.5,
        confirmations: Some(1),
        reused: Some(false),
        desc: None,
    };
    assert!(audit_listunspent(&[bad_spk], [5, 20, 50]).is_err());
}
