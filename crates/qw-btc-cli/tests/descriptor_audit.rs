use qw_btc_cli::descriptor::{
    DescriptorInputRow, audit_descriptors, audit_single_descriptor, parse_descriptor_lines,
    parse_listdescriptors_json,
};
use qw_btc_cli::run;
use qw_risk_engine::bip362::Bip362ExposureClass;

#[test]
fn sample_listdescriptors_json_audits_all_six_descriptors() {
    let raw = include_str!("../../../examples/sample-listdescriptors.json");
    let (wallet, rows) = parse_listdescriptors_json(raw).expect("valid sample JSON");
    assert_eq!(wallet.as_deref(), Some("sample-watch-only-treasury"));
    assert_eq!(rows.len(), 6);

    let report = audit_descriptors(wallet, "bitcoin-core-listdescriptors-json", &rows)
        .expect("all BIP-380 checksums and descriptors valid");

    assert_eq!(report.total_descriptors, 6);
    assert_eq!(report.private_key_warnings, 0);
    // tr(...) and pk(...) -> EXPOSED_AT_REST (2)
    // wpkh(...), sh(wpkh(...)), wsh(sortedmulti(...)), raw(off-curve P2TR) -> UNDETERMINED (4)
    assert_eq!(report.counts_by_class.get("EXPOSED_AT_REST"), Some(&2));
    assert_eq!(report.counts_by_class.get("UNDETERMINED"), Some(&4));

    assert_eq!(report.descriptors[0].descriptor_kind, "tr");
    assert_eq!(
        report.descriptors[0].bip362.class,
        Bip362ExposureClass::ExposedAtRest
    );
    assert_eq!(report.descriptors[0].checksum_verified, Some(true));
    assert!(report.descriptors[0].is_ranged);

    assert_eq!(report.descriptors[3].descriptor_kind, "wsh(sortedmulti)");
    assert_eq!(
        report.descriptors[3].bip362.class,
        Bip362ExposureClass::Undetermined
    );

    // Off-curve P2TR inside raw(...) delegates to BIP-362 v0.8.1 curve check -> UNDETERMINED
    assert_eq!(report.descriptors[5].descriptor_kind, "raw");
    assert_eq!(
        report.descriptors[5].bip362.class,
        Bip362ExposureClass::Undetermined
    );
}

#[test]
fn cli_audit_file_and_classify_support_descriptors_end_to_end() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/sample-listdescriptors.json"
    );
    let args: Vec<String> = ["audit-file", path, "--json"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut buf = Vec::new();
    run(&args, &mut buf).expect("audit-file should auto-detect listdescriptors JSON");
    let json_text = String::from_utf8(buf).unwrap();
    let val: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(val["input_format"], "bitcoin-core-listdescriptors-json");
    assert_eq!(val["total_descriptors"], 6);

    // Direct `classify` on a single Taproot descriptor
    let c_args: Vec<String> = [
        "classify",
        "tr([d34db33f/86h/0h/0h]xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)#xpugmz3v",
        "--json",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut c_buf = Vec::new();
    run(&c_args, &mut c_buf).expect("classify should accept descriptors");
    let c_val: serde_json::Value =
        serde_json::from_str(&String::from_utf8(c_buf).unwrap()).unwrap();
    assert_eq!(c_val["descriptor_kind"], "tr");
    assert_eq!(c_val["bip362"]["class"], "EXPOSED_AT_REST");
}

#[test]
fn plain_descriptor_lines_and_edge_cases_work_fail_closed() {
    let text = "\
# Exported descriptors
combo(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)
multi(1,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)
raw(512102a4c87fece0fad476ab5b230d9d68e1e0b86f51fb9a89a06695172989d82c1b922116000000010000000016c4b47004b000000000000000000000000000000000000052ae)
";
    let rows = parse_descriptor_lines(text);
    assert_eq!(rows.len(), 3);
    let report = audit_descriptors(None, "output-descriptors-txt", &rows).unwrap();
    assert_eq!(report.counts_by_class.get("EXPOSED_AT_REST"), Some(&3));

    // Unbalanced parentheses must error cleanly
    let bad = DescriptorInputRow {
        descriptor: "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .into(),
        active: None,
        internal: None,
        spent_before: None,
    };
    assert!(audit_single_descriptor(&bad).is_err());
}
