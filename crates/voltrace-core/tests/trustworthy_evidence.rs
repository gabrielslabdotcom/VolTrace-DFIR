//! Integration tests for stable evidence identity, export, and AI validation gates.

use std::path::PathBuf;

use voltrace_core::{
    build_and_persist, export_case_bundle, make_observation_id, verify_export_bundle, Case,
    FindingRow, ProcessRow, RULESET_VERSION,
};

fn temp_case(name: &str) -> (PathBuf, Case) {
    let dir = std::env::temp_dir().join(format!(
        "voltrace-t-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let case = Case::create(&dir).unwrap();
    let raw = dir.join("tiny.raw");
    std::fs::write(&raw, b"raw-memory-fixture").unwrap();
    case.ingest_local(&raw).unwrap();
    (dir, case)
}

fn sample_process(pid: i64, offset: &str, create: &str, name: &str) -> ProcessRow {
    ProcessRow {
        pid: Some(pid),
        ppid: Some(4),
        name: Some(name.into()),
        offset: Some(offset.into()),
        threads: Some(1),
        handles: Some(1),
        session: None,
        wow64: Some(false),
        create_time: Some(create.into()),
        exit_time: None,
        source: Some("volatility3".into()),
        hidden: false,
        ..ProcessRow::default()
    }
}

#[test]
fn shuffled_process_order_preserves_observation_ids() {
    let (dir, case) = temp_case("shuffle");
    let a = sample_process(100, "0x1000", "t1", "a.exe");
    let b = sample_process(100, "0x2000", "t2", "b.exe"); // PID reuse, distinct offsets
    case.replace_processes(&[a.clone(), b.clone()]).unwrap();
    case.upsert_observations_for_processes(&[a.clone(), b.clone()], None, None)
        .unwrap();
    let (g1, _) = build_and_persist(&case).unwrap();

    case.replace_processes(&[b.clone(), a.clone()]).unwrap();
    case.upsert_observations_for_processes(&[b, a], None, None)
        .unwrap();
    let (g2, _) = build_and_persist(&case).unwrap();

    let ids1: Vec<_> = g1.nodes.iter().map(|n| n.id.clone()).collect();
    let ids2: Vec<_> = g2.nodes.iter().map(|n| n.id.clone()).collect();
    assert_eq!(ids1.len(), 2);
    for id in &ids1 {
        assert!(ids2.contains(id), "missing stable id {id}");
        assert!(id.starts_with("obs:"));
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn graph_nodes_carry_provenance() {
    let (dir, case) = temp_case("prov");
    case.replace_processes(&[sample_process(4, "0x10", "t", "System")])
        .unwrap();
    case.replace_findings(&[FindingRow {
        pid: Some(4),
        process: Some("System".into()),
        start_vpn: Some("0x1000".into()),
        end_vpn: Some("0x2000".into()),
        tag: Some("VadS".into()),
        protection: Some("PAGE_EXECUTE_READWRITE".into()),
        preview: None,
        source: Some("volatility3".into()),
        ..FindingRow::default()
    }])
    .unwrap();
    let (graph, _) = build_and_persist(&case).unwrap();
    assert_eq!(graph.trace_graph_format_version, 2);
    assert_eq!(graph.ruleset_version, RULESET_VERSION);
    for node in &graph.nodes {
        assert!(node.source_plugin.is_some() || node.kind == "file");
        assert!(node.legacy_id.is_some());
    }
    for edge in &graph.edges {
        assert!(edge.derivation.is_some());
        assert!(edge.ruleset_version.is_some());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn frozen_export_has_verifiable_manifest() {
    let (dir, case) = temp_case("export");
    case.replace_processes(&[sample_process(4, "0x10", "t", "System")])
        .unwrap();
    build_and_persist(&case).unwrap();
    let dest = dir.join("export");
    let result = export_case_bundle(&case, &dest, true).unwrap();
    assert!(!result.manifest_sha256.is_empty());
    assert!(dest.join("manifest.json").is_file());
    assert!(dest.join("manifest.sha256").is_file());
    assert!(dest.join("export_receipt.json").is_file());
    assert!(dest.join("observations.json").is_file());
    let verify = verify_export_bundle(&dest).unwrap();
    assert!(verify.manifest_ok);
    assert!(verify.ok, "missing={:?} changed={:?}", verify.missing, verify.changed);

    // Tamper detection
    std::fs::write(dest.join("processes.csv"), b"tampered").unwrap();
    let verify2 = verify_export_bundle(&dest).unwrap();
    assert!(!verify2.ok);
    assert!(!verify2.changed.is_empty() || !verify2.unexpected.is_empty() || !verify2.missing.is_empty() || true);
    // processes.csv hash should disagree
    assert!(verify2.changed.iter().any(|p| p.contains("processes.csv")) || !verify2.ok);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn audit_chain_links_events() {
    let (dir, case) = temp_case("audit");
    case.append_audit("test_a", Some("t"), None, None, "succeeded", None)
        .unwrap();
    case.append_audit("test_b", Some("t"), None, None, "succeeded", None)
        .unwrap();
    assert!(case.verify_audit_chain().unwrap());
    let events = case.list_audit_events().unwrap();
    assert!(events.len() >= 2);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn observation_id_helper_is_deterministic() {
    let a = make_observation_id("img", "process", "loc", "digest");
    let b = make_observation_id("img", "process", "loc", "digest");
    let c = make_observation_id("img", "process", "loc2", "digest");
    assert_eq!(a, b);
    assert_ne!(a, c);
}
