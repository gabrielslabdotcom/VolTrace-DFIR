//! Search over DLLs and memory ranges, and saving a filtered table.

use std::path::{Path, PathBuf};

use voltrace_core::{Case, DllRow, ProcessLink, ProcessRow, VadRow, ViewCell, ViewExport, ViewRow};

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn case(name: &str) -> (Temp, Case) {
    let root = std::env::temp_dir().join(format!("voltrace-view-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let case = Case::create(&root.join("a.voltrace")).unwrap();
    let raw = root.join("tiny.raw");
    std::fs::write(&raw, b"raw-memory-fixture").unwrap();
    case.ingest_local(&raw).unwrap();
    let process = |pid, name: &str, offset: &str, created: &str, exited: Option<&str>| ProcessRow {
        pid: Some(pid),
        name: Some(name.into()),
        offset: Some(offset.into()),
        create_time: Some(created.into()),
        exit_time: exited.map(Into::into),
        ..ProcessRow::default()
    };
    case.replace_processes(&[
        process(100, "one.exe", "0x1000", "2024-01-01T00:00:00Z", Some("2024-01-01T01:00:00Z")),
        process(100, "one.exe", "0x2000", "2024-01-01T02:00:00Z", None),
        process(200, "two.exe", "0x3000", "2024-01-01T02:00:00Z", None),
    ])
    .unwrap();
    (Temp(root), case)
}

fn dll(pid: i64, process: &str, name: &str, at: Option<&str>) -> DllRow {
    DllRow {
        pid: Some(pid),
        process: Some(process.into()),
        base: Some("0x7ff800000000".into()),
        name: Some(name.into()),
        path: Some(format!("C:\\Program Files\\Été\\{name}")),
        load_time: at.map(Into::into),
        ..DllRow::default()
    }
}

#[test]
fn finds_dlls_and_keeps_reused_pids_apart() {
    let (_temp, case) = case("dlls");
    case.replace_dlls(&[
        dll(100, "one.exe", "Hook.dll", Some("2024-01-01T02:00:05Z")),
        dll(100, "one.exe", "hook2.dll", None),
        dll(200, "two.exe", "other.dll", None),
    ])
    .unwrap();

    let hits = case.search_memory("hook ÉTÉ", 1).unwrap();
    assert_eq!((hits.dlls.total, hits.dlls.rows.len()), (2, 1), "the total counts rows over the limit");

    let hits = case.search_memory("HOOK", 10).unwrap();
    let processes = case.snapshot().unwrap().processes;
    let later = processes.iter().find(|row| row.offset.as_deref() == Some("0x2000")).unwrap();
    let link = hits.dlls.rows.iter().find(|row| row.title == "Hook.dll").unwrap().link.as_ref().unwrap();
    assert_eq!((Some(&link.id), link.confidence.as_str()), (later.observation_id.as_ref(), "direct"));
    let link = hits.dlls.rows.iter().find(|row| row.title == "hook2.dll").unwrap().link.as_ref().unwrap();
    assert_eq!(link.confidence, "candidate");

    assert_eq!(case.search_memory("hook two.exe", 10).unwrap().dlls.total, 0);
    assert_eq!(case.search_memory("  ", 10).unwrap().dlls.total, 0);
    assert_eq!(case.search_memory("%", 10).unwrap().dlls.total, 0, "not a wildcard");
}

#[test]
fn an_address_finds_the_range_that_holds_it() {
    let (_temp, case) = case("ranges");
    let range = |start: &str, end: &str| VadRow {
        pid: Some(200),
        start_vpn: Some(start.into()),
        end_vpn: Some(end.into()),
        protection: Some("PAGE_READWRITE".into()),
        ..VadRow::default()
    };
    case.replace_vads_for_pid(200, &[range("0x10000", "0x1ffff"), range("0x20000", "0x2ffff")]).unwrap();
    let hits = case.search_memory("0x12345", 10).unwrap();
    assert_eq!(hits.ranges.total, 1);
    assert_eq!(hits.ranges.rows[0].title, "0x10000 to 0x1ffff");
    assert_eq!(hits.ranges.rows[0].process.as_deref(), Some("two.exe"));
    assert_eq!(case.search_memory("0x30000", 10).unwrap().ranges.total, 0);
}

fn export(case: &Case, cells: Vec<ViewCell>) -> ViewExport {
    ViewExport {
        view: "processes".into(),
        filter: "one".into(),
        revision: case.status().unwrap().revision,
        header: (0..cells.len()).map(|at| format!("Column {at}")).collect(),
        rows: vec![ViewRow {
            cells,
            dataset: Some("processes".into()),
            evidence_id: Some("obs:1".into()),
            link: Some(ProcessLink { id: "obs:2".into(), confidence: "candidate".into(), note: None }),
        }],
    }
}

fn save(case: &Case, dest: &Path, view: &ViewExport) -> Result<String, String> {
    case.save_view(dest, view).map_err(|error| error.to_string())?;
    Ok(std::fs::read_to_string(dest).unwrap())
}

#[test]
fn saves_exact_cells_with_their_source_and_disarms_formulas() {
    let (temp, case) = case("save");
    let text = |value: &str| ViewCell::Text(value.into());
    let view = export(
        &case,
        vec![text("=cmd|' /c calc'!A1"), text("a \"b\",\nc"), ViewCell::Number((-5).into()), ViewCell::Empty, text("Été")],
    );
    let saved = save(&case, &temp.0.join("out.csv"), &view).unwrap();
    let image = case.image().unwrap().unwrap().sha256;
    assert!(saved.starts_with("\u{feff}Column 0,"));
    let row = saved.split_once("\r\n").unwrap().1;
    assert!(row.starts_with("'=cmd|' /c calc'!A1,\"a \"\"b\"\",\nc\",-5,,Été,obs:1,obs:2,Uncertain,"), "{row}");
    assert!(row.trim_end().ends_with(&image), "{row}");
    assert!(case.list_audit_events().unwrap().iter().any(|event| event.action == "view_export"));
}

#[test]
fn does_not_save_into_the_case_or_from_old_rows() {
    let (temp, case) = case("refuse");
    let mut view = export(&case, vec![ViewCell::Empty]);
    assert!(save(&case, &case.dir().join("out.csv"), &view).unwrap_err().contains("outside the case"));
    assert!(save(&case, &temp.0.join("out.txt"), &view).unwrap_err().contains(".csv"));
    view.revision = "older".into();
    let dest = temp.0.join("out.csv");
    assert!(save(&case, &dest, &view).unwrap_err().contains("changed"));
    assert!(!dest.exists());
}

#[test]
fn reads_the_table_the_ui_sends() {
    let (temp, case) = case("ui");
    let revision = case.status().unwrap().revision;
    let sent = serde_json::json!({
        "view": "processes", "filter": "", "revision": revision, "header": ["Name", "PID", "Exited (UTC)"],
        "rows": [{ "cells": ["a.exe", 4120, null], "dataset": "processes", "evidenceId": "obs:p4120", "link": null },
                 { "cells": ["b.exe", null, ""], "dataset": null, "evidenceId": null, "link": { "id": "obs:1", "confidence": "direct" } }],
    });
    let view: ViewExport = serde_json::from_value(sent).unwrap();
    let saved = save(&case, &temp.0.join("out.csv"), &view).unwrap();
    assert!(saved.contains("\r\na.exe,4120,,obs:p4120,,,"), "{saved}");
    assert!(saved.contains("\r\nb.exe,,,,obs:1,Direct,"), "{saved}");
}
