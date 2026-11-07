//! Deterministic Memory Trace graph, scoring, and case brief.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::case::{
    Case, CaseError, CommandLineRow, ConnectionRow, ConsoleTextRow, FindingRow, LdrModuleRow,
    PersistenceRow, ProcessRow, Snapshot,
};

pub const TRACE_GRAPH_FORMAT_VERSION: u32 = 2;
pub const CASE_BRIEF_FORMAT_VERSION: u32 = 2;
pub const CASE_FORMAT: &str = "3";
pub const RULESET_VERSION: &str = crate::evidence::RULESET_VERSION;

const LOCATED_BINARIES: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
];
const SINGLETONS: &[&str] = &[
    "smss.exe",
    "wininit.exe",
    "lsass.exe",
    "services.exe",
    "lsm.exe",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub pid: Option<i64>,
    pub score: i32,
    pub badges: Vec<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_plugin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_job_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_ref: Option<String>,
    /// Legacy unstable id (e.g. proc:1312) when migrated from v1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceEdge {
    pub id: String,
    pub kind: String,
    pub from: String,
    pub to: String,
    pub label: String,
    pub score: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceGraph {
    pub trace_graph_format_version: u32,
    pub generated_by: String,
    pub generated_at: String,
    pub graph_hash: String,
    #[serde(default)]
    pub ruleset_version: String,
    #[serde(default)]
    pub image_sha256: String,
    #[serde(default)]
    pub input_run_ids: Vec<i64>,
    pub nodes: Vec<TraceNode>,
    pub edges: Vec<TraceEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GapHint {
    pub id: String,
    pub message: String,
    pub suggest_plugin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseBrief {
    pub case_brief_format_version: u32,
    pub generated_by: String,
    pub generated_at: String,
    pub graph_hash: String,
    pub image_path: Option<String>,
    pub image_sha256: Option<String>,
    pub os_banner: Option<String>,
    pub jobs_run: Vec<String>,
    pub top_nodes: Vec<TraceNode>,
    pub top_edges: Vec<TraceEdge>,
    pub gaps: Vec<GapHint>,
    pub process_count: usize,
    pub connection_count: usize,
    pub finding_count: usize,
    pub persistence_count: usize,
    pub console_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceThreadStep {
    pub evidence_id: String,
    pub note: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceThread {
    pub id: i64,
    pub title: String,
    pub seed_id: String,
    pub steps_json: String,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceThreadInput {
    pub title: String,
    pub seed_id: String,
    pub steps: Vec<EvidenceThreadStep>,
    pub notes: Option<String>,
}

pub fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn unusual_path(args: &str) -> bool {
    let lower = args.to_ascii_lowercase();
    ["temp", "appdata", "documents and settings", "recycler"]
        .iter()
        .any(|part| lower.contains(part))
}

pub fn unexpected_location(name: Option<&str>, args: &str) -> bool {
    let name = name.unwrap_or("").to_ascii_lowercase();
    if !LOCATED_BINARIES.contains(&name.as_str()) {
        return false;
    }
    if !args.contains('\\') && !args.contains('/') {
        return false;
    }
    let lower = args.to_ascii_lowercase();
    !lower.contains("system32") && !lower.contains("syswow64")
}

pub fn singleton_repeats(processes: &[ProcessRow]) -> BTreeSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for row in processes {
        let name = row.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if !SINGLETONS.contains(&name.as_str()) {
            continue;
        }
        *counts.entry(name).or_default() += 1;
    }
    counts
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(name, _)| name)
        .collect()
}

pub fn interesting_ldr(row: &LdrModuleRow) -> bool {
    let path = row.mapped_path.as_deref().unwrap_or("").to_ascii_lowercase();
    if path.ends_with(".mui") {
        return false;
    }
    row.in_mem.unwrap_or(false) && (!row.in_load.unwrap_or(true) || !row.in_init.unwrap_or(true))
}

fn cmdline_for(lines: &[CommandLineRow], pid: Option<i64>) -> String {
    let Some(pid) = pid else {
        return String::new();
    };
    lines
        .iter()
        .find(|line| line.pid == Some(pid))
        .and_then(|line| line.args.clone())
        .unwrap_or_default()
}

fn process_obs_id(image: &str, row: &ProcessRow) -> (String, String) {
    let locator = crate::evidence::process_locator(row);
    let digest = crate::evidence::row_digest_json(&crate::evidence::process_canonical(row));
    let id = crate::evidence::make_observation_id(image, "process", &locator, &digest);
    let legacy = row
        .pid
        .map(|pid| format!("proc:{pid}"))
        .unwrap_or_else(|| id.clone());
    (id, legacy)
}

fn connection_obs_id(image: &str, row: &ConnectionRow, index: usize) -> (String, String) {
    let locator = crate::evidence::connection_locator(row);
    let digest = crate::evidence::row_digest_json(&crate::evidence::connection_canonical(row));
    let id = crate::evidence::make_observation_id(image, "connection", &locator, &digest);
    (id, format!("conn:{index}"))
}

fn injection_obs_id(image: &str, row: &FindingRow) -> (String, String) {
    let locator = crate::evidence::finding_locator(row);
    let digest = crate::evidence::row_digest_json(&crate::evidence::finding_canonical(row));
    let id = crate::evidence::make_observation_id(image, "injection", &locator, &digest);
    let legacy = format!(
        "inj:{}:{}",
        row.pid.unwrap_or(0),
        row.start_vpn.as_deref().unwrap_or("?")
    );
    (id, legacy)
}

fn persistence_obs_id(image: &str, row: &PersistenceRow, index: usize) -> (String, String) {
    let locator = crate::evidence::persistence_locator(row, index);
    let digest = crate::evidence::row_digest_json(&crate::evidence::persistence_canonical(row));
    let id = crate::evidence::make_observation_id(image, "persistence", &locator, &digest);
    (id, format!("persist:{index}"))
}

fn console_obs_id(image: &str, row: &ConsoleTextRow, index: usize) -> (String, String) {
    let locator = crate::evidence::console_locator(row, index);
    let digest = crate::evidence::row_digest_json(&crate::evidence::console_canonical(row));
    let id = crate::evidence::make_observation_id(image, "console", &locator, &digest);
    (id, format!("console:{index}"))
}

fn file_obs_id(image: &str, row: &crate::case::FileRow, index: usize) -> (String, String) {
    let locator = crate::evidence::file_locator(row);
    let digest = crate::evidence::row_digest_json(&crate::evidence::file_canonical(row));
    let id = crate::evidence::make_observation_id(image, "file", &locator, &digest);
    (id, format!("file:{index}"))
}

fn ldr_obs_id(image: &str, row: &LdrModuleRow, index: usize) -> (String, String) {
    let locator = crate::evidence::ldr_locator(row);
    let digest = crate::evidence::row_digest_json(&crate::evidence::ldr_canonical(row));
    let id = crate::evidence::make_observation_id(image, "loader", &locator, &digest);
    let legacy = format!("ldr:{}:{index}", row.pid.unwrap_or(0));
    (id, legacy)
}

fn edge_with(
    id: String,
    kind: &str,
    from: String,
    to: String,
    score: i32,
    derivation: &str,
    confidence: &str,
    match_detail: Option<String>,
) -> TraceEdge {
    TraceEdge {
        id,
        kind: kind.into(),
        from,
        to,
        label: kind.into(),
        score,
        derivation: Some(derivation.into()),
        confidence_class: Some(confidence.into()),
        ruleset_version: Some(RULESET_VERSION.into()),
        match_detail,
    }
}

fn score_process(
    row: &ProcessRow,
    args: &str,
    repeats: &BTreeSet<String>,
    findings: &[FindingRow],
    ldr: &[LdrModuleRow],
    connections: &[ConnectionRow],
) -> (i32, Vec<String>) {
    let mut score = 0;
    let mut badges = Vec::new();
    let name = row.name.as_deref().unwrap_or("").to_ascii_lowercase();

    if row.hidden {
        score += 40;
        badges.push("HIDDEN".into());
    }
    if unexpected_location(row.name.as_deref(), args) {
        score += 25;
        badges.push("UNEXPECTED LOCATION".into());
    }
    if unusual_path(args) {
        score += 15;
        badges.push("UNUSUAL PATH".into());
    }
    if repeats.contains(&name) {
        score += 20;
        badges.push("MULTIPLE".into());
    }
    if row.wow64 == Some(true) {
        badges.push("WOW64".into());
    }
    if row.exit_time.as_deref().is_some_and(|t| !t.trim().is_empty()) {
        badges.push("EXIT".into());
    }

    let pid = row.pid;
    let inj_count = findings.iter().filter(|f| f.pid == pid).count();
    if inj_count > 0 {
        score += 10 + (inj_count.min(5) as i32) * 5;
        badges.push("INJECTION".into());
    }
    let ldr_count = ldr
        .iter()
        .filter(|row| row.pid == pid && interesting_ldr(row))
        .count();
    if ldr_count > 0 {
        score += 12 + (ldr_count.min(3) as i32) * 4;
        badges.push("LOADER".into());
    }
    let outbound = connections
        .iter()
        .filter(|c| {
            c.pid == pid
                && c.foreign_addr
                    .as_deref()
                    .is_some_and(|a| !a.is_empty() && a != "*" && a != "0.0.0.0")
        })
        .count();
    if outbound > 0 && score > 0 {
        score += 8 + outbound.min(3) as i32 * 2;
        badges.push("NETWORK".into());
    } else if outbound > 3 {
        score += 5;
        badges.push("NETWORK".into());
    }

    (score, badges)
}

/// Build the Memory Trace graph from a case snapshot.
pub fn build_trace_graph(case: &Case) -> Result<TraceGraph, CaseError> {
    let snap = case.snapshot()?;
    Ok(build_trace_graph_from_snapshot(&snap, app_version()))
}

pub fn build_trace_graph_from_snapshot(snap: &Snapshot, generated_by: &str) -> TraceGraph {
    let image = snap
        .image
        .as_ref()
        .map(|img| img.sha256.clone())
        .unwrap_or_else(|| "no-image".into());
    let repeats = singleton_repeats(&snap.processes);
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    // PID -> first process observation id (PID reuse keeps distinct obs ids; edges use first match)
    let mut proc_ids: BTreeMap<i64, String> = BTreeMap::new();
    let mut proc_by_offset: BTreeMap<String, String> = BTreeMap::new();

    for row in &snap.processes {
        let Some(pid) = row.pid else { continue };
        let args = cmdline_for(&snap.command_lines, Some(pid));
        let (score, badges) = score_process(
            row,
            &args,
            &repeats,
            &snap.findings,
            &snap.ldr_modules,
            &snap.connections,
        );
        let (id, legacy) = process_obs_id(&image, row);
        proc_ids.entry(pid).or_insert_with(|| id.clone());
        if let Some(off) = row.offset.as_deref() {
            proc_by_offset.insert(off.to_ascii_lowercase(), id.clone());
        }
        let detail = if args.is_empty() {
            "Command line not in memory.".into()
        } else {
            args.clone()
        };
        nodes.push(TraceNode {
            id,
            kind: "process".into(),
            label: format!("{} ({pid})", row.name.as_deref().unwrap_or("process")),
            pid: Some(pid),
            score,
            badges,
            detail,
            source_plugin: Some("windows.pslist".into()),
            source_job_kind: Some("processes".into()),
            record_ref: Some(format!("process:{}", legacy.trim_start_matches("proc:"))),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
    }

    for row in &snap.processes {
        let (Some(pid), Some(ppid)) = (row.pid, row.ppid) else {
            continue;
        };
        if pid == ppid {
            continue;
        }
        if let (Some(child), Some(parent)) = (proc_ids.get(&pid), proc_ids.get(&ppid)) {
            let params = serde_json::json!({"ppid": ppid, "pid": pid}).to_string();
            let aid = crate::evidence::assertion_id(
                "spawned",
                RULESET_VERSION,
                &[parent.clone(), child.clone()],
                &params,
            );
            edges.push(edge_with(
                aid,
                "spawned",
                parent.clone(),
                child.clone(),
                0,
                "process_tree",
                "direct",
                None,
            ));
        }
    }

    for (index, row) in snap.connections.iter().enumerate() {
        let (id, legacy) = connection_obs_id(&image, row, index);
        let foreign = match (row.foreign_addr.as_deref(), row.foreign_port) {
            (Some(addr), Some(port)) => format!("{addr}:{port}"),
            (Some(addr), None) => addr.to_string(),
            _ => "unknown".into(),
        };
        let label = format!(
            "{} {} {}",
            row.proto.as_deref().unwrap_or("net"),
            row.state.as_deref().unwrap_or(""),
            foreign
        );
        let mut score = 2;
        if row
            .foreign_addr
            .as_deref()
            .is_some_and(|a| !a.is_empty() && a != "*" && !a.starts_with("127."))
        {
            score = 8;
        }
        nodes.push(TraceNode {
            id: id.clone(),
            kind: "connection".into(),
            label: label.trim().to_string(),
            pid: row.pid,
            score,
            badges: Vec::new(),
            detail: format!(
                "{} -> {}",
                match (row.local_addr.as_deref(), row.local_port) {
                    (Some(a), Some(p)) => format!("{a}:{p}"),
                    (Some(a), None) => a.to_string(),
                    _ => "?".into(),
                },
                foreign
            ),
            source_plugin: Some("windows.netscan".into()),
            source_job_kind: Some("network".into()),
            record_ref: Some(legacy.clone()),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
        if let Some(pid) = row.pid {
            if let Some(proc) = proc_ids.get(&pid) {
                let params = serde_json::json!({"pid": pid}).to_string();
                let aid = crate::evidence::assertion_id(
                    "connected",
                    RULESET_VERSION,
                    &[proc.clone(), id.clone()],
                    &params,
                );
                edges.push(edge_with(
                    aid,
                    "connected",
                    proc.clone(),
                    id,
                    score,
                    "plugin_row",
                    "direct",
                    None,
                ));
            }
        }
    }

    for row in &snap.findings {
        let Some(pid) = row.pid else { continue };
        let start = row.start_vpn.as_deref().unwrap_or("?");
        let (id, legacy) = injection_obs_id(&image, row);
        let mut score = 20;
        let prot = row.protection.as_deref().unwrap_or("").to_ascii_uppercase();
        if prot.contains("EXECUTE") && prot.contains("WRITE") {
            score = 35;
        }
        nodes.push(TraceNode {
            id: id.clone(),
            kind: "injection".into(),
            label: format!(
                "Injection {} {}",
                row.process.as_deref().unwrap_or("process"),
                start
            ),
            pid: Some(pid),
            score,
            badges: vec!["INJECTION".into()],
            detail: format!(
                "{} {} {}",
                row.protection.as_deref().unwrap_or(""),
                row.tag.as_deref().unwrap_or(""),
                row.preview.as_deref().unwrap_or("")
            )
            .trim()
            .to_string(),
            source_plugin: Some("windows.malfind".into()),
            source_job_kind: Some("injections".into()),
            record_ref: Some(legacy.clone()),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
        if let Some(proc) = proc_ids.get(&pid) {
            let params = serde_json::json!({"start": start}).to_string();
            let aid = crate::evidence::assertion_id(
                "injected_in",
                RULESET_VERSION,
                &[id.clone(), proc.clone()],
                &params,
            );
            edges.push(edge_with(
                aid,
                "injected_in",
                id,
                proc.clone(),
                score,
                "plugin_row",
                "direct",
                None,
            ));
        }
    }
    let _ = proc_by_offset; // reserved for offset-accurate process linking

    for (index, row) in snap.persistence.iter().enumerate() {
        let (id, legacy) = persistence_obs_id(&image, row, index);
        let label = format!(
            "{} {}",
            row.kind,
            row.name.as_deref().unwrap_or(row.path.as_deref().unwrap_or("item"))
        );
        let score = match row.kind.as_str() {
            "runkey" | "scheduled_task" | "shellbag" => 12,
            _ => 8,
        };
        nodes.push(TraceNode {
            id: id.clone(),
            kind: "persistence".into(),
            label,
            pid: row.pid,
            score,
            badges: vec!["PERSIST".into()],
            detail: row
                .detail
                .clone()
                .or_else(|| row.path.clone())
                .unwrap_or_default(),
            source_plugin: Some("persistence".into()),
            source_job_kind: Some("persistence".into()),
            record_ref: Some(legacy.clone()),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
        if let Some(pid) = row.pid {
            if let Some(proc) = proc_ids.get(&pid) {
                let params = serde_json::json!({"index": index}).to_string();
                let aid = crate::evidence::assertion_id(
                    "persists_via",
                    RULESET_VERSION,
                    &[proc.clone(), id.clone()],
                    &params,
                );
                edges.push(edge_with(
                    aid,
                    "persists_via",
                    proc.clone(),
                    id.clone(),
                    score,
                    "plugin_row",
                    "direct",
                    None,
                ));
            }
        }
        if let Some(path) = row.path.as_deref().or(row.detail.as_deref()) {
            let path_l = path.to_ascii_lowercase();
            let leaf = path_l
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .to_string();
            if leaf.len() > 3 {
                for proc in &snap.processes {
                    let Some(pid) = proc.pid else { continue };
                    let args = cmdline_for(&snap.command_lines, Some(pid)).to_ascii_lowercase();
                    if args.contains(&leaf) {
                        if let Some(proc_id) = proc_ids.get(&pid) {
                            let params = serde_json::json!({"leaf": leaf, "pid": pid}).to_string();
                            let aid = crate::evidence::assertion_id(
                                "touched_path",
                                RULESET_VERSION,
                                &[id.clone(), proc_id.clone()],
                                &params,
                            );
                            edges.push(edge_with(
                                aid,
                                "touched_path",
                                id.clone(),
                                proc_id.clone(),
                                10,
                                "heuristic_path_match",
                                "candidate",
                                Some(format!("path leaf match: {leaf}")),
                            ));
                        }
                    }
                }
            }
        }
    }

    for (index, row) in snap.console_text.iter().enumerate() {
        let (id, legacy) = console_obs_id(&image, row, index);
        let text = truncate(&row.text, 120);
        nodes.push(TraceNode {
            id: id.clone(),
            kind: "console".into(),
            label: format!(
                "Console {} {}",
                row.process.as_deref().unwrap_or("process"),
                truncate(&row.text, 40)
            ),
            pid: row.pid,
            score: 10,
            badges: vec!["CONSOLE".into()],
            detail: text,
            source_plugin: Some("consoles".into()),
            source_job_kind: Some("consoles".into()),
            record_ref: Some(legacy.clone()),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
        if let Some(pid) = row.pid {
            if let Some(proc) = proc_ids.get(&pid) {
                let params = serde_json::json!({"index": index}).to_string();
                let aid = crate::evidence::assertion_id(
                    "executed",
                    RULESET_VERSION,
                    &[proc.clone(), id.clone()],
                    &params,
                );
                edges.push(edge_with(
                    aid,
                    "executed",
                    proc.clone(),
                    id,
                    10,
                    "plugin_row",
                    "direct",
                    None,
                ));
            }
        }
    }

    for (index, row) in snap.files.iter().enumerate().take(200) {
        let name = row.name.as_deref().unwrap_or("file");
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".exe")
            || lower.ends_with(".dll")
            || lower.ends_with(".ps1")
            || lower.ends_with(".bat")
            || lower.ends_with(".cmd"))
        {
            continue;
        }
        let (id, legacy) = file_obs_id(&image, row, index);
        nodes.push(TraceNode {
            id,
            kind: "file".into(),
            label: name.to_string(),
            pid: None,
            score: 3,
            badges: Vec::new(),
            detail: row.offset.clone().unwrap_or_default(),
            source_plugin: Some("filescan".into()),
            source_job_kind: Some("filescan".into()),
            record_ref: Some(legacy.clone()),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
    }

    for (index, row) in snap
        .ldr_modules
        .iter()
        .filter(|row| interesting_ldr(row))
        .enumerate()
        .take(40)
    {
        let Some(pid) = row.pid else { continue };
        let (id, legacy) = ldr_obs_id(&image, row, index);
        nodes.push(TraceNode {
            id: id.clone(),
            kind: "loader".into(),
            label: format!(
                "Loader {} {}",
                row.process.as_deref().unwrap_or("process"),
                row.mapped_path.as_deref().unwrap_or("?")
            ),
            pid: Some(pid),
            score: 14,
            badges: vec!["LOADER".into()],
            detail: format!(
                "InLoad={} InInit={} InMem={}",
                row.in_load.unwrap_or(false),
                row.in_init.unwrap_or(false),
                row.in_mem.unwrap_or(false)
            ),
            source_plugin: Some("windows.ldrmodules".into()),
            source_job_kind: Some("ldrmodules".into()),
            record_ref: Some(legacy.clone()),
            legacy_id: Some(legacy),
            resolution_status: Some("resolved".into()),
        });
        if let Some(proc) = proc_ids.get(&pid) {
            let params = serde_json::json!({"base": row.base}).to_string();
            let aid = crate::evidence::assertion_id(
                "loaded",
                RULESET_VERSION,
                &[proc.clone(), id.clone()],
                &params,
            );
            edges.push(edge_with(
                aid,
                "loaded",
                proc.clone(),
                id,
                14,
                "plugin_row",
                "direct",
                None,
            ));
        }
    }

    nodes.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    edges.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));

    let mut graph = TraceGraph {
        trace_graph_format_version: TRACE_GRAPH_FORMAT_VERSION,
        generated_by: generated_by.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        graph_hash: String::new(),
        ruleset_version: RULESET_VERSION.into(),
        image_sha256: image,
        input_run_ids: Vec::new(),
        nodes,
        edges,
    };
    graph.graph_hash = graph_hash(&graph);
    graph
}

fn graph_hash(graph: &TraceGraph) -> String {
    let mut hasher = Sha256::new();
    let payload = serde_json::json!({
        "nodes": graph.nodes.iter().map(|n| &n.id).collect::<Vec<_>>(),
        "edges": graph.edges.iter().map(|e| &e.id).collect::<Vec<_>>(),
        "format": graph.trace_graph_format_version,
        "ruleset": graph.ruleset_version,
        "image": graph.image_sha256,
    });
    hasher.update(payload.to_string().as_bytes());
    format!("{:x}", hasher.finalize())
}

fn truncate(text: &str, max: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

pub fn build_case_brief(case: &Case, graph: &TraceGraph) -> Result<CaseBrief, CaseError> {
    let snap = case.snapshot()?;
    Ok(build_case_brief_from_snapshot(&snap, graph, app_version()))
}

pub fn build_case_brief_from_snapshot(
    snap: &Snapshot,
    graph: &TraceGraph,
    generated_by: &str,
) -> CaseBrief {
    let jobs_run: Vec<String> = snap
        .jobs
        .iter()
        .filter(|job| job.status == "succeeded")
        .map(|job| job.kind.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let gaps = detect_gaps(snap);
    let top_nodes: Vec<_> = graph.nodes.iter().take(40).cloned().collect();
    let top_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|e| e.score > 0)
        .take(40)
        .cloned()
        .collect();

    CaseBrief {
        case_brief_format_version: CASE_BRIEF_FORMAT_VERSION,
        generated_by: generated_by.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        graph_hash: graph.graph_hash.clone(),
        image_path: snap.image.as_ref().map(|i| i.path.clone()),
        image_sha256: snap.image.as_ref().map(|i| i.sha256.clone()),
        os_banner: snap.image.as_ref().and_then(|i| i.os_banner.clone()),
        jobs_run,
        top_nodes,
        top_edges,
        gaps,
        process_count: snap.processes.len(),
        connection_count: snap.connections.len(),
        finding_count: snap.findings.len(),
        persistence_count: snap.persistence.len(),
        console_count: snap.console_text.len(),
    }
}

pub fn detect_gaps(snap: &Snapshot) -> Vec<GapHint> {
    let mut gaps = Vec::new();
    let succeeded: BTreeSet<_> = snap
        .jobs
        .iter()
        .filter(|j| j.status == "succeeded")
        .map(|j| j.kind.as_str())
        .collect();

    if snap.processes.is_empty() {
        gaps.push(GapHint {
            id: "no_processes".into(),
            message: "No process list yet. Run Read processes.".into(),
            suggest_plugin: Some("processes".into()),
        });
    }
    if snap.connections.is_empty() && !succeeded.contains("network") && !succeeded.contains("connscan")
    {
        gaps.push(GapHint {
            id: "no_network".into(),
            message: "No network rows. Run Network (or connscan on XP/2003).".into(),
            suggest_plugin: Some("network".into()),
        });
    }
    if snap.findings.is_empty() && !succeeded.contains("injections") {
        gaps.push(GapHint {
            id: "no_injections".into(),
            message: "No injection findings. Run Injections (malfind).".into(),
            suggest_plugin: Some("injections".into()),
        });
    }
    if snap.persistence.is_empty() && !succeeded.contains("persistence") {
        gaps.push(GapHint {
            id: "no_persistence".into(),
            message: "No persistence rows. Run Persistence.".into(),
            suggest_plugin: Some("persistence".into()),
        });
    }
    if snap.console_text.is_empty() && !succeeded.contains("consoles") {
        gaps.push(GapHint {
            id: "no_consoles".into(),
            message: "No console text. Run Console text.".into(),
            suggest_plugin: Some("consoles".into()),
        });
    }
    if snap.ldr_modules.is_empty() && !succeeded.contains("ldrmodules") {
        gaps.push(GapHint {
            id: "no_loader".into(),
            message: "No loader modules. Run Loader anomalies.".into(),
            suggest_plugin: Some("ldrmodules".into()),
        });
    }
    let malfind_pids: BTreeSet<_> = snap
        .findings
        .iter()
        .filter_map(|f| f.pid)
        .collect();
    if !malfind_pids.is_empty() {
        gaps.push(GapHint {
            id: "vad_followup".into(),
            message: format!(
                "{} process(es) have injection hits. Load VADs for those PIDs from the detail pane.",
                malfind_pids.len()
            ),
            suggest_plugin: Some("vadinfo".into()),
        });
    }
    gaps
}

/// Auto-expand an evidence thread from a seed node id.
pub fn expand_thread_from_seed(graph: &TraceGraph, seed_id: &str) -> Vec<EvidenceThreadStep> {
    let mut steps = Vec::new();
    let mut seen = BTreeSet::new();
    let priority = [
        "spawned",
        "executed",
        "connected",
        "persists_via",
        "touched_path",
        "injected_in",
        "loaded",
    ];

    fn push_step(steps: &mut Vec<EvidenceThreadStep>, seen: &mut BTreeSet<String>, id: &str) {
        if seen.insert(id.to_string()) {
            steps.push(EvidenceThreadStep {
                evidence_id: id.to_string(),
                note: None,
                status: "active".into(),
            });
        }
    }

    push_step(&mut steps, &mut seen, seed_id);

    // Prefer neighbors of seed, then walk a limited BFS by edge priority
    let mut frontier = vec![seed_id.to_string()];
    while let Some(current) = frontier.pop() {
        if steps.len() >= 24 {
            break;
        }
        for kind in priority {
            for edge in graph.edges.iter().filter(|e| e.kind == kind) {
                let next = if edge.from == current {
                    Some(edge.to.clone())
                } else if edge.to == current {
                    Some(edge.from.clone())
                } else {
                    None
                };
                if let Some(next) = next {
                    if !seen.contains(&next) {
                        push_step(&mut steps, &mut seen, &next);
                        frontier.push(next);
                    }
                }
            }
        }
    }
    steps
}

pub fn persist_trace_artifacts(
    case: &Case,
    graph: &TraceGraph,
    brief: &CaseBrief,
) -> Result<(), CaseError> {
    let dir = case.dir();
    std::fs::create_dir_all(dir.join("ai")).map_err(|source| CaseError::Io {
        path: dir.join("ai").display().to_string(),
        source,
    })?;
    write_json(dir.join("trace_graph.json").as_path(), graph)?;
    write_json(dir.join("case_brief.json").as_path(), brief)?;
    case.set_meta("case_format", CASE_FORMAT)?;
    case.set_meta("voltrace_version", app_version())?;
    case.set_meta("graph_hash", &graph.graph_hash)?;
    Ok(())
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), CaseError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| CaseError::Message(error.to_string()))?;
    std::fs::write(path, text).map_err(|source| CaseError::Io {
        path: path.display().to_string(),
        source,
    })
}

pub fn load_trace_graph(case: &Case) -> Result<Option<TraceGraph>, CaseError> {
    let path = case.dir().join("trace_graph.json");
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| CaseError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let graph: TraceGraph = serde_json::from_str(&text)
        .map_err(|error| CaseError::Message(error.to_string()))?;
    Ok(Some(graph))
}

pub fn load_case_brief(case: &Case) -> Result<Option<CaseBrief>, CaseError> {
    let path = case.dir().join("case_brief.json");
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| CaseError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let brief: CaseBrief = serde_json::from_str(&text)
        .map_err(|error| CaseError::Message(error.to_string()))?;
    Ok(Some(brief))
}

pub fn build_and_persist(case: &Case) -> Result<(TraceGraph, CaseBrief), CaseError> {
    let mut graph = build_trace_graph(case)?;
    if let Ok(runs) = case.list_analysis_runs() {
        graph.input_run_ids = runs
            .into_iter()
            .filter(|r| r.outcome == "succeeded")
            .map(|r| r.id)
            .collect();
    }
    let brief = build_case_brief(case, &graph)?;
    persist_trace_artifacts(case, &graph, &brief)?;
    let _ = case.append_audit(
        "graph_build",
        Some(&graph.graph_hash),
        None,
        Some(&graph.graph_hash),
        "succeeded",
        Some(&serde_json::json!({
            "nodes": graph.nodes.len(),
            "edges": graph.edges.len(),
            "ruleset": graph.ruleset_version,
        })),
    );
    Ok((graph, brief))
}

pub fn render_deterministic_report(
    brief: &CaseBrief,
    graph: &TraceGraph,
    threads: &[EvidenceThread],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# VolTrace DFIR Investigation Report\n\n\
         VolTrace DFIR {} | Case brief v{} | Trace graph v{} | Graph hash: {}\n\n\
         Generated: {}\n\n",
        brief.generated_by,
        brief.case_brief_format_version,
        graph.trace_graph_format_version,
        brief.graph_hash,
        brief.generated_at
    ));
    out.push_str("## Scope\n\n");
    out.push_str(&format!(
        "- Image: {}\n- SHA256: {}\n- OS: {}\n- Processes: {}\n- Connections: {}\n- Injections: {}\n- Persistence: {}\n- Consoles: {}\n\n",
        brief.image_path.as_deref().unwrap_or("—"),
        brief.image_sha256.as_deref().unwrap_or("—"),
        brief.os_banner.as_deref().unwrap_or("—"),
        brief.process_count,
        brief.connection_count,
        brief.finding_count,
        brief.persistence_count,
        brief.console_count
    ));
    out.push_str("## Methodology\n\n");
    out.push_str("Deterministic Memory Trace graph over Volatility artifacts stored in the case database. ");
    out.push_str("Scores and badges are rule-based (hidden processes, unusual paths, injections, loader anomalies, network).\n\n");
    out.push_str(&format!(
        "Plugins with succeeded jobs: {}\n\n",
        if brief.jobs_run.is_empty() {
            "none".into()
        } else {
            brief.jobs_run.join(", ")
        }
    ));
    out.push_str("## Findings (Deterministic engine)\n\n");
    for node in brief.top_nodes.iter().filter(|n| n.score >= 15).take(20) {
        out.push_str(&format!(
            "- **{}** (score {}, `{}`) — {}\n  - Badges: {}\n  - Detail: {}\n",
            node.label,
            node.score,
            node.id,
            node.kind,
            if node.badges.is_empty() {
                "—".into()
            } else {
                node.badges.join(", ")
            },
            truncate(&node.detail, 200)
        ));
    }
    out.push('\n');
    if !brief.gaps.is_empty() {
        out.push_str("## Investigation gaps\n\n");
        for gap in &brief.gaps {
            out.push_str(&format!(
                "- {}{}\n",
                gap.message,
                gap.suggest_plugin
                    .as_ref()
                    .map(|p| format!(" Suggested: `{p}`."))
                    .unwrap_or_default()
            ));
        }
        out.push('\n');
    }
    let mut seen_threads = std::collections::BTreeSet::new();
    let labeled = |id: &str| -> String {
        graph
            .nodes
            .iter()
            .find(|n| n.id == id || n.legacy_id.as_deref() == Some(id))
            .map(|n| format!("{} ({})", n.label, n.kind))
            .unwrap_or_else(|| format!("`{id}`"))
    };
    let mut wrote_threads = false;
    for thread in threads {
        let key = format!("{}|{}", thread.seed_id, thread.steps_json);
        if !seen_threads.insert(key) {
            continue;
        }
        if !wrote_threads {
            out.push_str("## Evidence threads (Analyst)\n\n");
            wrote_threads = true;
        }
        out.push_str(&format!(
            "### {} (seed {})\n\n",
            thread.title,
            labeled(&thread.seed_id)
        ));
        if let Some(notes) = &thread.notes {
            if !notes.is_empty() {
                out.push_str(&format!("Notes: {notes}\n\n"));
            }
        }
        if let Ok(steps) =
            serde_json::from_str::<Vec<EvidenceThreadStep>>(&thread.steps_json)
        {
            for (i, step) in steps.iter().enumerate() {
                out.push_str(&format!(
                    "{}. {} [{}]{}\n",
                    i + 1,
                    labeled(&step.evidence_id),
                    step.status,
                    step.note
                        .as_ref()
                        .map(|n| format!(" — {n}"))
                        .unwrap_or_default()
                ));
            }
        }
        out.push('\n');
    }
    out.push_str("## Limitations\n\n");
    out.push_str("- This report is built from structured case artifacts, not a raw memory image parse by AI.\n");
    out.push_str("- Volatility remains the source of truth; scores are triage heuristics, not verdicts.\n");
    out.push_str("- Sensitive account/hash/clipboard material is omitted from AI-oriented briefs by default.\n\n");
    out.push_str("## Appendix — top evidence IDs\n\n");
    out.push_str("| ID | Kind | Score | Label |\n|---|---|---|---|\n");
    for node in brief.top_nodes.iter().take(30) {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            node.id,
            node.kind,
            node.score,
            node.label.replace('|', "/")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::ProcessRow;

    #[test]
    fn scores_hidden_and_unusual() {
        let processes = vec![ProcessRow {
            pid: Some(100),
            ppid: Some(4),
            name: Some("svchost.exe".into()),
            offset: None,
            threads: None,
            handles: None,
            session: None,
            wow64: Some(false),
            create_time: None,
            exit_time: None,
            source: None,
            raw_json: None,
            hidden: true,
        }];
        let args = r"C:\Users\bob\AppData\Local\Temp\svchost.exe";
        let repeats = singleton_repeats(&processes);
        let (score, badges) = score_process(
            &processes[0],
            args,
            &repeats,
            &[],
            &[],
            &[],
        );
        assert!(score >= 40);
        assert!(badges.iter().any(|b| b == "HIDDEN"));
        assert!(unusual_path(args));
        assert!(unexpected_location(Some("svchost.exe"), args));
    }
}
