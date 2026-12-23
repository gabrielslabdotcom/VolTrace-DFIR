//! Deterministic Memory Trace graph, scoring, and case brief.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::case::{Case, CaseError, Snapshot};
use crate::link::ProcessLink;
use crate::rules::{self, notable};

pub const TRACE_GRAPH_FORMAT_VERSION: u32 = 2;
pub const CASE_BRIEF_FORMAT_VERSION: u32 = 2;
pub const CASE_FORMAT: &str = crate::migrate::CASE_FORMAT_CURRENT;
pub const RULESET_VERSION: &str = crate::evidence::RULESET_VERSION;

/// Most file and loader rows never help an investigation. Past this many
/// matches the graph keeps the first ones and says so in its notes.
const NODE_LIMIT: usize = 500;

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
    /// What the graph leaves out, in plain words.
    #[serde(default)]
    pub notes: Vec<String>,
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
    /// The analyst's decision: open, verified or rejected.
    #[serde(default)]
    pub disposition: Option<String>,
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

fn node(id: &str, kind: &str, label: String, legacy: String) -> TraceNode {
    TraceNode {
        id: id.into(),
        kind: kind.into(),
        label,
        pid: None,
        score: 0,
        badges: Vec::new(),
        detail: String::new(),
        source_plugin: None,
        source_job_kind: None,
        record_ref: Some(legacy.clone()),
        legacy_id: Some(legacy),
        resolution_status: Some("resolved".into()),
    }
}

/// Join an evidence row to its process, keeping how certain the match is.
fn link_edge(kind: &str, from: &str, to: &str, score: i32, link: &ProcessLink) -> TraceEdge {
    let id = crate::evidence::assertion_id(
        kind,
        RULESET_VERSION,
        &[from.to_string(), to.to_string()],
        "{}",
    );
    edge_with(
        id,
        kind,
        from.into(),
        to.into(),
        score,
        "plugin_row",
        &link.confidence,
        link.note.clone(),
    )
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
    let plugin = |key: &str, fallback: &str| -> Option<String> {
        snap.datasets
            .iter()
            .find(|dataset| dataset.key == key)
            .and_then(|dataset| dataset.plugin.clone())
            .or_else(|| Some(fallback.into()))
    };
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut notes = Vec::new();

    for row in &snap.processes {
        let (Some(pid), Some(id)) = (row.pid, row.observation_id.as_deref()) else { continue };
        let (key, fallback) = if row.hidden {
            ("psxview", "windows.malware.psxview")
        } else {
            ("processes", "windows.pslist")
        };
        nodes.push(TraceNode {
            pid: Some(pid),
            score: row.score,
            badges: row.flags.iter().map(|flag| flag.label.clone()).collect(),
            detail: row
                .command_line
                .clone()
                .unwrap_or_else(|| "Command line not in memory.".into()),
            source_plugin: plugin(key, fallback),
            source_job_kind: Some(key.into()),
            ..node(
                id,
                "process",
                format!("{} ({pid})", row.name.as_deref().unwrap_or("process")),
                format!("proc:{pid}"),
            )
        });
        if let Some(parent) = &row.parent_id {
            let params = serde_json::json!({"ppid": row.ppid, "pid": pid}).to_string();
            let ids = [parent.clone(), id.to_string()];
            edges.push(edge_with(
                crate::evidence::assertion_id("spawned", RULESET_VERSION, &ids, &params),
                "spawned",
                parent.clone(),
                id.into(),
                0,
                "process_tree",
                "direct",
                None,
            ));
        }
    }

    for (index, row) in snap.connections.iter().enumerate() {
        let Some(id) = row.observation_id.as_deref() else { continue };
        let endpoint = |addr: Option<&str>, port: Option<i64>| match (addr, port) {
            (Some(addr), Some(port)) if addr.contains(':') => format!("[{addr}]:{port}"),
            (Some(addr), Some(port)) => format!("{addr}:{port}"),
            (Some(addr), None) => addr.to_string(),
            _ => "unknown".into(),
        };
        let local = endpoint(row.local_addr.as_deref(), row.local_port);
        let foreign = endpoint(row.foreign_addr.as_deref(), row.foreign_port);
        let proto = row.proto.as_deref().unwrap_or("net");
        let state = row.state.as_deref().unwrap_or("");
        let scope = row.scope.as_deref().unwrap_or("unknown");
        let label = if scope == "listening" {
            format!("{proto} listening on {local}")
        } else {
            format!("{proto} {state} {foreign}")
        };
        let score = rules::connection_score(scope);
        nodes.push(TraceNode {
            pid: row.pid,
            score,
            detail: format!("{local} -> {foreign} ({scope})"),
            source_plugin: plugin("network", "windows.netscan"),
            source_job_kind: Some("network".into()),
            ..node(id, "connection", squeeze(&label), format!("conn:{index}"))
        });
        if let Some(link) = &row.link {
            edges.push(link_edge("connected", &link.id, id, score, link));
        }
    }

    for row in &snap.findings {
        let Some(id) = row.observation_id.as_deref() else { continue };
        let start = row.start_vpn.as_deref().unwrap_or("?");
        let score = rules::score(&row.flags);
        let reason = row.flags.first().map(|flag| flag.reason.as_str()).unwrap_or("");
        nodes.push(TraceNode {
            pid: row.pid,
            score,
            badges: vec!["INJECTION".into()],
            detail: squeeze(&format!(
                "{} {} {reason}",
                row.protection.as_deref().unwrap_or(""),
                row.tag.as_deref().unwrap_or("")
            )),
            source_plugin: plugin("injections", "windows.malware.malfind"),
            source_job_kind: Some("injections".into()),
            ..node(
                id,
                "injection",
                format!("Injection {} {start}", row.process.as_deref().unwrap_or("process")),
                format!("inj:{}:{start}", row.pid.unwrap_or(0)),
            )
        });
        if let Some(link) = &row.link {
            edges.push(link_edge("injected_in", id, &link.id, score, link));
        }
    }

    // Programs that appear both in a persistence entry and as a running process.
    let mut running: HashMap<String, Vec<&str>> = HashMap::new();
    for row in &snap.processes {
        if let (Some(exe), Some(id)) = (row.exe_path.as_deref(), row.observation_id.as_deref()) {
            let path = rules::normalize_path(exe);
            if path.contains('\\') {
                running.entry(path).or_default().push(id);
            }
        }
    }
    let mut inventory = (0, 0);
    for (index, row) in snap.persistence.iter().enumerate() {
        let Some(id) = row.observation_id.as_deref() else { continue };
        if row.kind == "amcache" {
            inventory.1 += 1;
            let path = row.path.as_deref().unwrap_or("");
            if !program_in_user_folder(path) && !running.contains_key(&rules::normalize_path(path)) {
                continue;
            }
            inventory.0 += 1;
        }
        let autostart = matches!(row.kind.as_str(), "service" | "task" | "run");
        let score = match row.kind.as_str() {
            "run" | "task" => 12,
            "service" => 8,
            _ => 4,
        };
        let key = match row.kind.as_str() {
            "service" => "services",
            "task" => "tasks",
            "run" => "runkeys",
            "shellbag" => "shellbags",
            other => other,
        };
        nodes.push(TraceNode {
            pid: row.pid,
            score,
            badges: vec![if autostart { "PERSIST" } else { "ACTIVITY" }.into()],
            detail: row.path.clone().or_else(|| row.detail.clone()).unwrap_or_default(),
            source_plugin: plugin(key, key),
            source_job_kind: Some(key.into()),
            ..node(
                id,
                "persistence",
                format!(
                    "{} {}",
                    row.kind,
                    row.name.as_deref().or(row.path.as_deref()).unwrap_or("item")
                ),
                format!("persist:{index}"),
            )
        });
        if let Some(link) = &row.link {
            edges.push(link_edge("persists_via", &link.id, id, score, link));
            continue;
        }
        let Some(program) = row.path.as_deref().and_then(rules::executable_path) else { continue };
        let program = rules::normalize_path(&program);
        let matches = running.get(&program).map(Vec::as_slice).unwrap_or(&[]);
        // Shared hosts such as svchost.exe match many processes and prove nothing.
        if matches.len() > 5 {
            continue;
        }
        for process in matches {
            let params = serde_json::json!({"path": program}).to_string();
            let ids = [id.to_string(), process.to_string()];
            edges.push(edge_with(
                crate::evidence::assertion_id("touched_path", RULESET_VERSION, &ids, &params),
                "touched_path",
                id.into(),
                (*process).into(),
                10,
                "path_match",
                "candidate",
                Some(format!("same program path: {program}")),
            ));
        }
    }

    if inventory.1 > 0 {
        notes.push(format!(
            "Amcache: {} of {} entries are shown. Trace includes running programs, and programs in user-writable folders. Program history lists all of them.",
            inventory.0, inventory.1
        ));
    }

    let detections: Vec<_> =
        snap.detections.iter().enumerate().filter(|(_, row)| row.flags.iter().any(notable)).collect();
    if detections.len() > NODE_LIMIT {
        notes.push(format!(
            "Tampering: {NODE_LIMIT} of {} flagged rows are shown. The Tampering view lists all of them.",
            detections.len()
        ));
    }
    for (index, row) in detections.into_iter().take(NODE_LIMIT) {
        let Some(id) = row.observation_id.as_deref() else { continue };
        let Some(flag) = row.flags.first() else { continue };
        nodes.push(TraceNode {
            pid: row.pid,
            score: flag.weight,
            badges: vec![flag.label.clone()],
            detail: squeeze(&format!("{} {}", flag.reason, row.detail.as_deref().unwrap_or(""))),
            source_plugin: plugin(&row.kind, &row.kind),
            source_job_kind: Some(row.kind.clone()),
            ..node(
                id,
                "detection",
                squeeze(&format!(
                    "{} {} {}",
                    sentence(&flag.label),
                    row.name.as_deref().unwrap_or(""),
                    row.address.as_deref().unwrap_or("")
                )),
                format!("det:{}:{index}", row.kind),
            )
        });
        if let Some(link) = &row.link {
            edges.push(link_edge("tampered", id, &link.id, flag.weight, link));
        }
    }

    for (index, row) in snap.console_text.iter().enumerate() {
        let Some(id) = row.observation_id.as_deref() else { continue };
        nodes.push(TraceNode {
            pid: row.pid,
            score: 10,
            badges: vec!["CONSOLE".into()],
            detail: truncate(&row.text, 120),
            source_plugin: plugin("consoles", "windows.consoles"),
            source_job_kind: Some("consoles".into()),
            ..node(
                id,
                "console",
                format!(
                    "Console {} {}",
                    row.process.as_deref().unwrap_or("process"),
                    truncate(&row.text, 40)
                ),
                format!("console:{index}"),
            )
        });
        if let Some(link) = &row.link {
            edges.push(link_edge("executed", &link.id, id, 10, link));
        }
    }

    let files: Vec<_> = snap
        .files
        .iter()
        .enumerate()
        .filter(|(_, row)| row.name.as_deref().is_some_and(program_in_user_folder))
        .collect();
    if !snap.files.is_empty() {
        notes.push(format!(
            "Files: {} of {} are shown. Trace includes programs and scripts in user-writable folders. The Files view lists every file.",
            files.len().min(NODE_LIMIT),
            snap.files.len()
        ));
    }
    for (index, row) in files.into_iter().take(NODE_LIMIT) {
        let Some(id) = row.observation_id.as_deref() else { continue };
        nodes.push(TraceNode {
            score: 3,
            detail: row.offset.clone().unwrap_or_default(),
            source_plugin: plugin("filescan", "filescan"),
            source_job_kind: Some("filescan".into()),
            ..node(id, "file", row.name.clone().unwrap_or_default(), format!("file:{index}"))
        });
    }

    let loader: Vec<_> = snap
        .ldr_modules
        .iter()
        .enumerate()
        .filter(|(_, row)| row.flags.iter().any(notable))
        .collect();
    if loader.len() > NODE_LIMIT {
        notes.push(format!(
            "Loader: {NODE_LIMIT} of {} flagged modules are shown. The Loader view lists all of them.",
            loader.len()
        ));
    }
    for (index, row) in loader.into_iter().take(NODE_LIMIT) {
        let Some(id) = row.observation_id.as_deref() else { continue };
        let score = rules::score(&row.flags);
        nodes.push(TraceNode {
            pid: row.pid,
            score,
            badges: vec!["LOADER".into()],
            detail: row.flags.first().map(|flag| flag.reason.clone()).unwrap_or_default(),
            source_plugin: plugin("ldrmodules", "windows.malware.ldrmodules"),
            source_job_kind: Some("ldrmodules".into()),
            ..node(
                id,
                "loader",
                format!(
                    "Loader {} {}",
                    row.process.as_deref().unwrap_or("process"),
                    row.mapped_path.as_deref().unwrap_or("no file")
                ),
                format!("ldr:{}:{index}", row.pid.unwrap_or(0)),
            )
        });
        if let Some(link) = &row.link {
            edges.push(link_edge("loaded", &link.id, id, score, link));
        }
    }

    nodes.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    // Identical plugin rows share one id and one node.
    let mut seen = HashSet::new();
    nodes.retain(|node| seen.insert(node.id.clone()));
    edges.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    edges.dedup_by(|a, b| a.id == b.id);

    let mut graph = TraceGraph {
        trace_graph_format_version: TRACE_GRAPH_FORMAT_VERSION,
        generated_by: generated_by.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        graph_hash: String::new(),
        ruleset_version: RULESET_VERSION.into(),
        image_sha256: image,
        input_run_ids: Vec::new(),
        notes,
        nodes,
        edges,
    };
    graph.graph_hash = graph_hash(&graph);
    graph
}

fn program_in_user_folder(name: &str) -> bool {
    let path = rules::normalize_path(name);
    let program = [".exe", ".dll", ".sys", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk"]
        .iter()
        .any(|extension| path.ends_with(extension));
    program
        && [r"\users\", r"\documents and settings\", r"\temp\", r"\programdata\", r"\$recycle.bin\", r"\recycler\", r"\perflogs\"]
            .iter()
            .any(|folder| path.contains(folder))
}

/// "HIDDEN DRIVER" to "Hidden driver".
fn sentence(label: &str) -> String {
    let lower = label.to_ascii_lowercase();
    lower.get(..1).map(str::to_ascii_uppercase).unwrap_or_default() + lower.get(1..).unwrap_or("")
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn graph_hash(graph: &TraceGraph) -> String {
    let mut hasher = Sha256::new();
    let payload = serde_json::json!({
        "nodes": graph.nodes.iter().map(|n| (&n.id, n.score, &n.badges)).collect::<Vec<_>>(),
        "edges": graph.edges.iter().map(|e| (&e.id, &e.confidence_class)).collect::<Vec<_>>(),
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
        .coverage
        .iter()
        .filter(|item| matches!(item.status.as_str(), "found" | "empty"))
        .map(|item| item.key.clone())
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
    const WANTED: &[(&str, &str, &str, &str)] = &[
        ("processes", "no_processes", "Processes", "processes"),
        ("psxview", "no_hidden_scan", "Hidden process check", "processes"),
        ("cmdline", "no_command_lines", "Command lines", "cmdline"),
        ("network", "no_network", "Network", "network"),
        ("injections", "no_injections", "Injections", "injections"),
        ("ldrmodules", "no_loader", "Loader anomalies", "ldrmodules"),
        ("services", "no_services", "Services", "persistence"),
        ("tasks", "no_tasks", "Scheduled tasks", "persistence"),
        ("runkeys", "no_run_keys", "Run keys", "persistence"),
        ("consoles", "no_consoles", "Console text", "consoles"),
        ("hollowing", "no_hollowing", "Replaced programs", "tampering"),
        ("threads", "no_threads", "Suspicious threads", "threads"),
        ("etwpatch", "no_etwpatch", "Tampered logging", "logging"),
        ("svcdiff", "no_svcdiff", "Hidden services", "hidden"),
        ("drivermodule", "no_drivermodule", "Hidden drivers", "hidden"),
        ("amcache", "no_amcache", "Amcache", "amcache"),
    ];
    let mut gaps = Vec::new();
    for (key, id, label, suggest) in WANTED {
        let Some(item) = snap.coverage.iter().find(|item| item.key == *key) else { continue };
        let message = match item.status.as_str() {
            "not_run" => format!("{label} has not been run."),
            "unsupported" => format!("{label} was not checked. The plugin does not support this image."),
            "failed" | "interrupted" | "stopped" if item.earlier_rows => format!(
                "The latest {label} run did not finish. The rows shown are from an earlier run."
            ),
            "failed" | "interrupted" | "stopped" => format!("The latest {label} run did not finish."),
            "found" if *key == "network" && item.plugin.as_deref().is_some_and(|name| name.ends_with("netstat")) => {
                "Connections may be incomplete. netscan gave no rows on this image, and netstat can miss active and closed connections.".into()
            }
            _ => continue,
        };
        // Running an unsupported plugin again would not help.
        let suggest_plugin = (!matches!(item.status.as_str(), "unsupported" | "found")).then(|| (*suggest).into());
        gaps.push(GapHint {
            id: (*id).into(),
            message,
            suggest_plugin,
        });
    }
    let loaded: BTreeSet<i64> = snap.vad_pids.iter().copied().collect();
    let missing: BTreeSet<i64> = snap
        .findings
        .iter()
        .filter_map(|finding| finding.pid)
        .filter(|pid| !loaded.contains(pid))
        .collect();
    if !missing.is_empty() {
        gaps.push(GapHint {
            id: "vad_followup".into(),
            message: format!(
                "{} process(es) with injection hits have no memory ranges loaded. Load them from the process details.",
                missing.len()
            ),
            suggest_plugin: Some("vadinfo".into()),
        });
    }
    gaps
}

/// First steps of a thread: the seed, what is linked to it directly, and the
/// processes that led to it. It does not follow links further, because every
/// process is connected to every other one through its ancestors.
pub fn expand_thread_from_seed(graph: &TraceGraph, seed_id: &str) -> Vec<EvidenceThreadStep> {
    let mut steps: Vec<EvidenceThreadStep> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |id: &str, edge: Option<&TraceEdge>| {
        if seen.insert(id.to_string()) {
            let uncertain = edge.is_some_and(|edge| edge.confidence_class.as_deref() == Some("candidate"));
            steps.push(EvidenceThreadStep {
                evidence_id: id.to_string(),
                note: uncertain.then(|| "Uncertain link".to_string()),
                status: "active".into(),
            });
        }
    };
    push(seed_id, None);
    let mut processes = vec![seed_id.to_string()];
    for edge in &graph.edges {
        let other = if edge.from == seed_id {
            &edge.to
        } else if edge.to == seed_id {
            &edge.from
        } else {
            continue;
        };
        push(other, Some(edge));
        if edge.kind != "spawned" {
            processes.push(other.clone());
        }
    }
    // Follow parents upward only, so siblings stay out.
    let mut visited = BTreeSet::new();
    while let Some(current) = processes.pop() {
        if !visited.insert(current.clone()) {
            continue;
        }
        for edge in graph.edges.iter().filter(|edge| edge.kind == "spawned" && edge.to == current) {
            push(&edge.from, Some(edge));
            processes.push(edge.from.clone());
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
    // List runs before reading rows. A run that ends in between then shows up
    // as newer than the graph instead of being counted as included.
    let input_run_ids = case
        .current_runs()?
        .into_iter()
        .filter(|run| run.outcome == "succeeded")
        .map(|run| run.id)
        .collect();
    let snap = case.snapshot()?;
    let mut graph = build_trace_graph_from_snapshot(&snap, app_version());
    graph.input_run_ids = input_run_ids;
    let brief = build_case_brief_from_snapshot(&snap, &graph, app_version());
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
    out.push_str("Scores and badges are rule-based (hidden processes, unusual paths, injections, loader anomalies, tampering, network).\n\n");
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

    #[test]
    fn only_programs_in_user_folders_become_file_nodes() {
        assert!(program_in_user_folder(r"\Device\HarddiskVolume2\Users\a\Downloads\x.exe"));
        assert!(program_in_user_folder(r"\Users\a\AppData\Local\Temp\run.ps1"));
        assert!(!program_in_user_folder(r"\Windows\System32\kernel32.dll"));
        assert!(!program_in_user_folder(r"\Users\a\notes.txt"));
    }
}
