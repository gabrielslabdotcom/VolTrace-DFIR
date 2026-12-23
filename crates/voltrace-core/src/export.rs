//! Frozen, verifiable case export with integrity manifest.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use crate::case::{Case, CaseError};
use crate::evidence::sha256_bytes;
use crate::ai::latest_ai_report_path;
use crate::trace::{
    app_version, load_case_brief, load_trace_graph, render_deterministic_report, write_json,
};

pub const EXPORT_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportManifest {
    pub export_format_version: u32,
    pub created_at: String,
    pub app_version: String,
    pub case_format: Option<String>,
    pub image_sha256: Option<String>,
    pub image_path: Option<String>,
    pub graph_hash: Option<String>,
    pub ruleset_version: Option<String>,
    pub case_state_hash: Option<String>,
    pub source_run_ids: Vec<i64>,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReceipt {
    pub created_at: String,
    pub app_version: String,
    pub warnings: Vec<String>,
    pub outcome: String,
    pub dest: String,
    pub policy: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub dest: String,
    pub manifest_sha256: String,
    pub warnings: Vec<String>,
    pub receipt: ExportReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResult {
    pub ok: bool,
    pub missing: Vec<String>,
    pub changed: Vec<String>,
    pub unexpected: Vec<String>,
    pub manifest_ok: bool,
}

fn file_sha256(path: &Path) -> Result<(String, u64), CaseError> {
    let data = std::fs::read(path).map_err(|source| CaseError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok((sha256_bytes(&data), data.len() as u64))
}

fn write_bytes(path: &Path, data: &[u8]) -> Result<(), CaseError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| CaseError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    std::fs::write(path, data).map_err(|source| CaseError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn copy_rel(case: &Case, staging: &Path, rel: &str) -> Result<Option<ManifestFile>, CaseError> {
    let src = case.dir().join(rel);
    if !src.is_file() {
        return Ok(None);
    }
    let dest = staging.join(rel);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|source| CaseError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    std::fs::copy(&src, &dest).map_err(|source| CaseError::Io {
        path: dest.display().to_string(),
        source,
    })?;
    let (sha, size) = file_sha256(&dest)?;
    Ok(Some(ManifestFile {
        path: rel.replace('\\', "/"),
        sha256: sha,
        size,
    }))
}

/// Export a frozen bundle. Does **not** rebuild the Trace graph or rerun plugins.
pub fn export_case_bundle(
    case: &Case,
    dest_dir: &Path,
    allow_warnings: bool,
) -> Result<ExportResult, CaseError> {
    let mut warnings = Vec::new();
    let staging = dest_dir.with_extension("staging");
    if staging.exists() {
        std::fs::remove_dir_all(&staging).map_err(|source| CaseError::Io {
            path: staging.display().to_string(),
            source,
        })?;
    }
    std::fs::create_dir_all(&staging).map_err(|source| CaseError::Io {
        path: staging.display().to_string(),
        source,
    })?;

    let mut files: Vec<ManifestFile> = Vec::new();
    let image = case.image()?;
    let graph = load_trace_graph(case)?;
    let brief = load_case_brief(case)?;
    if graph.is_none() {
        warnings.push("No trace_graph.json; export continues without graph.".into());
    }
    if brief.is_none() {
        warnings.push("No case_brief.json; export continues without brief.".into());
    }
    let trace = case.trace_state()?;
    if trace.state == "stale" {
        warnings.push(format!(
            "Trace is out of date, so the graph and report may miss newer evidence. {}",
            trace.reason.unwrap_or_default()
        ));
    }
    if !warnings.is_empty() && !allow_warnings && graph.is_none() {
        return Err(CaseError::coded(
            "export_incomplete",
            "Required Trace artifacts missing. Build Trace first, or export with warnings.",
        ));
    }

    // CSV projections (current-state; not rebuilt from plugins)
    case.export_processes_csv(&staging.join("processes.csv"))?;
    // Reuse existing export helpers by writing into staging via a temporary Case-like path:
    // Call the full CSV export into staging.
    export_csvs_into(case, &staging)?;

    if let Some(graph) = &graph {
        write_json(&staging.join("trace_graph.json"), graph)?;
    }
    if let Some(brief) = &brief {
        write_json(&staging.join("case_brief.json"), brief)?;
        if let Some(graph) = &graph {
            let threads = case.list_evidence_threads()?;
            write_json(&staging.join("evidence_threads.json"), &threads)?;
            let report = render_deterministic_report(brief, graph, &threads);
            write_bytes(
                &staging.join("investigation_report_deterministic.md"),
                report.as_bytes(),
            )?;
        }
    }

    // Observations, runs, artifacts, audit
    write_json(
        &staging.join("observations.json"),
        &case.list_observations()?,
    )?;
    write_json(
        &staging.join("analysis_runs.json"),
        &case.list_analysis_runs()?,
    )?;
    write_json(
        &staging.join("source_artifacts.json"),
        &case.list_source_artifacts()?,
    )?;
    write_json(&staging.join("audit_events.json"), &case.list_audit_events()?)?;
    write_json(&staging.join("ai_runs.json"), &case.list_ai_runs()?)?;

    // Copy immutable job artifacts
    for art in case.list_source_artifacts()? {
        if let Some(mf) = copy_rel(case, &staging, &art.relative_path)? {
            files.push(mf);
        } else {
            warnings.push(format!("missing source artifact {}", art.relative_path));
        }
    }

    // Latest AI narrative (separate from deterministic report)
    if let Some(path) = latest_ai_narrative_path(case)? {
        let rel = path
            .strip_prefix(case.dir())
            .unwrap_or(path.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        if let Some(mf) = copy_rel(case, &staging, &rel)? {
            files.push(mf);
        }
        // Stable name
        let data = std::fs::read(&path).map_err(|source| CaseError::Io {
            path: path.display().to_string(),
            source,
        })?;
        write_bytes(&staging.join("ai_narrative.json"), &data)?;
    }

    // Latest AI markdown report (stored under ai/ so re-export keeps it)
    if let Some(path) = latest_ai_report_path(case).map_err(|e| CaseError::Message(e.to_string()))? {
        let data = std::fs::read(&path).map_err(|source| CaseError::Io {
            path: path.display().to_string(),
            source,
        })?;
        write_bytes(&staging.join("ai_narrative_report.md"), &data)?;
        write_bytes(&staging.join("investigation_report.md"), &data)?;
        let rel = path
            .strip_prefix(case.dir())
            .unwrap_or(path.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        let _ = copy_rel(case, &staging, &rel)?;
    }

    // Collect hashes for all files under staging (except receipt/manifest which come last)
    collect_staging_files(&staging, &mut files)?;

    let case_state = case.case_state_hash().ok();
    let source_run_ids: Vec<i64> = case
        .list_analysis_runs()?
        .into_iter()
        .filter(|r| r.outcome == "succeeded")
        .map(|r| r.id)
        .collect();

    let mut manifest = ExportManifest {
        export_format_version: EXPORT_FORMAT_VERSION,
        created_at: Utc::now().to_rfc3339(),
        app_version: app_version().into(),
        case_format: case.meta("case_format")?,
        image_sha256: image.as_ref().map(|i| i.sha256.clone()),
        image_path: image.as_ref().map(|i| i.path.clone()),
        graph_hash: graph.as_ref().map(|g| g.graph_hash.clone()),
        ruleset_version: graph.as_ref().map(|g| g.ruleset_version.clone()),
        case_state_hash: case_state,
        source_run_ids,
        files: {
            let mut f = files.clone();
            f.sort_by(|a, b| a.path.cmp(&b.path));
            f.dedup_by(|a, b| a.path == b.path);
            f
        },
    };
    // Re-collect after writing observations etc. — rebuild file list cleanly
    let mut all_files = Vec::new();
    collect_staging_files(&staging, &mut all_files)?;
    all_files.sort_by(|a, b| a.path.cmp(&b.path));
    all_files.dedup_by(|a, b| a.path == b.path);
    manifest.files = all_files;

    let manifest_text = serde_json::to_string_pretty(&manifest)
        .map_err(|e| CaseError::Message(e.to_string()))?;
    write_bytes(staging.join("manifest.json").as_path(), manifest_text.as_bytes())?;
    let manifest_sha = sha256_bytes(manifest_text.as_bytes());
    write_bytes(
        staging.join("manifest.sha256").as_path(),
        format!("{manifest_sha}\n").as_bytes(),
    )?;

    let mut policy = BTreeMap::new();
    policy.insert("includeMemoryImage".into(), "false".into());
    policy.insert("rebuildTrace".into(), "false".into());
    let receipt = ExportReceipt {
        created_at: Utc::now().to_rfc3339(),
        app_version: app_version().into(),
        warnings: warnings.clone(),
        outcome: if warnings.is_empty() {
            "succeeded".into()
        } else {
            "succeeded_with_warnings".into()
        },
        dest: dest_dir.display().to_string(),
        policy,
    };
    write_json(&staging.join("export_receipt.json"), &receipt)?;

    // Atomic publish
    if dest_dir.exists() {
        let bak = dest_dir.with_extension("prev");
        let _ = std::fs::remove_dir_all(&bak);
        std::fs::rename(dest_dir, &bak).map_err(|source| CaseError::Io {
            path: bak.display().to_string(),
            source,
        })?;
    }
    std::fs::rename(&staging, dest_dir).map_err(|source| CaseError::Io {
        path: dest_dir.display().to_string(),
        source,
    })?;

    let _ = case.append_audit(
        "export",
        Some(&dest_dir.display().to_string()),
        None,
        Some(&manifest_sha),
        &receipt.outcome,
        Some(&serde_json::json!({ "warnings": warnings.len() })),
    );

    let conn = case.conn()?;
    conn.execute(
        "INSERT INTO export_runs(created_at, dest_relative, case_state_hash, manifest_sha256, warnings_json, outcome)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            receipt.created_at,
            "export",
            manifest.case_state_hash,
            manifest_sha,
            serde_json::to_string(&warnings).unwrap_or_default(),
            receipt.outcome
        ],
    )?;

    Ok(ExportResult {
        dest: dest_dir.display().to_string(),
        manifest_sha256: manifest_sha,
        warnings,
        receipt,
    })
}

fn latest_ai_narrative_path(case: &Case) -> Result<Option<PathBuf>, CaseError> {
    let ai_dir = case.dir().join("ai");
    if !ai_dir.is_dir() {
        return Ok(None);
    }
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in std::fs::read_dir(&ai_dir).map_err(|source| CaseError::Io {
        path: ai_dir.display().to_string(),
        source,
    })? {
        let entry = entry.map_err(|source| CaseError::Io {
            path: ai_dir.display().to_string(),
            source,
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("narrative_") && name.ends_with(".json") {
            let meta = entry.metadata().map_err(|source| CaseError::Io {
                path: entry.path().display().to_string(),
                source,
            })?;
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if best.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                best = Some((modified, entry.path()));
            }
        }
    }
    // Prefer ai_runs.response_path when present
    if let Some(run) = case.list_ai_runs()?.into_iter().next() {
        if let Some(path) = run.response_path {
            let p = PathBuf::from(&path);
            if p.is_file() {
                return Ok(Some(p));
            }
            let rel = case.dir().join(&path);
            if rel.is_file() {
                return Ok(Some(rel));
            }
        }
    }
    Ok(best.map(|(_, p)| p))
}

fn collect_staging_files(staging: &Path, files: &mut Vec<ManifestFile>) -> Result<(), CaseError> {
    fn walk(base: &Path, dir: &Path, files: &mut Vec<ManifestFile>) -> Result<(), CaseError> {
        for entry in std::fs::read_dir(dir).map_err(|source| CaseError::Io {
            path: dir.display().to_string(),
            source,
        })? {
            let entry = entry.map_err(|source| CaseError::Io {
                path: dir.display().to_string(),
                source,
            })?;
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, files)?;
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "manifest.json"
                    || rel == "manifest.sha256"
                    || rel == "export_receipt.json"
                {
                    continue;
                }
                let (sha, size) = file_sha256(&path)?;
                files.push(ManifestFile {
                    path: rel,
                    sha256: sha,
                    size,
                });
            }
        }
        Ok(())
    }
    walk(staging, staging, files)
}

fn export_csvs_into(case: &Case, dest: &Path) -> Result<(), CaseError> {
    // Delegate to existing Case::export_case CSV portion by calling export into dest
    // but without trace rebuild — use a private path: write CSVs using the public export_case
    // is unsafe because it rebuilds. Duplicate minimal CSV writes via export_case internals.
    case.export_case_csvs_only(dest)
}

/// Files that Finder and Explorer create when someone opens the folder.
fn folder_metadata(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some(".DS_Store" | "Thumbs.db" | "desktop.ini"))
}

pub fn verify_export_bundle(export_dir: &Path) -> Result<VerifyResult, CaseError> {
    let manifest_path = export_dir.join("manifest.json");
    let sha_path = export_dir.join("manifest.sha256");
    let text = std::fs::read_to_string(&manifest_path).map_err(|source| CaseError::Io {
        path: manifest_path.display().to_string(),
        source,
    })?;
    let expected_sha = std::fs::read_to_string(&sha_path)
        .map_err(|source| CaseError::Io {
            path: sha_path.display().to_string(),
            source,
        })?
        .trim()
        .to_string();
    let actual_sha = sha256_bytes(text.as_bytes());
    let manifest_ok = actual_sha == expected_sha;
    let manifest: ExportManifest =
        serde_json::from_str(&text).map_err(|e| CaseError::Message(e.to_string()))?;

    let mut missing = Vec::new();
    let mut changed = Vec::new();
    let mut listed = std::collections::BTreeSet::new();
    for f in &manifest.files {
        listed.insert(f.path.clone());
        let path = export_dir.join(&f.path);
        if !path.is_file() {
            missing.push(f.path.clone());
            continue;
        }
        let (sha, _) = file_sha256(&path)?;
        if sha != f.sha256 {
            changed.push(f.path.clone());
        }
    }

    let mut unexpected = Vec::new();
    let mut present = Vec::new();
    collect_staging_files(export_dir, &mut present)?;
    for f in present {
        if !listed.contains(&f.path)
            && f.path != "manifest.json"
            && f.path != "manifest.sha256"
            && f.path != "export_receipt.json"
            && !folder_metadata(&f.path)
        {
            unexpected.push(f.path);
        }
    }

    Ok(VerifyResult {
        ok: manifest_ok && missing.is_empty() && changed.is_empty() && unexpected.is_empty(),
        missing,
        changed,
        unexpected,
        manifest_ok,
    })
}

impl Case {
    /// CSV-only export without rebuilding Trace.
    pub fn export_case_csvs_only(&self, dest_dir: &Path) -> Result<(), CaseError> {
        std::fs::create_dir_all(dest_dir).map_err(|source| CaseError::Io {
            path: dest_dir.display().to_string(),
            source,
        })?;
        // Call the existing export_case but we need to avoid rebuild — temporarily
        // implement by invoking export_case after patching... Instead, reuse export_case
        // structure: for 0.3 we replace export_case body.
        self.export_case_frozen_csvs(dest_dir)
    }
}
