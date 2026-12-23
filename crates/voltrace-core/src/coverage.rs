//! Which plugins ran, what they stored, and whether the case is busy.
//!
//! An empty table can mean "not run", "failed" or "ran and found nothing".
//! Analysts need to tell those apart, so each dataset records its source run.

use std::collections::HashMap;
use std::fs::{File, TryLockError};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::case::{Case, CaseError, JobRecord};
use crate::evidence::{AnalysisRun, PARSER_VERSION};
use crate::trace::load_trace_graph;

/// The run that produced the rows currently stored for one dataset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatasetRun {
    pub key: String,
    pub run_id: Option<i64>,
    pub plugin: Option<String>,
    pub row_count: i64,
    pub stored_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub key: String,
    /// not_run, running, found, empty, failed, interrupted, stopped or unsupported.
    pub status: String,
    pub count: i64,
    /// Rows on screen come from an earlier run than the latest attempt.
    pub earlier_rows: bool,
    /// Rows were read by an older parser and can be reprocessed.
    pub outdated: bool,
    pub plugin: Option<String>,
    pub tool_version: Option<String>,
    pub run_id: Option<i64>,
    pub last_run_at: Option<String>,
    pub elapsed_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceState {
    /// missing, current or stale.
    pub state: String,
    pub newer_runs: usize,
    pub reason: Option<String>,
}

/// Small status record, cheap enough to poll.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseStatus {
    /// Changes whenever stored evidence may have changed.
    pub revision: String,
    pub busy: bool,
    pub running: Option<JobRecord>,
    pub trace: TraceState,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Dataset key, table, and the filter that selects its rows.
const DATASETS: &[(&str, &str, &str)] = &[
    ("processes", "processes", "hidden = 0"),
    ("psxview", "processes", "hidden = 1"),
    ("cmdline", "command_lines", "1"),
    ("network", "connections", "1"),
    ("injections", "findings", "1"),
    ("ldrmodules", "ldr_modules", "1"),
    ("modules", "modules", "1"),
    ("dlls", "dlls", "1"),
    ("services", "persistence", "kind = 'service'"),
    ("tasks", "persistence", "kind = 'task'"),
    ("runkeys", "persistence", "kind = 'run'"),
    ("userassist", "persistence", "kind = 'userassist'"),
    ("shimcache", "persistence", "kind = 'shimcache'"),
    ("shellbags", "persistence", "kind = 'shellbag'"),
    ("consoles", "console_text", "1"),
    ("clipboard", "clipboard", "1"),
    ("sam", "accounts", "kind = 'sam'"),
    ("lsa", "accounts", "kind = 'lsa'"),
    ("cached", "accounts", "kind = 'cached'"),
    ("filescan", "files", "1"),
    ("timeliner", "timeline", "kind = 'timeliner'"),
    ("wndscan", "windows", "1"),
    ("masquerade", "detections", "kind = 'masquerade'"),
    ("ghosting", "detections", "kind = 'ghosting'"),
    ("hollowing", "detections", "kind = 'hollowing'"),
    ("threads", "detections", "kind = 'threads'"),
    ("etwpatch", "detections", "kind = 'etwpatch'"),
    ("svcdiff", "detections", "kind = 'svcdiff'"),
    ("drivermodule", "detections", "kind = 'drivermodule'"),
    ("amcache", "persistence", "kind = 'amcache'"),
    ("owners", "process_owners", "1"),
];

/// Tables that hold evidence derived from the current image.
const EVIDENCE_TABLES: &[&str] = &[
    "processes",
    "command_lines",
    "connections",
    "findings",
    "ldr_modules",
    "modules",
    "dlls",
    "persistence",
    "console_text",
    "clipboard",
    "accounts",
    "files",
    "windows",
    "vads",
    "detections",
    "process_owners",
    "timeline",
    "dataset_runs",
];

/// Holds the case for analysis. Released on drop, or by the OS after a crash.
#[derive(Debug)]
pub struct CaseLock {
    _file: Option<File>,
}

impl Case {
    fn lock_file(&self) -> Option<File> {
        let path = self.dir().join(".voltrace.lock");
        File::options().create(true).truncate(false).write(true).open(path).ok()
    }

    /// Take the analysis lock. `None` means another job holds it.
    pub fn lock_for_jobs(&self) -> Result<Option<CaseLock>, CaseError> {
        // A status check may hold the lock for an instant, so retry briefly.
        for _ in 0..20 {
            let Some(file) = self.lock_file() else { break };
            match file.try_lock() {
                Ok(()) => {
                    self.mark_interrupted()?;
                    return Ok(Some(CaseLock { _file: Some(file) }));
                }
                Err(TryLockError::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                // Some network folders do not support locks.
                Err(TryLockError::Error(_)) => {
                    return Ok((!self.job_running()?).then_some(CaseLock { _file: None }));
                }
            }
        }
        Ok(None)
    }

    /// True while a job runs in this or another VolTrace process. Jobs left
    /// "running" by a crash are closed here, so they cannot block the case.
    pub fn busy(&self) -> Result<bool, CaseError> {
        let Some(file) = self.lock_file() else {
            return self.job_running();
        };
        match file.try_lock() {
            Ok(()) => {
                if self.job_running()? {
                    self.mark_interrupted()?;
                }
                Ok(false)
            }
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(_)) => self.job_running(),
        }
    }

    fn mark_interrupted(&self) -> Result<(), CaseError> {
        let conn = self.conn()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE jobs SET status = 'interrupted', finished_at = ?1,
                    log = COALESCE(log, '') || char(10) || 'VolTrace closed before this job finished.'
             WHERE status = 'running'",
            params![now],
        )?;
        conn.execute(
            "UPDATE analysis_runs SET outcome = 'interrupted', finished_at = ?1 WHERE outcome = 'running'",
            params![now],
        )?;
        Ok(())
    }

    /// Record which run produced the rows now stored under `key`.
    pub fn record_dataset(
        &self,
        key: &str,
        run_id: Option<i64>,
        plugin: Option<&str>,
        row_count: usize,
    ) -> Result<(), CaseError> {
        self.conn()?.execute(
            "INSERT INTO dataset_runs(key, run_id, plugin, row_count, stored_at) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(key) DO UPDATE SET run_id = excluded.run_id, plugin = excluded.plugin,
               row_count = excluded.row_count, stored_at = excluded.stored_at",
            params![key, run_id, plugin, row_count as i64, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn list_datasets(&self) -> Result<Vec<DatasetRun>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare("SELECT key, run_id, plugin, row_count, stored_at FROM dataset_runs ORDER BY key")?;
        let rows = stmt.query_map([], |row| {
            Ok(DatasetRun {
                key: row.get(0)?,
                run_id: row.get(1)?,
                plugin: row.get(2)?,
                row_count: row.get(3)?,
                stored_at: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_vad_pids(&self) -> Result<Vec<i64>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT DISTINCT pid FROM vads WHERE pid IS NOT NULL ORDER BY pid")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    /// Runs against the current image, newest first.
    pub fn current_runs(&self) -> Result<Vec<AnalysisRun>, CaseError> {
        let image = self.image_sha256()?;
        Ok(self
            .list_analysis_runs()?
            .into_iter()
            .filter(|run| run.image_sha256.as_deref() == Some(image.as_str()))
            .collect())
    }

    pub fn coverage(&self) -> Result<Vec<Coverage>, CaseError> {
        let mut latest_run: HashMap<String, AnalysisRun> = HashMap::new();
        let mut by_id: HashMap<i64, AnalysisRun> = HashMap::new();
        for run in self.current_runs()? {
            latest_run.entry(run.kind.clone()).or_insert_with(|| run.clone());
            by_id.insert(run.id, run);
        }
        // Older cases ran some plugins without a run record. Jobs from before
        // an image change say nothing about the current image.
        let floor: i64 = self
            .meta("image_job_floor")?
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut latest_job: HashMap<String, JobRecord> = HashMap::new();
        for job in self.list_jobs()?.into_iter().filter(|job| job.id > floor) {
            let kind = if job.kind == "connscan" { "network".to_string() } else { job.kind.clone() };
            latest_job.insert(kind, job);
        }
        let datasets: HashMap<String, DatasetRun> = self
            .list_datasets()?
            .into_iter()
            .map(|dataset| (dataset.key.clone(), dataset))
            .collect();

        let conn = self.conn()?;
        let mut out = Vec::with_capacity(DATASETS.len());
        for (key, table, filter) in DATASETS {
            let count = count_rows(&conn, table, filter)?;
            let source = datasets.get(*key);
            let mut item = Coverage {
                key: (*key).into(),
                count,
                plugin: source.and_then(|dataset| dataset.plugin.clone()),
                ..Coverage::default()
            };
            let attempt = if let Some(run) = latest_run.get(*key) {
                item.run_id = Some(run.id);
                item.plugin = item.plugin.or_else(|| run.plugin.clone());
                item.tool_version = run.tool_version.clone();
                item.last_run_at = Some(run.started_at.clone());
                item.elapsed_ms = run.elapsed_ms;
                Some(run.outcome.clone())
            } else if let Some(job) = latest_job.get(*key) {
                item.last_run_at = job.started_at.clone();
                item.elapsed_ms = job.elapsed_ms;
                Some(job.status.clone())
            } else {
                None
            };
            item.status = match attempt.as_deref() {
                Some("running") => "running",
                Some("succeeded") if count > 0 => "found",
                Some("succeeded") => "empty",
                Some("interrupted") => "interrupted",
                Some("stopped") => "stopped",
                Some("unsupported") => "unsupported",
                Some(_) => "failed",
                None if count > 0 => "found",
                None => "not_run",
            }
            .into();
            item.earlier_rows =
                count > 0 && matches!(item.status.as_str(), "failed" | "interrupted" | "stopped" | "unsupported" | "running");
            item.outdated = match source.and_then(|dataset| dataset.run_id) {
                Some(run_id) => by_id
                    .get(&run_id)
                    .is_some_and(|run| run.parser_version != PARSER_VERSION),
                // Stored by a version that did not record which run it used.
                None => matches!(item.status.as_str(), "found" | "empty"),
            };
            out.push(item);
        }
        Ok(out)
    }

    /// Does the saved Trace graph describe the evidence now in the case?
    pub fn trace_state(&self) -> Result<TraceState, CaseError> {
        let Some(graph) = load_trace_graph(self)? else {
            return Ok(TraceState { state: "missing".into(), ..TraceState::default() });
        };
        let stale = |newer_runs: usize, reason: &str| TraceState {
            state: "stale".into(),
            newer_runs,
            reason: Some(reason.into()),
        };
        if graph.image_sha256 != self.image_sha256()? {
            return Ok(stale(0, "Trace was built from a different image."));
        }
        if graph.ruleset_version != crate::evidence::RULESET_VERSION {
            return Ok(stale(0, "Trace was built with older triage rules."));
        }
        let newer = self
            .current_runs()?
            .into_iter()
            .filter(|run| run.outcome == "succeeded" && !graph.input_run_ids.contains(&run.id))
            .count();
        if newer > 0 {
            return Ok(stale(newer, "Plugins have run since Trace was built."));
        }
        Ok(TraceState { state: "current".into(), ..TraceState::default() })
    }

    pub fn status(&self) -> Result<CaseStatus, CaseError> {
        let busy = self.busy()?;
        let conn = self.conn()?;
        // Every store is followed by a finished job, and Trace by a new hash.
        let finished: i64 =
            conn.query_row("SELECT COUNT(*) FROM jobs WHERE status != 'running'", [], |row| row.get(0))?;
        let graph = self.meta("graph_hash")?.unwrap_or_default();
        let running = conn
            .query_row(
                "SELECT id, kind, status, command, log, started_at, finished_at, elapsed_ms
                 FROM jobs WHERE status = 'running' ORDER BY id DESC LIMIT 1",
                [],
                crate::case::map_job,
            )
            .optional()?;
        Ok(CaseStatus {
            revision: format!("{finished}-{}", graph.get(..12).unwrap_or("")),
            busy,
            running,
            trace: self.trace_state()?,
            last_error: None,
        })
    }

    pub fn has_evidence(&self) -> Result<bool, CaseError> {
        let conn = self.conn()?;
        for table in EVIDENCE_TABLES {
            if count_rows(&conn, table, "1")? > 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Remove rows derived from the previous image. Plugin output, run records,
    /// observations, threads and the audit log stay.
    pub(crate) fn clear_evidence(&self) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        for table in EVIDENCE_TABLES {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.execute(
            "DELETE FROM meta WHERE key IN ('graph_hash', 'hidden_scan', 'vol2_profile', 'nt_build')",
            [],
        )?;
        tx.execute(
            "INSERT INTO meta(key, value) SELECT 'image_job_floor', COALESCE(MAX(id), 0) FROM jobs WHERE true
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )?;
        tx.commit()?;
        // Trace can be rebuilt, so the files for the old image are not kept.
        for name in ["trace_graph.json", "case_brief.json"] {
            let path = self.dir().join(name);
            if path.is_file() {
                std::fs::remove_file(&path)
                    .map_err(|source| CaseError::Io { path: path.display().to_string(), source })?;
            }
        }
        Ok(())
    }

    /// The untouched plugin row behind a projected row.
    pub fn raw_row(&self, dataset: &str, row_id: i64) -> Result<Option<String>, CaseError> {
        let table = match dataset {
            "processes" => "processes",
            "connections" => "connections",
            "findings" => "findings",
            "command_lines" => "command_lines",
            "modules" => "modules",
            "dlls" => "dlls",
            "persistence" => "persistence",
            "ldr_modules" => "ldr_modules",
            "vads" => "vads",
            "detections" => "detections",
            _ => return Err(CaseError::Message(format!("no raw rows for {dataset}"))),
        };
        let raw: Option<Option<String>> = self
            .conn()?
            .query_row(&format!("SELECT raw_json FROM {table} WHERE rowid = ?1"), [row_id], |row| row.get(0))
            .optional()?;
        Ok(raw.flatten())
    }
}

fn count_rows(conn: &Connection, table: &str, filter: &str) -> Result<i64, CaseError> {
    Ok(conn.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE {filter}"), [], |row| row.get(0))?)
}
