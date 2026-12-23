use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::coverage::{Coverage, DatasetRun};
use crate::link::ProcessLink;
use crate::rules::Flag;
use crate::image::{inspect_raw, ImageError};

#[derive(Debug, Error)]
pub enum CaseError {
    #[error("case directory {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Image(#[from] ImageError),
    #[error("{0}")]
    Message(String),
    #[error("{code}: {message}")]
    Coded { code: &'static str, message: String },
}

impl CaseError {
    pub fn code(&self) -> &'static str {
        match self {
            CaseError::Io { .. } => "io",
            CaseError::Sqlite(_) => "sqlite",
            CaseError::Image(_) => "image",
            CaseError::Message(_) => "message",
            CaseError::Coded { code, .. } => code,
        }
    }

    pub fn coded(code: &'static str, message: impl Into<String>) -> Self {
        CaseError::Coded {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageRecord {
    pub id: i64,
    pub path: String,
    pub transport: String,
    pub ssh_host: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub os_banner: Option<String>,
    pub acquired_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub id: i64,
    pub kind: String,
    pub status: String,
    pub command: Option<String>,
    pub log: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub elapsed_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRow {
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub name: Option<String>,
    pub offset: Option<String>,
    pub threads: Option<i64>,
    pub handles: Option<i64>,
    pub session: Option<i64>,
    pub wow64: Option<bool>,
    pub create_time: Option<String>,
    pub exit_time: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    pub hidden: bool,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    #[serde(default)]
    pub flags: Vec<Flag>,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub exe_path: Option<String>,
    /// Observation id of the parent that was alive when this process started.
    #[serde(default)]
    pub parent_id: Option<String>,
    /// The account the process runs as.
    #[serde(default)]
    pub owner: Option<OwnerRow>,
    /// Amcache's hash for a file at the same path. It may be another version.
    #[serde(default)]
    pub amcache_sha1: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRow {
    pub proto: Option<String>,
    pub local_addr: Option<String>,
    pub local_port: Option<i64>,
    pub foreign_addr: Option<String>,
    pub foreign_port: Option<i64>,
    pub state: Option<String>,
    pub pid: Option<i64>,
    pub owner: Option<String>,
    pub created: Option<String>,
    pub offset: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
    /// listening, loopback, private, public or unknown.
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub start_vpn: Option<String>,
    pub end_vpn: Option<String>,
    pub tag: Option<String>,
    pub protection: Option<String>,
    pub preview: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// Disassembly column. `preview` holds the hexdump.
    #[serde(default)]
    pub disasm: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
    #[serde(default)]
    pub flags: Vec<Flag>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandLineRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub args: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleRow {
    pub offset: Option<String>,
    pub base: Option<String>,
    pub size: Option<i64>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub load_time: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DllRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub base: Option<String>,
    pub size: Option<i64>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub load_time: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRow {
    pub at: String,
    pub kind: String,
    pub summary: String,
    pub pid: Option<i64>,
    pub source: Option<String>,
    /// `at` normalized to UTC. Empty when the source has no usable time.
    #[serde(default)]
    pub sort_at: Option<String>,
    /// What the timestamp measures.
    #[serde(default)]
    pub meaning: Option<String>,
    #[serde(default)]
    pub process_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceRow {
    pub kind: String,
    pub name: Option<String>,
    pub detail: Option<String>,
    pub path: Option<String>,
    pub pid: Option<i64>,
    pub at: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// What `at` measures, for example "key last written".
    #[serde(default)]
    pub at_meaning: Option<String>,
    /// Stored for Amcache rows only.
    #[serde(default)]
    pub sha1: Option<String>,
    /// Amcache's hash for a file at the same path. It may be another version.
    #[serde(default)]
    pub amcache_sha1: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleTextRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub kind: String,
    pub text: String,
    pub source: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardRow {
    pub session: Option<String>,
    pub format: Option<String>,
    pub text: String,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRow {
    pub kind: String,
    pub name: Option<String>,
    pub detail: Option<String>,
    pub value: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRow {
    pub name: Option<String>,
    pub offset: Option<String>,
    pub source: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowRow {
    pub title: Option<String>,
    pub process: Option<String>,
    pub pid: Option<i64>,
    pub offset: Option<String>,
    pub source: Option<String>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdrModuleRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub base: Option<String>,
    pub in_load: Option<bool>,
    pub in_init: Option<bool>,
    pub in_mem: Option<bool>,
    pub mapped_path: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
    #[serde(default)]
    pub flags: Vec<Flag>,
}

/// A sign of tampering reported by one of the detection plugins.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionRow {
    /// The dataset key, such as "hollowing".
    pub kind: String,
    /// What was seen, as a short code that the rules judge.
    pub finding: String,
    pub pid: Option<i64>,
    /// Name of the process, service or driver.
    pub name: Option<String>,
    pub address: Option<String>,
    pub path: Option<String>,
    pub detail: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// Stable observation id, computed for snapshots.
    #[serde(default)]
    pub observation_id: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
    /// Process this row belongs to, resolved by PID, time and name.
    #[serde(default)]
    pub link: Option<ProcessLink>,
    #[serde(default)]
    pub flags: Vec<Flag>,
}

/// The account a process runs as, from its access token.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub sid: String,
    pub name: Option<String>,
    /// Low, Medium, High or System. How much Windows lets the process do.
    pub integrity: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VadRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub offset: Option<String>,
    pub start_vpn: Option<String>,
    pub end_vpn: Option<String>,
    pub tag: Option<String>,
    pub protection: Option<String>,
    pub private_memory: Option<bool>,
    pub parent: Option<String>,
    pub file: Option<String>,
    pub commit_charge: Option<i64>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
    /// SQLite rowid, used to fetch the original plugin row on demand.
    #[serde(default)]
    pub row_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub dir: String,
    pub image: Option<ImageRecord>,
    pub jobs: Vec<JobRecord>,
    pub processes: Vec<ProcessRow>,
    pub connections: Vec<ConnectionRow>,
    pub findings: Vec<FindingRow>,
    pub command_lines: Vec<CommandLineRow>,
    pub modules: Vec<ModuleRow>,
    pub dlls: Vec<DllRow>,
    pub timeline: Vec<TimelineRow>,
    pub persistence: Vec<PersistenceRow>,
    pub console_text: Vec<ConsoleTextRow>,
    pub clipboard: Vec<ClipboardRow>,
    pub accounts: Vec<AccountRow>,
    pub files: Vec<FileRow>,
    pub windows: Vec<WindowRow>,
    pub ldr_modules: Vec<LdrModuleRow>,
    #[serde(default)]
    pub detections: Vec<DetectionRow>,
    #[serde(default, skip_serializing)]
    pub owners: Vec<OwnerRow>,
    pub hidden_scan: Option<String>,
    pub vol2_profile: Option<String>,
    #[serde(default)]
    pub datasets: Vec<DatasetRun>,
    #[serde(default)]
    pub coverage: Vec<Coverage>,
    /// PIDs with stored VAD ranges.
    #[serde(default)]
    pub vad_pids: Vec<i64>,
}

/// Older versions stored exited processes as hidden and left the exit time in
/// the raw row only.
fn with_raw_exit_time(mut row: ProcessRow) -> ProcessRow {
    if row.exit_time.is_none() {
        row.exit_time = row
            .raw_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .and_then(|raw| raw.get("Exit Time")?.as_str().and_then(crate::when::normalize));
    }
    row
}

#[derive(Debug, Clone)]
pub struct Case {
    dir: PathBuf,
}

impl Case {
    pub fn create(dir: &Path) -> Result<Self, CaseError> {
        std::fs::create_dir_all(dir).map_err(|source| CaseError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        std::fs::create_dir_all(dir.join("jobs")).map_err(|source| CaseError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let case = Self { dir: dir.to_path_buf() };
        let conn = case.conn()?;
        conn.execute_batch(SCHEMA)?;
        let version = crate::migrate::migrate(&conn).map_err(|e| {
            CaseError::coded("migration_failed", e.to_string())
        })?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('app', 'voltrace') ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('created_at', ?1) ON CONFLICT(key) DO NOTHING",
            params![Utc::now().to_rfc3339()],
        )?;
        drop(conn);
        case.stamp_version_after_migration(version)?;
        let _ = case.append_audit(
            "case_create",
            Some(&case.dir.display().to_string()),
            None,
            None,
            "succeeded",
            None,
        );
        Ok(case)
    }

    pub fn open(dir: &Path) -> Result<Self, CaseError> {
        let db = dir.join("case.db");
        if !db.is_file() {
            return Err(CaseError::coded(
                "case_not_found",
                format!("no VolTrace case at {}", dir.display()),
            ));
        }
        let case = Self { dir: dir.to_path_buf() };
        let from = crate::migrate::current_user_version(&case.conn()?)?;
        if from == crate::migrate::USER_VERSION
            && case.meta("voltrace_version")?.as_deref() == Some(env!("CARGO_PKG_VERSION"))
        {
            return Ok(case);
        }
        case.conn()?.execute_batch(SCHEMA)?;
        if from < crate::migrate::USER_VERSION {
            case.backup_db_if_needed(from)?;
        }
        let conn = case.conn()?;
        let version = crate::migrate::migrate(&conn).map_err(|e| {
            CaseError::coded(
                "migration_failed",
                format!(
                    "schema migration failed; case may still open with a prior VolTrace build. {e}"
                ),
            )
        })?;
        drop(conn);
        if from < 4 {
            case.rebuild_timeline()?;
        }
        case.stamp_version_after_migration(version)?;
        Ok(case)
    }

    /// Stamp version only after a successful migration.
    pub fn stamp_version_after_migration(&self, user_version: i32) -> Result<(), CaseError> {
        self.set_meta("voltrace_version", env!("CARGO_PKG_VERSION"))?;
        if user_version >= crate::migrate::USER_VERSION {
            self.set_meta("case_format", crate::migrate::CASE_FORMAT_CURRENT)?;
            self.set_meta("schema_user_version", &user_version.to_string())?;
        }
        Ok(())
    }

    #[deprecated(note = "use stamp_version_after_migration")]
    pub fn stamp_version(&self) -> Result<(), CaseError> {
        self.stamp_version_after_migration(crate::migrate::USER_VERSION)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn ingest_local(&self, path: &Path) -> Result<ImageRecord, CaseError> {
        self.ingest_local_replacing(path, false, &|| false)
    }

    /// Choose the memory image. A different image clears the evidence read from
    /// the previous one, so the caller must confirm with `replace`. Hashing ends
    /// early, and nothing changes, once `stop` returns true.
    pub fn ingest_local_replacing(
        &self,
        path: &Path,
        replace: bool,
        stop: &dyn Fn() -> bool,
    ) -> Result<ImageRecord, CaseError> {
        let image = inspect_raw(path, stop)?;
        self.prepare_image_change(&image.sha256, replace)?;
        self.store_image(
            &image.path,
            "local",
            None,
            image.size,
            &image.sha256,
            None,
        )
    }

    fn prepare_image_change(&self, sha256: &str, replace: bool) -> Result<(), CaseError> {
        let Some(current) = self.image()? else {
            return Ok(());
        };
        if current.sha256 == sha256 {
            return Ok(());
        }
        if self.has_evidence()? && !replace {
            return Err(CaseError::coded(
                "image_replace_unconfirmed",
                "This is a different image. Replacing it clears the evidence tables read from the current image.",
            ));
        }
        self.clear_evidence()?;
        self.append_audit(
            "image_replace",
            Some(&current.path),
            Some(&current.sha256),
            Some(sha256),
            "succeeded",
            None,
        )?;
        Ok(())
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT value FROM meta WHERE key = ?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), CaseError> {
        self.conn()?.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn set_os_banner(&self, banner: &str) -> Result<(), CaseError> {
        self.conn()?.execute(
            "UPDATE images SET os_banner = ?1 WHERE id = 1",
            params![banner],
        )?;
        Ok(())
    }

    pub fn image(&self) -> Result<Option<ImageRecord>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, path, transport, ssh_host, size, sha256, os_banner, acquired_at FROM images WHERE id = 1",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            Ok(Some(map_image(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn start_job(&self, kind: &str, command: &str) -> Result<i64, CaseError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO jobs(kind, status, command, log, started_at) VALUES(?1, 'running', ?2, '', ?3)",
            params![kind, command, Utc::now().to_rfc3339()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_job_log(&self, id: i64, log: &str) -> Result<(), CaseError> {
        self.conn()?.execute(
            "UPDATE jobs SET log = ?1 WHERE id = ?2",
            params![tail(log, 12_000), id],
        )?;
        Ok(())
    }

    pub fn finish_job(
        &self,
        id: i64,
        status: &str,
        log: &str,
        elapsed_ms: i64,
    ) -> Result<(), CaseError> {
        self.conn()?.execute(
            "UPDATE jobs SET status = ?1, log = ?2, finished_at = ?3, elapsed_ms = ?4 WHERE id = ?5",
            params![status, tail(log, 12_000), Utc::now().to_rfc3339(), elapsed_ms, id],
        )?;
        Ok(())
    }

    pub fn job_running(&self) -> Result<bool, CaseError> {
        let running: i64 = self.conn()?.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'running'",
            [],
            |row| row.get(0),
        )?;
        Ok(running > 0)
    }

    /// Hidden processes come from a separate scan, so a new process list keeps
    /// them until that scan runs again.
    pub fn replace_processes(&self, rows: &[ProcessRow]) -> Result<(), CaseError> {
        let hidden: Vec<ProcessRow> = if rows.iter().any(|row| row.hidden) {
            Vec::new()
        } else {
            self.list_processes()?.into_iter().filter(|row| row.hidden).map(with_raw_exit_time).collect()
        };
        self.write_processes(rows)?;
        if !hidden.is_empty() {
            self.apply_hidden(&hidden)?;
        }
        Ok(())
    }

    fn write_processes(&self, rows: &[ProcessRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM processes", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO processes(pid, ppid, name, offset, threads, handles, session, wow64, create_time, exit_time, source, raw_json, hidden)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    row.pid,
                    row.ppid,
                    row.name,
                    row.offset,
                    row.threads,
                    row.handles,
                    row.session,
                    row.wow64.map(|value| if value { 1 } else { 0 }),
                    row.create_time,
                    row.exit_time,
                    row.source,
                    row.raw_json,
                    if row.hidden { 1 } else { 0 },
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_connections(&self, rows: &[ConnectionRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM connections", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO connections(proto, local_addr, local_port, foreign_addr, foreign_port, state, pid, owner, created, offset, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    row.proto,
                    row.local_addr,
                    row.local_port,
                    row.foreign_addr,
                    row.foreign_port,
                    row.state,
                    row.pid,
                    row.owner,
                    row.created,
                    row.offset,
                    row.source,
                    row.raw_json,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_findings(&self, rows: &[FindingRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM findings", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO findings(pid, process, start_vpn, end_vpn, tag, protection, preview, source, raw_json, disasm, notes)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.pid,
                    row.process,
                    row.start_vpn,
                    row.end_vpn,
                    row.tag,
                    row.protection,
                    row.preview,
                    row.source,
                    row.raw_json,
                    row.disasm,
                    row.notes,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_processes(&self) -> Result<Vec<ProcessRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, ppid, name, offset, threads, handles, session, wow64, create_time, exit_time, source, raw_json, hidden, rowid
             FROM processes ORDER BY pid, create_time, offset",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ProcessRow {
                pid: row.get(0)?,
                ppid: row.get(1)?,
                name: row.get(2)?,
                offset: row.get(3)?,
                threads: row.get(4)?,
                handles: row.get(5)?,
                session: row.get(6)?,
                wow64: row.get::<_, Option<i64>>(7)?.map(|value| value != 0),
                create_time: row.get(8)?,
                exit_time: row.get(9)?,
                source: row.get(10)?,
                raw_json: row.get(11)?,
                hidden: row.get::<_, Option<i64>>(12)?.unwrap_or(0) != 0,
                row_id: row.get(13)?,
                ..ProcessRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_connections(&self) -> Result<Vec<ConnectionRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT proto, local_addr, local_port, foreign_addr, foreign_port, state, pid, owner, created, offset, source, raw_json, rowid
             FROM connections ORDER BY pid, local_port, rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ConnectionRow {
                proto: row.get(0)?,
                local_addr: row.get(1)?,
                local_port: row.get(2)?,
                foreign_addr: row.get(3)?,
                foreign_port: row.get(4)?,
                state: row.get(5)?,
                pid: row.get(6)?,
                owner: row.get(7)?,
                created: row.get(8)?,
                offset: row.get(9)?,
                source: row.get(10)?,
                raw_json: row.get(11)?,
                row_id: row.get(12)?,
                ..ConnectionRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_findings(&self) -> Result<Vec<FindingRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, start_vpn, end_vpn, tag, protection, preview, source, raw_json, disasm, notes, rowid
             FROM findings ORDER BY pid, rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(FindingRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                start_vpn: row.get(2)?,
                end_vpn: row.get(3)?,
                tag: row.get(4)?,
                protection: row.get(5)?,
                preview: row.get(6)?,
                source: row.get(7)?,
                raw_json: row.get(8)?,
                disasm: row.get(9)?,
                notes: row.get(10)?,
                row_id: row.get(11)?,
                ..FindingRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_jobs(&self) -> Result<Vec<JobRecord>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, status, command, log, started_at, finished_at, elapsed_ms
             FROM jobs ORDER BY id",
        )?;
        let rows = stmt.query_map([], map_job)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_command_lines(&self, rows: &[CommandLineRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM command_lines", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO command_lines(pid, process, args, source, raw_json) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![row.pid, row.process, row.args, row.source, row.raw_json],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_modules(&self, rows: &[ModuleRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM modules", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO modules(offset, base, size, name, path, load_time, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    row.offset,
                    row.base,
                    row.size,
                    row.name,
                    row.path,
                    row.load_time,
                    row.source,
                    row.raw_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_dlls(&self, rows: &[DllRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM dlls", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO dlls(pid, process, base, size, name, path, load_time, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    row.pid,
                    row.process,
                    row.base,
                    row.size,
                    row.name,
                    row.path,
                    row.load_time,
                    row.source,
                    row.raw_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_ldr_modules(&self, rows: &[LdrModuleRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM ldr_modules", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO ldr_modules(pid, process, base, in_load, in_init, in_mem, mapped_path, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    row.pid,
                    row.process,
                    row.base,
                    bool_sql(row.in_load),
                    bool_sql(row.in_init),
                    bool_sql(row.in_mem),
                    row.mapped_path,
                    row.source,
                    row.raw_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_vads_for_pid(&self, pid: i64, rows: &[VadRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vads WHERE pid = ?1", [pid])?;
        for row in rows {
            tx.execute(
                "INSERT INTO vads(pid, process, offset, start_vpn, end_vpn, tag, protection, private_memory, parent, file, commit_charge, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    row.pid.or(Some(pid)),
                    row.process,
                    row.offset,
                    row.start_vpn,
                    row.end_vpn,
                    row.tag,
                    row.protection,
                    bool_sql(row.private_memory),
                    row.parent,
                    row.file,
                    row.commit_charge,
                    row.source,
                    row.raw_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Rebuild dated events from the evidence tables. Rows without a usable
    /// time keep an empty `sort_at`, so they never mix with dated events.
    pub fn rebuild_timeline(&self) -> Result<(), CaseError> {
        let mut events: Vec<TimelineRow> = Vec::new();
        let mut push = |at: Option<&str>, meaning: &str, kind: &str, summary: String, pid, source: &Option<String>| {
            events.push(TimelineRow {
                at: at.unwrap_or("unknown").to_string(),
                kind: kind.into(),
                summary: summary.split_whitespace().collect::<Vec<_>>().join(" "),
                pid,
                source: source.clone(),
                sort_at: at.and_then(crate::when::normalize),
                meaning: Some(meaning.into()),
                process_id: None,
            });
        };
        for row in self.list_processes()? {
            let name = row.name.as_deref().unwrap_or("process");
            if let Some(at) = given(&row.create_time) {
                push(Some(at), "process created", "process", format!("{name} started"), row.pid, &row.source);
            }
            if let Some(at) = given(&row.exit_time) {
                push(Some(at), "process exited", "process", format!("{name} exited"), row.pid, &row.source);
            }
        }
        for row in self.list_connections()? {
            if let Some(at) = given(&row.created) {
                let peer = match (row.foreign_addr.as_deref(), row.foreign_port) {
                    (Some(addr), Some(port)) if port != 0 => format!("to {addr} port {port}"),
                    _ => format!("on local port {}", row.local_port.unwrap_or(0)),
                };
                let summary = format!(
                    "{} {} {} {peer}",
                    row.owner.as_deref().unwrap_or("connection"),
                    row.proto.as_deref().unwrap_or(""),
                    row.state.as_deref().unwrap_or("")
                );
                push(Some(at), "socket created", "network", summary, row.pid, &row.source);
            }
        }
        for row in self.list_modules()? {
            if let Some(at) = given(&row.load_time) {
                let summary = format!("{} loaded", row.name.as_deref().unwrap_or("module"));
                push(Some(at), "module loaded", "module", summary, None, &row.source);
            }
        }
        for row in self.list_dlls()? {
            if let Some(at) = given(&row.load_time) {
                let summary = format!(
                    "{} loaded {}",
                    row.process.as_deref().unwrap_or("process"),
                    row.name.as_deref().unwrap_or("dll")
                );
                push(Some(at), "module loaded", "dll", summary, row.pid, &row.source);
            }
        }
        for row in self.list_persistence()? {
            let name = row.name.as_deref().or(row.path.as_deref()).unwrap_or("entry");
            let kind = match row.kind.as_str() {
                "service" | "task" | "run" => "persistence",
                _ => "activity",
            };
            let meaning = row.at_meaning.as_deref().unwrap_or("recorded time");
            push(given(&row.at), meaning, kind, format!("{} {name}", row.kind), row.pid, &row.source);
        }
        for row in self.list_console_text()? {
            let text: String = row.text.chars().take(80).collect();
            let summary = format!("{} {text}", row.process.as_deref().unwrap_or("console"));
            push(None, "no recorded time", "console", summary, row.pid, &row.source);
        }
        for row in self.list_findings()? {
            let summary = format!(
                "{} injection {} {}",
                row.process.as_deref().unwrap_or("process"),
                row.start_vpn.as_deref().unwrap_or(""),
                row.protection.as_deref().unwrap_or("")
            );
            push(None, "no recorded time", "injection", summary, row.pid, &row.source);
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM timeline WHERE kind != 'timeliner'", [])?;
        insert_timeline(&tx, &events)?;
        // Rows stored by an older version have no normalized time yet.
        let undated: Vec<(i64, String)> = {
            let mut stmt =
                tx.prepare("SELECT rowid, at FROM timeline WHERE kind = 'timeliner' AND sort_at IS NULL")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        for (id, at) in undated {
            if let Some(sort_at) = crate::when::normalize(&at) {
                tx.execute("UPDATE timeline SET sort_at = ?1 WHERE rowid = ?2", params![sort_at, id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_command_lines(&self) -> Result<Vec<CommandLineRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, args, source, raw_json, rowid FROM command_lines ORDER BY pid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(CommandLineRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                args: row.get(2)?,
                source: row.get(3)?,
                raw_json: row.get(4)?,
                row_id: row.get(5)?,
                ..CommandLineRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_modules(&self) -> Result<Vec<ModuleRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT offset, base, size, name, path, load_time, source, raw_json, rowid FROM modules ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ModuleRow {
                offset: row.get(0)?,
                base: row.get(1)?,
                size: row.get(2)?,
                name: row.get(3)?,
                path: row.get(4)?,
                load_time: row.get(5)?,
                source: row.get(6)?,
                raw_json: row.get(7)?,
                row_id: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_dlls(&self) -> Result<Vec<DllRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, base, size, name, path, load_time, source, raw_json, rowid FROM dlls ORDER BY pid, name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(DllRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                base: row.get(2)?,
                size: row.get(3)?,
                name: row.get(4)?,
                path: row.get(5)?,
                load_time: row.get(6)?,
                source: row.get(7)?,
                raw_json: row.get(8)?,
                row_id: row.get(9)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_timeline(&self) -> Result<Vec<TimelineRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT at, kind, summary, pid, source, sort_at, meaning FROM timeline
             ORDER BY sort_at IS NULL, sort_at DESC, rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TimelineRow {
                at: row.get(0)?,
                kind: row.get(1)?,
                summary: row.get(2)?,
                pid: row.get(3)?,
                source: row.get(4)?,
                sort_at: row.get(5)?,
                meaning: row.get(6)?,
                process_id: None,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn snapshot(&self) -> Result<Snapshot, CaseError> {
        let mut snap = Snapshot {
            dir: self.dir.display().to_string(),
            image: self.image()?,
            jobs: self.list_jobs()?,
            processes: self.list_processes()?,
            connections: self.list_connections()?,
            findings: self.list_findings()?,
            command_lines: self.list_command_lines()?,
            modules: self.list_modules()?,
            dlls: Vec::new(),
            timeline: self.list_timeline()?,
            persistence: self.list_persistence()?,
            console_text: self.list_console_text()?,
            clipboard: self.list_clipboard()?,
            accounts: self.list_accounts()?,
            files: self.list_files()?,
            windows: self.list_windows()?,
            ldr_modules: self.list_ldr_modules()?,
            detections: self.list_detections()?,
            owners: self.list_owners()?,
            hidden_scan: self.meta("hidden_scan")?,
            vol2_profile: self.meta("vol2_profile")?,
            datasets: self.list_datasets()?,
            coverage: self.coverage()?,
            vad_pids: self.list_vad_pids()?,
        };
        crate::annotate::annotate(&mut snap);
        Ok(snap)
    }

    pub fn list_ldr_modules(&self) -> Result<Vec<LdrModuleRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, base, in_load, in_init, in_mem, mapped_path, source, raw_json, rowid
             FROM ldr_modules ORDER BY pid, mapped_path, base",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(LdrModuleRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                base: row.get(2)?,
                in_load: row.get::<_, Option<i64>>(3)?.map(|value| value != 0),
                in_init: row.get::<_, Option<i64>>(4)?.map(|value| value != 0),
                in_mem: row.get::<_, Option<i64>>(5)?.map(|value| value != 0),
                mapped_path: row.get(6)?,
                source: row.get(7)?,
                raw_json: row.get(8)?,
                row_id: row.get(9)?,
                ..LdrModuleRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_detections(&self, kind: &str, rows: &[DetectionRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM detections WHERE kind = ?1", [kind])?;
        for row in rows {
            tx.execute(
                "INSERT INTO detections(kind, finding, pid, name, address, path, detail, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    kind, row.finding, row.pid, row.name, row.address, row.path, row.detail, row.source, row.raw_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_detections(&self) -> Result<Vec<DetectionRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, finding, pid, name, address, path, detail, source, raw_json, rowid
             FROM detections ORDER BY kind, rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(DetectionRow {
                kind: row.get(0)?,
                finding: row.get(1)?,
                pid: row.get(2)?,
                name: row.get(3)?,
                address: row.get(4)?,
                path: row.get(5)?,
                detail: row.get(6)?,
                source: row.get(7)?,
                raw_json: row.get(8)?,
                row_id: row.get(9)?,
                ..DetectionRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_owners(&self, rows: &[OwnerRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM process_owners", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO process_owners(pid, process, sid, name, integrity, source) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![row.pid, row.process, row.sid, row.name, row.integrity, row.source],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_owners(&self) -> Result<Vec<OwnerRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT pid, process, sid, name, integrity, source FROM process_owners ORDER BY rowid")?;
        let rows = stmt.query_map([], |row| {
            Ok(OwnerRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                sid: row.get(2)?,
                name: row.get(3)?,
                integrity: row.get(4)?,
                source: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_vads_for_pid(&self, pid: i64) -> Result<Vec<VadRow>, CaseError> {
        self.read_vads("WHERE pid = ?1", &[&pid])
    }

    pub fn list_vads(&self) -> Result<Vec<VadRow>, CaseError> {
        self.read_vads("ORDER BY pid, rowid", &[])
    }

    fn read_vads(&self, clause: &str, values: &[&dyn rusqlite::ToSql]) -> Result<Vec<VadRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT pid, process, offset, start_vpn, end_vpn, tag, protection, private_memory, parent, file, commit_charge, source, raw_json, rowid
             FROM vads {clause}"
        ))?;
        let rows = stmt.query_map(values, |row| {
            Ok(VadRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                offset: row.get(2)?,
                start_vpn: row.get(3)?,
                end_vpn: row.get(4)?,
                tag: row.get(5)?,
                protection: row.get(6)?,
                private_memory: row.get::<_, Option<i64>>(7)?.map(|value| value != 0),
                parent: row.get(8)?,
                file: row.get(9)?,
                commit_charge: row.get(10)?,
                source: row.get(11)?,
                raw_json: row.get(12)?,
                row_id: row.get(13)?,
            })
        })?;
        let mut rows = rows.collect::<Result<Vec<_>, _>>()?;
        rows.sort_by_key(|row| address(row.start_vpn.as_deref()));
        Ok(rows)
    }

    pub fn list_dlls_for_pid(&self, pid: i64) -> Result<Vec<DllRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, base, size, name, path, load_time, source, raw_json, rowid
             FROM dlls WHERE pid = ?1 ORDER BY name",
        )?;
        let rows = stmt.query_map([pid], |row| {
            Ok(DllRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                base: row.get(2)?,
                size: row.get(3)?,
                name: row.get(4)?,
                path: row.get(5)?,
                load_time: row.get(6)?,
                source: row.get(7)?,
                raw_json: row.get(8)?,
                row_id: row.get(9)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_persistence(&self, kind: &str, rows: &[PersistenceRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM persistence WHERE kind = ?1", [kind])?;
        for row in rows {
            tx.execute(
                "INSERT INTO persistence(kind, name, detail, path, pid, at, source, raw_json, at_meaning, sha1)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    kind,
                    row.name,
                    row.detail,
                    row.path,
                    row.pid,
                    row.at,
                    row.source,
                    row.raw_json,
                    row.at_meaning,
                    row.sha1
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_persistence(&self) -> Result<Vec<PersistenceRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, name, detail, path, pid, at, source, raw_json, at_meaning, rowid, sha1 FROM persistence ORDER BY kind, name, rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PersistenceRow {
                kind: row.get(0)?,
                name: row.get(1)?,
                detail: row.get(2)?,
                path: row.get(3)?,
                pid: row.get(4)?,
                at: row.get(5)?,
                source: row.get(6)?,
                raw_json: row.get(7)?,
                at_meaning: row.get(8)?,
                row_id: row.get(9)?,
                sha1: row.get(10)?,
                ..PersistenceRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    /// Add processes that a memory scan found but the active list lacks.
    ///
    /// A hit is skipped when the active list already has that process, matched
    /// by address, or by PID and name when the addresses differ. Returns the
    /// rows that were added.
    pub fn apply_hidden(&self, hidden: &[ProcessRow]) -> Result<Vec<ProcessRow>, CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM processes WHERE hidden = 1", [])?;
        let listed: Vec<(Option<i64>, String, Option<u64>)> = {
            let mut stmt = tx.prepare("SELECT pid, name, offset FROM processes")?;
            let rows = stmt.query_map([], |row| {
                let name: Option<String> = row.get(1)?;
                let offset: Option<String> = row.get(2)?;
                Ok((row.get(0)?, name.unwrap_or_default(), address(offset.as_deref())))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let mut added = Vec::new();
        for row in hidden.iter().filter(|row| !crate::link::has_exited(row)) {
            let offset = address(row.offset.as_deref());
            let name = row.name.as_deref().unwrap_or("");
            let known = listed.iter().any(|(pid, listed_name, listed_offset)| {
                (offset.is_some() && offset == *listed_offset)
                    || (row.pid.is_some() && *pid == row.pid && listed_name.eq_ignore_ascii_case(name))
            });
            if known {
                continue;
            }
            tx.execute(
                "INSERT INTO processes(pid, ppid, name, offset, threads, handles, session, wow64, create_time, exit_time, source, raw_json, hidden)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1)",
                params![
                    row.pid,
                    row.ppid,
                    row.name,
                    row.offset,
                    row.threads,
                    row.handles,
                    row.session,
                    bool_sql(row.wow64),
                    row.create_time,
                    row.exit_time,
                    row.source,
                    row.raw_json,
                ],
            )?;
            added.push(ProcessRow { hidden: true, ..row.clone() });
        }
        tx.commit()?;
        self.set_meta("hidden_scan", if added.is_empty() { "clear" } else { "found" })?;
        Ok(added)
    }

    pub fn replace_clipboard(&self, rows: &[ClipboardRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM clipboard", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO clipboard(session, format, text, source) VALUES(?1, ?2, ?3, ?4)",
                params![row.session, row.format, row.text, row.source],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_clipboard(&self) -> Result<Vec<ClipboardRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT session, format, text, source FROM clipboard ORDER BY session, format",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ClipboardRow {
                session: row.get(0)?,
                format: row.get(1)?,
                text: row.get(2)?,
                source: row.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_accounts(&self, kind: &str, rows: &[AccountRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM accounts WHERE kind = ?1", [kind])?;
        for row in rows {
            tx.execute(
                "INSERT INTO accounts(kind, name, detail, value, source) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![kind, row.name, row.detail, row.value, row.source],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, name, detail, value, source FROM accounts ORDER BY kind, name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AccountRow {
                kind: row.get(0)?,
                name: row.get(1)?,
                detail: row.get(2)?,
                value: row.get(3)?,
                source: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_files(&self, rows: &[FileRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM files", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO files(name, offset, source) VALUES(?1, ?2, ?3)",
                params![row.name, row.offset, row.source],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_files(&self) -> Result<Vec<FileRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT name, offset, source FROM files ORDER BY name, offset")?;
        let rows = stmt.query_map([], |row| {
            Ok(FileRow {
                name: row.get(0)?,
                offset: row.get(1)?,
                source: row.get(2)?,
                ..FileRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_windows(&self, rows: &[WindowRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM windows", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO windows(title, process, pid, offset, source) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![row.title, row.process, row.pid, row.offset, row.source],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_windows(&self) -> Result<Vec<WindowRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT title, process, pid, offset, source FROM windows ORDER BY process, title",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(WindowRow {
                title: row.get(0)?,
                process: row.get(1)?,
                pid: row.get(2)?,
                offset: row.get(3)?,
                source: row.get(4)?,
                ..WindowRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_timeliner(&self, rows: &[TimelineRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM timeline WHERE kind = 'timeliner'", [])?;
        let rows: Vec<TimelineRow> = rows
            .iter()
            .map(|row| TimelineRow {
                kind: "timeliner".into(),
                sort_at: crate::when::normalize(&row.at),
                ..row.clone()
            })
            .collect();
        insert_timeline(&tx, &rows)?;
        tx.commit()?;
        Ok(())
    }

    pub fn replace_console_text(&self, rows: &[ConsoleTextRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM console_text", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO console_text(pid, process, kind, text, source) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![row.pid, row.process, row.kind, row.text, row.source],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_console_text(&self) -> Result<Vec<ConsoleTextRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, kind, text, source FROM console_text ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ConsoleTextRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                kind: row.get(2)?,
                text: row.get(3)?,
                source: row.get(4)?,
                ..ConsoleTextRow::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_evidence_threads(&self) -> Result<Vec<crate::trace::EvidenceThread>, CaseError> {
        self.list_active_evidence_threads()
    }

    pub fn save_evidence_thread(
        &self,
        input: &crate::trace::EvidenceThreadInput,
        id: Option<i64>,
    ) -> Result<crate::trace::EvidenceThread, CaseError> {
        self.save_evidence_thread_revision(input, id, None, None)
    }

    pub fn delete_evidence_thread(&self, id: i64) -> Result<(), CaseError> {
        self.tombstone_evidence_thread(id)
    }

    pub fn insert_ai_run(
        &self,
        provider: &str,
        model: &str,
        redaction_level: &str,
        prompt_hash: &str,
        response_path: Option<&str>,
        status: &str,
    ) -> Result<i64, CaseError> {
        self.insert_ai_run_full(
            provider,
            model,
            redaction_level,
            prompt_hash,
            response_path,
            status,
            None,
            None,
            None,
            None,
        )
    }

    pub fn insert_ai_run_full(
        &self,
        provider: &str,
        model: &str,
        redaction_level: &str,
        prompt_hash: &str,
        response_path: Option<&str>,
        status: &str,
        outcome: Option<&str>,
        graph_hash: Option<&str>,
        ruleset_version: Option<&str>,
        error_detail: Option<&str>,
    ) -> Result<i64, CaseError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO ai_runs(created_at, provider, model, redaction_level, prompt_hash, response_path, status, outcome, graph_hash, ruleset_version, error_detail)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                Utc::now().to_rfc3339(),
                provider,
                model,
                redaction_level,
                prompt_hash,
                response_path,
                status,
                outcome.unwrap_or(status),
                graph_hash,
                ruleset_version,
                error_detail
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_ai_runs(&self) -> Result<Vec<crate::ai::AiRunRecord>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, created_at, provider, model, redaction_level, prompt_hash, response_path, status
             FROM ai_runs ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(crate::ai::AiRunRecord {
                id: row.get(0)?,
                created_at: row.get(1)?,
                provider: row.get(2)?,
                model: row.get(3)?,
                redaction_level: row.get(4)?,
                prompt_hash: row.get(5)?,
                response_path: row.get(6)?,
                status: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn export_case(&self, dest_dir: &Path) -> Result<(), CaseError> {
        crate::export::export_case_bundle(self, dest_dir, true).map(|_| ())
    }

    /// CSV projections only — used by frozen export. Does not rebuild Trace.
    pub fn export_case_frozen_csvs(&self, dest_dir: &Path) -> Result<(), CaseError> {
        std::fs::create_dir_all(dest_dir).map_err(|source| CaseError::Io {
            path: dest_dir.display().to_string(),
            source,
        })?;
        self.export_processes_csv(&dest_dir.join("processes.csv"))?;
        write_csv(
            &dest_dir.join("connections.csv"),
            "proto,local_addr,local_port,foreign_addr,foreign_port,state,pid,owner,created,source",
            self.list_connections()?.iter().map(|row| {
                vec![
                    csv_cell(row.proto.as_deref().unwrap_or("")),
                    csv_cell(row.local_addr.as_deref().unwrap_or("")),
                    opt_num(row.local_port),
                    csv_cell(row.foreign_addr.as_deref().unwrap_or("")),
                    opt_num(row.foreign_port),
                    csv_cell(row.state.as_deref().unwrap_or("")),
                    opt_num(row.pid),
                    csv_cell(row.owner.as_deref().unwrap_or("")),
                    csv_cell(row.created.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("findings.csv"),
            "pid,process,start_vpn,end_vpn,tag,protection,notes,source",
            self.list_findings()?.iter().map(|row| {
                vec![
                    opt_num(row.pid),
                    csv_cell(row.process.as_deref().unwrap_or("")),
                    csv_cell(row.start_vpn.as_deref().unwrap_or("")),
                    csv_cell(row.end_vpn.as_deref().unwrap_or("")),
                    csv_cell(row.tag.as_deref().unwrap_or("")),
                    csv_cell(row.protection.as_deref().unwrap_or("")),
                    csv_cell(row.notes.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("timeline.csv"),
            "at,at_utc,meaning,kind,summary,pid,source",
            self.list_timeline()?.iter().map(|row| {
                vec![
                    csv_cell(&row.at),
                    csv_cell(row.sort_at.as_deref().unwrap_or("")),
                    csv_cell(row.meaning.as_deref().unwrap_or("")),
                    csv_cell(&row.kind),
                    csv_cell(&row.summary),
                    opt_num(row.pid),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("clipboard.csv"),
            "session,format,text,source",
            self.list_clipboard()?.iter().map(|row| {
                vec![
                    csv_cell(row.session.as_deref().unwrap_or("")),
                    csv_cell(row.format.as_deref().unwrap_or("")),
                    csv_cell(&row.text),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("accounts.csv"),
            "kind,name,detail,value,source",
            self.list_accounts()?.iter().map(|row| {
                vec![
                    csv_cell(&row.kind),
                    csv_cell(row.name.as_deref().unwrap_or("")),
                    csv_cell(row.detail.as_deref().unwrap_or("")),
                    csv_cell(row.value.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("files.csv"),
            "name,offset,source",
            self.list_files()?.iter().map(|row| {
                vec![
                    csv_cell(row.name.as_deref().unwrap_or("")),
                    csv_cell(row.offset.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("windows.csv"),
            "title,process,pid,offset,source",
            self.list_windows()?.iter().map(|row| {
                vec![
                    csv_cell(row.title.as_deref().unwrap_or("")),
                    csv_cell(row.process.as_deref().unwrap_or("")),
                    opt_num(row.pid),
                    csv_cell(row.offset.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("persistence.csv"),
            "kind,name,detail,path,pid,at,at_meaning,source,sha1",
            self.list_persistence()?.iter().map(|row| {
                vec![
                    csv_cell(&row.kind),
                    csv_cell(row.name.as_deref().unwrap_or("")),
                    csv_cell(row.detail.as_deref().unwrap_or("")),
                    csv_cell(row.path.as_deref().unwrap_or("")),
                    opt_num(row.pid),
                    csv_cell(row.at.as_deref().unwrap_or("")),
                    csv_cell(row.at_meaning.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                    csv_cell(row.sha1.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("detections.csv"),
            "kind,finding,pid,name,address,path,detail,source",
            self.list_detections()?.iter().map(|row| {
                vec![
                    csv_cell(&row.kind),
                    csv_cell(&row.finding),
                    opt_num(row.pid),
                    csv_cell(row.name.as_deref().unwrap_or("")),
                    csv_cell(row.address.as_deref().unwrap_or("")),
                    csv_cell(row.path.as_deref().unwrap_or("")),
                    csv_cell(row.detail.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("process_owners.csv"),
            "pid,process,sid,name,integrity,source",
            self.list_owners()?.iter().map(|row| {
                vec![
                    opt_num(row.pid),
                    csv_cell(row.process.as_deref().unwrap_or("")),
                    csv_cell(&row.sid),
                    csv_cell(row.name.as_deref().unwrap_or("")),
                    csv_cell(row.integrity.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("ldr_modules.csv"),
            "pid,process,base,in_load,in_init,in_mem,mapped_path,source",
            self.list_ldr_modules()?.iter().map(|row| {
                vec![
                    opt_num(row.pid),
                    csv_cell(row.process.as_deref().unwrap_or("")),
                    csv_cell(row.base.as_deref().unwrap_or("")),
                    opt_bool(row.in_load),
                    opt_bool(row.in_init),
                    opt_bool(row.in_mem),
                    csv_cell(row.mapped_path.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        Ok(())
    }

    pub fn export_processes_csv(&self, dest: &Path) -> Result<(), CaseError> {
        let processes = self.list_processes()?;
        let mut out = String::from(
            "pid,ppid,name,offset,threads,handles,session,wow64,create_time,exit_time,source,hidden\n",
        );
        for row in processes {
            let fields = [
                opt_num(row.pid),
                opt_num(row.ppid),
                csv_cell(row.name.as_deref().unwrap_or("")),
                csv_cell(row.offset.as_deref().unwrap_or("")),
                opt_num(row.threads),
                opt_num(row.handles),
                opt_num(row.session),
                match row.wow64 {
                    Some(true) => "true".to_string(),
                    Some(false) => "false".to_string(),
                    None => String::new(),
                },
                csv_cell(row.create_time.as_deref().unwrap_or("")),
                csv_cell(row.exit_time.as_deref().unwrap_or("")),
                csv_cell(row.source.as_deref().unwrap_or("")),
                if row.hidden { "true".to_string() } else { "false".to_string() },
            ];
            out.push_str(&fields.join(","));
            out.push('\n');
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|source| CaseError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
        std::fs::write(dest, out).map_err(|source| CaseError::Io {
            path: dest.display().to_string(),
            source,
        })?;
        Ok(())
    }

    fn store_image(
        &self,
        path: &str,
        transport: &str,
        ssh_host: Option<&str>,
        size: u64,
        sha256: &str,
        acquired_at: Option<&str>,
    ) -> Result<ImageRecord, CaseError> {
        // The OS banner belongs to the image bytes, so it survives a move.
        self.conn()?.execute(
            "INSERT INTO images(id, path, transport, ssh_host, size, sha256, os_banner, acquired_at, created_at)
             VALUES(1, ?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               os_banner = CASE WHEN images.sha256 = excluded.sha256 THEN images.os_banner END,
               path = excluded.path, transport = excluded.transport, ssh_host = excluded.ssh_host,
               size = excluded.size, sha256 = excluded.sha256, acquired_at = excluded.acquired_at,
               created_at = excluded.created_at",
            params![
                path,
                transport,
                ssh_host,
                size as i64,
                sha256,
                acquired_at,
                Utc::now().to_rfc3339()
            ],
        )?;
        self.image()?
            .ok_or_else(|| CaseError::Message("image was not stored".into()))
    }

    pub(crate) fn conn(&self) -> Result<Connection, CaseError> {
        let conn = Connection::open(self.dir.join("case.db"))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(8))?;
        Ok(conn)
    }
}

fn map_image(row: &rusqlite::Row<'_>) -> rusqlite::Result<ImageRecord> {
    Ok(ImageRecord {
        id: row.get(0)?,
        path: row.get(1)?,
        transport: row.get(2)?,
        ssh_host: row.get(3)?,
        size: row.get::<_, i64>(4)? as u64,
        sha256: row.get(5)?,
        os_banner: row.get(6)?,
        acquired_at: row.get(7)?,
    })
}

pub(crate) fn map_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        id: row.get(0)?,
        kind: row.get(1)?,
        status: row.get(2)?,
        command: row.get(3)?,
        log: row.get(4)?,
        started_at: row.get(5)?,
        finished_at: row.get(6)?,
        elapsed_ms: row.get(7)?,
    })
}

fn write_csv(
    dest: &Path,
    header: &str,
    rows: impl Iterator<Item = Vec<String>>,
) -> Result<(), CaseError> {
    let mut out = String::from(header);
    out.push('\n');
    for fields in rows {
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    std::fs::write(dest, out).map_err(|source| CaseError::Io {
        path: dest.display().to_string(),
        source,
    })
}

fn opt_num(value: Option<i64>) -> String {
    value.map(|n| n.to_string()).unwrap_or_default()
}

pub(crate) fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn given(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|text| !text.is_empty())
}

/// Numeric value of a `0x` address, for comparing and sorting.
pub fn address(value: Option<&str>) -> Option<u64> {
    let text = value?.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn insert_timeline(conn: &Connection, rows: &[TimelineRow]) -> Result<(), CaseError> {
    let mut stmt = conn.prepare(
        "INSERT INTO timeline(at, kind, summary, pid, source, sort_at, meaning) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for row in rows {
        stmt.execute(params![
            row.at,
            row.kind,
            row.summary,
            row.pid,
            row.source,
            row.sort_at,
            row.meaning
        ])?;
    }
    Ok(())
}

fn bool_sql(value: Option<bool>) -> Option<i64> {
    value.map(|flag| if flag { 1 } else { 0 })
}

fn opt_bool(value: Option<bool>) -> String {
    match value {
        Some(true) => "true".into(),
        Some(false) => "false".into(),
        None => String::new(),
    }
}

fn tail(log: &str, max: usize) -> String {
    if log.len() <= max {
        return log.to_string();
    }
    let mut start = log.len() - max;
    while start < log.len() && !log.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &log[start..])
}

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS images (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    path TEXT NOT NULL,
    transport TEXT NOT NULL,
    ssh_host TEXT,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    os_banner TEXT,
    acquired_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    command TEXT,
    log TEXT,
    started_at TEXT,
    finished_at TEXT,
    elapsed_ms INTEGER
);
CREATE TABLE IF NOT EXISTS processes (
    pid INTEGER,
    ppid INTEGER,
    name TEXT,
    offset TEXT,
    threads INTEGER,
    handles INTEGER,
    session INTEGER,
    wow64 INTEGER,
    create_time TEXT,
    exit_time TEXT,
    source TEXT,
    raw_json TEXT,
    hidden INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS connections (
    proto TEXT,
    local_addr TEXT,
    local_port INTEGER,
    foreign_addr TEXT,
    foreign_port INTEGER,
    state TEXT,
    pid INTEGER,
    owner TEXT,
    created TEXT,
    offset TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    pid INTEGER,
    process TEXT,
    start_vpn TEXT,
    end_vpn TEXT,
    tag TEXT,
    protection TEXT,
    preview TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS command_lines (
    pid INTEGER,
    process TEXT,
    args TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS modules (
    offset TEXT,
    base TEXT,
    size INTEGER,
    name TEXT,
    path TEXT,
    load_time TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS dlls (
    pid INTEGER,
    process TEXT,
    base TEXT,
    size INTEGER,
    name TEXT,
    path TEXT,
    load_time TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS persistence (
    kind TEXT NOT NULL,
    name TEXT,
    detail TEXT,
    path TEXT,
    pid INTEGER,
    at TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS timeline (
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    pid INTEGER,
    source TEXT
);
CREATE TABLE IF NOT EXISTS console_text (
    pid INTEGER,
    process TEXT,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    source TEXT
);
CREATE TABLE IF NOT EXISTS clipboard (
    session TEXT,
    format TEXT,
    text TEXT NOT NULL,
    source TEXT
);
CREATE TABLE IF NOT EXISTS accounts (
    kind TEXT NOT NULL,
    name TEXT,
    detail TEXT,
    value TEXT,
    source TEXT
);
CREATE TABLE IF NOT EXISTS files (
    name TEXT,
    offset TEXT,
    source TEXT
);
CREATE TABLE IF NOT EXISTS windows (
    title TEXT,
    process TEXT,
    pid INTEGER,
    offset TEXT,
    source TEXT
);
CREATE TABLE IF NOT EXISTS ldr_modules (
    pid INTEGER,
    process TEXT,
    base TEXT,
    in_load INTEGER,
    in_init INTEGER,
    in_mem INTEGER,
    mapped_path TEXT,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS vads (
    pid INTEGER,
    process TEXT,
    offset TEXT,
    start_vpn TEXT,
    end_vpn TEXT,
    tag TEXT,
    protection TEXT,
    private_memory INTEGER,
    parent TEXT,
    file TEXT,
    commit_charge INTEGER,
    source TEXT,
    raw_json TEXT
);
CREATE TABLE IF NOT EXISTS evidence_threads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    seed_id TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    redaction_level TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    response_path TEXT,
    status TEXT NOT NULL
);
"#;

// Schema migrations live in `crate::migrate`.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_processes_and_csv() {
        let dir = std::env::temp_dir().join(format!("voltrace-case-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let case = Case::create(&dir).unwrap();
        let raw = dir.join("tiny.raw");
        std::fs::write(&raw, b"raw-memory").unwrap();
        let image = case.ingest_local(&raw).unwrap();
        assert_eq!(image.size, 10);
        assert_eq!(image.transport, "local");

        case.replace_processes(&[ProcessRow {
            pid: Some(4),
            ppid: Some(0),
            name: Some("System".into()),
            offset: Some("0x1000".into()),
            threads: Some(12),
            handles: Some(40),
            session: None,
            wow64: Some(false),
            create_time: Some("2024-11-15".into()),
            exit_time: None,
            source: Some("volatility3".into()),
            hidden: false,
            ..ProcessRow::default()
        }])
        .unwrap();

        let listed = case.list_processes().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name.as_deref(), Some("System"));
        assert_eq!(listed[0].wow64, Some(false));

        let csv_path = dir.join("processes.csv");
        case.export_processes_csv(&csv_path).unwrap();
        let csv = std::fs::read_to_string(csv_path).unwrap();
        assert!(csv.contains("System"));
        assert!(csv.contains("volatility3"));
        case.rebuild_timeline().unwrap();
        let snap = case.snapshot().unwrap();
        assert!(snap.timeline.iter().any(|row| {
            row.kind == "process" && row.at == "2024-11-15" && row.summary.contains("System")
        }));

        case.replace_ldr_modules(&[LdrModuleRow {
            pid: Some(1000),
            process: Some("cmd.exe".into()),
            base: Some("0x7ff0".into()),
            in_load: Some(false),
            in_init: Some(false),
            in_mem: Some(true),
            mapped_path: Some(r"\Windows\Temp\evil.dll".into()),
            source: Some("volatility3".into()),
            ..LdrModuleRow::default()
        }])
        .unwrap();
        let ldr = case.list_ldr_modules().unwrap();
        assert_eq!(ldr.len(), 1);
        assert_eq!(ldr[0].in_mem, Some(true));
        assert_eq!(ldr[0].in_load, Some(false));

        case.replace_vads_for_pid(
            1000,
            &[VadRow {
                pid: Some(1000),
                process: Some("cmd.exe".into()),
                offset: Some("0x10".into()),
                start_vpn: Some("0x10000".into()),
                end_vpn: Some("0x20000".into()),
                tag: Some("VadS".into()),
                protection: Some("PAGE_EXECUTE_READWRITE".into()),
                private_memory: Some(true),
                parent: None,
                file: None,
                commit_charge: Some(1),
                source: Some("volatility3".into()),
                ..VadRow::default()
            }],
        )
        .unwrap();
        let vads = case.list_vads_for_pid(1000).unwrap();
        assert_eq!(vads.len(), 1);
        assert_eq!(vads[0].tag.as_deref(), Some("VadS"));
        assert_eq!(vads[0].private_memory, Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
