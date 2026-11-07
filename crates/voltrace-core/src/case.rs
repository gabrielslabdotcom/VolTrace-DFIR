use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::image::{inspect_raw, ImageError};
use crate::remote::{stat_and_hash, RemoteError};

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
    #[error(transparent)]
    Remote(#[from] RemoteError),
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
            CaseError::Remote(_) => "remote",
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandLineRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub args: Option<String>,
    pub source: Option<String>,
    pub raw_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRow {
    pub at: String,
    pub kind: String,
    pub summary: String,
    pub pid: Option<i64>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleTextRow {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub kind: String,
    pub text: String,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardRow {
    pub session: Option<String>,
    pub format: Option<String>,
    pub text: String,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRow {
    pub kind: String,
    pub name: Option<String>,
    pub detail: Option<String>,
    pub value: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRow {
    pub name: Option<String>,
    pub offset: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowRow {
    pub title: Option<String>,
    pub process: Option<String>,
    pub pid: Option<i64>,
    pub offset: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub hidden_scan: Option<String>,
    pub vol2_profile: Option<String>,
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
        // Backup before migrating when schema is behind.
        {
            let conn = case.conn()?;
            conn.execute_batch(SCHEMA)?;
            let from = crate::migrate::current_user_version(&conn)?;
            drop(conn);
            if from < crate::migrate::USER_VERSION {
                case.backup_db_if_needed(from)?;
            }
        }
        let conn = case.conn()?;
        conn.execute_batch(SCHEMA)?;
        let version = crate::migrate::migrate(&conn).map_err(|e| {
            CaseError::coded(
                "migration_failed",
                format!(
                    "schema migration failed; case may still open with a prior VolTrace build. {e}"
                ),
            )
        })?;
        drop(conn);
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
        let image = inspect_raw(path)?;
        self.store_image(
            &image.path,
            "local",
            None,
            image.size,
            &image.sha256,
            None,
        )
    }

    pub fn ingest_remote(&self, host: &str, path: &str) -> Result<ImageRecord, CaseError> {
        let remote = stat_and_hash(host, path)?;
        self.store_image(
            path,
            "ssh",
            Some(host),
            remote.size,
            &remote.sha256,
            remote.modified_utc.as_deref(),
        )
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

    pub fn replace_processes(&self, rows: &[ProcessRow]) -> Result<(), CaseError> {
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
                "INSERT INTO findings(pid, process, start_vpn, end_vpn, tag, protection, preview, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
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
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_processes(&self) -> Result<Vec<ProcessRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, ppid, name, offset, threads, handles, session, wow64, create_time, exit_time, source, raw_json, hidden
             FROM processes ORDER BY pid",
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_connections(&self) -> Result<Vec<ConnectionRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT proto, local_addr, local_port, foreign_addr, foreign_port, state, pid, owner, created, offset, source, raw_json
             FROM connections ORDER BY pid, local_port",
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_findings(&self) -> Result<Vec<FindingRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, start_vpn, end_vpn, tag, protection, preview, source, raw_json
             FROM findings ORDER BY pid",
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

    pub fn rebuild_timeline(&self) -> Result<(), CaseError> {
        let conn = self.conn()?;
        conn.execute_batch(
            r#"
            DELETE FROM timeline WHERE kind != 'timeliner';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT create_time, 'process', COALESCE(name, 'process') || ' started', pid, source
            FROM processes
            WHERE create_time IS NOT NULL AND TRIM(create_time) != '';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT created, 'network',
                   TRIM(COALESCE(owner, 'connection') || ' ' || COALESCE(proto, '') || ' ' || COALESCE(state, '')),
                   pid, source
            FROM connections
            WHERE created IS NOT NULL AND TRIM(created) != '';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT load_time, 'module', COALESCE(name, 'module') || ' loaded', NULL, source
            FROM modules
            WHERE load_time IS NOT NULL AND TRIM(load_time) != '';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT load_time, 'dll',
                   COALESCE(process, 'process') || ' loaded ' || COALESCE(name, 'dll'),
                   pid, source
            FROM dlls
            WHERE load_time IS NOT NULL AND TRIM(load_time) != '';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT at, 'persistence',
                   TRIM(kind || ' ' || COALESCE(name, COALESCE(path, 'persistence'))),
                   pid, source
            FROM persistence
            WHERE at IS NOT NULL AND TRIM(at) != '';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT 'unknown', 'persistence',
                   TRIM(kind || ' ' || COALESCE(name, COALESCE(path, 'persistence')) || ' (no timestamp)'),
                   pid, source
            FROM persistence
            WHERE at IS NULL OR TRIM(at) = '';
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT 'unknown', 'console',
                   TRIM(COALESCE(process, 'console') || ' ' || SUBSTR(text, 1, 80)),
                   pid, source
            FROM console_text;
            INSERT INTO timeline(at, kind, summary, pid, source)
            SELECT 'unknown', 'injection',
                   TRIM(COALESCE(process, 'process') || ' injection ' || COALESCE(start_vpn, '') || ' ' || COALESCE(protection, '')),
                   pid, source
            FROM findings;
            "#,
        )?;
        Ok(())
    }

    pub fn list_command_lines(&self) -> Result<Vec<CommandLineRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, args, source, raw_json FROM command_lines ORDER BY pid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(CommandLineRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                args: row.get(2)?,
                source: row.get(3)?,
                raw_json: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_modules(&self) -> Result<Vec<ModuleRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT offset, base, size, name, path, load_time, source, raw_json FROM modules ORDER BY name",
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_dlls(&self) -> Result<Vec<DllRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, base, size, name, path, load_time, source, raw_json FROM dlls ORDER BY pid, name",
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_timeline(&self) -> Result<Vec<TimelineRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT at, kind, summary, pid, source FROM timeline ORDER BY at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TimelineRow {
                at: row.get(0)?,
                kind: row.get(1)?,
                summary: row.get(2)?,
                pid: row.get(3)?,
                source: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn snapshot(&self) -> Result<Snapshot, CaseError> {
        let processes = self.list_processes()?;
        if self.list_timeline()?.is_empty()
            && processes.iter().any(|row| {
                row.create_time
                    .as_ref()
                    .is_some_and(|time| !time.trim().is_empty())
            })
        {
            self.rebuild_timeline()?;
        }
        Ok(Snapshot {
            dir: self.dir.display().to_string(),
            image: self.image()?,
            jobs: self.list_jobs()?,
            processes,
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
            hidden_scan: self.meta("hidden_scan")?,
            vol2_profile: self.meta("vol2_profile")?,
        })
    }

    pub fn list_ldr_modules(&self) -> Result<Vec<LdrModuleRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, base, in_load, in_init, in_mem, mapped_path, source, raw_json
             FROM ldr_modules ORDER BY pid, mapped_path",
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_vads_for_pid(&self, pid: i64) -> Result<Vec<VadRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, offset, start_vpn, end_vpn, tag, protection, private_memory, parent, file, commit_charge, source, raw_json
             FROM vads WHERE pid = ?1 ORDER BY start_vpn",
        )?;
        let rows = stmt.query_map([pid], |row| {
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_dlls_for_pid(&self, pid: i64) -> Result<Vec<DllRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT pid, process, base, size, name, path, load_time, source, raw_json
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
                "INSERT INTO persistence(kind, name, detail, path, pid, at, source, raw_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    kind,
                    row.name,
                    row.detail,
                    row.path,
                    row.pid,
                    row.at,
                    row.source,
                    row.raw_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_persistence(&self) -> Result<Vec<PersistenceRow>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, name, detail, path, pid, at, source, raw_json FROM persistence ORDER BY kind, name",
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn apply_hidden(&self, hidden: &[ProcessRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("UPDATE processes SET hidden = 0", [])?;
        for row in hidden {
            let updated = if let Some(pid) = row.pid {
                tx.execute("UPDATE processes SET hidden = 1 WHERE pid = ?1", [pid])?
            } else {
                0
            };
            if updated == 0 {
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
                        row.wow64.map(|value| if value { 1 } else { 0 }),
                        row.create_time,
                        row.exit_time,
                        row.source,
                        row.raw_json,
                    ],
                )?;
            }
        }
        tx.commit()?;
        self.set_meta("hidden_scan", if hidden.is_empty() { "clear" } else { "found" })?;
        Ok(())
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
        let mut stmt = conn.prepare("SELECT name, offset, source FROM files ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            Ok(FileRow {
                name: row.get(0)?,
                offset: row.get(1)?,
                source: row.get(2)?,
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
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn replace_timeliner(&self, rows: &[TimelineRow]) -> Result<(), CaseError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM timeline WHERE kind = 'timeliner'", [])?;
        for row in rows {
            tx.execute(
                "INSERT INTO timeline(at, kind, summary, pid, source) VALUES(?1, 'timeliner', ?2, ?3, ?4)",
                params![row.at, row.summary, row.pid, row.source],
            )?;
        }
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
            "pid,process,start_vpn,end_vpn,tag,protection,source",
            self.list_findings()?.iter().map(|row| {
                vec![
                    opt_num(row.pid),
                    csv_cell(row.process.as_deref().unwrap_or("")),
                    csv_cell(row.start_vpn.as_deref().unwrap_or("")),
                    csv_cell(row.end_vpn.as_deref().unwrap_or("")),
                    csv_cell(row.tag.as_deref().unwrap_or("")),
                    csv_cell(row.protection.as_deref().unwrap_or("")),
                    csv_cell(row.source.as_deref().unwrap_or("")),
                ]
            }),
        )?;
        write_csv(
            &dest_dir.join("timeline.csv"),
            "at,kind,summary,pid,source",
            self.list_timeline()?.iter().map(|row| {
                vec![
                    csv_cell(&row.at),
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
            "kind,name,detail,path,pid,at,source",
            self.list_persistence()?.iter().map(|row| {
                vec![
                    csv_cell(&row.kind),
                    csv_cell(row.name.as_deref().unwrap_or("")),
                    csv_cell(row.detail.as_deref().unwrap_or("")),
                    csv_cell(row.path.as_deref().unwrap_or("")),
                    opt_num(row.pid),
                    csv_cell(row.at.as_deref().unwrap_or("")),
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
        let conn = self.conn()?;
        conn.execute("DELETE FROM images", [])?;
        conn.execute(
            "INSERT INTO images(id, path, transport, ssh_host, size, sha256, os_banner, acquired_at, created_at)
             VALUES(1, ?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)",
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

fn map_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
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

fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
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
            raw_json: None,
            hidden: false,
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
            raw_json: None,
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
                raw_json: None,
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
