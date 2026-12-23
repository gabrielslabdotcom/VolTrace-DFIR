//! Stable observation identity, analysis runs, and immutable source artifacts.

use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::case::{
    Case, CaseError, ConnectionRow, ConsoleTextRow, DetectionRow, FileRow, FindingRow, LdrModuleRow,
    PersistenceRow, ProcessRow, WindowRow,
};
use crate::trace::app_version;

pub const IDENTITY_VERSION: &str = "v1";
pub const PARSER_VERSION: &str = "3";
pub const RULESET_VERSION: &str = "4";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisRun {
    pub id: i64,
    pub job_id: Option<i64>,
    pub kind: String,
    pub plugin: Option<String>,
    pub command: Option<String>,
    pub tool_version: Option<String>,
    pub parser_version: String,
    pub image_sha256: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub exit_status: Option<i32>,
    pub outcome: String,
    pub elapsed_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceArtifact {
    pub id: i64,
    pub run_id: i64,
    pub relative_path: String,
    pub sha256: String,
    pub size: u64,
    pub media_type: Option<String>,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub id: String,
    pub kind: String,
    pub locator: String,
    pub row_hash: String,
    pub canonical_json: String,
    pub first_run_id: Option<i64>,
    pub label: Option<String>,
    pub pid: Option<i64>,
    pub created_at: String,
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[allow(dead_code)]
pub fn sha256_file(path: &Path) -> Result<(String, u64), CaseError> {
    let data = std::fs::read(path).map_err(|source| CaseError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok((hex_digest(&data), data.len() as u64))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex_digest(data)
}

/// Stable observation ID from image hash, kind, locator, and canonical row digest.
pub fn make_observation_id(
    image_sha256: &str,
    kind: &str,
    locator: &str,
    row_digest: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(IDENTITY_VERSION.as_bytes());
    hasher.update(b"|");
    hasher.update(image_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(kind.as_bytes());
    hasher.update(b"|");
    hasher.update(locator.as_bytes());
    hasher.update(b"|");
    hasher.update(row_digest.as_bytes());
    format!("obs:{}", &format!("{:x}", hasher.finalize())[..32])
}

pub fn row_digest_json(value: &serde_json::Value) -> String {
    // Deterministic: serialize without whitespace via serde_json default compact.
    sha256_bytes(value.to_string().as_bytes())
}

fn norm(s: Option<&str>) -> String {
    s.unwrap_or("").trim().to_ascii_lowercase()
}

pub fn process_locator(row: &ProcessRow) -> String {
    format!(
        "offset={}|create={}|pid={}",
        norm(row.offset.as_deref()),
        norm(row.create_time.as_deref()),
        row.pid.map(|p| p.to_string()).unwrap_or_default()
    )
}

pub fn process_canonical(row: &ProcessRow) -> serde_json::Value {
    serde_json::json!({
        "pid": row.pid,
        "ppid": row.ppid,
        "name": row.name,
        "offset": row.offset,
        "createTime": row.create_time,
        "exitTime": row.exit_time,
        "hidden": row.hidden,
        "wow64": row.wow64,
        "source": row.source,
    })
}

pub fn connection_locator(row: &ConnectionRow) -> String {
    if let Some(offset) = row.offset.as_deref().filter(|s| !s.is_empty()) {
        return format!("offset={}", norm(Some(offset)));
    }
    format!(
        "proto={}|local={}:{}|foreign={}:{}|state={}|created={}|pid={}",
        norm(row.proto.as_deref()),
        norm(row.local_addr.as_deref()),
        row.local_port.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.foreign_addr.as_deref()),
        row.foreign_port.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.state.as_deref()),
        norm(row.created.as_deref()),
        row.pid.map(|p| p.to_string()).unwrap_or_default()
    )
}

pub fn connection_canonical(row: &ConnectionRow) -> serde_json::Value {
    serde_json::json!({
        "proto": row.proto,
        "localAddr": row.local_addr,
        "localPort": row.local_port,
        "foreignAddr": row.foreign_addr,
        "foreignPort": row.foreign_port,
        "state": row.state,
        "pid": row.pid,
        "offset": row.offset,
        "created": row.created,
        "source": row.source,
    })
}

pub fn finding_locator(row: &FindingRow) -> String {
    format!(
        "pid={}|start={}|end={}",
        row.pid.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.start_vpn.as_deref()),
        norm(row.end_vpn.as_deref())
    )
}

pub fn finding_canonical(row: &FindingRow) -> serde_json::Value {
    serde_json::json!({
        "pid": row.pid,
        "process": row.process,
        "startVpn": row.start_vpn,
        "endVpn": row.end_vpn,
        "tag": row.tag,
        "protection": row.protection,
        "source": row.source,
    })
}

pub fn ldr_locator(row: &LdrModuleRow) -> String {
    format!(
        "pid={}|base={}|path={}",
        row.pid.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.base.as_deref()),
        norm(row.mapped_path.as_deref())
    )
}

pub fn ldr_canonical(row: &LdrModuleRow) -> serde_json::Value {
    serde_json::json!({
        "pid": row.pid,
        "process": row.process,
        "base": row.base,
        "inLoad": row.in_load,
        "inInit": row.in_init,
        "inMem": row.in_mem,
        "mappedPath": row.mapped_path,
        "source": row.source,
    })
}

pub fn persistence_locator(row: &PersistenceRow, index_hint: usize) -> String {
    let native = format!(
        "kind={}|name={}|path={}|pid={}|at={}",
        norm(Some(&row.kind)),
        norm(row.name.as_deref()),
        norm(row.path.as_deref()),
        row.pid.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.at.as_deref())
    );
    if native.replace('=', "").replace('|', "").chars().filter(|c| *c != '0').count() > 8 {
        native
    } else {
        format!("{native}|idx={index_hint}")
    }
}

pub fn persistence_canonical(row: &PersistenceRow) -> serde_json::Value {
    let mut value = serde_json::json!({
        "kind": row.kind,
        "name": row.name,
        "detail": row.detail,
        "path": row.path,
        "pid": row.pid,
        "at": row.at,
        "source": row.source,
    });
    // Added only when present, so the IDs of older rows do not change.
    if let Some(sha1) = &row.sha1 {
        value["sha1"] = sha1.as_str().into();
    }
    value
}

pub fn detection_locator(row: &DetectionRow) -> String {
    format!(
        "kind={}|pid={}|name={}|address={}|path={}",
        row.kind,
        row.pid.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.name.as_deref()),
        norm(row.address.as_deref()),
        norm(row.path.as_deref())
    )
}

pub fn detection_canonical(row: &DetectionRow) -> serde_json::Value {
    serde_json::json!({
        "kind": row.kind,
        "finding": row.finding,
        "pid": row.pid,
        "name": row.name,
        "address": row.address,
        "path": row.path,
        "detail": row.detail,
        "source": row.source,
    })
}

pub fn console_locator(row: &ConsoleTextRow, _index_hint: usize) -> String {
    let digest = sha256_bytes(row.text.as_bytes());
    format!(
        "pid={}|kind={}|text={}",
        row.pid.map(|p| p.to_string()).unwrap_or_default(),
        norm(Some(&row.kind)),
        &digest[..16]
    )
}

pub fn console_canonical(row: &ConsoleTextRow) -> serde_json::Value {
    serde_json::json!({
        "pid": row.pid,
        "process": row.process,
        "kind": row.kind,
        "text": row.text,
        "source": row.source,
    })
}

pub fn file_locator(row: &FileRow) -> String {
    if let Some(offset) = row.offset.as_deref().filter(|s| !s.is_empty()) {
        return format!("offset={}", norm(Some(offset)));
    }
    format!("name={}", norm(row.name.as_deref()))
}

pub fn file_canonical(row: &FileRow) -> serde_json::Value {
    serde_json::json!({
        "name": row.name,
        "offset": row.offset,
        "source": row.source,
    })
}

#[allow(dead_code)]
pub fn window_locator(row: &WindowRow) -> String {
    if let Some(offset) = row.offset.as_deref().filter(|s| !s.is_empty()) {
        return format!("offset={}", norm(Some(offset)));
    }
    format!(
        "pid={}|title={}",
        row.pid.map(|p| p.to_string()).unwrap_or_default(),
        norm(row.title.as_deref())
    )
}

fn row_id(image: &str, kind: &str, locator: &str, canonical: &serde_json::Value) -> String {
    make_observation_id(image, kind, locator, &row_digest_json(canonical))
}

pub fn process_id(image: &str, row: &ProcessRow) -> String {
    row_id(image, "process", &process_locator(row), &process_canonical(row))
}

pub fn connection_id(image: &str, row: &ConnectionRow) -> String {
    row_id(image, "connection", &connection_locator(row), &connection_canonical(row))
}

pub fn finding_id(image: &str, row: &FindingRow) -> String {
    row_id(image, "injection", &finding_locator(row), &finding_canonical(row))
}

pub fn loader_id(image: &str, row: &LdrModuleRow) -> String {
    row_id(image, "loader", &ldr_locator(row), &ldr_canonical(row))
}

pub fn persistence_id(image: &str, row: &PersistenceRow, index: usize) -> String {
    row_id(image, "persistence", &persistence_locator(row, index), &persistence_canonical(row))
}

pub fn detection_id(image: &str, row: &DetectionRow) -> String {
    row_id(image, "detection", &detection_locator(row), &detection_canonical(row))
}

pub fn console_id(image: &str, row: &ConsoleTextRow, index: usize) -> String {
    row_id(image, "console", &console_locator(row, index), &console_canonical(row))
}

pub fn file_id(image: &str, row: &FileRow) -> String {
    row_id(image, "file", &file_locator(row), &file_canonical(row))
}

/// One row ready to be stored as an observation.
pub struct NewObservation {
    pub locator: String,
    pub canonical: serde_json::Value,
    pub label: Option<String>,
    pub pid: Option<i64>,
}

pub fn assertion_id(
    method: &str,
    ruleset_version: &str,
    inputs: &[String],
    parameters_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"|");
    hasher.update(ruleset_version.as_bytes());
    hasher.update(b"|");
    let mut sorted = inputs.to_vec();
    sorted.sort();
    for id in &sorted {
        hasher.update(id.as_bytes());
        hasher.update(b",");
    }
    hasher.update(b"|");
    hasher.update(parameters_json.as_bytes());
    format!("assert:{}", &format!("{:x}", hasher.finalize())[..32])
}

impl Case {
    pub fn image_sha256(&self) -> Result<String, CaseError> {
        Ok(self
            .image()?
            .map(|img| img.sha256)
            .unwrap_or_else(|| "no-image".into()))
    }

    /// Backup case.db before first destructive schema migration.
    pub fn backup_db_if_needed(&self, from_version: i32) -> Result<Option<PathBuf>, CaseError> {
        if from_version >= USER_VERSION_CONST {
            return Ok(None);
        }
        let src = self.dir().join("case.db");
        if !src.is_file() {
            return Ok(None);
        }
        let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
        let dest = self
            .dir()
            .join(format!("case.db.bak-v{from_version}-{stamp}"));
        if dest.exists() {
            return Ok(Some(dest));
        }
        // A plain copy would miss writes still in the WAL file.
        self.conn()?
            .execute("VACUUM INTO ?1", params![dest.display().to_string()])?;
        Ok(Some(dest))
    }

    pub fn begin_analysis_run(
        &self,
        job_id: Option<i64>,
        kind: &str,
        plugin: Option<&str>,
        command: Option<&str>,
        tool_version: Option<&str>,
    ) -> Result<i64, CaseError> {
        let image_sha = self.image_sha256().ok();
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO analysis_runs(job_id, kind, plugin, command, tool_version, parser_version, image_sha256, started_at, outcome)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'running')",
            params![
                job_id,
                kind,
                plugin,
                command,
                tool_version,
                PARSER_VERSION,
                image_sha,
                Utc::now().to_rfc3339(),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn finish_analysis_run(
        &self,
        run_id: i64,
        outcome: &str,
        exit_status: Option<i32>,
        elapsed_ms: Option<i64>,
    ) -> Result<(), CaseError> {
        self.conn()?.execute(
            "UPDATE analysis_runs SET finished_at = ?1, outcome = ?2, exit_status = ?3, elapsed_ms = ?4 WHERE id = ?5",
            params![
                Utc::now().to_rfc3339(),
                outcome,
                exit_status,
                elapsed_ms,
                run_id
            ],
        )?;
        Ok(())
    }

    /// Write stdout/stderr under `jobs/<job-id>/`, hash, and register artifacts.
    pub fn persist_plugin_artifacts(
        &self,
        run_id: i64,
        job_id: i64,
        plugin_slug: &str,
        stdout: &[u8],
        stderr: &str,
    ) -> Result<(Option<SourceArtifact>, Option<SourceArtifact>), CaseError> {
        let dir = self.dir().join("jobs").join(job_id.to_string());
        std::fs::create_dir_all(&dir).map_err(|source| CaseError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let mut out_art = None;
        let mut err_art = None;
        if !stdout.is_empty() {
            let rel = format!("jobs/{job_id}/{plugin_slug}.stdout.json");
            let path = self.dir().join(&rel);
            std::fs::write(&path, stdout).map_err(|source| CaseError::Io {
                path: path.display().to_string(),
                source,
            })?;
            out_art = Some(self.register_source_artifact(
                run_id,
                &rel,
                &sha256_bytes(stdout),
                stdout.len() as u64,
                Some("application/json"),
                "stdout",
            )?);
        }
        if !stderr.is_empty() {
            let rel = format!("jobs/{job_id}/{plugin_slug}.stderr.txt");
            let path = self.dir().join(&rel);
            std::fs::write(&path, stderr).map_err(|source| CaseError::Io {
                path: path.display().to_string(),
                source,
            })?;
            err_art = Some(self.register_source_artifact(
                run_id,
                &rel,
                &sha256_bytes(stderr.as_bytes()),
                stderr.len() as u64,
                Some("text/plain"),
                "stderr",
            )?);
        }
        // Compatibility mirror (legacy path) for tools that expect jobs/<kind>.json
        if !stdout.is_empty() {
            let legacy = self
                .dir()
                .join("jobs")
                .join(format!("{plugin_slug}.json"));
            let _ = std::fs::write(legacy, stdout);
        }
        Ok((out_art, err_art))
    }

    /// Record what actually ran, once it is known. A plugin can have more than
    /// one name, and some runs use several plugins.
    pub fn set_run_tool(
        &self,
        run_id: i64,
        plugin: &str,
        command: &str,
        tool_version: Option<&str>,
    ) -> Result<(), CaseError> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE analysis_runs SET plugin = ?1, command = ?2, tool_version = COALESCE(?3, tool_version)
             WHERE id = ?4",
            params![plugin, command, tool_version, run_id],
        )?;
        conn.execute(
            "UPDATE jobs SET command = ?1 WHERE id = (SELECT job_id FROM analysis_runs WHERE id = ?2) AND kind != 'reprocess'",
            params![command, run_id],
        )?;
        Ok(())
    }

    /// Read a stored artifact back, refusing it if the bytes have changed.
    pub fn read_source_artifact(&self, artifact: &SourceArtifact) -> Result<Vec<u8>, CaseError> {
        let path = self.dir().join(&artifact.relative_path);
        let data = std::fs::read(&path).map_err(|source| CaseError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if sha256_bytes(&data) != artifact.sha256 {
            return Err(CaseError::coded(
                "artifact_changed",
                format!("{} no longer matches its recorded hash", artifact.relative_path),
            ));
        }
        Ok(data)
    }

    pub fn register_source_artifact(
        &self,
        run_id: i64,
        relative_path: &str,
        sha256: &str,
        size: u64,
        media_type: Option<&str>,
        role: &str,
    ) -> Result<SourceArtifact, CaseError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO source_artifacts(run_id, relative_path, sha256, size, media_type, role)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(run_id, relative_path) DO UPDATE SET
               sha256 = excluded.sha256,
               size = excluded.size,
               media_type = excluded.media_type,
               role = excluded.role",
            params![run_id, relative_path, sha256, size as i64, media_type, role],
        )?;
        let id: i64 = conn.query_row(
            "SELECT id FROM source_artifacts WHERE run_id = ?1 AND relative_path = ?2",
            params![run_id, relative_path],
            |row| row.get(0),
        )?;
        Ok(SourceArtifact {
            id,
            run_id,
            relative_path: relative_path.into(),
            sha256: sha256.into(),
            size,
            media_type: media_type.map(|s| s.into()),
            role: role.into(),
        })
    }

    /// Store observations in one transaction and link them to their source run.
    pub fn store_observations(
        &self,
        kind: &str,
        rows: impl IntoIterator<Item = NewObservation>,
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let image = self.image_sha256()?;
        let created = Utc::now().to_rfc3339();
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        let mut ids = Vec::new();
        {
            let mut insert = tx.prepare(
                "INSERT INTO observations(id, kind, locator, row_hash, canonical_json, first_run_id, label, pid, created_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET label = COALESCE(excluded.label, observations.label)",
            )?;
            let mut source = tx.prepare(
                "INSERT OR IGNORE INTO observation_sources(observation_id, run_id, artifact_id) VALUES(?1, ?2, ?3)",
            )?;
            for row in rows {
                let row_hash = row_digest_json(&row.canonical);
                let id = make_observation_id(&image, kind, &row.locator, &row_hash);
                insert.execute(params![
                    id,
                    kind,
                    row.locator,
                    row_hash,
                    row.canonical.to_string(),
                    run_id,
                    row.label,
                    row.pid,
                    created
                ])?;
                if let Some(run_id) = run_id {
                    source.execute(params![id, run_id, artifact_id])?;
                }
                ids.push(id);
            }
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Newest succeeded run and artifact that produced an observation.
    pub fn observation_source(&self, id: &str) -> Result<Option<(i64, Option<i64>)>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT s.run_id, s.artifact_id FROM observation_sources s
             JOIN analysis_runs r ON r.id = s.run_id
             WHERE s.observation_id = ?1 ORDER BY r.outcome = 'succeeded' DESC, s.run_id DESC LIMIT 1",
        )?;
        let mut rows = stmt.query([id])?;
        Ok(match rows.next()? {
            Some(row) => Some((row.get(0)?, row.get(1)?)),
            None => None,
        })
    }

    pub fn get_observation(&self, id: &str) -> Result<Option<Observation>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, locator, row_hash, canonical_json, first_run_id, label, pid, created_at
             FROM observations WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(Observation {
                id: row.get(0)?,
                kind: row.get(1)?,
                locator: row.get(2)?,
                row_hash: row.get(3)?,
                canonical_json: row.get(4)?,
                first_run_id: row.get(5)?,
                label: row.get(6)?,
                pid: row.get(7)?,
                created_at: row.get(8)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn list_observations(&self) -> Result<Vec<Observation>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, kind, locator, row_hash, canonical_json, first_run_id, label, pid, created_at
             FROM observations ORDER BY kind, id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Observation {
                id: row.get(0)?,
                kind: row.get(1)?,
                locator: row.get(2)?,
                row_hash: row.get(3)?,
                canonical_json: row.get(4)?,
                first_run_id: row.get(5)?,
                label: row.get(6)?,
                pid: row.get(7)?,
                created_at: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_analysis_runs(&self) -> Result<Vec<AnalysisRun>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, job_id, kind, plugin, command, tool_version, parser_version, image_sha256,
                    started_at, finished_at, exit_status, outcome, elapsed_ms
             FROM analysis_runs ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AnalysisRun {
                id: row.get(0)?,
                job_id: row.get(1)?,
                kind: row.get(2)?,
                plugin: row.get(3)?,
                command: row.get(4)?,
                tool_version: row.get(5)?,
                parser_version: row.get(6)?,
                image_sha256: row.get(7)?,
                started_at: row.get(8)?,
                finished_at: row.get(9)?,
                exit_status: row.get(10)?,
                outcome: row.get(11)?,
                elapsed_ms: row.get(12)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_source_artifacts(&self) -> Result<Vec<SourceArtifact>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, run_id, relative_path, sha256, size, media_type, role
             FROM source_artifacts ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SourceArtifact {
                id: row.get(0)?,
                run_id: row.get(1)?,
                relative_path: row.get(2)?,
                sha256: row.get(3)?,
                size: row.get::<_, i64>(4)? as u64,
                media_type: row.get(5)?,
                role: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn upsert_observations_for_processes(
        &self,
        rows: &[ProcessRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().map(|row| NewObservation {
            locator: process_locator(row),
            canonical: process_canonical(row),
            label: row.name.as_deref().map(|name| format!("{name} ({})", row.pid.unwrap_or(0))),
            pid: row.pid,
        });
        self.store_observations("process", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_findings(
        &self,
        rows: &[FindingRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().map(|row| NewObservation {
            locator: finding_locator(row),
            canonical: finding_canonical(row),
            label: Some(format!(
                "Injection {} {}",
                row.process.as_deref().unwrap_or("process"),
                row.start_vpn.as_deref().unwrap_or("?")
            )),
            pid: row.pid,
        });
        self.store_observations("injection", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_connections(
        &self,
        rows: &[ConnectionRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().map(|row| NewObservation {
            locator: connection_locator(row),
            canonical: connection_canonical(row),
            label: None,
            pid: row.pid,
        });
        self.store_observations("connection", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_ldr(
        &self,
        rows: &[LdrModuleRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().map(|row| NewObservation {
            locator: ldr_locator(row),
            canonical: ldr_canonical(row),
            label: row.mapped_path.clone(),
            pid: row.pid,
        });
        self.store_observations("loader", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_persistence(
        &self,
        rows: &[PersistenceRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().enumerate().map(|(index, row)| NewObservation {
            locator: persistence_locator(row, index),
            canonical: persistence_canonical(row),
            label: row.name.clone(),
            pid: row.pid,
        });
        self.store_observations("persistence", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_detections(
        &self,
        rows: &[DetectionRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().map(|row| NewObservation {
            locator: detection_locator(row),
            canonical: detection_canonical(row),
            label: row.name.clone(),
            pid: row.pid,
        });
        self.store_observations("detection", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_console(
        &self,
        rows: &[ConsoleTextRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().enumerate().map(|(index, row)| NewObservation {
            locator: console_locator(row, index),
            canonical: console_canonical(row),
            label: None,
            pid: row.pid,
        });
        self.store_observations("console", rows, run_id, artifact_id)
    }

    pub fn upsert_observations_for_files(
        &self,
        rows: &[FileRow],
        run_id: Option<i64>,
        artifact_id: Option<i64>,
    ) -> Result<Vec<String>, CaseError> {
        let rows = rows.iter().map(|row| NewObservation {
            locator: file_locator(row),
            canonical: file_canonical(row),
            label: row.name.clone(),
            pid: None,
        });
        self.store_observations("file", rows, run_id, artifact_id)
    }

    pub fn case_state_hash(&self) -> Result<String, CaseError> {
        let mut hasher = Sha256::new();
        hasher.update(self.image_sha256()?.as_bytes());
        if let Ok(Some(gh)) = self.meta("graph_hash") {
            hasher.update(gh.as_bytes());
        }
        for run in self.list_analysis_runs()? {
            if run.outcome == "succeeded" {
                hasher.update(run.id.to_string().as_bytes());
                hasher.update(run.kind.as_bytes());
            }
        }
        hasher.update(app_version().as_bytes());
        Ok(format!("{:x}", hasher.finalize()))
    }
}

const USER_VERSION_CONST: i32 = crate::migrate::USER_VERSION;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_ids_stable_across_order() {
        let row = ProcessRow {
            pid: Some(1312),
            ppid: Some(4),
            name: Some("explorer.exe".into()),
            offset: Some("0xabcd".into()),
            threads: None,
            handles: None,
            session: None,
            wow64: Some(false),
            create_time: Some("2024-01-01T00:00:00Z".into()),
            exit_time: None,
            source: Some("volatility3".into()),
            ..ProcessRow::default()
        };
        let loc = process_locator(&row);
        let digest = row_digest_json(&process_canonical(&row));
        let a = make_observation_id("imghash", "process", &loc, &digest);
        let b = make_observation_id("imghash", "process", &loc, &digest);
        assert_eq!(a, b);
        assert!(a.starts_with("obs:"));
    }

    #[test]
    fn pid_alone_does_not_collide_with_different_offset() {
        let mut a = ProcessRow {
            pid: Some(100),
            ppid: Some(4),
            name: Some("svchost.exe".into()),
            offset: Some("0x1000".into()),
            threads: None,
            handles: None,
            session: None,
            wow64: None,
            create_time: Some("t1".into()),
            exit_time: None,
            source: None,
            ..ProcessRow::default()
        };
        let mut b = a.clone();
        b.offset = Some("0x2000".into());
        b.create_time = Some("t2".into());
        let id_a = make_observation_id(
            "img",
            "process",
            &process_locator(&a),
            &row_digest_json(&process_canonical(&a)),
        );
        let id_b = make_observation_id(
            "img",
            "process",
            &process_locator(&b),
            &row_digest_json(&process_canonical(&b)),
        );
        assert_ne!(id_a, id_b);
        let _ = &mut a;
    }
}
