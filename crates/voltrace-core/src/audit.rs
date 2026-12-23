//! Tamper-evident audit ledger and revisioned analyst threads.

use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::case::{Case, CaseError};
use crate::trace::{app_version, EvidenceThread, EvidenceThreadInput, EvidenceThreadStep};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub seq: i64,
    pub prev_hash: String,
    pub event_hash: String,
    pub created_at: String,
    pub actor: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub before_hash: Option<String>,
    pub after_hash: Option<String>,
    pub app_version: String,
    pub outcome: String,
    pub detail_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadRevision {
    pub id: i64,
    pub thread_id: i64,
    pub revision: i64,
    pub title: String,
    pub seed_id: String,
    pub steps_json: String,
    pub notes: Option<String>,
    pub disposition: Option<String>,
    pub rationale: Option<String>,
    pub actor: Option<String>,
    pub created_at: String,
    pub tombstoned: bool,
}

fn hash_hex(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update(b"|");
    }
    format!("{:x}", hasher.finalize())
}

impl Case {
    pub fn analyst_label(&self) -> Result<Option<String>, CaseError> {
        self.meta("analyst_label")
    }

    pub fn set_analyst_label(&self, label: &str) -> Result<(), CaseError> {
        self.set_meta("analyst_label", label.trim())
    }

    pub fn append_audit(
        &self,
        action: &str,
        target: Option<&str>,
        before_hash: Option<&str>,
        after_hash: Option<&str>,
        outcome: &str,
        detail: Option<&serde_json::Value>,
    ) -> Result<AuditEvent, CaseError> {
        let actor = self.analyst_label().ok().flatten();
        let mut conn = self.conn()?;
        // Read the previous hash and insert under one write lock, so two
        // writers cannot chain to the same event.
        let conn = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prev: String = conn
            .query_row(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| "genesis".into());
        let created = Utc::now().to_rfc3339();
        let detail_json = detail.map(|v| v.to_string());
        let event_hash = hash_hex(&[
            &prev,
            &created,
            action,
            target.unwrap_or(""),
            before_hash.unwrap_or(""),
            after_hash.unwrap_or(""),
            outcome,
            detail_json.as_deref().unwrap_or(""),
            app_version(),
        ]);
        conn.execute(
            "INSERT INTO audit_events(prev_hash, event_hash, created_at, actor, action, target, before_hash, after_hash, app_version, outcome, detail_json)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                prev,
                event_hash,
                created,
                actor,
                action,
                target,
                before_hash,
                after_hash,
                app_version(),
                outcome,
                detail_json
            ],
        )?;
        let seq = conn.last_insert_rowid();
        conn.commit()?;
        Ok(AuditEvent {
            seq,
            prev_hash: prev,
            event_hash,
            created_at: created,
            actor,
            action: action.into(),
            target: target.map(|s| s.into()),
            before_hash: before_hash.map(|s| s.into()),
            after_hash: after_hash.map(|s| s.into()),
            app_version: app_version().into(),
            outcome: outcome.into(),
            detail_json,
        })
    }

    pub fn list_audit_events(&self) -> Result<Vec<AuditEvent>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT seq, prev_hash, event_hash, created_at, actor, action, target, before_hash, after_hash, app_version, outcome, detail_json
             FROM audit_events ORDER BY seq",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditEvent {
                seq: row.get(0)?,
                prev_hash: row.get(1)?,
                event_hash: row.get(2)?,
                created_at: row.get(3)?,
                actor: row.get(4)?,
                action: row.get(5)?,
                target: row.get(6)?,
                before_hash: row.get(7)?,
                after_hash: row.get(8)?,
                app_version: row.get(9)?,
                outcome: row.get(10)?,
                detail_json: row.get(11)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn verify_audit_chain(&self) -> Result<bool, CaseError> {
        let events = self.list_audit_events()?;
        let mut prev = "genesis".to_string();
        for event in &events {
            if event.prev_hash != prev {
                return Ok(false);
            }
            let expected = hash_hex(&[
                &event.prev_hash,
                &event.created_at,
                &event.action,
                event.target.as_deref().unwrap_or(""),
                event.before_hash.as_deref().unwrap_or(""),
                event.after_hash.as_deref().unwrap_or(""),
                &event.outcome,
                event.detail_json.as_deref().unwrap_or(""),
                &event.app_version,
            ]);
            if expected != event.event_hash {
                return Ok(false);
            }
            prev = event.event_hash.clone();
        }
        Ok(true)
    }

    /// Save thread with a new revision and audit event. Explicit save only.
    pub fn save_evidence_thread_revision(
        &self,
        input: &EvidenceThreadInput,
        id: Option<i64>,
        disposition: Option<&str>,
        rationale: Option<&str>,
    ) -> Result<EvidenceThread, CaseError> {
        let steps = serde_json::to_string(&input.steps)
            .map_err(|e| CaseError::Message(e.to_string()))?;
        let now = Utc::now().to_rfc3339();
        let actor = self.analyst_label().ok().flatten();
        let conn = self.conn()?;

        let (thread_id, revision) = if let Some(existing) = id {
            let current: i64 = conn.query_row(
                "SELECT COALESCE(current_revision, 1) FROM evidence_threads WHERE id = ?1",
                params![existing],
                |row| row.get(0),
            )?;
            let next = current + 1;
            conn.execute(
                "UPDATE evidence_threads SET title = ?1, seed_id = ?2, steps_json = ?3, notes = ?4,
                 disposition = ?5, updated_at = ?6, current_revision = ?7, tombstoned = 0 WHERE id = ?8",
                params![
                    input.title,
                    input.seed_id,
                    steps,
                    input.notes,
                    disposition,
                    now,
                    next,
                    existing
                ],
            )?;
            (existing, next)
        } else {
            conn.execute(
                "INSERT INTO evidence_threads(title, seed_id, steps_json, notes, created_at, updated_at, disposition, tombstoned, current_revision)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 1)",
                params![
                    input.title,
                    input.seed_id,
                    steps,
                    input.notes,
                    now,
                    now,
                    disposition
                ],
            )?;
            (conn.last_insert_rowid(), 1i64)
        };

        conn.execute(
            "INSERT INTO thread_revisions(thread_id, revision, title, seed_id, steps_json, notes, disposition, rationale, actor, created_at, tombstoned)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
            params![
                thread_id,
                revision,
                input.title,
                input.seed_id,
                steps,
                input.notes,
                disposition,
                rationale,
                actor,
                now
            ],
        )?;
        drop(conn);

        let after = hash_hex(&[&thread_id.to_string(), &revision.to_string(), &steps]);
        let _ = self.append_audit(
            "thread_revision",
            Some(&format!("thread:{thread_id}")),
            None,
            Some(&after),
            "succeeded",
            Some(&serde_json::json!({
                "revision": revision,
                "disposition": disposition,
            })),
        );

        self.get_evidence_thread(thread_id)?
            .ok_or_else(|| CaseError::Message("thread missing after save".into()))
    }

    pub fn get_evidence_thread(&self, id: i64) -> Result<Option<EvidenceThread>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, title, seed_id, steps_json, notes, created_at, updated_at, disposition
             FROM evidence_threads WHERE id = ?1 AND COALESCE(tombstoned, 0) = 0",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(EvidenceThread {
                id: row.get(0)?,
                title: row.get(1)?,
                seed_id: row.get(2)?,
                steps_json: row.get(3)?,
                notes: row.get(4)?,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
                disposition: row.get(7)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn tombstone_evidence_thread(&self, id: i64) -> Result<(), CaseError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn()?;
        let current: i64 = conn
            .query_row(
                "SELECT COALESCE(current_revision, 1) FROM evidence_threads WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap_or(1);
        let next = current + 1;
        let (title, seed, steps, notes): (String, String, String, Option<String>) = conn
            .query_row(
                "SELECT title, seed_id, steps_json, notes FROM evidence_threads WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
        conn.execute(
            "UPDATE evidence_threads SET tombstoned = 1, updated_at = ?1, current_revision = ?2 WHERE id = ?3",
            params![now, next, id],
        )?;
        let actor = self.analyst_label().ok().flatten();
        conn.execute(
            "INSERT INTO thread_revisions(thread_id, revision, title, seed_id, steps_json, notes, disposition, rationale, actor, created_at, tombstoned)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'tombstoned', 'deleted by analyst', ?7, ?8, 1)",
            params![id, next, title, seed, steps, notes, actor, now],
        )?;
        drop(conn);
        let _ = self.append_audit(
            "thread_tombstone",
            Some(&format!("thread:{id}")),
            None,
            None,
            "succeeded",
            None,
        );
        Ok(())
    }

    pub fn list_thread_revisions(&self, thread_id: i64) -> Result<Vec<ThreadRevision>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, thread_id, revision, title, seed_id, steps_json, notes, disposition, rationale, actor, created_at, tombstoned
             FROM thread_revisions WHERE thread_id = ?1 ORDER BY revision",
        )?;
        let rows = stmt.query_map(params![thread_id], |row| {
            Ok(ThreadRevision {
                id: row.get(0)?,
                thread_id: row.get(1)?,
                revision: row.get(2)?,
                title: row.get(3)?,
                seed_id: row.get(4)?,
                steps_json: row.get(5)?,
                notes: row.get(6)?,
                disposition: row.get(7)?,
                rationale: row.get(8)?,
                actor: row.get(9)?,
                created_at: row.get(10)?,
                tombstoned: row.get::<_, i64>(11)? != 0,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }

    pub fn list_active_evidence_threads(&self) -> Result<Vec<EvidenceThread>, CaseError> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, title, seed_id, steps_json, notes, created_at, updated_at, disposition
             FROM evidence_threads WHERE COALESCE(tombstoned, 0) = 0 ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(EvidenceThread {
                id: row.get(0)?,
                title: row.get(1)?,
                seed_id: row.get(2)?,
                steps_json: row.get(3)?,
                notes: row.get(4)?,
                created_at: row.get(5)?,
                updated_at: row.get(6)?,
                disposition: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
    }
}

/// Normalize step status values for UI.
#[allow(dead_code)]
pub fn normalize_step_status(status: &str) -> &'static str {
    match status {
        "verified" => "verified",
        "rejected" | "dismissed" => "rejected",
        "needs_followup" => "needs_followup",
        _ => "open",
    }
}

#[allow(dead_code)]
pub fn parse_steps_json(steps_json: &str) -> Vec<EvidenceThreadStep> {
    serde_json::from_str(steps_json).unwrap_or_default()
}
