//! Sequential SQLite migrations via `PRAGMA user_version`.

use rusqlite::Connection;

use crate::case::CaseError;

/// Current schema version written by this build.
pub const USER_VERSION: i32 = 5;

/// Case format string after successful migration to USER_VERSION.
pub const CASE_FORMAT_CURRENT: &str = "5";

pub fn current_user_version(conn: &Connection) -> Result<i32, CaseError> {
    let v: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(v)
}

/// Run pending migrations inside a single transaction. Sets `PRAGMA user_version`
/// only after all steps succeed. Does not stamp meta; caller stamps on success.
pub fn migrate(conn: &Connection) -> Result<i32, CaseError> {
    let mut version = current_user_version(conn)?;
    if version > USER_VERSION {
        return Err(CaseError::Message(format!(
            "case schema version {version} is newer than this VolTrace build ({USER_VERSION})"
        )));
    }
    if version == USER_VERSION {
        return Ok(version);
    }

    conn.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<i32, CaseError> {
        if version < 1 {
            migrate_to_v1(conn)?;
            version = 1;
        }
        if version < 2 {
            migrate_to_v2(conn)?;
            version = 2;
        }
        if version < 3 {
            migrate_to_v3(conn)?;
            version = 3;
        }
        if version < 4 {
            migrate_to_v4(conn)?;
            version = 4;
        }
        if version < 5 {
            migrate_to_v5(conn)?;
            version = 5;
        }
        conn.pragma_update(None, "user_version", version)?;
        Ok(version)
    })();

    match result {
        Ok(v) => {
            conn.execute_batch("COMMIT")?;
            Ok(v)
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

fn migrate_to_v1(conn: &Connection) -> Result<(), CaseError> {
    // Base schema is applied via CREATE TABLE IF NOT EXISTS before migrate.
    // Ensure hidden column exists for older cases that already had processes.
    let mut stmt = conn.prepare("PRAGMA table_info(processes)")?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !names.iter().any(|name| name == "hidden") {
        conn.execute(
            "ALTER TABLE processes ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

fn migrate_to_v2(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        r#"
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
        "#,
    )?;
    Ok(())
}

fn migrate_to_v3(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS analysis_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id INTEGER,
            kind TEXT NOT NULL,
            plugin TEXT,
            command TEXT,
            tool_version TEXT,
            parser_version TEXT NOT NULL,
            image_sha256 TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            exit_status INTEGER,
            outcome TEXT NOT NULL,
            elapsed_ms INTEGER
        );
        CREATE TABLE IF NOT EXISTS source_artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            relative_path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL,
            media_type TEXT,
            role TEXT NOT NULL,
            UNIQUE(run_id, relative_path)
        );
        CREATE TABLE IF NOT EXISTS observations (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            locator TEXT NOT NULL,
            row_hash TEXT NOT NULL,
            canonical_json TEXT NOT NULL,
            first_run_id INTEGER,
            label TEXT,
            pid INTEGER,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS observation_sources (
            observation_id TEXT NOT NULL,
            run_id INTEGER NOT NULL,
            artifact_id INTEGER,
            PRIMARY KEY (observation_id, run_id)
        );
        CREATE TABLE IF NOT EXISTS rule_assertions (
            id TEXT PRIMARY KEY,
            method TEXT NOT NULL,
            ruleset_version TEXT NOT NULL,
            confidence_class TEXT NOT NULL,
            input_observation_ids TEXT NOT NULL,
            parameters_json TEXT NOT NULL,
            label TEXT,
            score INTEGER NOT NULL DEFAULT 0,
            from_id TEXT,
            to_id TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            actor TEXT,
            action TEXT NOT NULL,
            target TEXT,
            before_hash TEXT,
            after_hash TEXT,
            app_version TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail_json TEXT
        );
        CREATE TABLE IF NOT EXISTS thread_revisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            thread_id INTEGER NOT NULL,
            revision INTEGER NOT NULL,
            title TEXT NOT NULL,
            seed_id TEXT NOT NULL,
            steps_json TEXT NOT NULL,
            notes TEXT,
            disposition TEXT,
            rationale TEXT,
            actor TEXT,
            created_at TEXT NOT NULL,
            tombstoned INTEGER NOT NULL DEFAULT 0,
            UNIQUE(thread_id, revision)
        );
        CREATE TABLE IF NOT EXISTS export_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            dest_relative TEXT NOT NULL,
            case_state_hash TEXT,
            manifest_sha256 TEXT,
            warnings_json TEXT,
            outcome TEXT NOT NULL
        );
        "#,
    )?;

    // Projection columns for observation linkage (ignore if already present).
    add_column_if_missing(conn, "processes", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "processes", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "connections", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "connections", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "findings", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "findings", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "ldr_modules", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "ldr_modules", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "persistence", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "persistence", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "console_text", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "console_text", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "files", "observation_id", "TEXT")?;
    add_column_if_missing(conn, "files", "source_run_id", "INTEGER")?;
    add_column_if_missing(conn, "ai_runs", "outcome", "TEXT")?;
    add_column_if_missing(conn, "ai_runs", "graph_hash", "TEXT")?;
    add_column_if_missing(conn, "ai_runs", "ruleset_version", "TEXT")?;
    add_column_if_missing(conn, "ai_runs", "error_detail", "TEXT")?;
    add_column_if_missing(conn, "evidence_threads", "disposition", "TEXT")?;
    add_column_if_missing(conn, "evidence_threads", "tombstoned", "INTEGER NOT NULL DEFAULT 0")?;
    add_column_if_missing(conn, "evidence_threads", "current_revision", "INTEGER NOT NULL DEFAULT 1")?;

    Ok(())
}

/// Source run per dataset, normalized event times, and separate injection fields.
fn migrate_to_v4(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS dataset_runs (
            key TEXT PRIMARY KEY,
            run_id INTEGER,
            plugin TEXT,
            row_count INTEGER NOT NULL DEFAULT 0,
            stored_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS vads_pid ON vads(pid);
        CREATE INDEX IF NOT EXISTS dlls_pid ON dlls(pid);
        "#,
    )?;
    add_column_if_missing(conn, "findings", "disasm", "TEXT")?;
    add_column_if_missing(conn, "findings", "notes", "TEXT")?;
    add_column_if_missing(conn, "persistence", "at_meaning", "TEXT")?;
    add_column_if_missing(conn, "timeline", "sort_at", "TEXT")?;
    add_column_if_missing(conn, "timeline", "meaning", "TEXT")?;
    Ok(())
}

/// Signs of tampering, process owners, and file hashes from Amcache.
fn migrate_to_v5(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS detections (
            kind TEXT NOT NULL,
            finding TEXT NOT NULL,
            pid INTEGER,
            name TEXT,
            address TEXT,
            path TEXT,
            detail TEXT,
            source TEXT,
            raw_json TEXT
        );
        CREATE INDEX IF NOT EXISTS detections_kind ON detections(kind);
        CREATE TABLE IF NOT EXISTS process_owners (
            pid INTEGER,
            process TEXT,
            sid TEXT NOT NULL,
            name TEXT,
            integrity TEXT,
            source TEXT
        );
        "#,
    )?;
    add_column_if_missing(conn, "persistence", "sha1", "TEXT")?;
    Ok(())
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    decl: &str,
) -> Result<(), CaseError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !names.iter().any(|name| name == column) {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
            [],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn migrates_empty_db_to_current() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::case::SCHEMA).unwrap();
        let v = migrate(&conn).unwrap();
        assert_eq!(v, USER_VERSION);
        assert_eq!(current_user_version(&conn).unwrap(), USER_VERSION);
        // Idempotent
        assert_eq!(migrate(&conn).unwrap(), USER_VERSION);
    }
}
