//! Turn stored rows into a snapshot the UI and Trace can both trust: stable
//! ids, resolved process links, and flags from the shared rules.

use std::collections::HashMap;

use crate::case::{OwnerRow, PersistenceRow, Snapshot};
use crate::evidence;
use crate::link::{Match, ProcessIndex, ProcessLink};
use crate::rules::{self, Flag, ProcessEvidence};

pub fn annotate(snap: &mut Snapshot) {
    let image = snap
        .image
        .as_ref()
        .map(|image| image.sha256.clone())
        .unwrap_or_else(|| "no-image".into());

    let ids: Vec<String> = snap
        .processes
        .iter()
        .map(|row| evidence::process_id(&image, row))
        .collect();
    let index = ProcessIndex::new(&snap.processes);
    let link = |pid: Option<i64>, name: Option<&str>, at: Option<&str>| -> Option<(usize, ProcessLink)> {
        let found: Match = index.resolve(pid?, name, at)?;
        let link = ProcessLink {
            id: ids[found.index].clone(),
            confidence: found.confidence().into(),
            note: found.note.clone(),
        };
        Some((found.index, link))
    };
    // Rows grouped by the process they belong to.
    let mut command_lines: HashMap<usize, String> = HashMap::new();
    let mut findings: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut loader: HashMap<usize, Vec<Flag>> = HashMap::new();
    let mut connections: HashMap<usize, Vec<String>> = HashMap::new();
    let mut detections: HashMap<usize, Vec<Flag>> = HashMap::new();
    let mut owners: HashMap<usize, OwnerRow> = HashMap::new();

    for row in &mut snap.command_lines {
        row.raw_json = None;
        let Some((process, found)) = link(row.pid, row.process.as_deref(), None) else { continue };
        if found.confidence == "direct" {
            if let Some(args) = &row.args {
                command_lines.entry(process).or_insert_with(|| args.clone());
            }
        }
        row.link = Some(found);
    }
    for (position, row) in snap.findings.iter_mut().enumerate() {
        row.raw_json = None;
        row.observation_id = Some(evidence::finding_id(&image, row));
        row.flags = vec![rules::injection_flag(row)];
        if let Some((process, found)) = link(row.pid, row.process.as_deref(), None) {
            findings.entry(process).or_default().push(position);
            row.link = Some(found);
        }
    }
    let unreadable = rules::unreadable_module_lists(&snap.ldr_modules);
    for row in &mut snap.ldr_modules {
        row.raw_json = None;
        row.observation_id = Some(evidence::loader_id(&image, row));
        let unknown = row.pid.is_some_and(|pid| unreadable.contains(&pid));
        row.flags = rules::loader_flag(row, unknown).into_iter().collect();
        if let Some((process, found)) = link(row.pid, row.process.as_deref(), None) {
            loader.entry(process).or_default().extend(row.flags.iter().cloned());
            row.link = Some(found);
        }
    }
    for row in &mut snap.connections {
        row.raw_json = None;
        row.observation_id = Some(evidence::connection_id(&image, row));
        let scope = rules::connection_scope(row);
        row.scope = Some(scope.into());
        if let Some((process, found)) = link(row.pid, row.owner.as_deref(), row.created.as_deref()) {
            connections.entry(process).or_default().push(scope.into());
            row.link = Some(found);
        }
    }
    for row in &mut snap.detections {
        row.raw_json = None;
        row.observation_id = Some(evidence::detection_id(&image, row));
        row.flags = rules::detection_flag(row).into_iter().collect();
        // A shared host such as svchost.exe is not to blame for a hidden service.
        if matches!(row.kind.as_str(), "svcdiff" | "drivermodule") {
            continue;
        }
        if let Some((process, found)) = link(row.pid, row.name.as_deref(), None) {
            detections.entry(process).or_default().extend(row.flags.iter().cloned());
            row.link = Some(found);
        }
    }
    for row in snap.owners.drain(..) {
        // An uncertain match must not put a process under the wrong account.
        if let Some((process, found)) = link(row.pid, row.process.as_deref(), None) {
            if found.confidence == "direct" {
                owners.insert(process, row);
            }
        }
    }
    let hashes = amcache_hashes(&snap.persistence);
    let hash_of = |command: Option<&str>| {
        let path = rules::normalize_path(&rules::executable_path(command?)?);
        hashes.get(&path).cloned().flatten()
    };
    for (position, row) in snap.persistence.iter_mut().enumerate() {
        row.raw_json = None;
        row.observation_id = Some(evidence::persistence_id(&image, row, position));
        row.link = link(row.pid, None, None).map(|(_, found)| found);
        if row.kind != "amcache" {
            row.amcache_sha1 = hash_of(row.path.as_deref());
        }
    }
    for (position, row) in snap.console_text.iter_mut().enumerate() {
        row.observation_id = Some(evidence::console_id(&image, row, position));
        // The name is the attached application, not always the PID's own name.
        row.link = link(row.pid, None, None).map(|(_, found)| found);
    }
    for row in &mut snap.files {
        row.observation_id = Some(evidence::file_id(&image, row));
    }
    for row in &mut snap.windows {
        row.link = link(row.pid, row.process.as_deref(), None).map(|(_, found)| found);
    }
    for row in &mut snap.timeline {
        row.process_id = link(row.pid, None, row.sort_at.as_deref()).map(|(_, found)| found.id);
    }
    for row in &mut snap.modules {
        row.raw_json = None;
    }

    let repeats = rules::repeated_singletons(&snap.processes);
    let parents: Vec<Option<usize>> = snap
        .processes
        .iter()
        .map(|row| index.parent_of(row).map(|found| found.index))
        .collect();
    for (position, row) in snap.processes.iter_mut().enumerate() {
        row.raw_json = None;
        row.command_line = command_lines.remove(&position);
        row.exe_path = row.command_line.as_deref().and_then(rules::executable_path);
        let empty = Vec::new();
        let scopes = connections.get(&position).unwrap_or(&empty);
        let evidence = ProcessEvidence {
            command_line: row.command_line.as_deref(),
            findings: findings
                .get(&position)
                .map(|rows| rows.iter().map(|at| &snap.findings[*at]).collect())
                .unwrap_or_default(),
            loader: loader.get(&position).map(|flags| flags.iter().collect()).unwrap_or_default(),
            connections: scopes.iter().map(String::as_str).collect(),
            detections: detections.remove(&position).unwrap_or_default(),
        };
        row.owner = owners.remove(&position);
        row.amcache_sha1 = hash_of(row.command_line.as_deref());
        row.flags = rules::process_flags(row, &evidence, &repeats);
        row.score = rules::score(&row.flags);
        row.parent_id = parents[position].map(|parent| ids[parent].clone());
        row.observation_id = Some(ids[position].clone());
    }
}

/// Hashes by file path. A path with several hashes gets none, because there is
/// no telling which file was there.
fn amcache_hashes(rows: &[PersistenceRow]) -> HashMap<String, Option<String>> {
    let mut hashes: HashMap<String, Option<String>> = HashMap::new();
    for row in rows.iter().filter(|row| row.kind == "amcache") {
        let (Some(path), Some(sha1)) = (row.path.as_deref(), row.sha1.as_ref()) else { continue };
        hashes
            .entry(rules::normalize_path(path))
            .and_modify(|known| {
                if known.as_ref() != Some(sha1) {
                    *known = None;
                }
            })
            .or_insert_with(|| Some(sha1.clone()));
    }
    hashes
}
