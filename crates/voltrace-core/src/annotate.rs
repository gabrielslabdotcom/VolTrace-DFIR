//! Turn stored rows into a snapshot the UI and Trace can both trust: stable
//! ids, resolved process links, and flags from the shared rules.

use std::collections::HashMap;

use crate::case::Snapshot;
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
    for (position, row) in snap.persistence.iter_mut().enumerate() {
        row.raw_json = None;
        row.observation_id = Some(evidence::persistence_id(&image, row, position));
        row.link = link(row.pid, None, None).map(|(_, found)| found);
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
        };
        row.flags = rules::process_flags(row, &evidence, &repeats);
        row.score = rules::score(&row.flags);
        row.parent_id = parents[position].map(|parent| ids[parent].clone());
        row.observation_id = Some(ids[position].clone());
    }
}
