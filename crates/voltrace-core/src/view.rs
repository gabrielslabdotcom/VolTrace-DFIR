//! Search the rows that are too many to send to the UI, and save a table the
//! analyst is looking at.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::case::{address, csv_cell, Case, CaseError, VadRow};
use crate::evidence::{self, AnalysisRun};
use crate::link::{ProcessIndex, ProcessLink};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryHits {
    pub dlls: Hits,
    pub ranges: Hits,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hits {
    /// All matching rows, also those left out of `rows`.
    pub total: usize,
    pub rows: Vec<MemoryHit>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryHit {
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub title: String,
    pub detail: String,
    pub link: Option<ProcessLink>,
}

/// One row of a table as the analyst sees it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewRow {
    pub cells: Vec<ViewCell>,
    /// Which plugin result the row came from, when it is a single one.
    pub dataset: Option<String>,
    pub evidence_id: Option<String>,
    pub link: Option<ProcessLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ViewCell {
    Number(serde_json::Number),
    Text(String),
    Empty,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewExport {
    pub view: String,
    /// The filter in use, recorded in the audit log.
    pub filter: String,
    /// `CaseStatus::revision` the rows were read from.
    pub revision: String,
    pub header: Vec<String>,
    pub rows: Vec<ViewRow>,
}

const PROVENANCE: [&str; 8] = [
    "Evidence ID",
    "Process evidence ID",
    "Process match",
    "Plugin",
    "Tool version",
    "Run",
    "Run started (UTC)",
    "Image SHA-256",
];

impl Case {
    /// DLLs and memory ranges that contain every term. An address also finds
    /// the memory range that holds it.
    pub fn search_memory(&self, query: &str, limit: usize) -> Result<MemoryHits, CaseError> {
        let query = query.to_lowercase();
        let terms: Vec<&str> = query.split_whitespace().collect();
        let mut hits = MemoryHits::default();
        if terms.is_empty() {
            return Ok(hits);
        }
        let image = self.image_sha256()?;
        let processes = self.list_processes()?;
        let index = ProcessIndex::new(&processes);
        let add = |to: &mut Hits, pid: Option<i64>, name: Option<&str>, at: Option<&str>, title: String, detail: String| {
            to.total += 1;
            if to.rows.len() >= limit {
                return;
            }
            let found = pid.and_then(|pid| index.resolve(pid, name, at));
            to.rows.push(MemoryHit {
                pid,
                process: name
                    .map(str::to_string)
                    .or_else(|| processes[found.as_ref()?.index].name.clone()),
                title,
                detail,
                link: found.map(|found| ProcessLink {
                    id: evidence::process_id(&image, &processes[found.index]),
                    confidence: found.confidence().into(),
                    note: found.note,
                }),
            });
        };

        for row in self.list_dlls()? {
            let pid = row.pid.map(|pid| pid.to_string());
            let fields = [&pid, &row.process, &row.name, &row.path, &row.base];
            if !contains_all(&fields, &terms) {
                continue;
            }
            let title = row.name.clone().or_else(|| row.path.clone()).unwrap_or_else(|| "(no name)".into());
            let detail = [row.path.as_deref(), row.base.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" at ");
            add(&mut hits.dlls, row.pid, row.process.as_deref(), row.load_time.as_deref(), title, detail);
        }
        let wanted = match terms.as_slice() {
            [term] if term.starts_with("0x") => address(Some(term)),
            _ => None,
        };
        for row in self.list_vads()? {
            let pid = row.pid.map(|pid| pid.to_string());
            let fields = [&pid, &row.process, &row.start_vpn, &row.end_vpn, &row.tag, &row.protection, &row.file];
            if !contains_all(&fields, &terms) && !wanted.is_some_and(|at| holds(&row, at)) {
                continue;
            }
            let title = format!("{} to {}", row.start_vpn.as_deref().unwrap_or("?"), row.end_vpn.as_deref().unwrap_or("?"));
            let detail = [row.protection.as_deref(), row.file.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" · ");
            add(&mut hits.ranges, row.pid, row.process.as_deref(), None, title, detail);
        }
        Ok(hits)
    }

    /// Write the rows on screen as CSV, with the run each one came from.
    pub fn save_view(&self, dest: &Path, view: &ViewExport) -> Result<(), CaseError> {
        if !dest.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("csv")) {
            return Err(CaseError::Message("The file name must end in .csv.".into()));
        }
        if self.holds_path(dest) {
            return Err(CaseError::Message(
                "Choose a folder outside the case. Files added there would not match the case export.".into(),
            ));
        }
        let status = self.status()?;
        if status.busy {
            return Err(CaseError::Message("Wait for the running job to finish, then save.".into()));
        }
        if status.revision != view.revision {
            return Err(CaseError::Message("The evidence has changed since this table was read. Try again.".into()));
        }
        if view.rows.iter().any(|row| row.cells.len() != view.header.len()) {
            return Err(CaseError::Message("The table has rows that do not match its columns.".into()));
        }

        // The run that stored the rows, not the latest attempt, which may have failed.
        let runs: HashMap<i64, AnalysisRun> = self.current_runs()?.into_iter().map(|run| (run.id, run)).collect();
        let sources: HashMap<String, [String; 4]> = self
            .list_datasets()?
            .into_iter()
            .map(|dataset| {
                let run = dataset.run_id.and_then(|id| runs.get(&id));
                let source = [
                    dataset.plugin.or_else(|| run?.plugin.clone()).unwrap_or_default(),
                    run.and_then(|run| run.tool_version.clone()).unwrap_or_default(),
                    run.map(|run| run.id.to_string()).unwrap_or_default(),
                    run.map(|run| run.started_at.clone()).unwrap_or_default(),
                ];
                (dataset.key, source)
            })
            .collect();
        let image = self.image().map(|image| image.map(|image| image.sha256).unwrap_or_default())?;

        // Excel reads UTF-8 correctly only when the file starts with this mark.
        let mut out = String::from("\u{feff}");
        let header = view.header.iter().map(String::as_str).chain(PROVENANCE);
        push_line(&mut out, header.map(text_cell));
        for row in &view.rows {
            let link = row.link.as_ref();
            let source = row.dataset.as_ref().and_then(|key| sources.get(key)).cloned().unwrap_or_default();
            let cells = row.cells.iter().map(|cell| match cell {
                ViewCell::Number(number) => number.to_string(),
                ViewCell::Text(text) => text_cell(text),
                ViewCell::Empty => String::new(),
            });
            let origin = [
                row.evidence_id.clone().unwrap_or_default(),
                link.map(|link| link.id.clone()).unwrap_or_default(),
                link.map(|link| if link.confidence == "direct" { "Direct" } else { "Uncertain" }.to_string()).unwrap_or_default(),
            ];
            let origin = origin.into_iter().chain(source).chain([image.clone()]);
            push_line(&mut out, cells.chain(origin.map(|text| text_cell(&text))));
        }
        std::fs::write(dest, &out).map_err(|source| CaseError::Io { path: dest.display().to_string(), source })?;
        self.append_audit(
            "view_export",
            Some(&dest.display().to_string()),
            None,
            Some(&evidence::sha256_bytes(out.as_bytes())),
            "succeeded",
            Some(&serde_json::json!({ "view": view.view, "filter": view.filter, "rows": view.rows.len() })),
        )?;
        Ok(())
    }

    fn holds_path(&self, dest: &Path) -> bool {
        let folder = dest.parent().and_then(|parent| parent.canonicalize().ok());
        match (folder, self.dir().canonicalize()) {
            (Some(folder), Ok(case)) => folder.starts_with(case),
            _ => false,
        }
    }
}

fn contains_all(fields: &[&Option<String>], terms: &[&str]) -> bool {
    let text = fields.iter().filter_map(|field| field.as_deref()).collect::<Vec<_>>().join("\n").to_lowercase();
    terms.iter().all(|term| text.contains(term))
}

fn holds(row: &VadRow, at: u64) -> bool {
    match (address(row.start_vpn.as_deref()), address(row.end_vpn.as_deref())) {
        (Some(start), Some(end)) => (start..=end).contains(&at),
        _ => false,
    }
}

fn push_line(out: &mut String, cells: impl Iterator<Item = String>) {
    out.push_str(&cells.collect::<Vec<_>>().join(","));
    out.push_str("\r\n");
}

/// Evidence can hold text written by an attacker, and spreadsheets run text
/// that looks like a formula. A leading apostrophe makes them show it instead.
fn text_cell(text: &str) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        csv_cell(&format!("'{text}"))
    } else {
        csv_cell(text)
    }
}
