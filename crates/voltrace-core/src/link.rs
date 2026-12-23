//! Resolve a PID to one process. Windows reuses PIDs, so a PID alone is not identity.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::case::ProcessRow;
use crate::when;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessLink {
    /// Observation id of the process.
    pub id: String,
    /// "direct" when one process fits, "candidate" when the match is uncertain.
    pub confidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub index: usize,
    pub note: Option<String>,
}

impl Match {
    pub fn confidence(&self) -> &'static str {
        if self.note.is_some() {
            "candidate"
        } else {
            "direct"
        }
    }
}

struct Entry {
    index: usize,
    name: String,
    created: Option<DateTime<Utc>>,
    exited: Option<DateTime<Utc>>,
    has_exit: bool,
}

pub struct ProcessIndex {
    by_pid: HashMap<i64, Vec<Entry>>,
}

impl ProcessIndex {
    pub fn new(processes: &[ProcessRow]) -> Self {
        let mut by_pid: HashMap<i64, Vec<Entry>> = HashMap::new();
        for (index, row) in processes.iter().enumerate() {
            let Some(pid) = row.pid else { continue };
            by_pid.entry(pid).or_default().push(Entry {
                index,
                name: clean_name(row.name.as_deref().unwrap_or("")),
                created: row.create_time.as_deref().and_then(when::parse),
                exited: row.exit_time.as_deref().and_then(when::parse),
                has_exit: has_exited(row),
            });
        }
        Self { by_pid }
    }

    /// Find the process a plugin row refers to.
    ///
    /// `at` is when the recorded activity happened, `name` the image name the
    /// plugin printed next to the PID.
    pub fn resolve(&self, pid: i64, name: Option<&str>, at: Option<&str>) -> Option<Match> {
        let entries = self.by_pid.get(&pid)?;
        let at = at.and_then(when::parse);
        let name = name.map(clean_name).filter(|text| !text.is_empty());
        let named: Vec<&Entry> = entries
            .iter()
            .filter(|entry| name.as_deref().is_none_or(|name| same_name(name, &entry.name)))
            .collect();
        if named.is_empty() {
            // The PID is in use, but by a differently named process.
            let only = single(entries.iter())?;
            return Some(Match {
                index: only.index,
                note: Some(format!(
                    "PID {pid} is {} in the process list, but the plugin named {}",
                    only.name,
                    name.unwrap_or_default()
                )),
            });
        }
        if let Some(at) = at {
            let alive: Vec<&Entry> = named.iter().copied().filter(|entry| entry.alive_at(at)).collect();
            if let Some(entry) = single(alive.iter().copied()) {
                return Some(Match { index: entry.index, note: None });
            }
            if alive.is_empty() {
                let only = single(named.iter().copied())?;
                return Some(Match {
                    index: only.index,
                    note: Some(format!("the time is outside the lifetime of PID {pid}")),
                });
            }
        }
        if let Some(entry) = single(named.iter().copied()) {
            return Some(Match { index: entry.index, note: None });
        }
        let note = Some(format!("PID {pid} was used by {} processes", named.len()));
        let live = single(named.iter().copied().filter(|entry| !entry.has_exit));
        live.or(named.first().copied()).map(|entry| Match { index: entry.index, note })
    }

    /// Find the parent that was alive when the child started.
    pub fn parent_of(&self, child: &ProcessRow) -> Option<Match> {
        let ppid = child.ppid?;
        if child.pid == Some(ppid) {
            return None;
        }
        let entries = self.by_pid.get(&ppid)?;
        let Some(started) = child.create_time.as_deref().and_then(when::parse) else {
            let only = single(entries.iter())?;
            return Some(Match { index: only.index, note: None });
        };
        let alive: Vec<&Entry> = entries.iter().filter(|entry| entry.alive_at(started)).collect();
        match alive.as_slice() {
            [] => None,
            [entry] => Some(Match { index: entry.index, note: None }),
            [first, ..] => Some(Match {
                index: first.index,
                note: Some(format!("PID {ppid} was used by {} processes", alive.len())),
            }),
        }
    }
}

impl Entry {
    fn alive_at(&self, at: DateTime<Utc>) -> bool {
        // Kernel and user mode record times a moment apart.
        let slack = Duration::seconds(2);
        self.created.is_none_or(|created| created <= at + slack)
            && self.exited.is_none_or(|exited| exited + slack >= at)
    }
}

pub fn has_exited(row: &ProcessRow) -> bool {
    row.exit_time.as_deref().is_some_and(|text| !text.trim().is_empty())
}

fn single<'a>(mut entries: impl Iterator<Item = &'a Entry>) -> Option<&'a Entry> {
    let first = entries.next()?;
    entries.next().is_none().then_some(first)
}

fn clean_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// `_EPROCESS.ImageFileName` keeps 14 or 15 characters, so compare prefixes.
pub fn same_name(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let (short, long) = if left.len() < right.len() { (left, right) } else { (right, left) };
    short.len() >= 14 && long.starts_with(short)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: i64, ppid: i64, name: &str, created: &str, exited: Option<&str>) -> ProcessRow {
        ProcessRow {
            pid: Some(pid),
            ppid: Some(ppid),
            name: Some(name.into()),
            create_time: Some(created.into()),
            exit_time: exited.map(str::to_string),
            ..ProcessRow::default()
        }
    }

    #[test]
    fn reused_pid_is_resolved_by_time() {
        let rows = vec![
            process(500, 4, "cmd.exe", "2024-01-01T10:00:00+00:00", Some("2024-01-01T10:05:00+00:00")),
            process(500, 4, "cmd.exe", "2024-01-01T11:00:00+00:00", None),
        ];
        let index = ProcessIndex::new(&rows);
        let early = index.resolve(500, Some("cmd.exe"), Some("2024-01-01T10:01:00+00:00")).unwrap();
        assert_eq!((early.index, early.confidence()), (0, "direct"));
        let late = index.resolve(500, Some("cmd.exe"), Some("2024-01-01T11:01:00+00:00")).unwrap();
        assert_eq!((late.index, late.confidence()), (1, "direct"));
        let unknown = index.resolve(500, None, None).unwrap();
        assert_eq!((unknown.index, unknown.confidence()), (1, "candidate"));
    }

    #[test]
    fn a_parent_created_after_its_child_is_rejected() {
        let rows = vec![
            process(900, 4, "late.exe", "2024-01-01T12:00:00+00:00", None),
            process(901, 900, "child.exe", "2024-01-01T10:00:00+00:00", None),
        ];
        assert_eq!(ProcessIndex::new(&rows).parent_of(&rows[1]), None);
    }

    #[test]
    fn a_different_name_is_only_a_candidate() {
        let rows = vec![process(7, 4, "notepad.exe", "2024-01-01T12:00:00+00:00", None)];
        let found = ProcessIndex::new(&rows).resolve(7, Some("evil.exe"), None).unwrap();
        assert_eq!(found.confidence(), "candidate");
    }

    #[test]
    fn truncated_image_names_match() {
        assert!(same_name("backgroundtask", "backgroundtaskhost.exe"));
        assert!(!same_name("cmd.exe", "cmd.exe.exe"));
    }
}
