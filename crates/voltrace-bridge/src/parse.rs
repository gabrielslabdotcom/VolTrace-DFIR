use std::collections::{BTreeMap, HashSet};

use voltrace_core::{
    has_exited, normalize_path, normalize_time, AccountRow, ClipboardRow, CommandLineRow, ConnectionRow, ConsoleTextRow, DetectionRow, DllRow, FileRow,
    FindingRow, LdrModuleRow, ModuleRow, OwnerRow, PersistenceRow, ProcessRow, TimelineRow, VadRow, WindowRow,
};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("Volatility output did not contain JSON")]
    NoJson,
    #[error("Volatility output was cut off or is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Better to fail than to show an empty table that looks like a clean result.
    #[error("Volatility returned {0} rows, but none had the expected columns")]
    UnknownColumns(usize),
}

pub fn parse_processes(stdout: &str, source: &str) -> Result<Vec<ProcessRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| process_from_row(&row, source))
        .collect())
}

pub fn parse_connections(stdout: &str, source: &str) -> Result<Vec<ConnectionRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| connection_from_row(&row, source))
        .collect())
}

pub fn parse_findings(stdout: &str, source: &str) -> Result<Vec<FindingRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| finding_from_row(&row, source))
        .collect())
}

pub fn parse_ldr_modules(stdout: &str, source: &str) -> Result<Vec<LdrModuleRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| ldr_from_row(&row, source))
        .filter(|row| row.pid.is_some() || row.base.is_some() || row.mapped_path.is_some())
        .collect())
}

pub fn parse_vads(stdout: &str, source: &str) -> Result<Vec<VadRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| vad_from_row(&row, source))
        .filter(|row| row.start_vpn.is_some() || row.end_vpn.is_some() || row.protection.is_some())
        .collect())
}

pub fn parse_command_lines(stdout: &str, source: &str) -> Result<Vec<CommandLineRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| command_from_row(&row, source))
        .filter(|row| row.args.is_some() || row.pid.is_some())
        .collect())
}

pub fn parse_modules(stdout: &str, source: &str) -> Result<Vec<ModuleRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .map(|row| module_from_row(&row, source))
        .filter(|row| row.name.is_some() || row.base.is_some())
        .collect())
}

pub fn parse_dlls(stdout: &str, source: &str) -> Result<Vec<DllRow>, ParseError> {
    let mut last_pid = None;
    let mut last_process = None;
    let mut dlls = Vec::new();
    for row in parse_rows(stdout)? {
        let mut dll = dll_from_row(&row, source);
        if dll.pid.is_none() {
            dll.pid = last_pid;
        }
        if dll.process.is_none() {
            dll.process = last_process.clone();
        }
        if dll.pid.is_some() {
            last_pid = dll.pid;
        }
        if dll.process.is_some() {
            last_process = dll.process.clone();
        }
        // The name can be paged out while the module is still loaded.
        if dll.name.is_some() || dll.path.is_some() || dll.base.is_some() {
            dlls.push(dll);
        }
    }
    Ok(dlls)
}

pub fn parse_services(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    let mut rows = parse_rows(stdout)?;
    // svcscan finds several copies of one record in memory. They differ only in
    // where they were found.
    let mut seen = HashSet::new();
    rows.retain(|row| {
        let mut content = row.clone();
        content.retain(|key, _| !matches!(key.as_str(), "Offset" | "Order"));
        seen.insert(serde_json::to_string(&content).unwrap_or_default())
    });
    let parsed = rows
        .iter()
        .filter_map(|row| {
            let name = first_string(row, &["servicename", "name", "displayname", "display"])?;
            let registry = first_string(row, &["binaryregistry"]);
            let memory = first_string(row, &["binary", "binarypath", "path"]);
            // The two can differ when a service was changed after it started.
            let differs = match (&registry, &memory) {
                (Some(registry), Some(memory)) => {
                    let drive = |path: &str| {
                        let path = path.trim_start_matches('"');
                        (path.get(1..2) == Some(":")).then(|| path[..1].to_ascii_lowercase())
                    };
                    let moved = matches!((drive(registry), drive(memory)), (Some(a), Some(b)) if a != b);
                    moved || normalize_path(registry) != normalize_path(memory)
                }
                _ => false,
            };
            let in_memory = memory.clone().filter(|_| differs);
            Some(PersistenceRow {
                kind: "service".into(),
                name: Some(name),
                detail: joined([
                    first_string(row, &["state"]),
                    first_string(row, &["start"]),
                    first_string(row, &["type"]),
                    first_string(row, &["dll", "servicedll"]).map(|dll| format!("Service DLL {dll}")),
                    in_memory.map(|path| format!("Path in memory {path}")),
                ]),
                path: registry.or(memory),
                pid: first_i64(row, &["pid", "processid"]),
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
                ..PersistenceRow::default()
            })
        })
        .collect();
    recognized(rows.len(), parsed)
}

pub fn parse_tasks(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    let parsed = rows
        .iter()
        .filter_map(|row| {
            // The name comes from another registry key, which can be paged out or
            // deleted to hide the task. The task itself is still evidence.
            let known = first_string(row, &["taskname", "name", "displayname", "path"]);
            let unnamed = known.is_none().then(|| "name not found in memory".to_string());
            let name = known.or_else(|| {
                first_string(row, &["keyname"]).map(|key| format!("Unnamed task {key}"))
            })?;
            let action = first_string(row, &["action"]);
            let arguments = first_string(row, &["actionarguments"]);
            let command = match (action, arguments) {
                (Some(action), Some(arguments)) => Some(format!("{action} {arguments}")),
                (action, _) => action,
            };
            let (at, at_meaning) = first_time(
                row,
                &[
                    ("lastruntime", "last run"),
                    ("lastrun", "last run"),
                    ("lastsuccessfulruntime", "last successful run"),
                    ("creationtime", "task created"),
                    ("created", "task created"),
                ],
            );
            let enabled = first_bool(row, &["enabled"])
                .map(|enabled| if enabled { "enabled" } else { "disabled" }.to_string());
            Some(PersistenceRow {
                kind: "task".into(),
                name: Some(name),
                detail: joined([
                    enabled,
                    unnamed,
                    first_string(row, &["triggertype", "trigger"]),
                    first_string(row, &["triggerdescription"]),
                    first_string(row, &["principalid"]).map(|user| format!("runs as {user}")),
                    first_string(row, &["workingdirectory"]).map(|dir| format!("in {dir}")),
                ]),
                path: command,
                at,
                at_meaning,
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
                ..PersistenceRow::default()
            })
        })
        .collect();
    recognized(rows.len(), parsed)
}

/// Values under the Run and RunOnce keys. `printkey` also lists subkeys, and a
/// placeholder for each hive without the key. Neither is an autorun entry.
pub fn parse_run_keys(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter(|row| row_type(row) != "key")
        .filter_map(|row| {
            let command = first_string(row, &["data", "value"]).and_then(unwrap_quotes)?;
            let (at, at_meaning) = first_time(
                row,
                &[("lastwritetime", "key last written"), ("lastwrite", "key last written")],
            );
            Some(PersistenceRow {
                kind: "run".into(),
                name: first_string(row, &["name"]),
                detail: first_string(row, &["key"]),
                path: Some(command),
                at,
                at_meaning,
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
                ..PersistenceRow::default()
            })
        })
        .collect())
}

pub fn parse_userassist(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter(|row| row_type(row) != "key")
        .filter_map(|row| {
            let name = first_string(row, &["name", "value"])?;
            let (at, at_meaning) =
                first_time(row, &[("lastupdated", "last run"), ("time", "last run")]);
            Some(PersistenceRow {
                kind: "userassist".into(),
                name: Some(name),
                detail: joined([
                    first_string(row, &["count"]).map(|count| format!("run count {count}")),
                    first_string(row, &["focuscount"]).map(|count| format!("focus count {count}")),
                    first_string(row, &["timefocused"]).map(|time| format!("focused for {time}")),
                ]),
                path: first_string(row, &["hivename", "hive", "path", "key"]),
                at,
                at_meaning,
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
                ..PersistenceRow::default()
            })
        })
        .collect())
}

pub fn parse_shellbags(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter_map(|row| {
            let path = first_string(row, &["path"]);
            let name = path.clone().or_else(|| first_string(row, &["filename"]));
            name.map(|name| {
                let registry = first_string(row, &["registry"]);
                let key = first_string(row, &["key"]);
                let unicode = first_string(row, &["unicode"]);
                let (at, at_meaning) = first_time(
                    row,
                    &[
                        ("access", "folder accessed"),
                        ("create", "folder created"),
                        ("lastwrite", "key last written"),
                    ],
                );
                let detail = [registry, key, unicode]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                PersistenceRow {
                    kind: "shellbag".into(),
                    name: Some(name),
                    detail: if detail.is_empty() { None } else { Some(detail) },
                    path,
                    at,
                    at_meaning,
                    source: Some(source.to_string()),
                    raw_json: serde_json::to_string(row).ok(),
                    ..PersistenceRow::default()
                }
            })
        })
        .collect())
}

/// Shimcache times are the file's own modified time. They do not show execution.
pub fn parse_shimcache(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    let parsed = rows
        .iter()
        .filter_map(|row| {
            let path = first_string(row, &["filepath", "path", "name"])?;
            // Packaged apps are stored as tab-separated fields, not a file path:
            // two versions, the processor, the app name and the publisher.
            let fields: Vec<&str> = path.split('\t').collect();
            let packaged = (fields.len() >= 6).then(|| format!("{} (packaged app)", fields[4]));
            let (at, at_meaning) = first_time(
                row,
                &[("lastmodified", "file modified"), ("lastupdate", "entry updated")],
            );
            let flag = first_bool(row, &["execflag", "executed"])
                .map(|set| if set { "execution flag set" } else { "execution flag not set" }.to_string());
            Some(PersistenceRow {
                kind: "shimcache".into(),
                name: Some(packaged.unwrap_or_else(|| path.clone())),
                detail: joined([
                    flag,
                    first_string(row, &["filesize"]).map(|size| format!("{size} bytes")),
                ]),
                path: Some(path),
                at,
                at_meaning,
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
                ..PersistenceRow::default()
            })
        })
        .collect();
    recognized(rows.len(), parsed)
}

/// Programs that Windows recorded in its inventory. An entry shows that the
/// file was present, not that it ran.
pub fn parse_amcache(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    let parsed = rows
        .iter()
        .filter_map(|row| {
            let path = first_string(row, &["path"]);
            let product = first_string(row, &["productname"]);
            let service = first_string(row, &["service"]);
            let file = path.as_deref().and_then(|path| path.rsplit(['\\', '/']).next()).map(str::to_string);
            let kind = first_string(row, &["entrytype"])?;
            // A program is an installed product, and its path is a folder.
            let name = if kind == "Program" { product.clone().or(file) } else { file.or(product.clone()) };
            let name = name.or(service.clone())?;
            let (at, at_meaning) = first_time(
                row,
                &[
                    ("lastmodifytime", "Amcache entry written"),
                    ("installtime", "installed"),
                    ("lastmodifytime2", "file created"),
                ],
            );
            let version = first_string(row, &["productversion"]);
            Some(PersistenceRow {
                kind: "amcache".into(),
                name: Some(name),
                detail: joined([
                    Some(if kind == "Program" { "Installed program".into() } else { kind.clone() }),
                    (kind != "Program").then_some(product).flatten(),
                    version.map(|version| format!("version {version}")),
                    first_string(row, &["company"]),
                    service.map(|service| format!("service {service}")),
                ]),
                path,
                at,
                at_meaning,
                sha1: first_string(row, &["sha1"]).and_then(|text| full_sha1(&text)),
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
                ..PersistenceRow::default()
            })
        })
        .collect();
    recognized(rows.len(), parsed)
}

/// Volatility strips every leading zero, including those of the hash itself.
fn full_sha1(text: &str) -> Option<String> {
    let text = text.trim().to_ascii_lowercase();
    let plausible = (30..=40).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    plausible.then(|| format!("{text:0>40}"))
}

/// The user of each process. `getsids` prints every SID in the access token,
/// with the user first and the integrity level last.
pub fn parse_owners(stdout: &str, source: &str) -> Result<Vec<OwnerRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    let mut owners: Vec<OwnerRow> = Vec::new();
    let mut unreadable = 0;
    for row in &rows {
        let Some(sid) = first_string(row, &["sid"]) else { continue };
        if !sid.starts_with("S-1-") {
            unreadable += 1;
            continue;
        }
        let pid = first_i64(row, &["pid"]);
        let process = first_string(row, &["process"]);
        let level = sid.strip_prefix("S-1-16-").map(|level| integrity(level.parse().unwrap_or(0)));
        let known = owners.last_mut().filter(|owner| owner.pid == pid && owner.process == process);
        match (known, level) {
            (Some(owner), Some(level)) => owner.integrity = Some(level.into()),
            (Some(_), None) | (None, Some(_)) => {}
            (None, None) => owners.push(OwnerRow {
                pid,
                process,
                name: account_name(&sid, first_string(row, &["name"])),
                sid,
                integrity: None,
                source: Some(source.to_string()),
            }),
        }
    }
    recognized(rows.len() - unreadable, owners)
}

fn integrity(level: i64) -> &'static str {
    match level {
        ..0x1000 => "Untrusted",
        0x1000..0x2000 => "Low",
        0x2000..0x3000 => "Medium",
        0x3000..0x4000 => "High",
        _ => "System",
    }
}

/// Volatility gives two service accounts the same name, and has none for some
/// built-in ones.
fn account_name(sid: &str, given: Option<String>) -> Option<String> {
    let name = match sid {
        "S-1-5-18" => "Local System",
        "S-1-5-19" => "Local Service",
        "S-1-5-20" => "Network Service",
        _ if sid.starts_with("S-1-5-90-") => "Window Manager",
        _ if sid.starts_with("S-1-5-96-") => "Font Driver Host",
        _ => return given,
    };
    Some(name.into())
}

/// Rows of the detection plugins, reduced to what was seen. The rules decide
/// what it means.
pub fn parse_detections(kind: &str, stdout: &str, source: &str) -> Result<Vec<DetectionRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    let parsed = rows.iter().filter_map(|row| {
        let found = DetectionRow {
            kind: kind.into(),
            pid: first_i64(row, &["pid"]),
            name: first_string(row, &["process", "eprocessimagefilename"]),
            source: Some(source.to_string()),
            raw_json: serde_json::to_string(row).ok(),
            ..DetectionRow::default()
        };
        let note = first_string(row, &["notes", "note"]);
        let file = |text: Option<String>| text.filter(|path| !path.starts_with("<Non-File"));
        match kind {
            "hollowing" => {
                let note = note?;
                let finding = if note.contains("ImageBaseAddress") {
                    "base"
                } else if note.contains("for DLL") {
                    "library"
                } else {
                    "program"
                };
                let path = note.split_once(" with path ").map(|(_, path)| path.trim().to_string());
                Some(DetectionRow { finding: finding.into(), path: file(path), detail: Some(note), ..found })
            }
            "ghosting" => {
                let pending = first_i64(row, &["deletepending"]) == Some(1);
                let on_close = first_i64(row, &["deleteonclose"]) == Some(1);
                Some(DetectionRow {
                    finding: if pending || on_close { "deleted" } else { "no_file" }.into(),
                    address: first_offset(row, &["base"]),
                    path: first_string(row, &["path"]),
                    detail: joined([
                        pending.then(|| "Waiting to be deleted".into()),
                        on_close.then(|| "Deleted when closed".into()),
                        (!pending && !on_close).then(|| "No file object".into()),
                    ]),
                    ..found
                })
            }
            "threads" => {
                let note = note?;
                let finding = if note.contains("not backed by a file") {
                    "no_file"
                } else if note.contains("not the process executable") {
                    "other_program"
                } else {
                    "protection"
                };
                let thread = first_i64(row, &["tid"]).map(|tid| format!("Thread {tid}"));
                // One message in Volatility 2.28 prints its placeholder as is.
                let note = note.replace("({vad_base:#x}) ", "");
                Some(DetectionRow {
                    finding: finding.into(),
                    address: first_offset(row, &["address"]),
                    path: file(first_string(row, &["vadpath"])),
                    detail: joined([thread, Some(note)]),
                    ..found
                })
            }
            "etwpatch" => {
                let opcode = first_string(row, &["opcode"])?;
                let function = first_string(row, &["function"])?;
                let dll = first_string(row, &["dll"]).unwrap_or_default();
                let finding = if opcode.to_ascii_uppercase().contains("RET") { "return" } else { "jump" };
                Some(DetectionRow {
                    finding: finding.into(),
                    address: first_offset(row, &["offset"]),
                    detail: Some(format!("{dll}!{function} starts with {opcode}")),
                    ..found
                })
            }
            "svcdiff" => Some(DetectionRow {
                finding: "hidden".into(),
                name: Some(first_string(row, &["name", "display"])?),
                address: first_offset(row, &["offset"]),
                path: first_string(row, &["binaryregistry", "binary", "dll"]),
                detail: joined([
                    first_string(row, &["display"]),
                    first_string(row, &["state"]),
                    first_string(row, &["start"]),
                ]),
                ..found
            }),
            "drivermodule" => {
                let known = first_bool(row, &["knownexception"]) == Some(true);
                let name = first_string(row, &["drivername", "alternativename", "servicekey"])?;
                Some(DetectionRow {
                    finding: if known { "known" } else { "unknown" }.into(),
                    name: Some(name),
                    address: first_offset(row, &["offset"]),
                    detail: joined([
                        first_string(row, &["alternativename"]),
                        first_string(row, &["servicekey"]).map(|key| format!("service {key}")),
                        known.then(|| "Volatility knows this driver to be normal".into()),
                    ]),
                    ..found
                })
            }
            _ => None,
        }
    });
    recognized(rows.len(), parsed.collect())
}

/// Processes whose own record names another program than the kernel's record.
/// Also returns how many processes had both records.
///
/// `pebmasquerade` prints both paths for every process. Its two "spoofed"
/// columns only compare text lengths, and Volatility 2.28 has them swapped.
pub fn parse_masquerade(stdout: &str, source: &str) -> Result<(Vec<DetectionRow>, usize, usize), ParseError> {
    let rows = parse_rows(stdout)?;
    let mut found = Vec::new();
    let mut compared = 0;
    let mut recognized_rows = 0;
    for row in &rows {
        let pid = first_i64(row, &["pid"]);
        recognized_rows += usize::from(pid.is_some());
        let kernel = first_string(row, &["eprocessseauditimagefilename"]);
        let claimed = first_string(row, &["pebimagefilepath"]);
        let (Some(kernel), Some(claimed)) = (kernel, claimed) else { continue };
        compared += 1;
        let Some(finding) = other_program(&kernel, &claimed) else { continue };
        found.push(DetectionRow {
            kind: "masquerade".into(),
            finding: finding.into(),
            pid,
            name: first_string(row, &["eprocessimagefilename"]),
            path: Some(kernel),
            detail: Some(format!("The process says it is {claimed}")),
            source: Some(source.to_string()),
            raw_json: serde_json::to_string(row).ok(),
            ..DetectionRow::default()
        });
    }
    if !rows.is_empty() && recognized_rows == 0 {
        return Err(ParseError::UnknownColumns(rows.len()));
    }
    Ok((found, compared, rows.len()))
}

/// How two paths for one program differ. `None` when they agree or when the
/// text cannot settle it.
fn other_program(kernel: &str, claimed: &str) -> Option<&'static str> {
    let clean = |path: &str| {
        let path = normalize_path(path).to_lowercase();
        // 32-bit programs see SysWOW64 as System32.
        let path = path.replace(r"\syswow64\", r"\system32\");
        path.strip_prefix(r"\\").map(|rest| format!(r"\{rest}")).unwrap_or(path)
    };
    let (kernel, claimed) = (clean(kernel), clean(claimed));
    let split = |path: &str| match path.rsplit_once('\\') {
        Some((folder, file)) => (Some(folder.to_string()), file.to_string()),
        None => (None, path.to_string()),
    };
    let ((folder, file), (claimed_folder, claimed_file)) = (split(&kernel), split(&claimed));
    // PROGRA~1 and similar short names stand for another name.
    if file != claimed_file {
        return (!file.contains('~') && !claimed_file.contains('~')).then_some("name");
    }
    let (folder, claimed_folder) = (folder?, claimed_folder?);
    (folder != claimed_folder && !folder.contains('~') && !claimed_folder.contains('~')).then_some("folder")
}

pub fn parse_console_text(stdout: &str, source: &str) -> Result<Vec<ConsoleTextRow>, ParseError> {
    let mut last_pid = None;
    let mut last_process = None;
    let mut application = None;
    let mut rows = Vec::new();
    for row in parse_rows(stdout)? {
        let pid = first_i64(&row, &["pid"]).or(last_pid);
        let process = first_string(&row, &["process"]).or(last_process.clone());
        if first_i64(&row, &["pid"]).is_some() && pid != last_pid {
            application = None;
        }
        if pid.is_some() {
            last_pid = pid;
        }
        if process.is_some() {
            last_process = process.clone();
        }
        let property = first_string(&row, &["property"]).unwrap_or_default();
        let key = normalize(&property);
        let data = first_string(&row, &["data"]);
        if key.contains("application") {
            application = data.clone().or(application);
            continue;
        }
        let Some(text) = data else { continue };
        if !console_text_useful(&text) {
            continue;
        }
        let kind = if key.contains("dump") {
            "screen"
        // Commands end in "Command_<number>". The rest are counts and handles.
        } else if key.trim_end_matches(|c: char| c.is_ascii_digit()).ends_with("command") {
            "history"
        } else {
            continue;
        };
        rows.push(ConsoleTextRow {
            pid,
            process: application.clone().or(process),
            kind: kind.into(),
            text,
            source: Some(source.to_string()),
            ..ConsoleTextRow::default()
        });
    }
    Ok(rows)
}

fn console_text_useful(text: &str) -> bool {
    let trimmed = text.trim();
    !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("history not found")
        && !trimmed.eq_ignore_ascii_case("console information not found")
}

pub fn parse_consoles_text(stdout: &str, source: &str) -> Result<Vec<ConsoleTextRow>, ParseError> {
    let mut rows = Vec::new();
    let mut block = Vec::new();
    for line in stdout.lines() {
        if line.trim_start().starts_with("ConsoleProcess:") && !block.is_empty() {
            rows.extend(console_block(&block, source));
            block.clear();
        }
        if line.trim_start().starts_with("ConsoleProcess:") || !block.is_empty() {
            block.push(line);
        }
    }
    if !block.is_empty() {
        rows.extend(console_block(&block, source));
    }
    Ok(rows)
}

fn console_block(lines: &[&str], source: &str) -> Vec<ConsoleTextRow> {
    let mut console_name = None;
    let mut console_pid = None;
    let mut title = None;
    let mut attached_name = None;
    let mut attached_pid = None;
    let mut commands = Vec::new();
    for line in lines {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("ConsoleProcess:") {
            let (name, pid) = named_pid(rest);
            console_name = name;
            console_pid = pid;
        } else if let Some(rest) = line.strip_prefix("Title:") {
            let value = rest.trim();
            if !value.is_empty() {
                title = Some(value.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("AttachedProcess:") {
            let (name, pid) = named_pid(rest);
            attached_name = name;
            attached_pid = pid;
        } else if let Some((index, command)) = command_line(line) {
            commands.push((index, command));
        }
    }
    let pid = attached_pid.or(console_pid);
    let process = attached_name.clone().or(console_name.clone());
    let mut header = Vec::new();
    if let Some(name) = &console_name {
        header.push(match console_pid {
            Some(pid) => format!("ConsoleProcess: {name} Pid: {pid}"),
            None => format!("ConsoleProcess: {name}"),
        });
    }
    if let Some(title) = &title {
        header.push(format!("Title: {title}"));
    }
    if let Some(name) = &attached_name {
        header.push(match attached_pid {
            Some(pid) => format!("AttachedProcess: {name} Pid: {pid}"),
            None => format!("AttachedProcess: {name}"),
        });
    }
    if header.is_empty() && commands.is_empty() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    if !header.is_empty() {
        rows.push(ConsoleTextRow {
            pid,
            process: process.clone(),
            kind: "console".into(),
            text: header.join("\n"),
            source: Some(source.to_string()),
            ..ConsoleTextRow::default()
        });
    }
    for (index, command) in commands {
        rows.push(ConsoleTextRow {
            pid,
            process: process.clone(),
            kind: "history".into(),
            text: format!("Cmd #{index}: {command}"),
            source: Some(source.to_string()),
            ..ConsoleTextRow::default()
        });
    }
    rows
}

fn named_pid(rest: &str) -> (Option<String>, Option<i64>) {
    let rest = rest.trim();
    let Some((name, after)) = rest.split_once(" Pid:") else {
        let name = rest.trim();
        return (
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            },
            None,
        );
    };
    let name = name.trim();
    let pid = after
        .trim()
        .split_whitespace()
        .next()
        .and_then(|token| token.parse().ok());
    (
        if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        },
        pid,
    )
}

fn command_line(line: &str) -> Option<(u32, String)> {
    let rest = line.strip_prefix("Cmd #")?;
    let (index, after) = rest.split_once(" at ")?;
    let index = index.trim().parse().ok()?;
    let (_, command) = after.split_once(':')?;
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    Some((index, command.to_string()))
}

/// One line describing the OS, from `windows.info`.
pub fn parse_banner(stdout: &str) -> Result<Option<String>, ParseError> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for row in parse_rows(stdout)? {
        let key = first_string(&row, &["variable", "key", "name"]);
        let value = first_string(&row, &["value", "val"]);
        if let (Some(key), Some(value)) = (key, value) {
            fields.insert(normalize(&key), value);
        }
    }
    let field = |key: &str| fields.get(key).cloned();
    // "Major/Minor" is "15.19041": the second part is the build. NTBuildLab
    // starts with the build too, as in "19041.1.amd64fre.vb_release".
    let build = field("ntbuild")
        .or_else(|| field("majorminor").and_then(|text| text.rsplit('.').next().map(str::to_string)))
        .or_else(|| field("ntbuildlab").and_then(|text| text.split('.').next().map(str::to_string)))
        .filter(|text| text.chars().all(|ch| ch.is_ascii_digit()));
    let version = match (field("ntmajorversion"), field("ntminorversion")) {
        (Some(major), Some(minor)) => Some(format!("Windows NT {major}.{minor}")),
        _ => None,
    };
    let bits = field("is64bit").map(|value| {
        let wide = value.eq_ignore_ascii_case("true") || value == "1";
        if wide { "64-bit" } else { "32-bit" }.to_string()
    });
    Ok(joined([
        version,
        build.map(|build| format!("NT build {build}")),
        field("csdversion").filter(|text| text != "0").map(|pack| format!("service pack {pack}")),
        bits,
        field("ntproducttype").map(|kind| format!("product {kind}")),
        field("systemtime").map(|time| format!("system time {time}")),
        field("ntsystemroot").map(|root| format!("system root {root}")),
        field("kernelbase").map(|base| format!("kernel base {base}")),
    ]))
}

/// Processes that a memory scan found but the active list lacks.
///
/// An exited process is also missing from the active list, so a row with an
/// exit time is not hidden.
pub fn parse_hidden_processes(stdout: &str, source: &str) -> Result<Vec<ProcessRow>, ParseError> {
    let rows = parse_rows(stdout)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let listed = first_bool(&row, &["pslist"]);
            let scanned = first_bool(&row, &["psscan"]);
            if scanned != Some(true) || listed != Some(false) {
                return None;
            }
            let mut process = process_from_row(&row, source);
            if process.pid.is_none() && process.name.is_none() {
                return None;
            }
            if has_exited(&process) {
                return None;
            }
            process.hidden = true;
            Some(process)
        })
        .collect())
}

pub fn parse_clipboard(stdout: &str, source: &str) -> Result<Vec<ClipboardRow>, ParseError> {
    if let Some(rows) = json_rows(stdout)? {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let format = first_string(row, &["format", "fmt"]);
                let text = first_string(row, &["data", "text", "clipboard"])?;
                Some(ClipboardRow {
                    session: first_string(row, &["session", "sessionid"]),
                    format: format.clone(),
                    text: clipboard_display(format.as_deref(), &text),
                    source: Some(source.to_string()),
                })
            })
            .collect();
        return recognized(rows.len(), parsed);
    }
    Ok(clipboard_text(stdout, source))
}

pub fn parse_files(stdout: &str, source: &str) -> Result<Vec<FileRow>, ParseError> {
    if let Some(rows) = json_rows(stdout)? {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let name = first_string(row, &["name", "path", "file", "filename"])?;
                Some(FileRow {
                    name: Some(name),
                    offset: first_offset(row, &["offset", "offsetp", "physicaloffset"]),
                    source: Some(source.to_string()),
                    ..FileRow::default()
                })
            })
            .collect();
        return recognized(rows.len(), parsed);
    }
    Ok(file_text(stdout, source))
}

pub fn parse_windows(stdout: &str, source: &str) -> Result<Vec<WindowRow>, ParseError> {
    if let Some(rows) = json_rows(stdout)? {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let title = first_string(row, &["name", "title", "window", "classname"]);
                let process = first_string(row, &["process", "image", "imagename"]);
                if title.is_none() && process.is_none() {
                    return None;
                }
                Some(WindowRow {
                    title,
                    process,
                    pid: first_i64(row, &["pid"]),
                    offset: first_offset(row, &["offset", "windowoffset"]),
                    source: Some(source.to_string()),
                    ..WindowRow::default()
                })
            })
            .collect();
        return recognized(rows.len(), parsed);
    }
    Ok(window_text(stdout, source))
}

pub fn parse_timeliner(stdout: &str, source: &str) -> Result<Vec<TimelineRow>, ParseError> {
    if stdout.starts_with('|') {
        return Ok(body_file(stdout, source));
    }
    if let Some(rows) = json_rows(stdout)? {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let at = first_string(row, &["time", "created", "start", "timestamp", "datetime"])?;
                let mut parts: Vec<String> = Vec::new();
                for name in ["plugin", "header", "type", "item", "description", "details", "name", "path"] {
                    if let Some(text) = first_string(row, &[name]).filter(|text| !parts.contains(text)) {
                        parts.push(text);
                    }
                }
                let summary = if parts.is_empty() { "event".to_string() } else { parts.join(" ") };
                let pid = first_i64(row, &["pid"]).or_else(|| pid_in_text(&summary));
                Some(TimelineRow {
                    at,
                    kind: "timeliner".into(),
                    summary,
                    pid,
                    source: Some(source.to_string()),
                    ..TimelineRow::default()
                })
            })
            .collect();
        return recognized(rows.len(), parsed);
    }
    Ok(timeline_text(stdout, source))
}

/// A body file from Volatility 3:
/// `|<plugin> - <item>|0|0|0|0|0|<accessed>|<modified>|<changed>|<created>`.
/// One event for each date, because each one means something else.
fn body_file(text: &str, source: &str) -> Vec<TimelineRow> {
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    // Volatility writes earlier plugins again after each one.
    for line in text.lines().filter(|line| seen.insert(*line)) {
        let mut fields = line.trim_start_matches('|').rsplitn(10, '|');
        let dates: Vec<Option<String>> =
            fields.by_ref().take(4).map(|field| field.parse().ok().and_then(voltrace_core::from_epoch)).collect();
        let Some((plugin, item)) = fields.last().and_then(|name| name.split_once(" - ")) else { continue };
        let meanings = match plugin {
            "ThrdScan" => ["thread started", "changed", "thread exited", "accessed"],
            "UnloadedModules" => ["created", "driver unloaded", "modified", "accessed"],
            "SymlinkScan" => ["link created", "changed", "modified", "accessed"],
            "MFTScan" => ["file created", "file record changed", "file modified", "file accessed"],
            _ => ["created", "changed", "modified", "accessed"],
        };
        let item = item.split(" (Offset ").next().unwrap_or(item);
        let pid = (plugin == "ThrdScan")
            .then(|| item.rsplit_once(" in Pid ").and_then(|(_, pid)| pid.trim().parse().ok()))
            .flatten();
        for (at, meaning) in dates.into_iter().zip(meanings) {
            if let Some(at) = at {
                rows.push(TimelineRow {
                    at,
                    kind: "timeliner".into(),
                    summary: item.to_string(),
                    pid,
                    source: Some(source.to_string()),
                    meaning: Some(meaning.into()),
                    ..TimelineRow::default()
                });
            }
        }
    }
    rows
}

pub fn parse_hashdump(stdout: &str, source: &str) -> Result<Vec<AccountRow>, ParseError> {
    if let Some(rows) = json_rows(stdout)? {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| hash_row(row, source))
            .collect();
        return recognized(rows.len(), parsed);
    }
    Ok(hashdump_text(stdout, source))
}

pub fn parse_lsadump(stdout: &str, source: &str) -> Result<Vec<AccountRow>, ParseError> {
    secret_rows(
        stdout,
        source,
        "lsa",
        &[
            "secretname",
            "keyname",
            "valuename",
            "key",
            "name",
            "item",
            "description",
            "hive",
        ],
        &["hex", "raw", "bytes", "secretvalue", "value", "data", "secret"],
    )
}

pub fn parse_cachedump(stdout: &str, source: &str) -> Result<Vec<AccountRow>, ParseError> {
    secret_rows(
        stdout,
        source,
        "cached",
        &["username", "user", "name"],
        &["hash", "nthash", "data", "value"],
    )
}

pub fn connections_from_output(stdout: &str, source: &str) -> Result<Vec<ConnectionRow>, ParseError> {
    match parse_connections(stdout, source) {
        Err(ParseError::NoJson) => Ok(connection_text(stdout, source)),
        parsed => parsed,
    }
}

fn secret_rows(
    stdout: &str,
    source: &str,
    kind: &str,
    names: &[&str],
    values: &[&str],
) -> Result<Vec<AccountRow>, ParseError> {
    if let Some(rows) = json_rows(stdout)? {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let name = first_string(row, names);
                let value = first_string(row, values);
                if name.is_none() && value.is_none() {
                    return None;
                }
                Some(AccountRow {
                    kind: kind.to_string(),
                    name,
                    detail: first_string(row, &["domain", "rid"]),
                    value,
                    source: Some(source.to_string()),
                })
            })
            .collect();
        return recognized(rows.len(), parsed);
    }
    let text = stdout.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![AccountRow {
        kind: kind.to_string(),
        name: None,
        detail: None,
        value: Some(clip_text(text)),
        source: Some(source.to_string()),
    }])
}

fn hash_row(row: &BTreeMap<String, Value>, source: &str) -> Option<AccountRow> {
    let name = first_string(row, &["user", "username", "name"]);
    let lm = first_string(row, &["lmhash", "lm"]);
    let nt = first_string(row, &["nthash", "ntlm", "nt"]);
    if name.is_none() && lm.is_none() && nt.is_none() {
        return None;
    }
    let rid = first_i64(row, &["rid"]).map(|value| value.to_string()).or_else(|| first_string(row, &["rid"]));
    Some(AccountRow {
        kind: "sam".into(),
        name,
        detail: rid,
        value: Some(format!(
            "{} / {}",
            lm.unwrap_or_else(|| "-".into()),
            nt.unwrap_or_else(|| "-".into())
        )),
        source: Some(source.to_string()),
    })
}

fn hashdump_text(stdout: &str, source: &str) -> Vec<AccountRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.trim().split(':').collect();
            if parts.len() < 4 || parts[0].is_empty() || parts[2].len() < 16 {
                return None;
            }
            Some(AccountRow {
                kind: "sam".into(),
                name: Some(parts[0].to_string()),
                detail: Some(parts[1].to_string()),
                value: Some(format!("{} / {}", parts[2], parts[3])),
                source: Some(source.to_string()),
            })
        })
        .collect()
}

fn clipboard_text(stdout: &str, source: &str) -> Vec<ClipboardRow> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.to_ascii_lowercase().starts_with("session") {
            continue;
        }
        if let Some(format) = trimmed.split_whitespace().find(|part| part.starts_with("CF_")) {
            let text = trimmed.split(format).nth(1).unwrap_or("").trim();
            let text = text.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
            if !text.is_empty() {
                rows.push(ClipboardRow {
                    session: None,
                    format: Some(format.to_string()),
                    text: clipboard_display(Some(format), &text),
                    source: Some(source.to_string()),
                });
            }
        }
    }
    rows
}

fn clipboard_display(format: Option<&str>, text: &str) -> String {
    let unicode = format.unwrap_or("").to_ascii_lowercase().contains("unicode");
    let text = if unicode {
        decode_utf16_hex(text).unwrap_or_else(|| text.to_string())
    } else {
        text.to_string()
    };
    decode_base32_text(&text).unwrap_or(text)
}

fn decode_base32_text(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).flat_map(|ch| ch.to_uppercase()).collect();
    if !compact.contains('=') || compact.len() < 8 || compact.len() % 8 != 0 {
        return None;
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let pad = compact.chars().rev().take_while(|ch| *ch == '=').count();
    if pad == 0 || pad > 6 {
        return None;
    }
    let body = &compact[..compact.len() - pad];
    if !body.bytes().all(|byte| alphabet.contains(&byte)) {
        return None;
    }
    let mut bits: u32 = 0;
    let mut count: u32 = 0;
    let mut bytes = Vec::new();
    for byte in body.bytes() {
        let value = alphabet.iter().position(|item| *item == byte)? as u32;
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    let decoded = String::from_utf8(bytes).ok()?;
    if decoded.trim().is_empty() || decoded.chars().any(|ch| ch.is_control()) {
        return None;
    }
    Some(decoded)
}

fn decode_utf16_hex(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.len() < 4 || compact.len() % 4 != 0 || !compact.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let mut units = Vec::new();
    let bytes = compact.as_bytes();
    let mut index = 0;
    while index + 4 <= bytes.len() {
        let pair = std::str::from_utf8(&bytes[index..index + 4]).ok()?;
        let lo = u8::from_str_radix(&pair[0..2], 16).ok()?;
        let hi = u8::from_str_radix(&pair[2..4], 16).ok()?;
        units.push(u16::from_le_bytes([lo, hi]));
        index += 4;
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    let decoded = String::from_utf16(&units).ok()?;
    let decoded = decoded.trim();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded.to_string())
    }
}

fn file_text(stdout: &str, source: &str) -> Vec<FileRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let offset = line.split_whitespace().find(|part| part.starts_with("0x"))?.to_string();
            let name = line[line.find('\\')?..].trim_end();
            Some(FileRow {
                name: Some(name.to_string()),
                offset: Some(offset),
                source: Some(source.to_string()),
                ..FileRow::default()
            })
        })
        .collect()
}

fn window_text(stdout: &str, source: &str) -> Vec<WindowRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                return None;
            }
            let offset = trimmed.split_whitespace().find(|part| part.starts_with("0x")).map(str::to_string);
            let process = trimmed.split_whitespace().find(|part| part.to_ascii_lowercase().ends_with(".exe")).map(str::to_string);
            if offset.is_none() && process.is_none() {
                return None;
            }
            Some(WindowRow {
                title: None,
                process,
                pid: None,
                offset,
                source: Some(source.to_string()),
                ..WindowRow::default()
            })
        })
        .collect()
}

fn timeline_text(stdout: &str, source: &str) -> Vec<TimelineRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.len() < 16 {
                return None;
            }
            // "2012-07-22 02:42:32 UTC+0000|[PROCESS]|name|PID: 4/PPID: 0"
            let (at, summary) = match trimmed.split_once('|') {
                Some((at, rest)) => (at.trim().to_string(), rest.replace('|', " ")),
                None => (trimmed.split_whitespace().next()?.to_string(), trimmed.to_string()),
            };
            normalize_time(&at)?;
            Some(TimelineRow {
                at,
                kind: "timeliner".into(),
                pid: pid_in_text(&summary),
                summary,
                source: Some(source.to_string()),
                ..TimelineRow::default()
            })
        })
        .collect()
}

fn pid_in_text(text: &str) -> Option<i64> {
    let (before, rest) = text.split_once("PID: ")?;
    if before.ends_with('P') {
        return None;
    }
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn connection_text(stdout: &str, source: &str) -> Vec<ConnectionRow> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let addrs: Vec<&str> = parts
            .iter()
            .copied()
            .filter(|part| split_host_port(part).is_some())
            .collect();
        if addrs.len() < 2 {
            continue;
        }
        let (local_addr, local_port) = split_host_port(addrs[0]).unwrap_or_default();
        let (foreign_addr, foreign_port) = split_host_port(addrs[1]).unwrap_or_default();
        let pid = parts.iter().rev().find_map(|part| part.parse::<i64>().ok());
        rows.push(ConnectionRow {
            proto: None,
            local_addr: Some(local_addr),
            local_port,
            foreign_addr: Some(foreign_addr),
            foreign_port,
            state: None,
            pid,
            owner: None,
            created: None,
            offset: parts.first().filter(|part| part.starts_with("0x")).map(|part| (*part).to_string()),
            source: Some(source.to_string()),
            ..ConnectionRow::default()
        });
    }
    rows
}

fn clip_text(text: &str) -> String {
    let mut compact = text.replace('\u{0}', "");
    if compact.chars().count() > 8000 {
        compact = compact.chars().take(8000).collect::<String>() + "…";
    }
    compact
}

pub fn symbol_failure(stderr: &str, status: i32) -> bool {
    if status == 0 {
        return false;
    }
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unsatisfied requirement")
        || lower.contains("symbol table")
        || lower.contains("could not be downloaded")
        || lower.contains("unable to find a suitable")
        || lower.contains("no suitable symbol")
}

/// True when this Volatility 3 does not have the requested plugin name.
pub fn plugin_missing(stderr: &str, status: i32) -> bool {
    status == 2 && stderr.to_ascii_lowercase().contains("invalid choice")
}

/// The plugin's own statement that it cannot handle this image.
pub fn unsupported(stderr: &str) -> Option<String> {
    // A traceback quotes the source line first and the message last.
    stderr.lines().rev().map(str::trim).find_map(|line| {
        let lower = line.to_ascii_lowercase();
        let found = [
            "this version of windows is not supported",
            "this plugin only supports",
            "structure version format not supported",
        ]
        .iter()
        .find_map(|text| lower.find(text));
        // Drop the logger or exception name in front of the message.
        found.and_then(|at| line.get(at..)).map(str::to_string).or_else(|| found.map(|_| line.to_string()))
    })
}

/// The data was in Windows, but not in this image. Some plugins only log it.
pub fn memory_unreadable(stderr: &str) -> bool {
    [
        "unable to read a requested page",
        "Hbootkey is not valid",
        "Unable to find bootkey",
        "Unable to find lsa key",
        "Unable to find secrets key",
        "Unable to find nlkma key",
        "Unable to find cache key",
        "Unable to locate SYSTEM hive",
        "Unable to locate SECURITY hive",
    ]
    .iter()
    .any(|text| stderr.contains(text))
}

/// True when the log says that the plugin could not do its work.
pub fn gave_up(stderr: &str) -> bool {
    unsupported(stderr).is_some() || memory_unreadable(stderr) || stderr.to_ascii_lowercase().contains("unable to locate symbols for")
}

/// True for valid JSON output without any rows.
pub fn no_rows(stdout: &str) -> bool {
    matches!(json_rows(stdout), Ok(Some(rows)) if rows.is_empty())
}

/// Version from the banner Volatility prints before its output.
pub fn tool_version(output: &str) -> Option<String> {
    output.lines().take(20).find_map(|line| {
        let (before, version) = line.split_once("Framework ")?;
        if !before.contains("Volatility") {
            return None;
        }
        let version = version.split_whitespace().next()?;
        let name = if version.starts_with('2') && !before.contains("Volatility 3") {
            "Volatility"
        } else {
            "Volatility 3"
        };
        Some(format!("{name} {version}"))
    })
}

fn parse_rows(stdout: &str) -> Result<Vec<BTreeMap<String, Value>>, ParseError> {
    json_rows(stdout)?.ok_or(ParseError::NoJson)
}

/// Rows from JSON output. `None` means the output holds no JSON at all.
fn json_rows(stdout: &str) -> Result<Option<Vec<BTreeMap<String, Value>>>, ParseError> {
    let Some(json) = json_slice(stdout) else {
        return Ok(None);
    };
    // Text may follow the JSON, so read exactly one value.
    let mut values = serde_json::Deserializer::from_str(json).into_iter::<Value>();
    match values.next() {
        Some(value) => Ok(Some(flatten_rows(&value?))),
        None => Ok(None),
    }
}

fn recognized<T>(seen: usize, parsed: Vec<T>) -> Result<Vec<T>, ParseError> {
    if seen > 0 && parsed.is_empty() {
        return Err(ParseError::UnknownColumns(seen));
    }
    Ok(parsed)
}

/// Find where the JSON starts. Volatility can print a banner or warnings first,
/// and those may contain brackets of their own.
///
/// Only the first plausible start counts. Trying later ones would turn
/// truncated output into a table with a single row.
fn json_slice(stdout: &str) -> Option<&str> {
    let mut offset = 0;
    for line in stdout.split_inclusive('\n') {
        let indent = line.len() - line.trim_start().len();
        let rest = &stdout[offset + indent..];
        let mut chars = rest.chars();
        let open = chars.next();
        let next = chars.find(|ch| !ch.is_whitespace());
        let plausible = match open {
            Some('[') => matches!(next, Some('{' | '[' | ']')),
            Some('{') => matches!(next, Some('"' | '}')),
            _ => false,
        };
        if plausible {
            return Some(rest);
        }
        offset += line.len();
    }
    None
}

fn flatten_rows(value: &Value) -> Vec<BTreeMap<String, Value>> {
    match value {
        Value::Array(items) => items.iter().flat_map(flatten_rows).collect(),
        Value::Object(map) => {
            if let Some(rows) = map.get("rows") {
                if let Some(columns) = map.get("columns").and_then(|c| c.as_array()) {
                    if let Some(records) = rows.as_array() {
                        return records
                            .iter()
                            .filter_map(|row| zip_row(columns, row))
                            .collect();
                    }
                }
                return flatten_rows(rows);
            }
            let mut row = BTreeMap::new();
            for (key, child) in map {
                if key == "__children" || key == "children" {
                    continue;
                }
                row.insert(key.clone(), child.clone());
            }
            let mut out = vec![row];
            if let Some(children) = map.get("__children").or_else(|| map.get("children")) {
                out.extend(flatten_rows(children));
            }
            out
        }
        _ => Vec::new(),
    }
}

fn zip_row(columns: &[Value], row: &Value) -> Option<BTreeMap<String, Value>> {
    let cells = row.as_array()?;
    let mut map = BTreeMap::new();
    for (column, cell) in columns.iter().zip(cells.iter()) {
        let name = column.as_str().unwrap_or("column").to_string();
        map.insert(name, cell.clone());
    }
    Some(map)
}

fn process_from_row(row: &BTreeMap<String, Value>, source: &str) -> ProcessRow {
    ProcessRow {
        pid: first_i64(row, &["pid"]),
        ppid: first_i64(row, &["ppid"]),
        name: first_string(row, &["imagefilename", "name", "process"]),
        offset: first_offset(row, &["offsetv", "offsetvirtual", "offset", "offsetp"]),
        threads: first_i64(row, &["threads", "thds"]),
        handles: first_i64(row, &["handles", "hnds"]),
        session: first_i64(row, &["sessionid", "sess", "session"]),
        wow64: first_bool(row, &["wow64"]),
        create_time: first_string(row, &["createtime", "start", "created"]),
        exit_time: first_string(row, &["exittime", "exit"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..ProcessRow::default()
    }
}

fn connection_from_row(row: &BTreeMap<String, Value>, source: &str) -> ConnectionRow {
    let mut local_addr = first_string(row, &["localaddr", "localaddress"]);
    let mut local_port = first_i64(row, &["localport"]);
    let mut foreign_addr = first_string(row, &["foreignaddr", "foreignaddress", "remoteaddress", "remoteaddr"]);
    let mut foreign_port = first_i64(row, &["foreignport", "remoteport"]);
    if local_port.is_none() {
        if let Some(addr) = local_addr.clone() {
            if let Some((host, port)) = split_host_port(&addr) {
                local_addr = Some(host);
                local_port = port;
            }
        }
    }
    if foreign_port.is_none() {
        if let Some(addr) = foreign_addr.clone() {
            if let Some((host, port)) = split_host_port(&addr) {
                foreign_addr = Some(host);
                foreign_port = port;
            }
        }
    }
    ConnectionRow {
        proto: first_string(row, &["proto", "protocol"]),
        local_addr,
        local_port,
        foreign_addr,
        foreign_port,
        state: first_string(row, &["state"]),
        pid: first_i64(row, &["pid"]),
        owner: first_string(row, &["owner", "process", "imagefilename"]),
        created: first_string(row, &["created", "createtime"]),
        offset: first_offset(row, &["offset", "offsetv", "offsetp"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..ConnectionRow::default()
    }
}

fn finding_from_row(row: &BTreeMap<String, Value>, source: &str) -> FindingRow {
    FindingRow {
        pid: first_i64(row, &["pid"]),
        process: first_string(row, &["process", "imagefilename", "name"]),
        start_vpn: first_offset(row, &["startvpn", "start", "vpnstart"]),
        end_vpn: first_offset(row, &["endvpn", "end", "vpnend"]),
        tag: first_string(row, &["tag"]),
        protection: first_string(row, &["protection", "protect"]),
        preview: first_string(row, &["hexdump", "content", "data", "preview"]).map(|text| clip_text(&text)),
        disasm: first_string(row, &["disasm"])
            .and_then(unwrap_quotes)
            .map(|text| clip_text(&text)),
        notes: first_string(row, &["notes"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..FindingRow::default()
    }
}

fn ldr_from_row(row: &BTreeMap<String, Value>, source: &str) -> LdrModuleRow {
    LdrModuleRow {
        pid: first_i64(row, &["pid"]),
        process: first_string(row, &["process", "imagefilename", "name"]),
        base: first_offset(row, &["base", "baseaddress"]),
        in_load: first_bool(row, &["inload"]),
        in_init: first_bool(row, &["ininit"]),
        in_mem: first_bool(row, &["inmem"]),
        mapped_path: first_string(row, &["mappedpath", "path"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..LdrModuleRow::default()
    }
}

fn vad_from_row(row: &BTreeMap<String, Value>, source: &str) -> VadRow {
    VadRow {
        pid: first_i64(row, &["pid"]),
        process: first_string(row, &["process", "imagefilename", "name"]),
        offset: first_offset(row, &["offset"]),
        start_vpn: first_offset(row, &["startvpn", "start", "vpnstart"]),
        end_vpn: first_offset(row, &["endvpn", "end", "vpnend"]),
        tag: first_string(row, &["tag"]),
        protection: first_string(row, &["protection", "protect"]),
        private_memory: first_bool(row, &["privatememory", "private"]),
        parent: first_string(row, &["parent"]),
        file: first_string(row, &["file", "filename", "filepath"]),
        commit_charge: first_i64(row, &["commitcharge", "commit"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..VadRow::default()
    }
}

fn command_from_row(row: &BTreeMap<String, Value>, source: &str) -> CommandLineRow {
    CommandLineRow {
        pid: first_i64(row, &["pid"]),
        process: first_string(row, &["process", "imagefilename", "name"]),
        args: first_string(row, &["args", "cmdline", "commandline", "command"])
            .filter(|text| !unreadable_command(text)),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..CommandLineRow::default()
    }
}

fn unreadable_command(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("required memory") && lower.contains("is not valid")
}

fn module_from_row(row: &BTreeMap<String, Value>, source: &str) -> ModuleRow {
    ModuleRow {
        offset: first_offset(row, &["offset"]),
        base: first_offset(row, &["base", "baseaddress"]),
        size: first_i64(row, &["size"]),
        name: first_string(row, &["name", "modulename"]),
        path: first_string(row, &["path", "mappedpath", "fullname", "filepath"]),
        load_time: first_string(row, &["loadtime", "createtime", "time"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..ModuleRow::default()
    }
}

fn dll_from_row(row: &BTreeMap<String, Value>, source: &str) -> DllRow {
    DllRow {
        pid: first_i64(row, &["pid"]),
        process: first_string(row, &["process", "imagefilename"]),
        base: first_offset(row, &["base", "baseaddress"]),
        size: first_i64(row, &["size"]),
        name: first_string(row, &["name", "dll"]),
        path: first_string(row, &["path", "mappedpath", "fullname", "filepath"]),
        load_time: first_string(row, &["loadtime", "createtime"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        ..DllRow::default()
    }
}

fn first_string(row: &BTreeMap<String, Value>, names: &[&str]) -> Option<String> {
    find(row, names).and_then(value_string).filter(|text| !text.is_empty())
}

fn first_i64(row: &BTreeMap<String, Value>, names: &[&str]) -> Option<i64> {
    find(row, names).and_then(value_i64)
}

fn first_bool(row: &BTreeMap<String, Value>, names: &[&str]) -> Option<bool> {
    find(row, names).and_then(value_bool)
}

fn first_offset(row: &BTreeMap<String, Value>, names: &[&str]) -> Option<String> {
    let value = find(row, names)?;
    if let Some(number) = value.as_u64() {
        return Some(format!("0x{number:x}"));
    }
    if let Some(number) = value.as_i64() {
        return Some(format!("0x{number:x}"));
    }
    value_string(value)
}

/// The first requested column that holds a value. Order matters: callers list
/// the preferred column first.
fn find<'a>(row: &'a BTreeMap<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| {
        row.iter()
            .find(|(key, value)| normalize(key) == *name && value_string(value).is_some())
            .map(|(_, value)| value)
    })
}

/// Like `first_string`, but skips times that are unset, such as 1601-01-01.
/// Returns the text with the meaning paired to the column it came from.
fn first_time(row: &BTreeMap<String, Value>, names: &[(&str, &str)]) -> (Option<String>, Option<String>) {
    for (name, meaning) in names {
        if let Some(text) = first_string(row, &[name]).filter(|text| normalize_time(text).is_some()) {
            return (Some(text), Some((*meaning).to_string()));
        }
    }
    (None, None)
}

/// Volatility 3 wraps registry data and disassembly in one extra pair of
/// quotes. Remove that pair, but leave quotes that belong to the value.
fn unwrap_quotes(text: String) -> Option<String> {
    let inner = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let Some(inner) = inner else { return Some(text) };
    // `"C:\a.exe" "b"` starts and ends with a quote but is not wrapped: its next
    // quote closes a path instead of opening an argument.
    let closes_early = inner
        .find('"')
        .is_some_and(|at| at > 0 && !inner[..at].ends_with(char::is_whitespace));
    if closes_early {
        return Some(text);
    }
    let inner = inner.trim();
    (!inner.is_empty()).then(|| inner.to_string())
}

fn joined(parts: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    let text = parts.into_iter().flatten().collect::<Vec<_>>().join(" · ");
    (!text.is_empty()).then_some(text)
}

fn row_type(row: &BTreeMap<String, Value>) -> String {
    first_string(row, &["type"]).unwrap_or_default().to_ascii_lowercase()
}

fn normalize(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn value_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("n/a") || trimmed == "-" {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Object(map) => {
            if let Some(text) = map.get("text").and_then(Value::as_str) {
                return value_string(&Value::String(text.to_string()));
            }
            serde_json::to_string(value).ok()
        }
        Value::Array(_) => serde_json::to_string(value).ok(),
    }
}

fn value_i64(value: &Value) -> Option<i64> {
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    if let Some(number) = value.as_u64() {
        return i64::try_from(number).ok();
    }
    let text = value.as_str()?.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn value_bool(value: &Value) -> Option<bool> {
    if let Some(flag) = value.as_bool() {
        return Some(flag);
    }
    match value.as_i64() {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => match value.as_str().map(|text| text.trim().to_ascii_lowercase()) {
            Some(text) if text == "true" || text == "yes" => Some(true),
            Some(text) if text == "false" || text == "no" => Some(false),
            _ => None,
        },
    }
}

/// Split `host:port`. A bare IPv6 address is not split: its last group is not a port.
fn split_host_port(addr: &str) -> Option<(String, Option<i64>)> {
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let host = match host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        Some(inner) => inner,
        None if host.contains(':') => return None,
        None => host,
    };
    Some((host.to_string(), port.parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_volatility3_object_rows() {
        let stdout = r#"
Volatility 3 Framework 2.26.2
[
  {
    "PID": 4,
    "PPID": 0,
    "ImageFileName": "System",
    "Offset(V)": 184466033394688,
    "Threads": 122,
    "Handles": 2000,
    "SessionId": null,
    "Wow64": false,
    "CreateTime": "2024-11-15 16:59:52.000000",
    "ExitTime": null
  },
  {
    "PID": 480,
    "PPID": 4,
    "ImageFileName": "smss.exe",
    "Offset(V)": "0xffff9a0123456780",
    "Threads": 2,
    "Handles": 50,
    "SessionId": 0,
    "Wow64": false,
    "CreateTime": "2024-11-15 17:00:01.000000",
    "ExitTime": "N/A"
  }
]
"#;
        let rows = parse_processes(stdout, "volatility3").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name.as_deref(), Some("System"));
        assert_eq!(rows[0].pid, Some(4));
        assert_eq!(rows[0].ppid, Some(0));
        assert!(rows[0].offset.as_deref().unwrap().starts_with("0x"));
        assert_eq!(rows[0].wow64, Some(false));
        assert_eq!(rows[1].exit_time, None);
        assert_eq!(rows[1].source.as_deref(), Some("volatility3"));
    }

    #[test]
    fn parses_column_row_tables_and_banner() {
        let stdout = r#"{
          "columns": ["PID", "PPID", "ImageFileName"],
          "rows": [[4, 0, "System"], [100, 4, "Registry"]]
        }"#;
        let rows = parse_processes(stdout, "volatility3").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].name.as_deref(), Some("Registry"));

        let info = r#"[
          {"Variable": "NT Build", "Value": "19041"},
          {"Variable": "Is64Bit", "Value": "True"},
          {"Variable": "Kernel Base", "Value": "0xfffff80000000000"}
        ]"#;
        let banner = parse_banner(info).unwrap().unwrap();
        assert!(banner.contains("19041"));
        assert!(banner.contains("64"));
    }

    #[test]
    fn usage_text_is_not_a_symbol_failure() {
        let stderr = "vol.exe: error: unrecognized arguments: -r json\n[-s SYMBOL_DIRS]";
        assert!(!symbol_failure(stderr, 2));
        assert!(symbol_failure(
            "Unsatisfied requirement: no suitable symbol table",
            1
        ));
    }

    #[test]
    fn parses_netscan_and_malfind() {
        let net = r#"[{"Proto":"TCPv4","LocalAddr":"10.0.0.5:443","ForeignAddr":"1.2.3.4:51515","State":"ESTABLISHED","PID":4000,"Owner":"chrome.exe","Created":"2024-11-15"}]"#;
        let connections = parse_connections(net, "volatility3").unwrap();
        assert_eq!(connections[0].local_addr.as_deref(), Some("10.0.0.5"));
        assert_eq!(connections[0].local_port, Some(443));
        assert_eq!(connections[0].foreign_port, Some(51515));

        let mal = r#"[{"PID":1337,"Process":"rundll32.exe","Start VPN":"0x10000","End VPN":"0x20000","Tag":"VadS","Protection":"PAGE_EXECUTE_READWRITE","Hexdump":"4d5a9000"}]"#;
        let findings = parse_findings(mal, "volatility3").unwrap();
        assert_eq!(findings[0].process.as_deref(), Some("rundll32.exe"));
        assert_eq!(findings[0].protection.as_deref(), Some("PAGE_EXECUTE_READWRITE"));
        assert_eq!(findings[0].preview.as_deref(), Some("4d5a9000"));

        let ldr = r#"[{"Pid":1000,"Process":"cmd.exe","Base":140700000,"InLoad":false,"InInit":false,"InMem":true,"MappedPath":"\\Windows\\Temp\\evil.dll"}]"#;
        let modules = parse_ldr_modules(ldr, "volatility3").unwrap();
        assert_eq!(modules[0].pid, Some(1000));
        assert_eq!(modules[0].in_mem, Some(true));
        assert_eq!(modules[0].in_load, Some(false));
        assert_eq!(modules[0].mapped_path.as_deref(), Some(r"\Windows\Temp\evil.dll"));

        let vad = r#"[{"PID":1000,"Process":"cmd.exe","Offset":16,"Start VPN":65536,"End VPN":131072,"Tag":"VadS","Protection":"PAGE_EXECUTE_READWRITE","PrivateMemory":1,"Parent":null,"File":null,"CommitCharge":1}]"#;
        let vads = parse_vads(vad, "volatility3").unwrap();
        assert_eq!(vads[0].tag.as_deref(), Some("VadS"));
        assert_eq!(vads[0].private_memory, Some(true));
        assert!(vads[0].start_vpn.as_deref().unwrap().starts_with("0x"));
    }

    #[test]
    fn parses_cmdline_modules_and_dlls() {
        let cmdline = r#"[{"PID":4,"Process":"System","Args":""},{"PID":1000,"Process":"cmd.exe","Args":"cmd.exe /c whoami"},{"PID":3940,"Process":"cmd.exe","Args":"Required memory at 0x7ffdf010 is not valid (process exited?)"}]"#;
        let lines = parse_command_lines(cmdline, "volatility3").unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1].args.as_deref(), Some("cmd.exe /c whoami"));
        assert_eq!(lines[2].args, None);

        let modules = r#"[{"Offset":123,"Base":18446735277615104000,"Size":4096,"Name":"ntoskrnl.exe","Path":"\\SystemRoot\\system32\\ntoskrnl.exe"}]"#;
        let mods = parse_modules(modules, "volatility3").unwrap();
        assert_eq!(mods[0].name.as_deref(), Some("ntoskrnl.exe"));
        assert!(mods[0].base.as_deref().unwrap().starts_with("0x"));

        let dlls = r#"[{"PID":1000,"Process":"cmd.exe","__children":[{"Base":140000000,"Size":1024,"Name":"kernel32.dll","Path":"C:\\Windows\\System32\\kernel32.dll","LoadTime":"2024-11-15T12:56:02+00:00"}]}]"#;
        let loaded = parse_dlls(dlls, "volatility3").unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].pid, Some(1000));
        assert_eq!(loaded[0].name.as_deref(), Some("kernel32.dll"));
        assert_eq!(loaded[0].load_time.as_deref(), Some("2024-11-15T12:56:02+00:00"));
    }

    #[test]
    fn parses_shellbags() {
        let raw = r#"{"rows":[["NTUSER.DAT","Software\\Microsoft\\Windows\\Shell\\BagMRU","2020-01-02 03:04:05","Docs","2019-12-01 00:00:00","2020-01-02 03:04:05","DIR","C:\\Users\\John\\Documents","C:\\Users\\John\\Documents"]],"columns":["Registry","Key","LastWrite","FileName","Create","Access","Attributes","Unicode","Path"]}"#;
        let rows = parse_shellbags(raw, "volatility2").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "shellbag");
        assert_eq!(rows[0].path.as_deref(), Some("C:\\Users\\John\\Documents"));
        assert_eq!(rows[0].at.as_deref(), Some("2020-01-02 03:04:05"));
        assert!(rows[0].detail.as_deref().unwrap().contains("NTUSER.DAT"));
        assert!(rows[0].detail.as_deref().unwrap().contains("BagMRU"));
    }

    #[test]
    fn parses_persistence_rows() {
        let services = r#"[{"ServiceName":"wuauserv","State":"SERVICE_RUNNING","PID":1234,"Binary":"C:\\Windows\\svchost.exe"}]"#;
        let rows = parse_services(services, "volatility3").unwrap();
        assert_eq!(rows[0].name.as_deref(), Some("wuauserv"));
        assert_eq!(rows[0].pid, Some(1234));

        let tasks = r#"[{"Name":"Update","Action":"cmd.exe","Last Run":"2024-11-15T12:00:00+00:00"}]"#;
        let rows = parse_tasks(tasks, "volatility3").unwrap();
        assert_eq!(rows[0].at.as_deref(), Some("2024-11-15T12:00:00+00:00"));

        let runs = r#"[{"Name":"Updater","Data":"C:\\updater.exe"}]"#;
        let rows = parse_run_keys(runs, "volatility3").unwrap();
        assert_eq!(rows[0].path.as_deref(), Some("C:\\updater.exe"));
    }

    #[test]
    fn parses_vol2_console_commands() {
        let raw = "\
Volatility Foundation Volatility Framework 2.6
**************************************************
ConsoleProcess: conhost.exe Pid: 2488
Console: 0xffa66200 CommandHistorySize: 50
HistoryBufferCount: 1 HistoryBufferMax: 4
OriginalTitle: %SystemRoot%\\System32\\cmd.exe
Title: Administrator: C:\\Windows\\System32\\cmd.exe
AttachedProcess: cmd.exe Pid: 1920 Handle: 0x60
----
CommandHistory: 0x21e9c0 Application: cmd.exe Flags: Allocated, Reset
CommandCount: 7 LastAdded: 6 LastDisplayed: 6
FirstCommand: 0 CommandCountMax: 50
ProcessHandle: 0x60
Cmd #0 at 0x1fe3a0: cd /
Cmd #1 at 0x1f78b0: echo THM{[REDACTED]} > test.txt
Cmd #2 at 0x21dcf0: cls
";
        let rows = parse_consoles_text(raw, "volatility2").unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].kind, "console");
        assert_eq!(rows[0].pid, Some(1920));
        assert_eq!(rows[0].process.as_deref(), Some("cmd.exe"));
        assert!(rows[0].text.contains("ConsoleProcess: conhost.exe Pid: 2488"));
        assert!(rows[0].text.contains("Title: Administrator: C:\\Windows\\System32\\cmd.exe"));
        assert!(rows[0].text.contains("AttachedProcess: cmd.exe Pid: 1920"));
        assert_eq!(rows[1].kind, "history");
        assert_eq!(rows[1].text, "Cmd #0: cd /");
        assert_eq!(rows[1].pid, Some(1920));
        assert_eq!(rows[2].text, "Cmd #1: echo THM{[REDACTED]} > test.txt");
        assert_eq!(rows[3].text, "Cmd #2: cls");
    }

    #[test]
    fn parses_console_history_and_screen() {
        let raw = r#"[{"PID":3980,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.CommandHistory_0_Application","Data":"cmd.exe","__children":[{"Property":"_COMMAND_HISTORY.CommandBucket_Command_0","Data":"ipconfig /all"},{"Property":"_CONSOLE_INFORMATION.ScreenBuffer_0.Dump","Data":"Windows IP Configuration"}]}]"#;
        let rows = parse_console_text(raw, "volatility3").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, "history");
        assert_eq!(rows[0].process.as_deref(), Some("cmd.exe"));
        assert_eq!(rows[0].text, "ipconfig /all");
        assert_eq!(rows[1].kind, "screen");
        assert_eq!(rows[1].pid, Some(3980));
    }

    #[test]
    fn parses_hidden_processes_clipboard_and_hashes() {
        let psx = r#"[{"PID":1640,"Process":"reader_sl.exe","pslist":false,"psscan":true},{"PID":4,"Process":"System","pslist":true,"psscan":true}]"#;
        let hidden = parse_hidden_processes(psx, "volatility3").unwrap();
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].pid, Some(1640));
        assert!(hidden[0].hidden);

        let clip = r#"[{"Session":1,"Format":"CF_UNICODETEXT","Data":"secret note"}]"#;
        let clipboard = parse_clipboard(clip, "volatility2").unwrap();
        assert_eq!(clipboard[0].text, "secret note");

        let hashes = "\
Volatility Foundation Volatility Framework 2.6
Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
John:1001:aad3b435b51404eeaad3b435b51404ee:47fbd6536d7868c873d5ea455f2fc0c9:::
HomeGroupUser$:1002:aad3b435b51404eeaad3b435b51404ee:91c34c06b7988e216c3bfeb9530cabfb:::
";
        let accounts = parse_hashdump(hashes, "volatility2").unwrap();
        assert_eq!(accounts.len(), 4);
        assert_eq!(accounts[0].name.as_deref(), Some("Administrator"));
        assert_eq!(accounts[0].detail.as_deref(), Some("500"));
        assert_eq!(
            accounts[0].value.as_deref(),
            Some("aad3b435b51404eeaad3b435b51404ee / 31d6cfe0d16ae931b73c59d7e0c089c0")
        );
        assert_eq!(accounts[3].name.as_deref(), Some("HomeGroupUser$"));
        assert_eq!(accounts[3].detail.as_deref(), Some("1002"));

        let unicode = r#"[{"Session":1,"Format":"CF_UNICODETEXT","Data":"4a00420051000000"},{"Format":"CF_LOCALE","Data":"09040000"},{"Format":"CF_UNICODETEXT","Data":"JBQWG23UN5ZGSYJAINXW45DSMFRXIICGNFWGKLT2NFYA===="}]"#;
        let decoded = parse_clipboard(unicode, "volatility2").unwrap();
        assert_eq!(decoded[0].text, "JBQ");
        assert_eq!(decoded[1].text, "09040000");
        assert_eq!(decoded[2].text, "Hacktoria Contract File.zip");

        let secrets = r#"[{"Key":"DefaultPassword","Hex":"010203"}]"#;
        let lsa = parse_lsadump(secrets, "volatility2").unwrap();
        assert_eq!(lsa[0].name.as_deref(), Some("DefaultPassword"));
        assert_eq!(lsa[0].value.as_deref(), Some("010203"));

        let files = r#"[{"Name":"\\KB00207877.exe","Offset":123}]"#;
        let found = parse_files(files, "volatility2").unwrap();
        assert_eq!(found[0].name.as_deref(), Some("\\KB00207877.exe"));
        assert_eq!(found[0].offset.as_deref(), Some("0x7b"));
    }

    // The fixtures below use the exact column names of Volatility 3 2.28.

    #[test]
    fn services_show_state_registry_path_and_dll() {
        let raw = r#"[{"Binary":"\\Driver\\x","Binary (Registry)":"%SystemRoot%\\system32\\svchost.exe -k netsvcs","Display":"BITS service","Dll":"C:\\evil\\bits.dll","Name":"BITS","Offset":1,"Order":2,"PID":900,"Start":"SERVICE_AUTO_START","State":"SERVICE_RUNNING","Type":"SERVICE_WIN32_SHARE_PROCESS"}]"#;
        let row = &parse_services(raw, "volatility3").unwrap()[0];
        assert_eq!(row.name.as_deref(), Some("BITS"));
        let detail = row.detail.as_deref().unwrap();
        assert!(detail.starts_with("SERVICE_RUNNING"));
        assert!(detail.contains(r"Service DLL C:\evil\bits.dll"));
        assert_eq!(row.path.as_deref(), Some(r"%SystemRoot%\system32\svchost.exe -k netsvcs"));
    }

    #[test]
    fn copies_of_a_service_are_one_row_and_equal_paths_are_not_a_change() {
        let raw = r#"[
          {"Name":"a","Offset":1,"Order":1,"Binary":"C:\\WINDOWS\\System32\\svchost.exe -k x","Binary (Registry)":"%SystemRoot%\\System32\\svchost.exe -k x"},
          {"Name":"a","Offset":9,"Order":1,"Binary":"C:\\WINDOWS\\System32\\svchost.exe -k x","Binary (Registry)":"%SystemRoot%\\System32\\svchost.exe -k x"},
          {"Name":"b","Offset":2,"Order":2,"Binary":"\"C:\\Program Files\\D\\m.exe\"","Binary (Registry)":"\"%ProgramFiles%\\D\\m.exe\""},
          {"Name":"c","Offset":3,"Order":3,"Binary":"D:\\Windows\\s.exe","Binary (Registry)":"C:\\Windows\\s.exe"},
          {"Name":"c","Offset":4,"Order":3,"Binary":"C:\\Windows\\s.exe","Binary (Registry)":"C:\\Windows\\s.exe"}]"#;
        let rows = parse_services(raw, "volatility3").unwrap();
        let changed: Vec<bool> = rows
            .iter()
            .map(|row| row.detail.as_deref().unwrap_or("").contains("Path in memory"))
            .collect();
        // The two records for "c" say different things, so both stay.
        assert_eq!(changed, [false, false, true, false]);
    }

    /// Rows trimmed from a Windows 11 build 26100 image.
    #[test]
    fn rows_with_unreadable_names_are_kept() {
        let raw = r#"[{"Action":"%windir%\\system32\\disksnapshot.exe","Action Arguments":"-z","Action Type":"Exe","Creation Time":null,"Display Name":null,"Enabled":null,"Key Name":"{065878B2-62BA-48EC-9033-06E00B0E3945}","Last Run Time":"2025-03-03T22:22:55+00:00","Principal ID":"System","Task Name":null}]"#;
        let task = &parse_tasks(raw, "volatility3").unwrap()[0];
        assert_eq!(task.name.as_deref(), Some("Unnamed task {065878B2-62BA-48EC-9033-06E00B0E3945}"));
        assert!(task.detail.as_deref().unwrap().contains("name not found in memory"));
        assert_eq!(task.path.as_deref(), Some(r"%windir%\system32\disksnapshot.exe -z"));

        let raw = r#"[{"Base":140719274328064,"File output":"Disabled","LoadCount":-1,"LoadTime":"2025-03-07T19:35:09+00:00","Name":null,"PID":648,"Path":null,"Process":"wininit.exe","Size":2502656,"__children":[]}]"#;
        let dlls = parse_dlls(raw, "volatility3").unwrap();
        assert_eq!((dlls.len(), dlls[0].pid, dlls[0].name.as_deref()), (1, Some(648), None));

        let raw = r#"[{"File Path":"00000009\t000b096c00100000\t0000000000000000\t8664\tMicrosoft.WindowsNotepad\t8wekyb3d8bbwe\t","Last Modified":null,"Order":1}]"#;
        let app = &parse_shimcache(raw, "volatility3").unwrap()[0];
        assert_eq!(app.name.as_deref(), Some("Microsoft.WindowsNotepad (packaged app)"));
    }

    #[test]
    fn console_bookkeeping_is_not_a_command() {
        let raw = r#"[{"PID":8500,"Process":"conhost.exe","Property":"_COMMAND_HISTORY","Data":"None","__children":[
          {"PID":8500,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.Application","Data":"DumpIt.exe"},
          {"PID":8500,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.ProcessHandle","Data":"0x174"},
          {"PID":8500,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.CommandCount","Data":"0"},
          {"PID":8500,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.LastDisplayed","Data":"-1"},
          {"PID":8500,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.CommandBucket","Data":""}]}]"#;
        assert!(parse_console_text(raw, "volatility3").unwrap().is_empty());
        let typed = r#"[{"PID":1,"Process":"conhost.exe","Property":"_COMMAND_HISTORY.CommandBucket_Command_12","Data":"whoami"},
          {"PID":1,"Process":"conhost.exe","Property":"_CONSOLE_INFORMATION.HistoryList.CommandHistory_0_Command_3","Data":"dir"}]"#;
        assert_eq!(parse_console_text(typed, "volatility3").unwrap().len(), 2);
    }

    #[test]
    fn tasks_keep_time_arguments_and_state() {
        let raw = r#"[{"Action":"cmd.exe","Action Arguments":"/c x.bat","Action Type":"Exe","Creation Time":"2024-01-01T00:00:00+00:00","Enabled":false,"Last Run Time":"2024-02-01T00:00:00+00:00","Task Name":"Evil","Trigger Type":"Boot"},{"Action":"a.exe","Creation Time":"2024-01-01T00:00:00+00:00","Last Run Time":"1601-01-01T00:00:00+00:00","Task Name":"Never ran"}]"#;
        let rows = parse_tasks(raw, "volatility3").unwrap();
        assert_eq!(rows[0].at.as_deref(), Some("2024-02-01T00:00:00+00:00"));
        assert_eq!(rows[0].at_meaning.as_deref(), Some("last run"));
        assert_eq!(rows[0].path.as_deref(), Some("cmd.exe /c x.bat"));
        assert_eq!(rows[0].detail.as_deref(), Some("disabled · Boot"));
        assert_eq!(rows[1].at_meaning.as_deref(), Some("task created"));
    }

    #[test]
    fn run_keys_skip_subkeys_and_missing_hives() {
        let raw = r#"[
          {"Data":"","Hive Offset":1,"Key":"\\SOFTWARE\\Run","Last Write Time":"2024-01-01T00:00:00+00:00","Name":"AutorunsDisabled","Type":"Key","Volatile":false},
          {"Data":null,"Hive Offset":2,"Key":"?\\Run","Last Write Time":null,"Name":null,"Type":"Key","Volatile":null},
          {"Data":"\"\"C:\\Program Files\\a.exe\" /q\"","Hive Offset":1,"Key":"\\SOFTWARE\\Run","Last Write Time":"2024-01-01T00:00:00+00:00","Name":"Agent","Type":"REG_SZ","Volatile":false}]"#;
        let rows = parse_run_keys(raw, "volatility3").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].path.as_deref(), Some(r#""C:\Program Files\a.exe" /q"#));
        assert_eq!(rows[0].at_meaning.as_deref(), Some("key last written"));
    }

    #[test]
    fn only_the_added_quotes_are_removed() {
        let unwrap = |text: &str| unwrap_quotes(text.to_string());
        assert_eq!(unwrap(r#""C:\a.exe""#).as_deref(), Some(r"C:\a.exe"));
        assert_eq!(unwrap(r#""cmd /c "x"""#).as_deref(), Some(r#"cmd /c "x""#));
        assert_eq!(unwrap(r#""C:\a.exe" "b""#).as_deref(), Some(r#""C:\a.exe" "b""#));
        assert_eq!(unwrap(r#""""#), None);
    }

    #[test]
    fn userassist_and_shimcache_times_say_what_they_mean() {
        let raw = r#"[{"Count":null,"Name":null,"Path":"ntuser.dat\\Count","Type":"Key","Last Updated":null},{"Count":3,"Focus Count":2,"Hive Name":"ntuser.dat","Last Updated":"2024-01-02T00:00:00+00:00","Name":"cmd.exe","Path":"ntuser.dat\\Count","Type":"Value"}]"#;
        let rows = parse_userassist(raw, "volatility3").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].detail.as_deref(), Some("run count 3 · focus count 2"));

        let raw = r#"[{"Exec Flag":true,"File Path":"C:\\a.exe","File Size":10,"Last Modified":"2020-01-02T00:00:00+00:00","Last Update":null,"Order":0}]"#;
        let row = &parse_shimcache(raw, "volatility3").unwrap()[0];
        assert_eq!(row.at_meaning.as_deref(), Some("file modified"));
    }

    #[test]
    fn exited_processes_are_not_hidden() {
        let raw = r#"[{"Exit Time":"2024-01-01 00:00:00+00:00","Name":"old.exe","Offset(Virtual)":17,"PID":5,"csrss":false,"pslist":false,"psscan":true,"thrdscan":false},{"Exit Time":"","Name":"evil.exe","Offset(Virtual)":18,"PID":6,"csrss":false,"pslist":false,"psscan":true,"thrdscan":true}]"#;
        let rows = parse_hidden_processes(raw, "volatility3").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name.as_deref(), Some("evil.exe"));
        assert_eq!(rows[0].offset.as_deref(), Some("0x12"));
    }

    #[test]
    fn injections_keep_hexdump_disassembly_and_notes_apart() {
        let raw = r#"[{"CommitCharge":1,"Disasm":"\"0x1000:\tpush\tebp\"","End VPN":8191,"File output":"Disabled","Hexdump":"4d 5a 90 00","Notes":"MZ header","PID":9,"PrivateMemory":1,"Process":"a.exe","Protection":"PAGE_EXECUTE_READWRITE","Start VPN":4096,"Tag":"VadS"}]"#;
        let row = &parse_findings(raw, "volatility3").unwrap()[0];
        assert_eq!(row.preview.as_deref(), Some("4d 5a 90 00"));
        assert_eq!(row.disasm.as_deref(), Some("0x1000:\tpush\tebp"));
        assert_eq!(row.notes.as_deref(), Some("MZ header"));
    }

    #[test]
    fn banner_reports_the_build() {
        let raw = r#"[{"Variable":"Kernel Base","Value":"0xf800"},{"Variable":"Is64Bit","Value":"True"},{"Variable":"Major/Minor","Value":"15.19041"},{"Variable":"SystemTime","Value":"2024-01-01 00:00:00+00:00"},{"Variable":"NtMajorVersion","Value":"10"},{"Variable":"NtMinorVersion","Value":"0"}]"#;
        let banner = parse_banner(raw).unwrap().unwrap();
        assert!(banner.starts_with("Windows NT 10.0 · NT build 19041 · 64-bit"), "{banner}");
    }

    #[test]
    fn ipv6_addresses_are_not_cut() {
        assert_eq!(split_host_port("fe80::1:443"), None);
        assert_eq!(split_host_port("[::1]:80"), Some(("::1".into(), Some(80))));
        assert_eq!(split_host_port("10.0.0.5:443"), Some(("10.0.0.5".into(), Some(443))));
        let raw = r#"[{"ForeignAddr":"::","ForeignPort":0,"LocalAddr":"::1","LocalPort":0,"PID":1,"Proto":"TCPv6"},{"ForeignAddr":"*","LocalAddr":"fe80::1:22","PID":1,"Proto":"UDPv6"}]"#;
        let rows = parse_connections(raw, "volatility3").unwrap();
        assert_eq!(rows[0].local_addr.as_deref(), Some("::1"));
        assert_eq!(rows[1].local_addr.as_deref(), Some("fe80::1:22"));
        assert_eq!(rows[1].local_port, None);
    }

    #[test]
    fn bad_output_is_an_error_and_not_an_empty_result() {
        assert!(matches!(parse_processes("Volatility 3 Framework 2.28.0\n", "v"), Err(ParseError::NoJson)));
        let cut = "[\n  {\n    \"PID\": 4\n  },\n  {\n    \"PID\":";
        assert!(matches!(parse_processes(cut, "v"), Err(ParseError::Json(_))));
        assert!(matches!(parse_services(r#"[{"Unknown":1}]"#, "v"), Err(ParseError::UnknownColumns(1))));
        assert!(parse_services("Volatility 3 Framework 2.28.0\n[]", "v").unwrap().is_empty());
        assert_eq!(parse_processes("[warn] low memory\n[{\"PID\": 4}]\ndone", "v").unwrap().len(), 1);
    }

    #[test]
    fn volatility_2_text_and_timeline_rows() {
        let files = "0x000000001 16 0 RW---- \\Device\\HarddiskVolume1\\Program Files\\a b.exe\n";
        assert_eq!(
            parse_files(files, "volatility2").unwrap()[0].name.as_deref(),
            Some("\\Device\\HarddiskVolume1\\Program Files\\a b.exe")
        );
        let raw = r#"{"columns":["Start","Header","Item","Details"],"rows":[["2012-07-22 02:42:32 UTC+0000","[PROCESS]","smss.exe","PID: 368/PPID: 4"]]}"#;
        let row = &parse_timeliner(raw, "volatility2").unwrap()[0];
        assert_eq!(row.summary, "[PROCESS] smss.exe PID: 368/PPID: 4");
        assert_eq!(row.pid, Some(368));
    }

    #[test]
    fn only_a_real_difference_in_program_paths_counts() {
        let cases = [
            (r"\Device\HarddiskVolume3\Windows\System32\wbem\WmiPrvSE.exe", r"C:\WINDOWS\system32\wbem\wmiprvse.exe", None),
            (r"\Device\HarddiskVolume1\Windows\System32\smss.exe", r"\SystemRoot\System32\smss.exe", None),
            (r"\Device\HarddiskVolume3\Windows\SysWOW64\cmd.exe", r"C:\Windows\System32\cmd.exe", None),
            (r"\Device\HarddiskVolume3\Program Files\App\a.exe", r"C:\PROGRA~1\App\a.exe", None),
            (r"\Device\HarddiskVolume3\Program Files\Long name.exe", r"C:\Program Files\LONGNA~1.EXE", None),
            (r"\Device\Mup\server\share\a.exe", r"\\server\share\a.exe", None),
            (r"\Device\HarddiskVolume3\Users\É\a.exe", r"C:\Users\é\a.exe", None),
            (r"\Device\HarddiskVolume3\Users\a\x.exe", r"C:\Windows\System32\svchost.exe", Some("name")),
            (r"\Device\HarddiskVolume3\Users\a\svchost.exe", r"C:\Windows\System32\svchost.exe", Some("folder")),
        ];
        for (kernel, claimed, expected) in cases {
            assert_eq!(other_program(kernel, claimed), expected, "{kernel} and {claimed}");
        }
    }

    #[test]
    fn owners_and_hashes_are_read_in_full() {
        let raw = r#"[{"PID":1,"Process":"a","SID":"S-1-5-20","Name":"NT Authority"},{"PID":1,"Process":"a","SID":"S-1-16-8448","Name":""},{"PID":2,"Process":"b","SID":"S-1-5-21-7-7-7-1001","Name":""}]"#;
        let owners = parse_owners(raw, "volatility3").unwrap();
        assert_eq!((owners[0].name.as_deref(), owners[0].integrity.as_deref()), (Some("Network Service"), Some("Medium")));
        assert_eq!((owners[1].name.as_deref(), owners[1].sid.as_str()), (None, "S-1-5-21-7-7-7-1001"));
        assert_eq!(full_sha1(&"a".repeat(38)), Some(format!("00{}", "a".repeat(38))));
        assert_eq!(full_sha1("not a hash"), None);
    }

    #[test]
    fn body_file_dates_stay_with_their_item() {
        let raw = "|ThrdScan - Thread: Tid 100 in Pid 96 (Offset 24632)|0|0|0|0|0|0|1741376200|0|1741376102\n|UnloadedModules - Unloaded Module: a.sys|0|0|0|0|0|0|0|1741376300|0\n|ThrdScan - Thread: Tid 100 in Pid 96 (Offset 24632)|0|0|0|0|0|0|1741376200|0|1741376102\n|ThrdScan - Thread: Tid 7 in Pid 96 (Offset 9)|0|0|0|0|0|0|-11647988125|0|1741376103\n";
        let rows = parse_timeliner(raw, "volatility3").unwrap();
        let seen: Vec<_> = rows.iter().map(|row| (row.at.as_str(), row.meaning.as_deref().unwrap(), row.pid)).collect();
        assert_eq!(seen, [
            ("2025-03-07T19:35:02.000000Z", "thread started", Some(96)),
            ("2025-03-07T19:36:40.000000Z", "thread exited", Some(96)),
            ("2025-03-07T19:38:20.000000Z", "driver unloaded", None),
            ("2025-03-07T19:35:03.000000Z", "thread started", Some(96)),
        ]);
        assert_eq!(rows[0].summary, "Thread: Tid 100 in Pid 96");
    }

    #[test]
    fn volatility_3_accounts_are_read() {
        let row = &parse_hashdump(r#"[{"User":"a","rid":500,"lmhash":"00","nthash":"11"}]"#, "volatility3").unwrap()[0];
        assert_eq!((row.name.as_deref(), row.detail.as_deref(), row.value.as_deref()), (Some("a"), Some("500"), Some("00 / 11")));
        let row = &parse_lsadump(r#"[{"Key":"NL$KM","Secret":"41 00","Hex":"41 00"}]"#, "volatility3").unwrap()[0];
        assert_eq!((row.name.as_deref(), row.value.as_deref()), (Some("NL$KM"), Some("41 00")));
        let row = &parse_cachedump(r#"[{"Username":"u","Domain":"D","Domain name":"d.local","Hash":"aa bb"}]"#, "volatility3").unwrap()[0];
        assert_eq!((row.name.as_deref(), row.detail.as_deref(), row.value.as_deref()), (Some("u"), Some("D"), Some("aa bb")));
    }

    #[test]
    fn versions_and_missing_plugins_are_recognised() {
        assert_eq!(tool_version("Volatility 3 Framework 2.28.0\n").as_deref(), Some("Volatility 3 2.28.0"));
        assert_eq!(tool_version("Volatility Foundation Volatility Framework 2.6\n").as_deref(), Some("Volatility 2.6"));
        let stderr = "volatility: error: argument PLUGIN: invalid choice windows.malware.malfind (choose from a, b)";
        assert!(plugin_missing(stderr, 2));
        assert!(!plugin_missing("Unsatisfied requirement", 1));
    }
}
