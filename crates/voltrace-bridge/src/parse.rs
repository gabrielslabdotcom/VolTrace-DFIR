use std::collections::BTreeMap;

use voltrace_core::{
    AccountRow, ClipboardRow, CommandLineRow, ConnectionRow, ConsoleTextRow, DllRow, FileRow,
    FindingRow, LdrModuleRow, ModuleRow, PersistenceRow, ProcessRow, TimelineRow, VadRow, WindowRow,
};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("Volatility output did not contain JSON")]
    NoJson,
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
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
        if dll.name.is_some() || dll.path.is_some() {
            dlls.push(dll);
        }
    }
    Ok(dlls)
}

pub fn parse_services(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter_map(|row| {
            let name = first_string(row, &["servicename", "name", "displayname"]);
            name.map(|name| PersistenceRow {
                kind: "service".into(),
                name: Some(name),
                detail: first_string(row, &["state", "start", "type"]),
                path: first_string(row, &["binary", "path", "displayname"]),
                pid: first_i64(row, &["pid", "processid"]),
                at: None,
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
            })
        })
        .collect())
}

pub fn parse_tasks(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter_map(|row| {
            let name = first_string(row, &["name", "taskname", "path"]);
            name.map(|name| PersistenceRow {
                kind: "task".into(),
                name: Some(name),
                detail: first_string(row, &["action", "trigger", "state"]),
                path: first_string(row, &["path", "key"]),
                pid: None,
                at: first_string(row, &["lastrun", "created", "nextrun"]),
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
            })
        })
        .collect())
}

pub fn parse_run_keys(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter_map(|row| {
            let name = first_string(row, &["name", "value"]);
            let path = first_string(row, &["data", "value"]);
            if name.is_none() && path.is_none() {
                return None;
            }
            Some(PersistenceRow {
                kind: "run".into(),
                name,
                detail: first_string(row, &["type", "key"]),
                path,
                pid: None,
                at: first_string(row, &["lastwritetime", "lastwrite"]),
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
            })
        })
        .collect())
}

pub fn parse_userassist(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter_map(|row| {
            let name = first_string(row, &["name", "path", "value"]);
            name.map(|name| PersistenceRow {
                kind: "userassist".into(),
                name: Some(name),
                detail: first_string(row, &["count", "id"]),
                path: first_string(row, &["key", "hive"]),
                pid: None,
                at: first_string(row, &["lastupdated", "time"]),
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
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
                    pid: None,
                    at: first_string(row, &["access", "create", "lastwrite"]),
                    source: Some(source.to_string()),
                    raw_json: serde_json::to_string(row).ok(),
                }
            })
        })
        .collect())
}

pub fn parse_shimcache(stdout: &str, source: &str) -> Result<Vec<PersistenceRow>, ParseError> {
    Ok(parse_rows(stdout)?
        .iter()
        .filter_map(|row| {
            let path = first_string(row, &["filepath", "path", "name"]);
            path.map(|path| PersistenceRow {
                kind: "shimcache".into(),
                name: Some(path.clone()),
                detail: first_string(row, &["execflag", "executed"]),
                path: Some(path),
                pid: None,
                at: first_string(row, &["lastmodified", "lastupdate"]),
                source: Some(source.to_string()),
                raw_json: serde_json::to_string(row).ok(),
            })
        })
        .collect())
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
        } else if key.contains("command") && !key.contains("count") && !key.contains("max") && !key.contains("size") {
            "history"
        } else {
            continue;
        };
        rows.push(ConsoleTextRow {
            pid,
            process: if kind == "history" {
                application.clone().or(process)
            } else {
                application.clone().or(process)
            },
            kind: kind.into(),
            text,
            source: Some(source.to_string()),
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
        });
    }
    for (index, command) in commands {
        rows.push(ConsoleTextRow {
            pid,
            process: process.clone(),
            kind: "history".into(),
            text: format!("Cmd #{index}: {command}"),
            source: Some(source.to_string()),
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

pub fn parse_banner(stdout: &str) -> Result<Option<String>, ParseError> {
    let rows = parse_rows(stdout)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for row in rows {
        let key = first_string(&row, &["variable", "key", "name"]);
        let value = first_string(&row, &["value", "val"]);
        if let (Some(key), Some(value)) = (key, value) {
            fields.insert(normalize(&key), value);
        }
    }
    if fields.is_empty() {
        return Ok(None);
    }
    let labels = [
        ("ntbuild", "NT build"),
        ("major", "major"),
        ("minor", "minor"),
        ("is64bit", "64-bit"),
        ("machine", "machine"),
        ("systemtime", "system time"),
        ("kernelbase", "kernel base"),
    ];
    let mut parts = Vec::new();
    for (key, label) in labels {
        if let Some(value) = fields.get(key) {
            if key == "is64bit" {
                let flag = value.eq_ignore_ascii_case("true") || value == "1";
                parts.push(if flag {
                    "64-bit".to_string()
                } else {
                    "32-bit".to_string()
                });
            } else {
                parts.push(format!("{label} {value}"));
            }
        }
    }
    if parts.is_empty() {
        parts = fields
            .iter()
            .take(6)
            .map(|(key, value)| format!("{key} {value}"))
            .collect();
    }
    Ok(Some(parts.join(" · ")))
}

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
            process.hidden = true;
            Some(process)
        })
        .collect())
}

pub fn parse_clipboard(stdout: &str, source: &str) -> Result<Vec<ClipboardRow>, ParseError> {
    if let Ok(rows) = parse_rows(stdout) {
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
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(clipboard_text(stdout, source))
}

pub fn parse_files(stdout: &str, source: &str) -> Result<Vec<FileRow>, ParseError> {
    if let Ok(rows) = parse_rows(stdout) {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let name = first_string(row, &["name", "path", "file", "filename"])?;
                Some(FileRow {
                    name: Some(name),
                    offset: first_offset(row, &["offset", "offsetp", "physicaloffset"]),
                    source: Some(source.to_string()),
                })
            })
            .collect();
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(file_text(stdout, source))
}

pub fn parse_windows(stdout: &str, source: &str) -> Result<Vec<WindowRow>, ParseError> {
    if let Ok(rows) = parse_rows(stdout) {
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
                })
            })
            .collect();
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(window_text(stdout, source))
}

pub fn parse_timeliner(stdout: &str, source: &str) -> Result<Vec<TimelineRow>, ParseError> {
    if let Ok(rows) = parse_rows(stdout) {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let at = first_string(row, &["time", "created", "start", "timestamp", "datetime"])?;
                let kind = first_string(row, &["plugin", "type", "kind"]).unwrap_or_else(|| "event".into());
                let body = first_string(row, &["description", "item", "header", "details", "name", "path"])
                    .unwrap_or_else(|| "event".into());
                Some(TimelineRow {
                    at,
                    kind: "timeliner".into(),
                    summary: format!("{kind} {body}"),
                    pid: first_i64(row, &["pid"]),
                    source: Some(source.to_string()),
                })
            })
            .collect();
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(timeline_text(stdout, source))
}

pub fn parse_hashdump(stdout: &str, source: &str) -> Result<Vec<AccountRow>, ParseError> {
    if let Ok(rows) = parse_rows(stdout) {
        let parsed: Vec<_> = rows
            .iter()
            .filter_map(|row| hash_row(row, source))
            .collect();
        if !parsed.is_empty() {
            return Ok(parsed);
        }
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
    if let Ok(rows) = parse_connections(stdout, source) {
        if !rows.is_empty() {
            return Ok(rows);
        }
    }
    Ok(connection_text(stdout, source))
}

fn secret_rows(
    stdout: &str,
    source: &str,
    kind: &str,
    names: &[&str],
    values: &[&str],
) -> Result<Vec<AccountRow>, ParseError> {
    if let Ok(rows) = parse_rows(stdout) {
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
        if !parsed.is_empty() {
            return Ok(parsed);
        }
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
            let name = line.split_whitespace().find(|part| part.contains('\\') || part.contains('/'))?;
            Some(FileRow {
                name: Some(name.to_string()),
                offset: Some(offset),
                source: Some(source.to_string()),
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
            let at = trimmed.split_whitespace().next()?.to_string();
            if !at.contains('-') && !at.contains('/') {
                return None;
            }
            Some(TimelineRow {
                at,
                kind: "timeliner".into(),
                summary: trimmed.to_string(),
                pid: None,
                source: Some(source.to_string()),
            })
        })
        .collect()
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
            raw_json: None,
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

fn parse_rows(stdout: &str) -> Result<Vec<BTreeMap<String, Value>>, ParseError> {
    let json = json_slice(stdout).ok_or(ParseError::NoJson)?;
    let value: Value = serde_json::from_str(json)?;
    Ok(flatten_rows(&value))
}

fn json_slice(stdout: &str) -> Option<&str> {
    let start = stdout.find(['{', '['])?;
    let slice = stdout[start..].trim();
    let end = slice.rfind(['}', ']'])?;
    Some(&slice[..=end])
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
        offset: first_offset(row, &["offsetv", "offset"]),
        threads: first_i64(row, &["threads", "thds"]),
        handles: first_i64(row, &["handles", "hnds"]),
        session: first_i64(row, &["sessionid", "sess", "session"]),
        wow64: first_bool(row, &["wow64"]),
        create_time: first_string(row, &["createtime", "start", "created"]),
        exit_time: first_string(row, &["exittime", "exit"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
        hidden: false,
    }
}

fn connection_from_row(row: &BTreeMap<String, Value>, source: &str) -> ConnectionRow {
    let mut local_addr = first_string(row, &["localaddr", "localaddress"]);
    let mut local_port = first_i64(row, &["localport"]);
    let mut foreign_addr = first_string(row, &["foreignaddr", "foreignaddress", "remoteaddr"]);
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
        offset: first_offset(row, &["offset"]),
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
    }
}

fn finding_from_row(row: &BTreeMap<String, Value>, source: &str) -> FindingRow {
    let preview = first_string(
        row,
        &["hexdump", "disasm", "notes", "content", "data", "preview"],
    )
    .map(|text| {
        let mut compact = text.replace('\u{0}', "");
        if compact.chars().count() > 8192 {
            compact = compact.chars().take(8192).collect::<String>() + "…";
        }
        compact
    });
    FindingRow {
        pid: first_i64(row, &["pid"]),
        process: first_string(row, &["process", "imagefilename", "name"]),
        start_vpn: first_offset(row, &["startvpn", "start", "vpnstart"]),
        end_vpn: first_offset(row, &["endvpn", "end", "vpnend"]),
        tag: first_string(row, &["tag"]),
        protection: first_string(row, &["protection", "protect"]),
        preview,
        source: Some(source.to_string()),
        raw_json: serde_json::to_string(row).ok(),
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

fn find<'a>(row: &'a BTreeMap<String, Value>, names: &[&str]) -> Option<&'a Value> {
    for (key, value) in row {
        let normalized = normalize(key);
        if names.iter().any(|name| normalized == *name) {
            return Some(value);
        }
    }
    None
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
    value.as_str()?.trim().parse().ok()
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

fn split_host_port(addr: &str) -> Option<(String, Option<i64>)> {
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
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
}
