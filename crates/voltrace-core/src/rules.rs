//! Triage rules. This is the only place that decides what gets flagged, and
//! every flag carries the reason it was raised.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::case::{ConnectionRow, DetectionRow, FindingRow, LdrModuleRow, ProcessRow};
use crate::link::{has_exited, same_name};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Flag {
    pub label: String,
    /// high, medium, low or info. `info` flags are facts, not suspicion.
    pub severity: String,
    pub reason: String,
    pub weight: i32,
}

impl Flag {
    fn new(label: &str, severity: &str, weight: i32, reason: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            severity: severity.into(),
            reason: reason.into(),
            weight,
        }
    }
}

const SYSTEM: &[&str] = &[r"\system32"];
const SYSTEM_BOTH: &[&str] = &[r"\system32", r"\syswow64"];
const WINDOWS_ROOT: &[&str] = &["", r"\syswow64"];

/// Where Windows keeps its own binaries, relative to the Windows directory.
const EXPECTED_DIRS: &[(&str, &[&str])] = &[
    ("smss.exe", SYSTEM),
    ("csrss.exe", SYSTEM),
    ("wininit.exe", SYSTEM),
    ("winlogon.exe", SYSTEM),
    ("services.exe", SYSTEM),
    ("lsass.exe", SYSTEM),
    ("lsaiso.exe", SYSTEM),
    ("lsm.exe", SYSTEM),
    ("spoolsv.exe", SYSTEM),
    ("taskhostw.exe", SYSTEM),
    ("dwm.exe", SYSTEM),
    ("conhost.exe", SYSTEM),
    ("svchost.exe", SYSTEM_BOTH),
    ("dllhost.exe", SYSTEM_BOTH),
    ("rundll32.exe", SYSTEM_BOTH),
    ("explorer.exe", WINDOWS_ROOT),
];

/// Windows runs one of each of these at a time.
const SINGLETONS: &[&str] = &["smss.exe", "wininit.exe", "lsass.exe", "services.exe", "lsm.exe"];

/// Programs whose first job is to run a file named in their arguments.
const FILE_HOSTS: &[&str] = &[
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
];

const DROP_DIRS: &[&str] = &[
    r"\temp\",
    r"\tmp\",
    r"\$recycle.bin\",
    r"\recycler\",
    r"\users\public\",
    r"\perflogs\",
];
const PROFILE_DIRS: &[&str] = &[r"\appdata\", r"\application data\", r"\local settings\"];

/// The program part of a command line, without arguments or quotes.
pub fn executable_path(command_line: &str) -> Option<String> {
    let text = command_line.trim();
    let path = if let Some(rest) = text.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        unquoted_program(text)
    };
    let path = path.trim();
    (!path.is_empty()).then(|| path.to_string())
}

/// `C:\Program Files\app.exe -x` has a space in the path, so stop at the first
/// extension that ends a word, and fall back to the first word.
fn unquoted_program(text: &str) -> &str {
    let lower = text.to_ascii_lowercase();
    let mut end: Option<usize> = None;
    for extension in [".exe", ".com", ".scr", ".bat", ".cmd"] {
        let mut from = 0;
        while let Some(found) = lower[from..].find(extension) {
            let stop = from + found + extension.len();
            let boundary = lower[stop..].chars().next().is_none_or(|ch| ch.is_whitespace() || ch == '"');
            if boundary {
                end = Some(end.map_or(stop, |current| current.min(stop)));
                break;
            }
            from = stop;
        }
    }
    match end {
        Some(stop) => &text[..stop],
        None => text.split_whitespace().next().unwrap_or(""),
    }
}

/// Lowercase path without drive, device prefix or environment variables, so
/// `C:\Windows`, `\SystemRoot` and `\Device\HarddiskVolume2\Windows` compare equal.
pub fn normalize_path(path: &str) -> String {
    let mut text = path.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    for prefix in [r"\??\", r"\\?\"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.to_string();
        }
    }
    for root in [r"\systemroot", "%systemroot%", "%windir%"] {
        if let Some(rest) = text.strip_prefix(root) {
            text = format!(r"\windows{rest}");
        }
    }
    for (variable, folder) in
        [("%programfiles%", r"\program files"), ("%programfiles(x86)%", r"\program files (x86)")]
    {
        if let Some(rest) = text.strip_prefix(variable) {
            text = format!("{folder}{rest}");
        }
    }
    if let Some(rest) = text.strip_prefix(r"\device\") {
        text = rest.find('\\').map(|at| rest[at..].to_string()).unwrap_or_default();
    }
    if text.as_bytes().get(1) == Some(&b':') {
        text = text[2..].to_string();
    }
    text
}

fn leaf(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or("")
}

fn directory(path: &str) -> Option<&str> {
    path.rfind('\\').map(|at| &path[..at])
}

fn location_flag(name: &str, exe: &str) -> Option<Flag> {
    let (_, allowed) = EXPECTED_DIRS.iter().find(|(known, _)| *known == name)?;
    let path = normalize_path(exe);
    // A bare name says nothing about where the file is.
    let dir = directory(&path)?;
    if leaf(&path) != name {
        return None;
    }
    let expected = allowed
        .iter()
        .any(|sub| [r"\windows", r"\winnt"].iter().any(|root| dir == format!("{root}{sub}")));
    if expected {
        return None;
    }
    let home = if allowed.contains(&"") { r"C:\Windows" } else { r"C:\Windows\System32" };
    Some(Flag::new(
        "UNEXPECTED LOCATION",
        "high",
        25,
        format!("{name} normally runs from {home}, but this one ran from {exe}"),
    ))
}

fn path_flag(name: &str, exe: Option<&str>, command_line: &str) -> Option<Flag> {
    if let Some(exe) = exe {
        let path = normalize_path(exe);
        if DROP_DIRS.iter().any(|dir| path.contains(dir)) {
            return Some(Flag::new(
                "UNUSUAL PATH",
                "medium",
                15,
                format!("The program ran from a temporary or shared folder: {exe}"),
            ));
        }
        if PROFILE_DIRS.iter().any(|dir| path.contains(dir)) {
            return Some(Flag::new(
                "UNUSUAL PATH",
                "low",
                5,
                format!("The program ran from a user profile, which many normal apps also do: {exe}"),
            ));
        }
    }
    if FILE_HOSTS.contains(&name) {
        let arguments = command_line.replace('/', "\\").to_ascii_lowercase();
        if DROP_DIRS.iter().any(|dir| arguments.contains(dir)) {
            return Some(Flag::new(
                "UNUSUAL PATH",
                "medium",
                15,
                format!("{name} was given a file in a temporary or shared folder"),
            ));
        }
    }
    None
}

/// Names of single-instance system processes that are running more than once.
/// Exited copies do not count: `smss.exe` normally starts children that exit.
pub fn repeated_singletons(processes: &[ProcessRow]) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for row in processes.iter().filter(|row| !has_exited(row)) {
        let name = row.name.as_deref().unwrap_or("").to_ascii_lowercase();
        if SINGLETONS.contains(&name.as_str()) {
            *counts.entry(name).or_default() += 1;
        }
    }
    counts.retain(|_, count| *count > 1);
    counts
}

/// Processes whose module lists could not be read. Every module then looks
/// unlinked, so the absence means nothing. This happens to the lists of 32-bit
/// modules, and to all lists of suspended apps whose memory was paged out.
pub fn unreadable_module_lists(rows: &[LdrModuleRow]) -> HashSet<i64> {
    // A few unlinked modules can be real. A whole process of them is not.
    const ENOUGH: usize = 5;
    let mut wow64: HashMap<i64, bool> = HashMap::new();
    let mut any: HashMap<i64, (usize, bool)> = HashMap::new();
    for row in rows {
        let Some(pid) = row.pid else { continue };
        let listed = row.in_load == Some(true) || row.in_mem == Some(true);
        let all = any.entry(pid).or_default();
        all.0 += 1;
        all.1 |= listed || row.in_init == Some(true);
        let path = normalize_path(row.mapped_path.as_deref().unwrap_or(""));
        if path.contains(r"\syswow64\") {
            *wow64.entry(pid).or_default() |= listed;
        }
    }
    let wow64 = wow64.into_iter().filter(|(_, listed)| !listed).map(|(pid, _)| pid);
    let any = any.into_iter().filter(|(_, (count, listed))| *count >= ENOUGH && !listed).map(|(pid, _)| pid);
    wow64.chain(any).collect()
}

/// Judge one `ldrmodules` row.
pub fn loader_flag(row: &LdrModuleRow, unreadable: bool) -> Option<Flag> {
    let (load, init, mem) = (row.in_load?, row.in_init?, row.in_mem?);
    let Some(mapped) = row.mapped_path.as_deref().filter(|path| !path.trim().is_empty()) else {
        return (load && mem).then(|| {
            // Only the main program is missing from the initialization list.
            if init {
                return Flag::new("LOADER", "low", 0, "A listed DLL whose file name could not be read");
            }
            Flag::new(
                "LOADER",
                "medium",
                16,
                "The main program has no file behind it in memory, as when it was replaced",
            )
        });
    };
    let path = normalize_path(mapped);
    let file = leaf(&path);
    if [".mui", ".nls", ".winmd", ".tlb"].iter().any(|extension| file.ends_with(extension)) {
        return None;
    }
    if load && mem {
        // The main program is never in the initialization list, and a DLL loaded
        // without running its entry point is not either.
        return None;
    }
    if !load && !mem {
        if unreadable && !init {
            return None;
        }
        let process = row.process.as_deref().unwrap_or("").to_ascii_lowercase();
        if !file.is_empty() && same_name(&process, file) {
            return Some(Flag::new(
                "LOADER",
                "medium",
                16,
                format!("The main program {mapped} is missing from the module lists"),
            ));
        }
        let system = [r"\system32\", r"\syswow64\", r"\winsxs\", r"\assembly\"]
            .iter()
            .any(|dir| path.contains(dir))
            || [
                r"\windows\systemresources\",
                r"\windows\systemapps\",
                r"\windows\globalization\",
                r"\windows\shellcomponents\",
                r"\windows\shellexperiences\",
            ]
            .iter()
            .any(|dir| path.starts_with(dir))
            || (path.starts_with(r"\windows\fonts\") && [".fon", ".ttf", ".ttc"].iter().any(|end| file.ends_with(end)));
        return Some(if system {
            Flag::new(
                "LOADER",
                "low",
                0,
                "Mapped but not in any module list. Windows also maps its own DLLs this way to read resources",
            )
        } else {
            Flag::new(
                "LOADER",
                "medium",
                16,
                "Mapped in memory but missing from all three module lists, as an unlinked DLL would be",
            )
        });
    }
    let missing = if load { "memory-order" } else { "load-order" };
    Some(Flag::new(
        "LOADER",
        "medium",
        16,
        format!("Present in one module list but missing from the {missing} list"),
    ))
}

/// True when a loader row is worth an analyst's attention.
pub fn notable(flag: &Flag) -> bool {
    matches!(flag.severity.as_str(), "medium" | "high")
}

/// Judge one `malfind` hit.
pub fn injection_flag(row: &FindingRow) -> Flag {
    let protection = row.protection.as_deref().unwrap_or("").to_ascii_uppercase();
    let writable = protection.contains("EXECUTE") && protection.contains("WRITE");
    if starts_with_mz(row) {
        return Flag::new(
            "INJECTION",
            "high",
            45,
            "Private executable memory that starts with an MZ header, so it may hold a whole program",
        );
    }
    if writable {
        Flag::new(
            "INJECTION",
            "medium",
            35,
            "Private memory that is both writable and executable. .NET, browsers and security tools do this too",
        )
    } else {
        Flag::new("INJECTION", "medium", 20, "Private executable memory with no file behind it")
    }
}

fn starts_with_mz(row: &FindingRow) -> bool {
    let notes = row.notes.as_deref().unwrap_or("").to_ascii_lowercase();
    let bytes: String = row
        .preview
        .as_deref()
        .unwrap_or("")
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .take(4)
        .collect();
    notes.contains("mz header") || bytes.eq_ignore_ascii_case("4d5a")
}

/// Judge one row from a detection plugin. `None` means it is known to be normal.
pub fn detection_flag(row: &DetectionRow) -> Option<Flag> {
    let main_program = row.path.as_deref().is_none_or(|path| {
        let name = row.name.as_deref().unwrap_or("").to_ascii_lowercase();
        same_name(&name, leaf(&normalize_path(path)))
    });
    let (label, severity, weight, reason) = match (row.kind.as_str(), row.finding.as_str()) {
        ("hollowing", "base") => (
            "REPLACED", "high", 35,
            "The process points to a different main program than the one Windows started, as when it was replaced",
        ),
        ("hollowing", "program") => (
            "REPLACED", "high", 35,
            "The main program is not mapped the way Windows maps programs, as when it was replaced",
        ),
        ("hollowing", _) => (
            "REPLACED", "medium", 15,
            "A listed DLL is not mapped the way Windows maps DLLs. Security tools can cause this too",
        ),
        ("ghosting", "deleted") if main_program => (
            "DELETED FILE", "high", 35,
            "The program is running, but its file was set to be deleted, which hides it from disk scans",
        ),
        ("ghosting", "deleted") => (
            "DELETED FILE", "medium", 15,
            "A loaded file was set to be deleted. Installers and updaters do this too",
        ),
        ("ghosting", _) => (
            "DELETED FILE", "medium", 20,
            "Windows has no file for the main program. The file was removed, or this part of memory is damaged",
        ),
        ("masquerade", "name") => (
            "DISGUISED", "high", 35,
            "The process claims to be a different program than the one Windows started",
        ),
        ("masquerade", _) => (
            "DISGUISED", "low", 0,
            "The process gives a different folder than Windows recorded. Folder links and network drives do this too",
        ),
        ("threads", "other_program") => (
            "THREAD", "medium", 25,
            "A thread started in a second program mapped into the process",
        ),
        ("threads", "no_file") => (
            "THREAD", "medium", 20,
            "A thread started in memory with no file behind it, as injected code does. Some script engines do this too",
        ),
        ("threads", _) => (
            "THREAD", "medium", 15,
            "A thread started in memory that is not mapped the way Windows maps programs",
        ),
        ("etwpatch", "return") => (
            "LOGGING", "high", 35,
            "An event logging function returns at once, so the process can hide what it does",
        ),
        ("etwpatch", _) => (
            "LOGGING", "medium", 15,
            "An event logging function jumps to other code. Security tools do this too",
        ),
        ("svcdiff", _) => (
            "HIDDEN SERVICE", "medium", 25,
            "Found in memory but missing from the list of services. A service deleted earlier can look the same",
        ),
        ("drivermodule", "unknown") => (
            "HIDDEN DRIVER", "medium", 25,
            "The driver's code is outside every listed kernel module, as when a rootkit hides its module",
        ),
        _ => return None,
    };
    Some(Flag::new(label, severity, weight, reason))
}

/// Where the far end of a connection is.
pub fn connection_scope(row: &ConnectionRow) -> &'static str {
    let state = row.state.as_deref().unwrap_or("").to_ascii_uppercase();
    let foreign = row.foreign_addr.as_deref().unwrap_or("").trim();
    if state.starts_with("LISTEN") || foreign == "*" {
        return "listening";
    }
    let bare = foreign.trim_matches(['[', ']']);
    let bare = bare.split('%').next().unwrap_or(bare);
    let Ok(address) = bare.parse::<IpAddr>() else {
        return "unknown";
    };
    let address = address.to_canonical();
    if address.is_unspecified() {
        return "listening";
    }
    if address.is_loopback() {
        return "loopback";
    }
    let private = match address {
        IpAddr::V4(v4) => {
            let shared = v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]);
            v4.is_private() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || shared
        }
        IpAddr::V6(v6) => {
            let head = v6.segments()[0];
            v6.is_multicast() || (head & 0xfe00) == 0xfc00 || (head & 0xffc0) == 0xfe80
        }
    };
    if private {
        "private"
    } else {
        "public"
    }
}

pub fn connection_score(scope: &str) -> i32 {
    match scope {
        "public" => 8,
        "private" => 4,
        _ => 1,
    }
}

/// Evidence attached to one process.
#[derive(Default)]
pub struct ProcessEvidence<'a> {
    pub command_line: Option<&'a str>,
    pub findings: Vec<&'a FindingRow>,
    pub loader: Vec<&'a Flag>,
    pub connections: Vec<&'a str>,
    pub detections: Vec<Flag>,
}

/// All flags for one process, most severe first.
pub fn process_flags(
    row: &ProcessRow,
    evidence: &ProcessEvidence<'_>,
    repeats: &HashMap<String, usize>,
) -> Vec<Flag> {
    let mut flags = Vec::new();
    let name = row.name.as_deref().unwrap_or("").to_ascii_lowercase();
    let command_line = evidence.command_line.unwrap_or("");
    let exe = executable_path(command_line);

    if row.hidden {
        flags.push(Flag::new(
            "HIDDEN",
            "high",
            40,
            "Found by scanning memory but missing from the active process list, with no exit time",
        ));
    }
    if let Some(flag) = exe.as_deref().and_then(|exe| location_flag(&name, exe)) {
        flags.push(flag);
    }
    if let Some(flag) = path_flag(&name, exe.as_deref(), command_line) {
        flags.push(flag);
    }
    if let Some(count) = repeats.get(&name).filter(|_| !has_exited(row)) {
        flags.push(Flag::new(
            "MULTIPLE",
            "medium",
            20,
            format!("{count} copies of {name} are running. Windows normally runs one"),
        ));
    }
    if !evidence.findings.is_empty() {
        let count = evidence.findings.len();
        let judged: Vec<Flag> = evidence.findings.iter().map(|row| injection_flag(row)).collect();
        let worst = judged.iter().find(|flag| flag.severity == "high").unwrap_or(&judged[0]);
        flags.push(Flag::new(
            "INJECTION",
            &worst.severity,
            10 + count.min(5) as i32 * 5,
            format!("{count} suspicious memory region{}. {}", plural(count), worst.reason),
        ));
    }
    let loader: Vec<_> = evidence.loader.iter().filter(|flag| notable(flag)).collect();
    if let Some(first) = loader.first() {
        let count = loader.len();
        flags.push(Flag::new(
            "LOADER",
            "medium",
            12 + count.min(3) as i32 * 4,
            format!("{count} loader mismatch{}. {}", if count == 1 { "" } else { "es" }, first.reason),
        ));
    }
    // One flag for each kind of tampering, with the most serious reason.
    let mut detected: Vec<(Flag, i32)> = Vec::new();
    for flag in evidence.detections.iter().filter(|flag| notable(flag)) {
        match detected.iter_mut().find(|(known, _)| known.label == flag.label) {
            Some((known, count)) => {
                *count += 1;
                if flag.weight > known.weight {
                    *known = flag.clone();
                }
            }
            None => detected.push((flag.clone(), 1)),
        }
    }
    for (mut flag, count) in detected {
        flag.weight += (count - 1).min(3) * 2;
        if count > 1 {
            flag.reason = format!("{count} signs. {}", flag.reason);
        }
        flags.push(flag);
    }
    let suspicious = !flags.is_empty();
    let public = evidence.connections.iter().filter(|scope| **scope == "public").count();
    let private = evidence.connections.iter().filter(|scope| **scope == "private").count();
    if public + private > 0 {
        // Traffic alone is normal. It matters more next to another flag.
        let weight = if suspicious { 4 + public.min(3) as i32 * 3 } else { 0 };
        flags.push(Flag::new(
            "NETWORK",
            "info",
            weight,
            format!("{public} public and {private} private network peer{}", plural(public + private)),
        ));
    }
    if row.wow64 == Some(true) {
        flags.push(Flag::new("WOW64", "info", 0, "A 32-bit process on 64-bit Windows"));
    }
    if has_exited(row) {
        let at = row.exit_time.as_deref().unwrap_or("");
        flags.push(Flag::new("EXITED", "info", 0, format!("The process ended at {at}")));
    }
    flags.sort_by_key(|flag| severity_rank(&flag.severity));
    flags
}

pub fn score(flags: &[Flag]) -> i32 {
    flags.iter().map(|flag| flag.weight).sum()
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags_for(name: &str, command_line: &str) -> Vec<String> {
        let row = ProcessRow { name: Some(name.into()), ..ProcessRow::default() };
        let evidence = ProcessEvidence { command_line: Some(command_line), ..Default::default() };
        process_flags(&row, &evidence, &HashMap::new()).into_iter().map(|flag| flag.label).collect()
    }

    fn loader(process: &str, path: Option<&str>, load: bool, init: bool, mem: bool) -> LdrModuleRow {
        LdrModuleRow {
            pid: Some(10),
            process: Some(process.into()),
            in_load: Some(load),
            in_init: Some(init),
            in_mem: Some(mem),
            mapped_path: path.map(str::to_string),
            ..LdrModuleRow::default()
        }
    }

    fn connection(foreign: &str, state: &str) -> ConnectionRow {
        ConnectionRow {
            foreign_addr: Some(foreign.into()),
            state: Some(state.into()),
            ..ConnectionRow::default()
        }
    }

    #[test]
    fn explorer_in_its_normal_home_is_not_flagged() {
        assert!(flags_for("explorer.exe", r"C:\Windows\Explorer.EXE").is_empty());
        assert_eq!(flags_for("explorer.exe", r"C:\Users\Public\explorer.exe"), ["UNEXPECTED LOCATION", "UNUSUAL PATH"]);
        assert_eq!(flags_for("explorer.exe", r"C:\Windows\System32\explorer.exe"), ["UNEXPECTED LOCATION"]);
    }

    #[test]
    fn arguments_neither_cause_nor_hide_a_location_flag() {
        assert!(flags_for("notepad.exe", r#""C:\Windows\notepad.exe" C:\docs\template.txt"#).is_empty());
        assert_eq!(
            flags_for("svchost.exe", r"C:\evil\svchost.exe -k C:\Windows\System32\netsvcs"),
            ["UNEXPECTED LOCATION"]
        );
        assert!(flags_for("svchost.exe", r"C:\Windows\system32\svchost.exe -k netsvcs -p").is_empty());
        assert!(flags_for("smss.exe", r"\SystemRoot\System32\smss.exe").is_empty());
        assert!(flags_for("svchost.exe", "svchost.exe -k netsvcs").is_empty());
    }

    #[test]
    fn a_lookalike_directory_is_flagged() {
        assert_eq!(flags_for("lsass.exe", r"C:\fake\windows\system32\lsass.exe"), ["UNEXPECTED LOCATION"]);
    }

    #[test]
    fn script_hosts_are_judged_by_the_file_they_run() {
        assert_eq!(flags_for("rundll32.exe", r"C:\Windows\System32\rundll32.exe C:\Users\a\AppData\Local\Temp\x.dll,Go"), ["UNUSUAL PATH"]);
    }

    #[test]
    fn program_paths_are_split_from_arguments() {
        let cases = [
            (r#""C:\Program Files\a b\x.exe" -y"#, r"C:\Program Files\a b\x.exe"),
            (r"C:\Program Files\a b\x.exe -y z.exe", r"C:\Program Files\a b\x.exe"),
            ("cmd /c whoami", "cmd"),
        ];
        for (line, expected) in cases {
            assert_eq!(executable_path(line).as_deref(), Some(expected));
        }
        assert_eq!(normalize_path(r"\Device\HarddiskVolume2\Windows\x.exe"), r"\windows\x.exe");
    }

    #[test]
    fn exited_copies_do_not_count_as_multiple() {
        let live = ProcessRow { name: Some("smss.exe".into()), ..ProcessRow::default() };
        let exited = ProcessRow { exit_time: Some("2024-01-01T00:00:00+00:00".into()), ..live.clone() };
        assert!(repeated_singletons(&[live.clone(), exited]).is_empty());
        assert_eq!(repeated_singletons(&[live.clone(), live]).get("smss.exe"), Some(&2));
    }

    #[test]
    fn the_main_program_is_normal_and_an_unlinked_dll_is_not() {
        let exe = r"\Windows\System32\cmd.exe";
        assert_eq!(loader_flag(&loader("cmd.exe", Some(exe), true, false, true), false), None);
        let unlinked = loader("cmd.exe", Some(r"\Users\a\evil.dll"), false, false, false);
        assert!(notable(&loader_flag(&unlinked, false).unwrap()));
        assert_eq!(loader_flag(&unlinked, true), None);
        let partial = loader("cmd.exe", Some(r"\Users\a\evil.dll"), false, true, true);
        assert!(notable(&loader_flag(&partial, false).unwrap()));
        let resource = loader("cmd.exe", Some(r"\Windows\System32\imageres.dll"), false, false, false);
        assert!(!notable(&loader_flag(&resource, false).unwrap()));
        assert!(notable(&loader_flag(&loader("cmd.exe", None, true, false, true), false).unwrap()));
    }

    #[test]
    fn a_wow64_list_that_was_read_is_still_judged() {
        let read = loader("app.exe", Some(r"\Windows\SysWOW64\kernel32.dll"), true, true, true);
        let unread = loader("app.exe", Some(r"\Windows\SysWOW64\kernel32.dll"), false, false, false);
        assert!(unreadable_module_lists(&[read, unread.clone()]).is_empty());
        assert!(unreadable_module_lists(&[unread]).contains(&10));
        // A suspended app: nothing at all is listed. One stray row is not enough.
        let app = || loader("app.exe", Some(r"\Program Files\App\a.dll"), false, false, false);
        assert!(unreadable_module_lists(&[app(), app(), app(), app(), app()]).contains(&10));
        assert!(unreadable_module_lists(&[app()]).is_empty());
    }

    #[test]
    fn windows_resources_and_unreadable_names_are_low() {
        for path in [r"\Windows\SystemResources\shell32.dll.mun", r"\Windows\Fonts\vgasys.fon"] {
            assert!(!notable(&loader_flag(&loader("a.exe", Some(path), false, false, false), false).unwrap()));
        }
        for path in [r"\Windows\Fonts\evil.dll", r"\Users\a\windows\systemapps\evil.dll"] {
            assert!(notable(&loader_flag(&loader("a.exe", Some(path), false, false, false), false).unwrap()));
        }
        assert!(!notable(&loader_flag(&loader("a.exe", None, true, true, true), false).unwrap()));
    }

    #[test]
    fn listeners_and_loopback_are_not_external() {
        for (address, state, expected) in [
            ("0.0.0.0", "LISTENING", "listening"),
            ("::", "LISTENING", "listening"),
            ("*", "", "listening"),
            ("0.0.0.0", "", "listening"),
            ("::1", "ESTABLISHED", "loopback"),
            ("127.0.0.1", "ESTABLISHED", "loopback"),
            ("::ffff:10.0.0.1", "ESTABLISHED", "private"),
            ("fe80::1%4", "ESTABLISHED", "private"),
            ("192.168.1.9", "ESTABLISHED", "private"),
            ("8.8.8.8", "ESTABLISHED", "public"),
            ("2606:4700::1111", "CLOSED", "public"),
        ] {
            assert_eq!(connection_scope(&connection(address, state)), expected, "{address}");
        }
    }

    #[test]
    fn traffic_alone_does_not_raise_the_score() {
        let row = ProcessRow { name: Some("chrome.exe".into()), ..ProcessRow::default() };
        let evidence = ProcessEvidence { connections: vec!["public"; 9], ..Default::default() };
        let flags = process_flags(&row, &evidence, &HashMap::new());
        assert_eq!(flags[0].label, "NETWORK");
        assert_eq!(score(&flags), 0);
    }
}
