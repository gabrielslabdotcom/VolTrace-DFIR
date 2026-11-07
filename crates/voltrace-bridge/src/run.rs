use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use voltrace_core::{read_pipes, Case, CaseError};
use thiserror::Error;

use crate::parse::{self, ParseError};

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error(transparent)]
    Case(#[from] CaseError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error("this case has no memory image yet")]
    NoImage,
    #[error("another analysis job is already running")]
    Busy,
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Processes,
    Network,
    Injections,
    Extended,
    CommandLine,
    Modules,
    Dlls,
    Persistence,
    Consoles,
    FillIn,
    Clipboard,
    Sam,
    Lsa,
    Cached,
    SuggestProfile,
    Connscan,
    Filescan,
    Timeliner,
    Wndscan,
    Shellbags,
    LdrModules,
    VadInfo,
}

impl JobKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "processes" | "pslist" => Some(Self::Processes),
            "network" | "netscan" => Some(Self::Network),
            "injections" | "malfind" => Some(Self::Injections),
            "extended" => Some(Self::Extended),
            "cmdline" | "commandline" => Some(Self::CommandLine),
            "modules" => Some(Self::Modules),
            "dlls" | "dlllist" => Some(Self::Dlls),
            "persistence" => Some(Self::Persistence),
            "consoles" | "console" => Some(Self::Consoles),
            "fill" | "fill-in" => Some(Self::FillIn),
            "clipboard" => Some(Self::Clipboard),
            "sam" | "hashdump" => Some(Self::Sam),
            "lsa" | "lsadump" => Some(Self::Lsa),
            "cached" | "cachedump" => Some(Self::Cached),
            "suggest" | "imageinfo" => Some(Self::SuggestProfile),
            "connscan" => Some(Self::Connscan),
            "filescan" => Some(Self::Filescan),
            "timeliner" => Some(Self::Timeliner),
            "wndscan" => Some(Self::Wndscan),
            "shellbags" => Some(Self::Shellbags),
            "ldrmodules" | "loader" => Some(Self::LdrModules),
            "vadinfo" => Some(Self::VadInfo),
            _ => None,
        }
    }
}

struct Engine {
    transport: String,
    dump: String,
    ssh_host: Option<String>,
}

struct PluginRun {
    status: i32,
    stdout: String,
    stderr: String,
}

pub fn run_job(case_dir: &Path, kind: JobKind) -> Result<(), BridgeError> {
    run_selected(case_dir, &[kind])
}

pub fn run_job_with_pid(case_dir: &Path, kind: JobKind, pid: i64) -> Result<(), BridgeError> {
    let case = Case::open(case_dir)?;
    if case.job_running()? {
        return Err(BridgeError::Busy);
    }
    match kind {
        JobKind::VadInfo => run_vadinfo(&case, pid),
        _ => Err(BridgeError::Message(format!(
            "{:?} does not take a process id",
            kind
        ))),
    }
}

pub fn run_selected(case_dir: &Path, kinds: &[JobKind]) -> Result<(), BridgeError> {
    if kinds.is_empty() {
        return Err(BridgeError::Message("Select at least one plugin.".into()));
    }
    let case = Case::open(case_dir)?;
    if case.job_running()? {
        return Err(BridgeError::Busy);
    }
    let mut errors = Vec::new();
    for kind in kinds {
        if let Err(error) = dispatch(&case, *kind) {
            errors.push(error.to_string());
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(BridgeError::Message(errors.join("\n")))
    }
}

fn dispatch(case: &Case, kind: JobKind) -> Result<(), BridgeError> {
    match kind {
        JobKind::Processes => run_processes(&case),
        JobKind::Network => run_network(&case),
        JobKind::Injections => run_injections(&case),
        JobKind::Extended => {
            let network = run_network(&case);
            let injections = run_injections(&case);
            network.and(injections)
        }
        JobKind::CommandLine => run_command_lines(&case),
        JobKind::Modules => run_modules(&case),
        JobKind::Dlls => run_dlls(&case),
        JobKind::Persistence => {
            let services = run_services(&case);
            let tasks = run_tasks(&case);
            let runs = run_keys(&case);
            let userassist = run_userassist(&case);
            let shimcache = run_shimcache(&case);
            services.and(tasks).and(runs).and(userassist).and(shimcache)
        }
        JobKind::Consoles => run_consoles(&case),
        JobKind::FillIn => {
            let command_lines = run_command_lines(&case);
            let modules = run_modules(&case);
            let dlls = run_dlls(&case);
            let _ = case.rebuild_timeline();
            command_lines.and(modules).and(dlls)
        }
        JobKind::Clipboard => run_clipboard(case),
        JobKind::Sam => run_account(case, "sam", "hashdump", "SAM hashes"),
        JobKind::Lsa => run_account(case, "lsa", "lsadump", "LSA secrets"),
        JobKind::Cached => run_account(case, "cached", "cachedump", "cached domain hashes"),
        JobKind::SuggestProfile => run_suggest_profile(case),
        JobKind::Connscan => run_connscan(case),
        JobKind::Filescan => run_filescan(case),
        JobKind::Timeliner => run_timeliner(case),
        JobKind::Wndscan => run_wndscan(case),
        JobKind::Shellbags => run_shellbags(case),
        JobKind::LdrModules => run_ldr_modules(case),
        JobKind::VadInfo => Err(BridgeError::Message(
            "VAD detail needs a process. Select a process and load VADs.".into(),
        )),
    }
}

fn run_processes(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let started = Instant::now();
    let command = engine
        .command("windows.pslist", &[])
        .map_err(BridgeError::Message)?;
    let job = case.start_job("processes", &command)?;
    let run_id = case.begin_analysis_run(Some(job), "processes", Some("windows.pslist"), Some(&command), None)?;
    let info = engine.run("windows.info", &[], |log| {
        let _ = case.update_job_log(job, log);
    });
    if info.status == 0 {
        if let Ok(Some(banner)) = parse::parse_banner(&info.stdout) {
            case.set_os_banner(&banner)?;
        }
    }

    let pslist = engine.run("windows.pslist", &[], |log| {
        let _ = case.update_job_log(job, log);
    });
    let (stdout_art, _) =
        case.persist_plugin_artifacts(run_id, job, "pslist", &pslist.stdout, &pslist.stderr)?;

    if pslist.status == 0 {
        match parse::parse_processes(&pslist.stdout, "volatility3") {
            Ok(rows) if !rows.is_empty() => {
                case.replace_processes(&rows)?;
                let art_id = stdout_art.as_ref().map(|a| a.id);
                let _ = case.upsert_observations_for_processes(&rows, Some(run_id), art_id);
                record_hidden(case, &engine);
                let _ = case.rebuild_timeline();
                let ms = elapsed(started);
                case.finish_job(
                    job,
                    "succeeded",
                    &format!(
                        "{}\n\n{} processes from Volatility 3",
                        pslist.stderr.trim(),
                        rows.len()
                    ),
                    ms,
                )?;
                case.finish_analysis_run(run_id, "succeeded", Some(0), Some(ms))?;
                let _ = case.append_audit(
                    "analysis_run",
                    Some(&format!("run:{run_id}")),
                    None,
                    stdout_art.as_ref().map(|a| a.sha256.as_str()),
                    "succeeded",
                    Some(&serde_json::json!({ "kind": "processes", "count": rows.len() })),
                );
                let _ = run_command_lines(case);
                return Ok(());
            }
            Ok(_) => {}
            Err(error) => {
                if !parse::symbol_failure(&pslist.stderr, pslist.status) && pslist.status == 0 {
                    case.finish_job(job, "failed", &error.to_string(), elapsed(started))?;
                    return Err(error.into());
                }
            }
        }
    }

    if !parse::symbol_failure(&pslist.stderr, pslist.status) && pslist.status != 0 {
        let log = if vol2_invoked_as_vol3(&pslist.stderr, &pslist.stdout) {
            "That executable is Volatility 2. Choose vol.exe for Volatility 3. Put volatility.exe under Choose Volatility 2.".into()
        } else {
            format!(
                "Volatility 3 exited {}.\n{}\n{}",
                pslist.status,
                pslist.stderr.trim(),
                pslist.stdout.trim()
            )
        };
        let ms = elapsed(started);
        case.finish_job(job, "failed", &log, ms)?;
        case.finish_analysis_run(run_id, "failed", Some(pslist.status), Some(ms))?;
        return Err(BridgeError::Message(log));
    }

    let Some(profile) = case.meta("vol2_profile")?.filter(|value| !value.trim().is_empty()) else {
        let log = format!(
            "Volatility 3 did not return a process list.\n{}",
            pslist.stderr.trim()
        );
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    };
    let Some(executable) = engine.vol2_executable() else {
        let log = format!(
            "Volatility 3 did not return a process list.\n{}\n\nChoose Volatility 2 before falling back.",
            pslist.stderr.trim()
        );
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    };
    let fallback = engine.run_vol2_plugin(&executable, "pslist", &profile);
    let log = format!(
        "Volatility 3 did not return a process list.\n{}\n\nFell back to Volatility 2.6.\n{}",
        pslist.stderr.trim(),
        fallback.stderr.trim()
    );
    if fallback.status != 0 {
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_processes(&fallback.stdout, "volatility2")?;
    case.replace_processes(&rows)?;
    record_hidden(case, &engine);
    let _ = case.rebuild_timeline();
    if case.image()?.and_then(|image| image.os_banner).is_none() {
        case.set_os_banner(&format!("Windows profile {profile} (Volatility 2.6 fallback)"))?;
    }
    case.finish_job(
        job,
        "succeeded",
        &format!("{log}\n\n{} processes from Volatility 2.6", rows.len()),
        elapsed(started),
    )?;
    let _ = run_command_lines(case);
    Ok(())
}

fn record_hidden(case: &Case, engine: &Engine) {
    let run = engine.run("windows.psxview", &[], |_| {});
    let _ = std::fs::write(case.dir().join("jobs").join("psxview.json"), &run.stdout);
    if run.status != 0 {
        let _ = case.set_meta("hidden_scan", "unavailable");
        return;
    }
    match parse::parse_hidden_processes(&run.stdout, "volatility3") {
        Ok(rows) => {
            let _ = case.apply_hidden(&rows);
        }
        Err(_) => {
            let _ = case.set_meta("hidden_scan", "unavailable");
        }
    }
}

fn run_network(case: &Case) -> Result<(), BridgeError> {
    if let Some(profile) = vol2_profile(case)? {
        if legacy_profile(&profile) {
            return run_connscan(case);
        }
    }
    let engine = engine(case)?;
    let started = Instant::now();
    let job = case.start_job(
        "network",
        &engine
            .command("windows.netscan", &[])
            .map_err(BridgeError::Message)?,
    )?;
    let netscan = engine.run("windows.netscan", &[], |log| {
        let _ = case.update_job_log(job, log);
    });
    if !netscan.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("netscan.json"), &netscan.stdout);
    }
    let mut notes = Vec::new();
    let mut rows = Vec::new();
    let mut saw_success = false;
    if netscan.status == 0 {
        saw_success = true;
        match parse::parse_connections(&netscan.stdout, "volatility3") {
            Ok(found) => {
                notes.push(format!("netscan returned {} connections", found.len()));
                rows = found;
            }
            Err(error) => {
                if !netscan.stdout.trim().is_empty() {
                    case.finish_job(job, "failed", &error.to_string(), elapsed(started))?;
                    return Err(error.into());
                }
                notes.push("netscan returned no rows".into());
            }
        }
    } else {
        notes.push(format!("netscan exited {}", netscan.status));
    }
    if rows.is_empty() {
        let netstat = engine.run("windows.netstat", &[], |log| {
            let _ = case.update_job_log(job, log);
        });
        if !netstat.stdout.is_empty() {
            let _ = std::fs::write(case.dir().join("jobs").join("netstat.json"), &netstat.stdout);
        }
        if netstat.status == 0 {
            saw_success = true;
            match parse::parse_connections(&netstat.stdout, "volatility3") {
                Ok(found) => {
                    notes.push(format!("netstat returned {} connections", found.len()));
                    rows = found;
                }
                Err(error) => {
                    if !netstat.stdout.trim().is_empty() {
                        case.finish_job(job, "failed", &error.to_string(), elapsed(started))?;
                        return Err(error.into());
                    }
                    notes.push("netstat returned no rows".into());
                }
            }
        } else {
            notes.push(format!("netstat exited {}", netstat.status));
        }
    }
    if rows.is_empty() {
        if let (Some(executable), Some(profile)) = (engine.vol2_executable(), vol2_profile(case)?) {
            let connscan = engine.run_vol2_plugin(&executable, "connscan", &profile);
            if !connscan.stdout.is_empty() {
                let _ = std::fs::write(case.dir().join("jobs").join("connscan.json"), &connscan.stdout);
            }
            if connscan.status == 0 {
                saw_success = true;
                match parse::connections_from_output(&connscan.stdout, "volatility2") {
                    Ok(found) => {
                        notes.push(format!("connscan returned {} connections", found.len()));
                        rows = found;
                    }
                    Err(error) => {
                        notes.push(error.to_string());
                    }
                }
            } else {
                notes.push(format!("connscan exited {}", connscan.status));
            }
        }
    }
    if !saw_success && rows.is_empty() {
        let log = notes.join("\n");
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    case.replace_connections(&rows)?;
    let _ = case.rebuild_timeline();
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} connections", notes.join("\n"), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn vol2_invoked_as_vol3(stderr: &str, stdout: &str) -> bool {
    let text = format!("{stderr}\n{stdout}").to_ascii_lowercase();
    text.contains("framework 2.") && text.contains("no such option: -r")
}

fn legacy_profile(profile: &str) -> bool {
    let value = profile.to_ascii_lowercase();
    value.starts_with("winxp") || value.starts_with("win2003")
}

fn vol2_profile(case: &Case) -> Result<Option<String>, BridgeError> {
    Ok(case
        .meta("vol2_profile")?
        .filter(|value| !value.trim().is_empty()))
}

fn require_vol2(case: &Case, engine: &Engine) -> Result<(String, String), BridgeError> {
    let executable = engine
        .vol2_executable()
        .ok_or_else(|| BridgeError::Message("Choose Volatility 2.".into()))?;
    let profile = vol2_profile(case)?.ok_or_else(|| {
        BridgeError::Message("Choose a Volatility 2 profile for this image.".into())
    })?;
    Ok((executable, profile))
}

fn run_clipboard(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let command = format!("\"{executable}\" -f \"{}\" --profile={profile} clipboard --output=json", engine.dump);
    let job = case.start_job("clipboard", &command)?;
    let run = engine.run_vol2_plugin(&executable, "clipboard", &profile);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("clipboard.json"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!("Volatility 2 exited {}.\n{}\n{}", run.status, run.stderr.trim(), run.stdout.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_clipboard(&run.stdout, "volatility2")?;
    case.replace_clipboard(&rows)?;
    let summary = if rows.is_empty() {
        "clipboard was empty or already gone".to_string()
    } else {
        format!("{} clipboard rows", rows.len())
    };
    case.finish_job(job, "succeeded", &format!("{}\n\n{summary}", run.stderr.trim()), elapsed(started))?;
    Ok(())
}

fn run_account(case: &Case, kind: &str, plugin: &str, label: &str) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let text_hashdump = plugin == "hashdump";
    let command = if text_hashdump {
        format!("\"{executable}\" -f \"{}\" --profile={profile} {plugin}", engine.dump)
    } else {
        format!(
            "\"{executable}\" -f \"{}\" --profile={profile} {plugin} --output=json",
            engine.dump
        )
    };
    let job = case.start_job(kind, &command)?;
    let profile_arg = format!("--profile={profile}");
    let run = if text_hashdump {
        engine.run_vol2_args(&executable, &[&profile_arg, plugin])
    } else {
        engine.run_vol2_plugin(&executable, plugin, &profile)
    };
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join(format!("{kind}.json")), &run.stdout);
    }
    if run.status != 0 {
        let log = format!("Volatility 2 exited {}.\n{}\n{}", run.status, run.stderr.trim(), run.stdout.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = match plugin {
        "hashdump" => parse::parse_hashdump(&run.stdout, "volatility2")?,
        "lsadump" => parse::parse_lsadump(&run.stdout, "volatility2")?,
        _ => parse::parse_cachedump(&run.stdout, "volatility2")?,
    };
    if rows.is_empty() {
        let log = format!("{label} came back empty.\n{}", run.stderr.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    case.replace_accounts(kind, &rows)?;
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} {label}", run.stderr.trim(), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_connscan(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let command = format!("\"{executable}\" -f \"{}\" --profile={profile} connscan --output=json", engine.dump);
    let job = case.start_job("connscan", &command)?;
    let run = engine.run_vol2_plugin(&executable, "connscan", &profile);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("connscan.json"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!("Volatility 2 exited {}.\n{}\n{}", run.status, run.stderr.trim(), run.stdout.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::connections_from_output(&run.stdout, "volatility2")?;
    case.replace_connections(&rows)?;
    let _ = case.rebuild_timeline();
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} connections", run.stderr.trim(), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_filescan(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let command = format!("\"{executable}\" -f \"{}\" --profile={profile} filescan --output=json", engine.dump);
    let job = case.start_job("filescan", &command)?;
    let run = engine.run_vol2_plugin(&executable, "filescan", &profile);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("filescan.json"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!("Volatility 2 exited {}.\n{}\n{}", run.status, run.stderr.trim(), run.stdout.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_files(&run.stdout, "volatility2")?;
    case.replace_files(&rows)?;
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} files", run.stderr.trim(), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_timeliner(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let command = format!("\"{executable}\" -f \"{}\" --profile={profile} timeliner --output=json", engine.dump);
    let job = case.start_job("timeliner", &command)?;
    let run = engine.run_vol2_plugin(&executable, "timeliner", &profile);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("timeliner.json"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!("Volatility 2 exited {}.\n{}\n{}", run.status, run.stderr.trim(), run.stdout.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_timeliner(&run.stdout, "volatility2")?;
    case.replace_timeliner(&rows)?;
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} timeline rows", run.stderr.trim(), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_wndscan(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let command = format!("\"{executable}\" -f \"{}\" --profile={profile} wndscan --output=json", engine.dump);
    let job = case.start_job("wndscan", &command)?;
    let run = engine.run_vol2_plugin(&executable, "wndscan", &profile);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("wndscan.json"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!("Volatility 2 exited {}.\n{}\n{}", run.status, run.stderr.trim(), run.stdout.trim());
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_windows(&run.stdout, "volatility2")?;
    case.replace_windows(&rows)?;
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} windows", run.stderr.trim(), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_shellbags(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let (executable, profile) = require_vol2(case, &engine)?;
    let started = Instant::now();
    let command = format!(
        "\"{executable}\" -f \"{}\" --profile={profile} shellbags --output=json",
        engine.dump
    );
    let job = case.start_job("shellbags", &command)?;
    let run = engine.run_vol2_plugin(&executable, "shellbags", &profile);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("shellbags.json"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!(
            "Volatility 2 exited {}.\n{}\n{}",
            run.status,
            run.stderr.trim(),
            run.stdout.trim()
        );
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_shellbags(&run.stdout, "volatility2")?;
    case.replace_persistence("shellbag", &rows)?;
    let summary = if rows.is_empty() {
        "no shellbags stored".to_string()
    } else {
        format!("{} shellbags", rows.len())
    };
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{summary}", run.stderr.trim()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_suggest_profile(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let executable = engine
        .vol2_executable()
        .ok_or_else(|| BridgeError::Message("Choose Volatility 2.".into()))?;
    let started = Instant::now();
    let command = format!("\"{executable}\" -f \"{}\" imageinfo", engine.dump);
    let job = case.start_job("suggest", &command)?;
    let run = engine.run_vol2_args(&executable, &["imageinfo"]);
    let body = format!("{}\n{}", run.stdout.trim(), run.stderr.trim());
    let suggested: Vec<String> = body
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains("suggested profile"))
        .map(str::to_string)
        .collect();
    let log = if suggested.is_empty() {
        body
    } else {
        format!("{}\n\n{}", suggested.join("\n"), body)
    };
    if run.status != 0 && run.stdout.trim().is_empty() {
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    case.finish_job(job, "succeeded", &log, elapsed(started))?;
    Ok(())
}

fn run_injections(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "injections", "windows.malfind", &[], |stdout| {
        let rows = parse::parse_findings(stdout, "volatility3")?;
        case.replace_findings(&rows)?;
        let mut pids = rows
            .iter()
            .filter_map(|row| row.pid)
            .collect::<Vec<_>>();
        pids.sort_unstable();
        pids.dedup();
        for pid in pids {
            let _ = run_vadinfo(case, pid);
        }
        Ok(format!("{} suspicious regions", rows.len()))
    })
}

fn run_ldr_modules(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "ldrmodules", "windows.ldrmodules", &[], |stdout| {
        let rows = parse::parse_ldr_modules(stdout, "volatility3")?;
        case.replace_ldr_modules(&rows)?;
        Ok(format!("{} loader modules", rows.len()))
    })
}

fn run_vadinfo(case: &Case, pid: i64) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let pid_arg = pid.to_string();
    let command = engine
        .command("windows.vadinfo", &["--pid", &pid_arg])
        .map_err(BridgeError::Message)?;
    let job = case.start_job("vadinfo", &command)?;
    let started = Instant::now();
    let run = engine.run("windows.vadinfo", &["--pid", &pid_arg], |log| {
        let _ = case.update_job_log(job, log);
    });
    if !run.stdout.is_empty() {
        let _ = std::fs::write(
            case.dir().join("jobs").join(format!("vadinfo.{pid}.json")),
            &run.stdout,
        );
    }
    if run.status != 0 {
        let log = format!(
            "Volatility 3 exited {}.\n{}\n{}",
            run.status,
            run.stderr.trim(),
            run.stdout.trim()
        );
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    match parse::parse_vads(&run.stdout, "volatility3") {
        Ok(rows) => {
            case.replace_vads_for_pid(pid, &rows)?;
            case.finish_job(
                job,
                "succeeded",
                &format!("{}\n\n{} VAD ranges for PID {pid}", run.stderr.trim(), rows.len()),
                elapsed(started),
            )?;
            Ok(())
        }
        Err(error) => {
            case.finish_job(job, "failed", &error.to_string(), elapsed(started))?;
            Err(error.into())
        }
    }
}

fn run_command_lines(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "cmdline", "windows.cmdline", &[], |stdout| {
        let rows = nonempty(parse::parse_command_lines(stdout, "volatility3")?, "command lines")?;
        case.replace_command_lines(&rows)?;
        Ok(format!("{} command lines", rows.len()))
    })
}

fn run_consoles(case: &Case) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    if let Some(profile) = vol2_profile(case)? {
        return run_consoles_vol2(case, &engine, &profile);
    }
    run_consoles_vol3(case, &engine)
}

fn run_consoles_vol2(case: &Case, engine: &Engine, profile: &str) -> Result<(), BridgeError> {
    let executable = engine
        .vol2_executable()
        .ok_or_else(|| BridgeError::Message("Choose Volatility 2.".into()))?;
    let started = Instant::now();
    let command = format!(
        "\"{executable}\" -f \"{}\" --profile={profile} consoles",
        engine.dump
    );
    let job = case.start_job("consoles", &command)?;
    let profile_arg = format!("--profile={profile}");
    let run = engine.run_vol2_args(&executable, &[&profile_arg, "consoles"]);
    if !run.stdout.is_empty() {
        let _ = std::fs::write(case.dir().join("jobs").join("consoles.txt"), &run.stdout);
    }
    if run.status != 0 {
        let log = format!(
            "Volatility 2 exited {}.\n{}\n{}",
            run.status,
            run.stderr.trim(),
            run.stdout.trim()
        );
        case.finish_job(job, "failed", &log, elapsed(started))?;
        return Err(BridgeError::Message(log));
    }
    let rows = parse::parse_consoles_text(&run.stdout, "volatility2")?;
    case.replace_console_text(&rows)?;
    let summary = if rows.is_empty() {
        "no console history".to_string()
    } else {
        format!("{} console rows", rows.len())
    };
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{summary}", run.stderr.trim()),
        elapsed(started),
    )?;
    Ok(())
}

fn run_consoles_vol3(case: &Case, engine: &Engine) -> Result<(), BridgeError> {
    let command = format!(
        "{} && {}",
        engine
            .command("windows.cmdscan", &[])
            .map_err(BridgeError::Message)?,
        engine
            .command("windows.consoles", &[])
            .map_err(BridgeError::Message)?
    );
    let job = case.start_job("consoles", &command)?;
    let started = Instant::now();
    let mut rows = Vec::new();
    let mut notes = Vec::new();
    for (kind, plugin) in [("cmdscan", "windows.cmdscan"), ("consoles", "windows.consoles")] {
        let run = engine.run(plugin, &[], |log| {
            let _ = case.update_job_log(job, log);
        });
        if !run.stdout.is_empty() {
            let _ = std::fs::write(case.dir().join("jobs").join(artifact_name(kind)), &run.stdout);
        }
        if console_absent(&run.stderr) {
            notes.push(format!("{plugin} found no console host"));
            continue;
        }
        if run.status != 0 {
            let log = format!(
                "Volatility 3 exited {}.\n{}\n{}",
                run.status,
                run.stderr.trim(),
                run.stdout.trim()
            );
            case.finish_job(job, "failed", &log, elapsed(started))?;
            return Err(BridgeError::Message(log));
        }
        match parse::parse_console_text(&run.stdout, "volatility3") {
            Ok(found) => {
                notes.push(format!("{plugin} returned {} rows", found.len()));
                rows.extend(found);
            }
            Err(error) => {
                case.finish_job(job, "failed", &error.to_string(), elapsed(started))?;
                return Err(error.into());
            }
        }
    }
    case.replace_console_text(&rows)?;
    case.finish_job(
        job,
        "succeeded",
        &format!("{}\n\n{} console rows", notes.join("\n"), rows.len()),
        elapsed(started),
    )?;
    Ok(())
}

fn console_absent(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no conhost") || lower.contains("unable to find a valid conhost")
}

fn run_modules(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "modules", "windows.modules", &[], |stdout| {
        let rows = nonempty(parse::parse_modules(stdout, "volatility3")?, "kernel modules")?;
        case.replace_modules(&rows)?;
        let _ = case.rebuild_timeline();
        Ok(format!("{} kernel modules", rows.len()))
    })
}

fn run_dlls(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "dlls", "windows.dlllist", &[], |stdout| {
        let rows = nonempty(parse::parse_dlls(stdout, "volatility3")?, "DLLs")?;
        case.replace_dlls(&rows)?;
        let _ = case.rebuild_timeline();
        Ok(format!("{} DLLs", rows.len()))
    })
}

fn run_services(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "services", "windows.svcscan", &[], |stdout| {
        let rows = nonempty(parse::parse_services(stdout, "volatility3")?, "services")?;
        case.replace_persistence("service", &rows)?;
        Ok(format!("{} services", rows.len()))
    })
}

fn run_tasks(case: &Case) -> Result<(), BridgeError> {
    run_simple(
        case,
        "tasks",
        "windows.registry.scheduled_tasks",
        &[],
        |stdout| {
            let rows = nonempty(parse::parse_tasks(stdout, "volatility3")?, "scheduled tasks")?;
            case.replace_persistence("task", &rows)?;
            Ok(format!("{} scheduled tasks", rows.len()))
        },
    )
}

fn run_keys(case: &Case) -> Result<(), BridgeError> {
    run_simple(
        case,
        "runkeys",
        "windows.registry.printkey",
        &["--key", r"Software\Microsoft\Windows\CurrentVersion\Run"],
        |stdout| {
            let rows = nonempty(parse::parse_run_keys(stdout, "volatility3")?, "Run keys")?;
            case.replace_persistence("run", &rows)?;
            Ok(format!("{} Run key values", rows.len()))
        },
    )
}

fn run_userassist(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "userassist", "windows.registry.userassist", &[], |stdout| {
        let rows = nonempty(parse::parse_userassist(stdout, "volatility3")?, "UserAssist")?;
        case.replace_persistence("userassist", &rows)?;
        Ok(format!("{} UserAssist entries", rows.len()))
    })
}

fn run_shimcache(case: &Case) -> Result<(), BridgeError> {
    run_simple(case, "shimcache", "windows.shimcachemem", &[], |stdout| {
        let rows = nonempty(parse::parse_shimcache(stdout, "volatility3")?, "Shimcache")?;
        case.replace_persistence("shimcache", &rows)?;
        Ok(format!("{} Shimcache entries", rows.len()))
    })
}

fn nonempty<T>(rows: Vec<T>, label: &str) -> Result<Vec<T>, BridgeError> {
    if rows.is_empty() {
        Err(BridgeError::Message(format!(
            "{label} came back empty"
        )))
    } else {
        Ok(rows)
    }
}

fn run_simple(
    case: &Case,
    kind: &str,
    plugin: &str,
    extra: &[&str],
    store: impl FnOnce(&str) -> Result<String, BridgeError>,
) -> Result<(), BridgeError> {
    let engine = engine(case)?;
    let command = engine.command(plugin, extra).map_err(BridgeError::Message)?;
    let job = case.start_job(kind, &command)?;
    let run_id = case.begin_analysis_run(Some(job), kind, Some(plugin), Some(&command), None)?;
    let started = Instant::now();
    let run = engine.run(plugin, extra, |log| {
        let _ = case.update_job_log(job, log);
    });
    let slug = artifact_name(kind).trim_end_matches(".json").to_string();
    let (stdout_art, _) =
        case.persist_plugin_artifacts(run_id, job, &slug, &run.stdout, &run.stderr)?;
    if run.status != 0 {
        let log = format!(
            "Volatility 3 exited {}.\n{}\n{}",
            run.status,
            run.stderr.trim(),
            run.stdout.trim()
        );
        let ms = elapsed(started);
        case.finish_job(job, "failed", &log, ms)?;
        case.finish_analysis_run(run_id, "failed", Some(run.status), Some(ms))?;
        let _ = case.append_audit(
            "analysis_run",
            Some(&format!("run:{run_id}")),
            None,
            None,
            "failed",
            Some(&serde_json::json!({ "kind": kind, "plugin": plugin })),
        );
        return Err(BridgeError::Message(log));
    }
    match store(&run.stdout) {
        Ok(summary) => {
            let ms = elapsed(started);
            // Upsert observations for common kinds when store succeeded.
            let art_id = stdout_art.as_ref().map(|a| a.id);
            let _ = persist_observations_for_kind(case, kind, &run.stdout, Some(run_id), art_id);
            case.finish_job(
                job,
                "succeeded",
                &format!("{}\n\n{summary}", run.stderr.trim()),
                ms,
            )?;
            case.finish_analysis_run(run_id, "succeeded", Some(0), Some(ms))?;
            let _ = case.append_audit(
                "analysis_run",
                Some(&format!("run:{run_id}")),
                None,
                stdout_art.as_ref().map(|a| a.sha256.as_str()),
                "succeeded",
                Some(&serde_json::json!({ "kind": kind, "plugin": plugin })),
            );
            Ok(())
        }
        Err(error) => {
            let ms = elapsed(started);
            case.finish_job(job, "failed", &error.to_string(), ms)?;
            case.finish_analysis_run(run_id, "parse_failed", Some(0), Some(ms))?;
            Err(error)
        }
    }
}

fn persist_observations_for_kind(
    case: &Case,
    kind: &str,
    stdout: &str,
    run_id: Option<i64>,
    artifact_id: Option<i64>,
) -> Result<(), BridgeError> {
    match kind {
        "injections" | "malfind" => {
            let rows = parse::parse_findings(stdout, "volatility3")?;
            case.upsert_observations_for_findings(&rows, run_id, artifact_id)?;
        }
        "ldrmodules" | "loader" => {
            let rows = parse::parse_ldr_modules(stdout, "volatility3")?;
            case.upsert_observations_for_ldr(&rows, run_id, artifact_id)?;
        }
        "network" | "netscan" | "netstat" | "connscan" => {
            if let Ok(rows) = parse::parse_connections(stdout, "volatility3") {
                case.upsert_observations_for_connections(&rows, run_id, artifact_id)?;
            }
        }
        "services" | "tasks" | "runkeys" | "userassist" | "shimcache" | "shellbags" => {
            // Persistence kinds vary; skip bulk here — replace_* path may call separately.
        }
        "filescan" => {
            let rows = parse::parse_files(stdout, "volatility2").or_else(|_| {
                parse::parse_files(stdout, "volatility3")
            })?;
            case.upsert_observations_for_files(&rows, run_id, artifact_id)?;
        }
        _ => {}
    }
    Ok(())
}

pub fn volatility_config_path() -> std::path::PathBuf {
    if cfg!(windows) {
        Path::new(r"C:\ProgramData\VolTrace\volatility.txt").to_path_buf()
    } else {
        Path::new("/Library/Application Support/VolTrace/volatility.txt").to_path_buf()
    }
}

pub fn saved_volatility() -> Option<String> {
    let text = std::fs::read_to_string(volatility_config_path()).ok()?;
    let path = text.trim();
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

pub fn save_volatility(executable: &Path) -> Result<(), BridgeError> {
    if !executable.is_file() {
        return Err(BridgeError::Message(
            "Choose the Volatility 3 executable.".into(),
        ));
    }
    let config = volatility_config_path();
    if let Some(parent) = config.parent() {
        std::fs::create_dir_all(parent).map_err(|source| {
            BridgeError::Message(format!("could not create {}: {source}", parent.display()))
        })?;
    }
    std::fs::write(&config, executable.display().to_string()).map_err(|source| {
        BridgeError::Message(format!("could not save {}: {source}", config.display()))
    })?;
    Ok(())
}

pub fn volatility2_config_path() -> std::path::PathBuf {
    if cfg!(windows) {
        Path::new(r"C:\ProgramData\VolTrace\volatility2.txt").to_path_buf()
    } else {
        Path::new("/Library/Application Support/VolTrace/volatility2.txt").to_path_buf()
    }
}

pub fn saved_volatility2() -> Option<String> {
    let text = std::fs::read_to_string(volatility2_config_path()).ok()?;
    let path = text.trim();
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

pub fn save_volatility2(executable: &Path) -> Result<(), BridgeError> {
    if !executable.is_file() {
        return Err(BridgeError::Message(
            "Choose the Volatility 2 executable.".into(),
        ));
    }
    let config = volatility2_config_path();
    if let Some(parent) = config.parent() {
        std::fs::create_dir_all(parent).map_err(|source| {
            BridgeError::Message(format!("could not create {}: {source}", parent.display()))
        })?;
    }
    std::fs::write(&config, executable.display().to_string()).map_err(|source| {
        BridgeError::Message(format!("could not save {}: {source}", config.display()))
    })?;
    Ok(())
}

fn trimmed_path(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn resolve_local_vol3(saved: Option<String>, configured: Option<String>) -> String {
    if let Some(path) = trimmed_path(saved) {
        return path;
    }
    if let Some(path) = trimmed_path(configured) {
        return path;
    }
    "vol".to_string()
}

fn artifact_name(kind: &str) -> &'static str {
    match kind {
        "network" => "netscan.json",
        "injections" => "malfind.json",
        "cmdline" => "cmdline.json",
        "modules" => "modules.json",
        "dlls" => "dlllist.json",
        "services" => "svcscan.json",
        "tasks" => "tasks.json",
        "runkeys" => "runkeys.json",
        "userassist" => "userassist.json",
        "shimcache" => "shimcache.json",
        "cmdscan" => "cmdscan.json",
        "consoles" => "consoles.json",
        "ldrmodules" => "ldrmodules.json",
        _ => "plugin.json",
    }
}

fn engine(case: &Case) -> Result<Engine, BridgeError> {
    let image = case.image()?.ok_or(BridgeError::NoImage)?;
    Ok(Engine {
        transport: image.transport,
        dump: image.path,
        ssh_host: image.ssh_host,
    })
}

impl Engine {
    fn require_ssh_host(&self) -> Result<String, String> {
        match &self.ssh_host {
            Some(host) if !host.trim().is_empty() => Ok(host.clone()),
            _ => Err("SSH image is missing ssh_host.".into()),
        }
    }

    fn vol3(&self) -> Result<String, String> {
        if self.transport == "ssh" {
            match std::env::var("VOLTRACE_SSH_VOL3") {
                Ok(path) if !path.trim().is_empty() => Ok(path.trim().to_string()),
                _ => Err(
                    "Set VOLTRACE_SSH_VOL3 to the Volatility 3 executable on the SSH host.".into(),
                ),
            }
        } else {
            Ok(resolve_local_vol3(
                saved_volatility(),
                std::env::var("VOLTRACE_VOL3").ok(),
            ))
        }
    }

    fn vol2_executable(&self) -> Option<String> {
        if self.transport == "ssh" {
            trimmed_path(std::env::var("VOLTRACE_SSH_VOL2").ok())
        } else {
            trimmed_path(saved_volatility2()).or_else(|| trimmed_path(std::env::var("VOLTRACE_VOL2").ok()))
        }
    }

    fn command(&self, plugin: &str, extra: &[&str]) -> Result<String, String> {
        let vol3 = self.vol3()?;
        let mut parts = vec![
            vol3,
            "-f".into(),
            self.dump.clone(),
            "-r".into(),
            "json".into(),
            "--cache-path".into(),
            self.cache_path(),
            "-s".into(),
            self.symbol_path(),
            plugin.into(),
        ];
        parts.extend(extra.iter().map(|part| (*part).to_string()));
        Ok(parts.join(" "))
    }

    fn cache_path(&self) -> String {
        if self.transport == "ssh" || cfg!(windows) {
            r"C:\ProgramData\VolTrace".to_string()
        } else {
            "/Library/Application Support/VolTrace".to_string()
        }
    }

    fn symbol_path(&self) -> String {
        std::path::Path::new(&self.cache_path())
            .join("symbols")
            .display()
            .to_string()
    }

    fn ensure_cache_dir(&self) -> Result<(), String> {
        let path = self.symbol_path();
        if self.transport == "ssh" {
            let host = self.require_ssh_host()?;
            let remote = format!("cmd /c if not exist {path} mkdir {path}");
            let output = Command::new("ssh")
                .arg("-o")
                .arg("BatchMode=yes")
                .arg("-o")
                .arg("ConnectTimeout=20")
                .arg(&host)
                .arg(&remote)
                .output()
                .map_err(|err| format!("could not create Volatility cache at {path}: {err}"))?;
            if !output.status.success() {
                let detail = String::from_utf8_lossy(&output.stderr);
                return Err(format!("could not create Volatility cache at {path}: {detail}"));
            }
            Ok(())
        } else {
            std::fs::create_dir_all(&path)
                .map_err(|err| format!("could not create Volatility cache at {path}: {err}"))
        }
    }

    fn run(&self, plugin: &str, extra: &[&str], on_log: impl FnMut(&str)) -> PluginRun {
        if let Err(message) = self.ensure_cache_dir() {
            return PluginRun {
                status: -1,
                stdout: String::new(),
                stderr: message,
            };
        }
        let command = match self.command(plugin, extra) {
            Ok(command) => command,
            Err(message) => {
                return PluginRun {
                    status: -1,
                    stdout: String::new(),
                    stderr: message,
                };
            }
        };
        let result = if self.transport == "ssh" {
            let host = match self.require_ssh_host() {
                Ok(host) => host,
                Err(message) => {
                    return PluginRun {
                        status: -1,
                        stdout: String::new(),
                        stderr: message,
                    };
                }
            };
            let mut cmd = Command::new("ssh");
            cmd.arg("-o")
                .arg("BatchMode=yes")
                .arg("-o")
                .arg("ConnectTimeout=20")
                .arg(&host)
                .arg(&command);
            run_process(cmd, on_log)
        } else {
            let vol3 = match self.vol3() {
                Ok(path) => path,
                Err(message) => {
                    return PluginRun {
                        status: -1,
                        stdout: String::new(),
                        stderr: message,
                    };
                }
            };
            let mut cmd = Command::new(&vol3);
            cmd.arg("-f")
                .arg(&self.dump)
                .arg("-r")
                .arg("json")
                .arg("--cache-path")
                .arg(self.cache_path())
                .arg("-s")
                .arg(self.symbol_path())
                .arg(plugin);
            for arg in extra {
                cmd.arg(arg);
            }
            run_process(cmd, on_log)
        };
        match result {
            Ok(run) => run,
            Err(message) => PluginRun {
                status: -1,
                stdout: String::new(),
                stderr: message,
            },
        }
    }

    fn run_vol2_plugin(&self, executable: &str, plugin: &str, profile: &str) -> PluginRun {
        let profile_arg = format!("--profile={profile}");
        self.run_vol2_args(executable, &[&profile_arg, plugin, "--output=json"])
    }

    fn run_vol2_args(&self, executable: &str, args: &[&str]) -> PluginRun {
        let result = if self.transport == "ssh" {
            let host = match self.require_ssh_host() {
                Ok(host) => host,
                Err(message) => {
                    return PluginRun {
                        status: -1,
                        stdout: String::new(),
                        stderr: message,
                    };
                }
            };
            let mut command = format!("\"{executable}\" -f \"{}\"", self.dump);
            for arg in args {
                command.push(' ');
                command.push_str(arg);
            }
            let mut cmd = Command::new("ssh");
            cmd.arg("-o")
                .arg("BatchMode=yes")
                .arg("-o")
                .arg("ConnectTimeout=20")
                .arg(&host)
                .arg(&command);
            run_process(cmd, |_| {})
        } else {
            let mut cmd = Command::new(executable);
            cmd.arg("-f").arg(&self.dump);
            for arg in args {
                cmd.arg(arg);
            }
            run_process(cmd, |_| {})
        };
        match result {
            Ok(run) => run,
            Err(message) => PluginRun {
                status: -1,
                stdout: String::new(),
                stderr: message,
            },
        }
    }
}

fn run_process(mut command: Command, on_log: impl FnMut(&str)) -> Result<PluginRun, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let captured = read_pipes(stdout, stderr, on_log);
    let status = child.wait().map_err(|error| error.to_string())?;
    Ok(PluginRun {
        status: status.code().unwrap_or(-1),
        stdout: captured.stdout,
        stderr: captured.stderr,
    })
}

fn elapsed(started: Instant) -> i64 {
    started.elapsed().as_millis().min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_volatility_wins_over_env_and_path() {
        assert_eq!(
            resolve_local_vol3(
                Some(r"C:\Program Files\Volatility\vol.exe".into()),
                Some(r"D:\custom\vol.exe".into()),
            ),
            r"C:\Program Files\Volatility\vol.exe"
        );
        assert_eq!(
            resolve_local_vol3(None, Some(r"D:\custom\vol.exe".into())),
            r"D:\custom\vol.exe"
        );
        assert_eq!(resolve_local_vol3(None, None), "vol");
        assert_eq!(resolve_local_vol3(Some("  ".into()), Some("  ".into())), "vol");
    }
}

pub fn ingest_local(case_dir: &Path, dump: &Path) -> Result<(), BridgeError> {
    let case = Case::open(case_dir)?;
    if case.job_running()? {
        return Err(BridgeError::Busy);
    }
    let job = case.start_job("ingest", &format!("map {}", dump.display()))?;
    let started = Instant::now();
    match case.ingest_local(dump) {
        Ok(image) => {
            case.finish_job(
                job,
                "succeeded",
                &format!("{} bytes\n{}", image.size, image.sha256),
                elapsed(started),
            )?;
            Ok(())
        }
        Err(error) => {
            case.finish_job(job, "failed", &error.to_string(), elapsed(started))?;
            Err(error.into())
        }
    }
}
