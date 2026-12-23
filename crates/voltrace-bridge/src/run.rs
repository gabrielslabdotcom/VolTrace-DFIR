use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use voltrace_core::{
    address, data_dir, symbol_dirs, has_exited, read_pipes, AnalysisRun, Case, CaseError, CaseLock, ImageError, ProcessRow,
    SourceArtifact,
};
use thiserror::Error;

use crate::parse::{self, ParseError};
use crate::stop;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error(transparent)]
    Case(#[from] CaseError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error("this case has no memory image yet")]
    NoImage,
    #[error("another job is already running on this case")]
    Busy,
    #[error("Stopped.")]
    Stopped,
    /// The plugin works, but not on this kind of image.
    #[error("{0}")]
    Unsupported(String),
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
    Tampering,
    Threads,
    Logging,
    Hidden,
    Amcache,
    Owners,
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
            "tampering" => Some(Self::Tampering),
            "threads" => Some(Self::Threads),
            "logging" => Some(Self::Logging),
            "hidden" => Some(Self::Hidden),
            "amcache" => Some(Self::Amcache),
            "owners" => Some(Self::Owners),
            _ => None,
        }
    }
}

struct Engine {
    case_dir: PathBuf,
    dump: String,
    /// Ask Volatility 3 for a body file in this folder instead of rows.
    body: Option<PathBuf>,
}

/// Finished plugin process.
struct PluginRun {
    /// Set once the output is stored, so an error can name the plugin.
    plugin: String,
    status: i32,
    stdout: String,
    raw_stdout: Vec<u8>,
    stderr: String,
    /// Some output bytes were not valid UTF-8 and show as a replacement mark.
    replaced: bool,
}

impl PluginRun {
    fn failed(message: String) -> Self {
        Self {
            plugin: String::new(),
            status: -1,
            stdout: String::new(),
            raw_stdout: Vec::new(),
            stderr: message,
            replaced: false,
        }
    }
}

/// Plugin output ready to be stored, either fresh or read back from the case.
struct Output {
    slug: String,
    plugin: String,
    text: String,
    artifact: Option<SourceArtifact>,
}

impl Output {
    fn source(&self) -> &'static str {
        const VOLATILITY_2: &[&str] = &[
            "clipboard", "sam", "lsa", "cached", "filescan", "timeliner", "wndscan", "shellbags", "connscan",
        ];
        // Volatility 3 plugin names contain a dot. Older cases used these
        // names for Volatility 2 output.
        let old = !self.plugin.contains('.') && VOLATILITY_2.contains(&self.slug.as_str());
        if self.slug.starts_with("vol2_") || old {
            "volatility2"
        } else {
            "volatility3"
        }
    }

    fn artifact_id(&self) -> Option<i64> {
        self.artifact.as_ref().map(|artifact| artifact.id)
    }
}

/// What `store` put into the case.
struct Stored {
    summary: String,
    rows: usize,
    /// Index of the output the rows came from.
    from: usize,
}

/// One recorded run: a job for the analyst, an analysis run for provenance.
struct Session<'a> {
    case: &'a Case,
    engine: Engine,
    kind: &'a str,
    job: i64,
    run: i64,
    started: Instant,
    notes: Vec<String>,
    commands: Vec<String>,
    plugins: Vec<String>,
    outputs: Vec<Output>,
    last_status: i32,
}

pub fn run_job(case_dir: &Path, kind: JobKind) -> Result<(), BridgeError> {
    run_selected(case_dir, &[kind])
}

pub fn run_job_with_pid(case_dir: &Path, kind: JobKind, pid: i64) -> Result<(), BridgeError> {
    let (case, _lock) = open_locked(case_dir)?;
    check_image(&case)?;
    match kind {
        JobKind::VadInfo => run_vadinfo(&case, &[pid]),
        _ => Err(BridgeError::Message(format!("{kind:?} does not take a process id"))),
    }
}

pub fn run_selected(case_dir: &Path, kinds: &[JobKind]) -> Result<(), BridgeError> {
    if kinds.is_empty() {
        return Err(BridgeError::Message("Select at least one plugin.".into()));
    }
    // One lock covers the whole batch, so another job cannot slip in between.
    let (case, _lock) = open_locked(case_dir)?;
    check_image(&case)?;
    all(kinds.iter().map(|kind| dispatch(&case, *kind)).collect())
}

fn open_locked(case_dir: &Path) -> Result<(Case, CaseLock), BridgeError> {
    let case = Case::open(case_dir)?;
    let lock = case.lock_for_jobs()?.ok_or(BridgeError::Busy)?;
    Ok((case, lock))
}

/// Report every failure in a batch, not only the first.
fn all(results: Vec<Result<(), BridgeError>>) -> Result<(), BridgeError> {
    let mut stopped = false;
    let mut errors: Vec<BridgeError> = results
        .into_iter()
        .filter_map(Result::err)
        .filter(|error| {
            let stop = matches!(error, BridgeError::Stopped);
            stopped |= stop;
            !stop
        })
        .collect();
    match errors.len() {
        0 if stopped => Err(BridgeError::Stopped),
        0 => Ok(()),
        1 => Err(errors.remove(0)),
        _ => {
            let unsupported = errors.iter().all(|error| matches!(error, BridgeError::Unsupported(_)));
            let text = errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
            Err(if unsupported { BridgeError::Unsupported(text) } else { BridgeError::Message(text) })
        }
    }
}

/// Catch a dump that was moved, or changed since it was hashed.
fn check_image(case: &Case) -> Result<(), BridgeError> {
    let image = case.image()?.ok_or(BridgeError::NoImage)?;
    if image.transport != "local" {
        return Err(BridgeError::Message(
            "This case uses an image on another computer over SSH, which VolTrace no longer supports. The stored results can still be read. To run plugins, choose a local copy of the image."
                .into(),
        ));
    }
    let size = std::fs::metadata(&image.path)
        .map_err(|error| BridgeError::Message(format!("Cannot read the memory image {}: {error}", image.path)))?
        .len();
    if size != image.size {
        return Err(BridgeError::Message(format!(
            "The memory image changed after it was hashed: {} bytes now, {} bytes before. Choose the image again.",
            size, image.size
        )));
    }
    Ok(())
}

fn dispatch(case: &Case, kind: JobKind) -> Result<(), BridgeError> {
    match kind {
        JobKind::Processes => run_processes(case),
        JobKind::Network => run_network(case),
        JobKind::Injections => run_injections(case),
        JobKind::Extended => all(vec![run_network(case), run_injections(case), run_ldr_modules(case)]),
        JobKind::CommandLine => run_command_lines(case),
        JobKind::Modules => run_modules(case),
        JobKind::Dlls => run_dlls(case),
        JobKind::Persistence => all(vec![
            run_vol3(case, "services", "svcscan", &["windows.svcscan"]),
            run_vol3(case, "tasks", "tasks", &["windows.registry.scheduled_tasks"]),
            run_keys(case),
            run_vol3(case, "userassist", "userassist", &["windows.registry.userassist"]),
            run_vol3(case, "shimcache", "shimcache", &["windows.shimcachemem"]),
        ]),
        JobKind::Consoles => run_consoles(case),
        JobKind::FillIn => all(vec![run_command_lines(case), run_modules(case), run_dlls(case)]),
        JobKind::Clipboard => run_vol2(case, "clipboard", "clipboard", true),
        // Volatility 2.6 has no JSON output for hashdump.
        JobKind::Sam => run_either(case, "sam", "windows.registry.hashdump", "hashdump", false),
        JobKind::Lsa => run_either(case, "lsa", "windows.registry.lsadump", "lsadump", true),
        JobKind::Cached => run_either(case, "cached", "windows.registry.cachedump", "cachedump", true),
        JobKind::SuggestProfile => run_suggest_profile(case),
        JobKind::Connscan => run_connscan(case),
        JobKind::Filescan => run_either(case, "filescan", "windows.filescan", "filescan", true),
        JobKind::Timeliner => run_either(case, "timeliner", TIMELINER, "timeliner", true),
        // The short name also matches windows.windowstations.
        JobKind::Wndscan => run_either(case, "wndscan", "windows.windows.Windows", "wndscan", true),
        JobKind::Shellbags => run_vol2(case, "shellbags", "shellbags", true),
        JobKind::LdrModules => run_ldr_modules(case),
        // Quickest first, so results appear while the slow ones run.
        JobKind::Tampering => all(vec![
            run_vol3(case, "masquerade", "pebmasquerade", &["windows.malware.pebmasquerade"]),
            run_malware(case, "ghosting", "processghosting"),
            run_malware(case, "hollowing", "hollowprocesses"),
        ]),
        JobKind::Threads => run_malware(case, "threads", "suspicious_threads"),
        JobKind::Logging => run_vol3(case, "etwpatch", "etwpatch", &["windows.etwpatch"]),
        JobKind::Hidden => all(vec![
            run_malware(case, "svcdiff", "svcdiff"),
            run_malware(case, "drivermodule", "drivermodule"),
        ]),
        JobKind::Amcache => {
            run_vol3(case, "amcache", "amcache", &["windows.registry.amcache", "windows.amcache"])
        }
        JobKind::Owners => run_vol3(case, "owners", "getsids", &["windows.getsids"]),
        JobKind::VadInfo => Err(BridgeError::Message(
            "VAD detail needs a process. Select a process and load VADs.".into(),
        )),
    }
}

/// Run plugins and store their rows as one recorded unit. Whatever happens
/// inside `collect`, the job and the run end in a final state. A failure
/// leaves the rows from the previous run in place.
fn record<'a>(
    case: &'a Case,
    kind: &'a str,
    plugin: &str,
    collect: impl FnOnce(&mut Session<'a>) -> Result<(), BridgeError>,
) -> Result<(), BridgeError> {
    if stop::stopped(case.dir()) {
        return Err(BridgeError::Stopped);
    }
    let engine = engine(case)?;
    let job = case.start_job(kind, plugin)?;
    let run = case.begin_analysis_run(Some(job), kind, Some(plugin), None, None)?;
    let mut session = Session {
        case,
        engine,
        kind,
        job,
        run,
        started: Instant::now(),
        notes: Vec::new(),
        commands: Vec::new(),
        plugins: Vec::new(),
        outputs: Vec::new(),
        last_status: 0,
    };
    let stored = collect(&mut session).and_then(|_| store(case, kind, run, &session.outputs));
    let ms = elapsed(session.started);
    let (outcome, exit) = match &stored {
        Ok(_) => ("succeeded", 0),
        Err(BridgeError::Parse(_)) => ("parse_failed", session.last_status),
        Err(BridgeError::Stopped) => ("stopped", session.last_status),
        Err(BridgeError::Unsupported(_)) => ("unsupported", session.last_status),
        Err(_) => ("failed", session.last_status),
    };
    let mut detail = serde_json::json!({ "kind": kind, "plugin": session.plugins.join(" + ") });
    let mut sha256 = None;
    match &stored {
        Ok(stored) => {
            session.notes.push(stored.summary.clone());
            detail["count"] = stored.rows.into();
            sha256 = session
                .outputs
                .get(stored.from)
                .and_then(|output| output.artifact.as_ref())
                .map(|artifact| artifact.sha256.clone());
        }
        Err(error) => session.notes.push(error.to_string()),
    }
    // Finish the run first. The UI reloads when the job count changes.
    case.finish_analysis_run(run, outcome, Some(exit), Some(ms))?;
    let status = match outcome {
        "succeeded" | "stopped" | "unsupported" => outcome,
        _ => "failed",
    };
    case.finish_job(job, status, &session.notes.join("\n\n"), ms)?;
    case.append_audit(
        "analysis_run",
        Some(&format!("run:{run}")),
        None,
        sha256.as_deref(),
        outcome,
        Some(&detail),
    )?;
    stored.map(|_| ())
}

impl Session<'_> {
    /// Run a Volatility 3 plugin. `names` lists its current name first, then
    /// older names for older Volatility versions.
    fn vol3(&mut self, slug: &str, names: &[&str], extra: &[&str]) -> Result<PluginRun, BridgeError> {
        let mut last = None;
        for (index, name) in names.iter().enumerate() {
            let command = self.engine.command(name, extra);
            let (case, job, before) = (self.case, self.job, self.notes.join("\n\n"));
            let run = self.engine.run(name, extra, |log| {
                let _ = case.update_job_log(job, &format!("{before}\n\n{log}"));
            });
            let missing = parse::plugin_missing(&run.stderr, run.status);
            if missing && index + 1 < names.len() {
                continue;
            }
            last = Some(self.keep(slug, name, command, run)?);
            break;
        }
        last.ok_or_else(|| BridgeError::Message("no plugin name given".into()))
    }

    fn vol2(&mut self, slug: &str, plugin: &str, json: bool) -> Result<PluginRun, BridgeError> {
        let (executable, profile) = require_vol2(self.case)?;
        let profile = format!("--profile={profile}");
        let mut args = vec![profile.as_str(), plugin];
        if json {
            args.push("--output=json");
        }
        self.vol2_args(slug, plugin, &executable, &args)
    }

    fn vol2_args(
        &mut self,
        slug: &str,
        plugin: &str,
        executable: &str,
        args: &[&str],
    ) -> Result<PluginRun, BridgeError> {
        let command = format!("\"{executable}\" -f \"{}\" {}", self.engine.dump, args.join(" "));
        let (case, job) = (self.case, self.job);
        let mut run = self.engine.run_vol2_args(executable, args, |log| {
            let _ = case.update_job_log(job, log);
        });
        // Volatility 2 can report an error and still exit with 0.
        let errors = format!("{}\n{}", run.stderr, run.stdout);
        if run.status == 0
            && (errors.contains("No suitable address space mapping found") || errors.contains("ERROR   :"))
        {
            run.status = 1;
        }
        self.keep(slug, plugin, command, run)
    }

    /// Save the raw output and record the command, whether or not it worked.
    fn keep(
        &mut self,
        slug: &str,
        plugin: &str,
        command: String,
        mut run: PluginRun,
    ) -> Result<PluginRun, BridgeError> {
        run.plugin = plugin.to_string();
        // Some plugins log why they could not work, then exit normally with no
        // rows. That is not the same as finding nothing.
        if run.status == 0 && parse::no_rows(&run.stdout) && parse::gave_up(&run.stderr) {
            run.status = 1;
        }
        self.last_status = run.status;
        self.commands.push(command);
        self.plugins.push(plugin.to_string());
        self.plugins.dedup();
        let version = parse::tool_version(&run.stdout).or_else(|| parse::tool_version(&run.stderr));
        self.case.set_run_tool(
            self.run,
            &self.plugins.join(" + "),
            &self.commands.join("\n"),
            version.as_deref(),
        )?;
        let (artifact, _) =
            self.case.persist_plugin_artifacts(self.run, self.job, slug, &run.raw_stdout, &run.stderr)?;
        if !run.stderr.trim().is_empty() {
            self.notes.push(run.stderr.trim().to_string());
        }
        if stop::stopped(self.case.dir()) {
            return Err(BridgeError::Stopped);
        }
        if run.replaced {
            self.notes.push(format!(
                "Warning: {plugin} printed bytes that are not valid text. They show as \u{fffd}. The stored output is unchanged."
            ));
        }
        if run.status == 0 {
            self.outputs.push(Output {
                slug: slug.into(),
                plugin: plugin.into(),
                text: run.stdout.clone(),
                artifact,
            });
        }
        Ok(run)
    }
}

/// Turn a non-zero exit into an error that says what went wrong.
fn succeeded(run: PluginRun) -> Result<PluginRun, BridgeError> {
    if run.status == 0 {
        return Ok(run);
    }
    if vol2_invoked_as_vol3(&run.stderr, &run.stdout) {
        return Err(BridgeError::Message(
            "That executable is Volatility 2. Choose a Volatility 3 executable for Volatility 3, and set this one as Volatility 2."
                .into(),
        ));
    }
    if let Some(library) = missing_library(&run) {
        return Err(BridgeError::Message(format!(
            "{} needs {library}, which this copy of Volatility 3 does not have. Install it where Volatility 3 is installed.",
            run.plugin
        )));
    }
    if parse::memory_unreadable(&run.stderr) {
        return Err(BridgeError::Message(format!(
            "{} could not read data it needs from this image. Windows may have moved it to disk. This does not mean that there is nothing to find.",
            run.plugin
        )));
    }
    if parse::plugin_missing(&run.stderr, run.status) {
        return Err(BridgeError::Message(format!(
            "This copy of Volatility 3 does not have {}. A newer version may.",
            run.plugin
        )));
    }
    if let Some(reason) = parse::unsupported(&run.stderr) {
        return Err(BridgeError::Unsupported(format!("{} does not support this image. {reason}", run.plugin)));
    }
    // The full output is in the job log. The end of it usually names the cause.
    let output = if run.stderr.trim().is_empty() { &run.stdout } else { &run.stderr };
    let lines: Vec<&str> = output.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    let cause = lines[lines.len().saturating_sub(3)..].join("\n");
    if run.status == -1 {
        return Err(BridgeError::Message(format!("{}: {cause}", run.plugin)));
    }
    Err(BridgeError::Message(format!("{} failed (exit status {}). {cause}", run.plugin, run.status)))
}

/// Volatility 3 leaves out a plugin when a library it needs is not installed.
fn missing_library(run: &PluginRun) -> Option<&'static str> {
    let hashes = ["hashdump", "lsadump", "cachedump"].iter().any(|name| run.plugin.ends_with(name));
    (parse::plugin_missing(&run.stderr, run.status) && run.plugin.contains('.') && hashes).then_some("pycryptodome")
}

fn run_vol3(case: &Case, kind: &str, slug: &str, names: &[&str]) -> Result<(), BridgeError> {
    record(case, kind, names[0], |session| {
        succeeded(session.vol3(slug, names, &[])?)?;
        Ok(())
    })
}

/// Plugins that newer versions of Volatility 3 moved into `windows.malware`.
fn run_malware(case: &Case, kind: &str, plugin: &str) -> Result<(), BridgeError> {
    let (new, old) = (format!("windows.malware.{plugin}"), format!("windows.{plugin}"));
    run_vol3(case, kind, plugin, &[&new, &old])
}

fn run_vol2(case: &Case, kind: &str, plugin: &str, json: bool) -> Result<(), BridgeError> {
    record(case, kind, plugin, |session| {
        succeeded(session.vol2(session.kind, plugin, json)?)?;
        Ok(())
    })
}

const TIMELINER: &str = "timeliner.Timeliner";

/// Events that no other choice collects. Processes, DLLs, connections and
/// registry entries are in the timeline already.
const TIMELINE_SOURCES: &[&str] =
    &["--create-bodyfile", "--plugin-filter", "thrdscan", "unloadedmodules", "symlinkscan", "mftscan"];

/// Volatility 3 first. Volatility 2 runs only when Volatility 3 has no such
/// plugin or cannot read this version of Windows, never because it found nothing.
fn run_either(case: &Case, kind: &str, plugin: &str, plugin2: &str, json: bool) -> Result<(), BridgeError> {
    record(case, kind, plugin, |session| {
        let mut extra: &[&str] = &[];
        if kind == "timeliner" {
            // The normal output gives every row the dates of the last item
            // (Volatility 2.28). The body file has the right ones.
            session.engine.body = Some(case.dir().join("jobs").join(session.job.to_string()).join("body"));
            extra = TIMELINE_SOURCES;
        }
        let run = session.vol3(kind, &[plugin], extra)?;
        let other = parse::plugin_missing(&run.stderr, run.status)
            || parse::unsupported(&run.stderr).is_some()
            || parse::symbol_failure(&run.stderr, run.status);
        // Every image has threads, and every desktop has windows.
        let implausible = run.status == 0
            && match kind {
                "timeliner" => parse::parse_timeliner(&run.stdout, "volatility3")?.is_empty(),
                "wndscan" => parse::no_rows(&run.stdout),
                _ => false,
            };
        if run.status == 0 && !implausible {
            return Ok(());
        }
        let first = if implausible {
            Err(BridgeError::Unsupported(format!(
                "{plugin} returned nothing, although every running Windows has some. It probably cannot read this version."
            )))
        } else {
            succeeded(run).map(drop)
        };
        if !(other || implausible) || require_vol2(case).is_err() {
            return first;
        }
        session.outputs.clear();
        session.notes.push(format!("Volatility 3 could not do this. Trying Volatility 2 {plugin2}."));
        let second = succeeded(session.vol2(&format!("vol2_{kind}"), plugin2, json)?).map(drop);
        if second.is_err() {
            return all(vec![first, second]);
        }
        Ok(())
    })
}

fn run_processes(case: &Case) -> Result<(), BridgeError> {
    record(case, "processes", "windows.pslist", |session| {
        // The OS details are useful but not needed for a process list.
        session.vol3("info", &["windows.info"], &[])?;
        let listed = session.vol3("pslist", &["windows.pslist"], &[])?;
        let usable = listed.status == 0
            && parse::parse_processes(&listed.stdout, "volatility3").is_ok_and(|rows| !rows.is_empty());
        if usable {
            return Ok(());
        }
        // Volatility 2 can read images that Volatility 3 has no symbols for.
        let no_symbols = listed.status == 0 || parse::symbol_failure(&listed.stderr, listed.status);
        if !no_symbols || require_vol2(case).is_err() {
            succeeded(listed)?;
            return Err(BridgeError::Message("Volatility 3 did not return a process list.".into()));
        }
        session.outputs.retain(|output| output.slug != "pslist");
        session.notes.push("Volatility 3 did not return a process list. Trying Volatility 2.".into());
        succeeded(session.vol2("vol2_pslist", "pslist", true)?)?;
        Ok(())
    })?;
    // Both add to the process list, but the list is good without them. Each
    // one records its own failure.
    let _ = run_psxview(case);
    let _ = run_command_lines(case);
    Ok(())
}

fn run_psxview(case: &Case) -> Result<(), BridgeError> {
    let result = record(case, "psxview", "windows.malware.psxview", |session| {
        let names = ["windows.malware.psxview", "windows.psxview"];
        let run = succeeded(session.vol3("psxview", &names, &[])?)?;
        // psxview has no parent or start time, so read those from psscan.
        if !parse::parse_hidden_processes(&run.stdout, "volatility3")?.is_empty() {
            session.vol3("psscan", &["windows.psscan"], &[])?;
        }
        Ok(())
    });
    if result.is_err() {
        case.set_meta("hidden_scan", "unavailable")?;
    }
    result
}

fn run_network(case: &Case) -> Result<(), BridgeError> {
    if vol2_profile(case)?.is_some_and(|profile| legacy_profile(&profile)) {
        return run_connscan(case);
    }
    record(case, "network", "windows.netscan", |session| {
        let scan = session.vol3("netscan", &["windows.netscan"], &[])?;
        let rows = parse::parse_connections(&scan.stdout, "volatility3");
        if scan.status == 0 && rows?.is_empty() {
            session.notes.push("netscan found nothing, which can mean it cannot read this Windows build. Trying netstat, which can miss active and closed connections.".into());
        } else if scan.status == 0 {
            return Ok(());
        }
        let stat = session.vol3("netstat", &["windows.netstat"], &[])?;
        if scan.status != 0 && stat.status != 0 {
            return all(vec![succeeded(scan).map(drop), succeeded(stat).map(drop)]);
        }
        Ok(())
    })
}

fn run_connscan(case: &Case) -> Result<(), BridgeError> {
    record(case, "network", "connscan", |session| {
        succeeded(session.vol2("connscan", "connscan", true)?)?;
        Ok(())
    })
}

fn run_injections(case: &Case) -> Result<(), BridgeError> {
    run_vol3(case, "injections", "malfind", &["windows.malware.malfind", "windows.malfind"])?;
    let mut pids: Vec<i64> = case.list_findings()?.iter().filter_map(|row| row.pid).collect();
    pids.sort_unstable();
    pids.dedup();
    if !pids.is_empty() {
        let _ = run_vadinfo(case, &pids);
    }
    Ok(())
}

fn run_ldr_modules(case: &Case) -> Result<(), BridgeError> {
    let names = ["windows.malware.ldrmodules", "windows.ldrmodules"];
    run_vol3(case, "ldrmodules", "ldrmodules", &names)
}

fn run_vadinfo(case: &Case, pids: &[i64]) -> Result<(), BridgeError> {
    let pids: Vec<String> = pids.iter().map(ToString::to_string).collect();
    let mut extra = vec!["--pid"];
    extra.extend(pids.iter().map(String::as_str));
    record(case, "vadinfo", "windows.vadinfo", |session| {
        succeeded(session.vol3("vadinfo", &["windows.vadinfo"], &extra)?)?;
        Ok(())
    })
}

fn run_command_lines(case: &Case) -> Result<(), BridgeError> {
    run_vol3(case, "cmdline", "cmdline", &["windows.cmdline"])
}

fn run_modules(case: &Case) -> Result<(), BridgeError> {
    run_vol3(case, "modules", "modules", &["windows.modules"])
}

fn run_dlls(case: &Case) -> Result<(), BridgeError> {
    run_vol3(case, "dlls", "dlllist", &["windows.dlllist"])
}

/// Autorun keys. The machine hive is mounted as SOFTWARE, so its paths have no
/// `Software\` prefix. 32-bit programs on 64-bit Windows use WOW6432Node.
const RUN_KEYS: &[(&str, &str)] = &[
    ("runkeys_user_run", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("runkeys_user_runonce", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("runkeys_machine_run", r"Microsoft\Windows\CurrentVersion\Run"),
    ("runkeys_machine_runonce", r"Microsoft\Windows\CurrentVersion\RunOnce"),
    ("runkeys_wow64_run", r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("runkeys_wow64_runonce", r"WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
];

fn run_keys(case: &Case) -> Result<(), BridgeError> {
    record(case, "runkeys", "windows.registry.printkey", |session| {
        for (slug, key) in RUN_KEYS {
            succeeded(session.vol3(slug, &["windows.registry.printkey"], &["--key", key])?)?;
        }
        Ok(())
    })
}

fn run_consoles(case: &Case) -> Result<(), BridgeError> {
    record(case, "consoles", "windows.cmdscan + windows.consoles", |session| {
        if require_vol2(case).is_ok() {
            succeeded(session.vol2("vol2_consoles", "consoles", false)?)?;
            return Ok(());
        }
        for (slug, plugin) in [("cmdscan", "windows.cmdscan"), ("consoles", "windows.consoles")] {
            let run = session.vol3(slug, &[plugin], &[])?;
            if console_absent(&run.stderr) {
                session.notes.push(format!("{plugin} found no console host."));
                session.outputs.retain(|output| output.slug != slug);
                continue;
            }
            succeeded(run)?;
        }
        Ok(())
    })
}

fn run_suggest_profile(case: &Case) -> Result<(), BridgeError> {
    record(case, "suggest", "imageinfo", |session| {
        let executable = configured_volatility2()
            .ok_or_else(|| BridgeError::Message("Choose Volatility 2 in Settings.".into()))?;
        succeeded(session.vol2_args("vol2_imageinfo", "imageinfo", &executable, &["imageinfo"])?)?;
        Ok(())
    })
}

fn console_absent(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no conhost") || lower.contains("unable to find a valid conhost")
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

fn require_vol2(case: &Case) -> Result<(String, String), BridgeError> {
    let executable = configured_volatility2()
        .ok_or_else(|| BridgeError::Message("Choose Volatility 2 in Settings.".into()))?;
    let profile = vol2_profile(case)?.ok_or_else(|| {
        BridgeError::Message("Choose a Volatility 2 profile for this image in Settings.".into())
    })?;
    Ok((executable, profile))
}

/// Parse plugin output and replace the rows of one dataset. Fresh runs and
/// reprocessing both end here, so they cannot disagree.
///
/// Everything is parsed before anything is replaced.
fn store(case: &Case, kind: &str, run: i64, outputs: &[Output]) -> Result<Stored, BridgeError> {
    let first = outputs.first();
    let text = first.map(|output| output.text.as_str()).unwrap_or("");
    let source = first.map(Output::source).unwrap_or("volatility3");
    let artifact = first.and_then(Output::artifact_id);
    let run_id = Some(run);
    let mut from = 0;
    let mut compared = None;
    let (count, label) = match kind {
        "processes" => {
            from = outputs
                .iter()
                .position(|output| output.slug.ends_with("pslist"))
                .ok_or_else(|| BridgeError::Message("There is no process list output.".into()))?;
            let output = &outputs[from];
            let rows = parse::parse_processes(&output.text, output.source())?;
            if rows.is_empty() {
                // Every image has processes, so this is a failed read.
                return Err(BridgeError::Message("Volatility returned no processes.".into()));
            }
            let info = outputs.iter().find(|output| output.slug == "info");
            if let Some(Ok(Some(banner))) = info.map(|output| parse::parse_banner(&output.text)) {
                case.set_os_banner(&banner)?;
            } else if case.image()?.is_some_and(|image| image.os_banner.is_none()) {
                if let Some(profile) = vol2_profile(case)? {
                    case.set_os_banner(&format!("Windows profile {profile} (Volatility 2)"))?;
                }
            }
            case.replace_processes(&rows)?;
            // Hidden rows were part of the replaced table and need a new check.
            case.set_meta("hidden_scan", "unavailable")?;
            case.record_dataset("psxview", None, None, 0)?;
            case.upsert_observations_for_processes(&rows, run_id, output.artifact_id())?;
            (rows.len(), "processes")
        }
        "psxview" => {
            let mut hidden = parse::parse_hidden_processes(text, source)?;
            if let Some(scan) = outputs.iter().find(|output| output.slug == "psscan") {
                let scanned = parse::parse_processes(&scan.text, source)?;
                hidden = hidden.into_iter().map(|row| with_scan_details(row, &scanned)).collect();
            }
            let added = case.apply_hidden(&hidden)?;
            case.upsert_observations_for_processes(&added, run_id, artifact)?;
            (added.len(), "hidden processes")
        }
        "network" => {
            // netstat runs only when netscan failed or found nothing.
            let mut rows = Vec::new();
            for (index, output) in outputs.iter().enumerate() {
                rows = parse::connections_from_output(&output.text, output.source())?;
                from = index;
                if !rows.is_empty() {
                    break;
                }
            }
            case.replace_connections(&rows)?;
            let artifact = outputs.get(from).and_then(Output::artifact_id);
            case.upsert_observations_for_connections(&rows, run_id, artifact)?;
            (rows.len(), "connections")
        }
        "injections" => {
            let rows = parse::parse_findings(text, source)?;
            case.replace_findings(&rows)?;
            case.upsert_observations_for_findings(&rows, run_id, artifact)?;
            (rows.len(), "suspicious memory regions")
        }
        "vadinfo" => {
            let rows = parse::parse_vads(text, source)?;
            let mut by_pid: HashMap<i64, Vec<_>> = HashMap::new();
            for row in rows {
                if let Some(pid) = row.pid {
                    by_pid.entry(pid).or_default().push(row);
                }
            }
            let mut count = 0;
            for (pid, rows) in &by_pid {
                case.replace_vads_for_pid(*pid, rows)?;
                case.record_dataset(&format!("vads:{pid}"), run_id, first.map(|output| output.plugin.as_str()), rows.len())?;
                count += rows.len();
            }
            (count, "memory ranges")
        }
        "ldrmodules" => {
            let rows = parse::parse_ldr_modules(text, source)?;
            case.replace_ldr_modules(&rows)?;
            case.upsert_observations_for_ldr(&rows, run_id, artifact)?;
            (rows.len(), "mapped modules")
        }
        "cmdline" => {
            let rows = parse::parse_command_lines(text, source)?;
            case.replace_command_lines(&rows)?;
            (rows.len(), "command lines")
        }
        "modules" => {
            let rows = parse::parse_modules(text, source)?;
            case.replace_modules(&rows)?;
            (rows.len(), "kernel modules")
        }
        "dlls" => {
            let rows = parse::parse_dlls(text, source)?;
            case.replace_dlls(&rows)?;
            (rows.len(), "DLLs")
        }
        "services" | "tasks" | "userassist" | "shimcache" | "shellbags" | "amcache" => {
            let (name, rows, label) = match kind {
                "services" => ("service", parse::parse_services(text, source)?, "services"),
                "tasks" => ("task", parse::parse_tasks(text, source)?, "scheduled tasks"),
                "userassist" => ("userassist", parse::parse_userassist(text, source)?, "UserAssist entries"),
                "shimcache" => ("shimcache", parse::parse_shimcache(text, source)?, "Shimcache entries"),
                "amcache" => ("amcache", parse::parse_amcache(text, source)?, "Amcache entries"),
                _ => ("shellbag", parse::parse_shellbags(text, source)?, "shellbags"),
            };
            case.replace_persistence(name, &rows)?;
            case.upsert_observations_for_persistence(&rows, run_id, artifact)?;
            (rows.len(), label)
        }
        "masquerade" => {
            let (rows, both, processes) = parse::parse_masquerade(text, source)?;
            if both == 0 && processes > 0 {
                return Err(BridgeError::Unsupported(
                    "No process had both program paths in memory, so nothing could be compared.".into(),
                ));
            }
            compared = Some(format!("{both} of {processes} processes had both paths in memory and were compared"));
            case.replace_detections(kind, &rows)?;
            case.upsert_observations_for_detections(&rows, run_id, artifact)?;
            (rows.len(), "disguised programs")
        }
        "ghosting" | "hollowing" | "threads" | "etwpatch" | "svcdiff" | "drivermodule" => {
            let rows = parse::parse_detections(kind, text, source)?;
            case.replace_detections(kind, &rows)?;
            case.upsert_observations_for_detections(&rows, run_id, artifact)?;
            let label = match kind {
                "ghosting" => "deleted program files",
                "hollowing" => "signs of replaced programs",
                "threads" => "signs of suspicious threads",
                "etwpatch" => "changed logging functions",
                "svcdiff" => "hidden services",
                _ => "drivers without a listed module",
            };
            (rows.len(), label)
        }
        "owners" => {
            let rows = parse::parse_owners(text, source)?;
            case.replace_owners(&rows)?;
            (rows.len(), "process owners")
        }
        "runkeys" => {
            // One output per registry key.
            let mut parsed = Vec::new();
            for output in outputs {
                parsed.push((parse::parse_run_keys(&output.text, source)?, output.artifact_id()));
            }
            let rows: Vec<_> = parsed.iter().flat_map(|(rows, _)| rows.iter().cloned()).collect();
            case.replace_persistence("run", &rows)?;
            for (rows, artifact) in &parsed {
                case.upsert_observations_for_persistence(rows, run_id, *artifact)?;
            }
            (rows.len(), "autorun entries")
        }
        "consoles" => {
            let mut parsed = Vec::new();
            for output in outputs {
                let rows = if output.source() == "volatility2" {
                    parse::parse_consoles_text(&output.text, "volatility2")?
                } else {
                    parse::parse_console_text(&output.text, "volatility3")?
                };
                parsed.push((rows, output.artifact_id()));
            }
            let rows: Vec<_> = parsed.iter().flat_map(|(rows, _)| rows.iter().cloned()).collect();
            case.replace_console_text(&rows)?;
            for (rows, artifact) in &parsed {
                case.upsert_observations_for_console(rows, run_id, *artifact)?;
            }
            (rows.len(), "console rows")
        }
        "clipboard" => {
            let rows = parse::parse_clipboard(text, source)?;
            case.replace_clipboard(&rows)?;
            (rows.len(), "clipboard rows")
        }
        "sam" | "lsa" | "cached" => {
            let (rows, label) = match kind {
                "sam" => (parse::parse_hashdump(text, source)?, "SAM hashes"),
                "lsa" => (parse::parse_lsadump(text, source)?, "LSA secrets"),
                _ => (parse::parse_cachedump(text, source)?, "cached domain hashes"),
            };
            case.replace_accounts(kind, &rows)?;
            (rows.len(), label)
        }
        "filescan" => {
            let rows = parse::parse_files(text, source)?;
            case.replace_files(&rows)?;
            case.upsert_observations_for_files(&rows, run_id, artifact)?;
            (rows.len(), "files")
        }
        "timeliner" => {
            let rows = parse::parse_timeliner(text, source)?;
            case.replace_timeliner(&rows)?;
            (rows.len(), "timeline rows")
        }
        "wndscan" => {
            let rows = parse::parse_windows(text, source)?;
            case.replace_windows(&rows)?;
            (rows.len(), "windows")
        }
        "suggest" => {
            let summary = text
                .lines()
                .filter(|line| line.to_ascii_lowercase().contains("suggested profile"))
                .collect::<Vec<_>>()
                .join("\n");
            let summary = if summary.is_empty() { text.trim().to_string() } else { summary };
            return Ok(Stored { summary, rows: 0, from });
        }
        _ => return Err(BridgeError::Message(format!("nothing stores {kind} output"))),
    };
    let plugin = outputs.get(from).map(|output| output.plugin.clone());
    if kind != "vadinfo" {
        case.record_dataset(kind, run_id, plugin.as_deref(), count)?;
    }
    case.rebuild_timeline()?;
    Ok(Stored {
        summary: match compared {
            Some(note) => format!("{count} {label}. {note}"),
            None => format!("{count} {label}"),
        },
        rows: count,
        from,
    })
}

/// Replace a psxview row with the fuller psscan row for the same process.
fn with_scan_details(row: ProcessRow, scanned: &[ProcessRow]) -> ProcessRow {
    let offset = address(row.offset.as_deref());
    let by_offset = scanned
        .iter()
        .find(|scan| offset.is_some() && address(scan.offset.as_deref()) == offset);
    let mut by_name = scanned
        .iter()
        .filter(|scan| scan.pid == row.pid && scan.name == row.name && !has_exited(scan));
    let found = by_offset.or_else(|| by_name.next().filter(|_| by_name.next().is_none()));
    match found {
        Some(scan) => ProcessRow {
            hidden: true,
            raw_json: row.raw_json,
            ..scan.clone()
        },
        None => row,
    }
}

/// Datasets in the order they must be rebuilt: psxview adds to processes.
const DATASET_KINDS: &[&str] = &[
    "processes", "psxview", "cmdline", "network", "injections", "ldrmodules", "modules", "dlls", "services",
    "tasks", "runkeys", "userassist", "shimcache", "shellbags", "consoles", "clipboard", "sam", "lsa", "cached",
    "filescan", "timeliner", "wndscan", "masquerade", "ghosting", "hollowing", "threads", "etwpatch", "svcdiff",
    "drivermodule", "amcache", "owners",
];

/// Read the stored plugin output again with the current parsers. Volatility
/// does not run, and output that no longer matches its hash is refused.
pub fn reprocess(case_dir: &Path) -> Result<(), BridgeError> {
    let (case, _lock) = open_locked(case_dir)?;
    let started = Instant::now();
    let job = case.start_job("reprocess", "Read stored plugin output with the current parsers")?;
    let result = reprocess_all(&case, job);
    let (status, log) = match &result {
        Ok(log) => ("succeeded", log.clone()),
        Err(BridgeError::Stopped) => ("stopped", "Stopped. Results already read again were kept.".into()),
        Err(error) => ("failed", error.to_string()),
    };
    case.finish_job(job, status, &log, elapsed(started))?;
    result.map(|_| ())
}

fn reprocess_all(case: &Case, job: i64) -> Result<String, BridgeError> {
    let mut artifacts: HashMap<i64, Vec<SourceArtifact>> = HashMap::new();
    for artifact in case.list_source_artifacts()? {
        if artifact.role == "stdout" {
            artifacts.entry(artifact.run_id).or_default().push(artifact);
        }
    }
    let runs = case.current_runs()?;
    let usable = |run: &&AnalysisRun| {
        matches!(run.outcome.as_str(), "succeeded" | "parse_failed") && artifacts.contains_key(&run.id)
    };
    let mut plan: Vec<&AnalysisRun> = DATASET_KINDS
        .iter()
        .filter_map(|kind| runs.iter().filter(usable).find(|run| run.kind == *kind))
        .collect();
    // Memory ranges are stored per process, so several runs can be in use.
    let mut vad_runs: Vec<i64> = case
        .list_datasets()?
        .into_iter()
        .filter(|dataset| dataset.key.starts_with("vads:"))
        .filter_map(|dataset| dataset.run_id)
        .collect();
    vad_runs.sort_unstable();
    vad_runs.dedup();
    plan.extend(runs.iter().filter(usable).filter(|run| vad_runs.contains(&run.id)).rev());

    let mut lines = Vec::new();
    let mut failures = 0;
    for old in &plan {
        if stop::stopped(case.dir()) {
            return Err(BridgeError::Stopped);
        }
        match reprocess_run(case, job, old, &artifacts[&old.id]) {
            Ok(summary) => lines.push(format!("{}: {summary}", old.kind)),
            Err(error) => {
                failures += 1;
                lines.push(format!("{}: failed. {error}", old.kind));
            }
        }
        let _ = case.update_job_log(job, &lines.join("\n"));
    }
    for item in case.coverage()? {
        let planned = plan.iter().any(|run| run.kind == item.key);
        if !planned && (item.count > 0 || (item.key == "psxview" && !plan.is_empty())) {
            lines.push(format!("{}: no stored output. Run the plugin again.", item.key));
        }
    }
    if plan.is_empty() {
        lines.push("This case has no stored plugin output to read.".into());
    }
    if failures > 0 {
        return Err(BridgeError::Message(lines.join("\n")));
    }
    Ok(lines.join("\n"))
}

fn reprocess_run(
    case: &Case,
    job: i64,
    old: &AnalysisRun,
    artifacts: &[SourceArtifact],
) -> Result<String, BridgeError> {
    let started = Instant::now();
    let run = case.begin_analysis_run(
        Some(job),
        &old.kind,
        old.plugin.as_deref(),
        old.command.as_deref(),
        old.tool_version.as_deref(),
    )?;
    let result = read_outputs(case, run, old, artifacts).and_then(|outputs| store(case, &old.kind, run, &outputs));
    let outcome = if result.is_ok() { "succeeded" } else { "parse_failed" };
    case.finish_analysis_run(run, outcome, None, Some(elapsed(started)))?;
    case.append_audit(
        "reprocess",
        Some(&format!("run:{run}")),
        None,
        None,
        outcome,
        Some(&serde_json::json!({ "kind": old.kind, "from": old.id })),
    )?;
    result.map(|stored| stored.summary)
}

fn read_outputs(
    case: &Case,
    run: i64,
    old: &AnalysisRun,
    artifacts: &[SourceArtifact],
) -> Result<Vec<Output>, BridgeError> {
    let plugins: Vec<&str> = old.plugin.as_deref().unwrap_or("").split(" + ").collect();
    let mut outputs = Vec::new();
    for artifact in artifacts {
        let bytes = case.read_source_artifact(artifact)?;
        let file = artifact.relative_path.rsplit('/').next().unwrap_or("");
        let slug = file.trim_end_matches(".stdout.json").to_string();
        // The new run points at the same file.
        let artifact = case.register_source_artifact(
            run,
            &artifact.relative_path,
            &artifact.sha256,
            artifact.size,
            artifact.media_type.as_deref(),
            &artifact.role,
        )?;
        let plugin = plugins
            .iter()
            .find(|plugin| {
                // After a fallback the run names a plugin from each version.
                let second = slug.starts_with("vol2_");
                second != plugin.contains('.') && (second || plugin.rsplit('.').next() == Some(slug.as_str()))
            })
            .or(plugins.first())
            .map(|plugin| (*plugin).to_string())
            .unwrap_or_default();
        outputs.push(Output {
            slug,
            plugin,
            text: String::from_utf8_lossy(&bytes).into_owned(),
            artifact: Some(artifact),
        });
    }
    Ok(outputs)
}

pub fn volatility_config_path() -> std::path::PathBuf {
    data_dir().join("volatility.txt")
}

pub fn volatility2_config_path() -> std::path::PathBuf {
    data_dir().join("volatility2.txt")
}

pub fn saved_volatility() -> Option<String> {
    trimmed_path(std::fs::read_to_string(volatility_config_path()).ok())
}

pub fn saved_volatility2() -> Option<String> {
    trimmed_path(std::fs::read_to_string(volatility2_config_path()).ok())
}

/// The Volatility 3 path that a local run would use, if one is set.
pub fn configured_volatility() -> Option<String> {
    saved_volatility().or_else(|| trimmed_path(std::env::var("VOLTRACE_VOL3").ok()))
}

/// The Volatility 2 path that a local run would use, if one is set.
pub fn configured_volatility2() -> Option<String> {
    saved_volatility2().or_else(|| trimmed_path(std::env::var("VOLTRACE_VOL2").ok()))
}

/// The version whose output was compared with real images. Others usually work.
const TESTED: &str = "Volatility 3 2.28.2";

/// What this copy of Volatility 3 can do, for Settings.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolatilityCheck {
    pub version: String,
    /// Set when VolTrace was tested with a different version.
    pub tested: Option<&'static str>,
    pub features: Vec<Feature>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Feature {
    pub label: &'static str,
    pub available: bool,
    /// Why not, and what would help.
    pub note: Option<String>,
}

/// Feature, and its plugins with every name they have had.
const FEATURES: &[(&str, &[&[&str]])] = &[
    ("Processes", &[&["windows.pslist"], &["windows.psscan"], &["windows.cmdline"], &["windows.malware.psxview", "windows.psxview"]]),
    ("Connections", &[&["windows.netscan"], &["windows.netstat"]]),
    ("Injections", &[&["windows.malware.malfind", "windows.malfind"], &["windows.vadinfo"]]),
    ("Loader lists, DLLs and kernel modules", &[&["windows.malware.ldrmodules", "windows.ldrmodules"], &["windows.dlllist"], &["windows.modules"]]),
    ("Autostart and program history", &[&["windows.svcscan"], &["windows.registry.scheduled_tasks", "windows.scheduled_tasks"], &["windows.registry.printkey"], &["windows.registry.userassist"], &["windows.shimcachemem"]]),
    ("Console text", &[&["windows.cmdscan"], &["windows.consoles"]]),
    ("Process owners", &[&["windows.getsids"]]),
    ("Amcache", &[&["windows.registry.amcache", "windows.amcache"]]),
    ("Hidden services and drivers", &[&["windows.malware.svcdiff", "windows.svcdiff"], &["windows.malware.drivermodule", "windows.drivermodule"]]),
    ("Process tampering", &[&["windows.malware.pebmasquerade", "windows.pebmasquerade"], &["windows.malware.processghosting", "windows.processghosting"], &["windows.malware.hollowprocesses", "windows.hollowprocesses"]]),
    ("Suspicious threads", &[&["windows.malware.suspicious_threads", "windows.suspicious_threads"]]),
    ("Tampered logging", &[&["windows.etwpatch"]]),
    ("Files", &[&["windows.filescan"]]),
    ("Window titles", &[&["windows.windows"]]),
    ("Extra timeline events", &[&["timeliner"]]),
    ("File system events in the timeline", &[&["windows.mftscan"]]),
    ("Account hashes and secrets", &[&["windows.registry.hashdump"], &["windows.registry.lsadump"], &["windows.registry.cachedump"]]),
];

/// Ask the chosen Volatility 3 which plugins it can load.
pub fn check_volatility() -> Result<VolatilityCheck, BridgeError> {
    let executable = resolve_local_vol3(saved_volatility(), std::env::var("VOLTRACE_VOL3").ok());
    let output = stop::quiet(&mut Command::new(&executable))
        .arg("-h")
        // Argparse wraps long lines at the width of the terminal.
        .env("COLUMNS", "200")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| BridgeError::Message(format!("Could not start {executable}. {error}")))?;
    let text = format!("{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    let version = parse::tool_version(&text).ok_or_else(|| BridgeError::Message("That program is not Volatility 3.".into()))?;
    if !version.starts_with("Volatility 3") {
        return Err(BridgeError::Message(format!("{version} is chosen here. Choose a Volatility 3 executable.")));
    }
    let tested = (version != TESTED).then_some(TESTED);
    Ok(VolatilityCheck { version, tested, features: features(&text) })
}

fn features(help: &str) -> Vec<Feature> {
    let (listed, broken) = help.split_once("could not be loaded").unwrap_or((help, ""));
    // A plugin line is "    windows.pslist.PsList", sometimes with a description.
    let has = |name: &str| {
        listed.lines().any(|line| {
            line.trim_start().strip_prefix(name).and_then(|rest| rest.strip_prefix('.')).is_some_and(|rest| rest.starts_with(char::is_uppercase))
        })
    };
    let failed = |name: &str| {
        broken.split([',', '\n']).any(|part| part.trim().strip_prefix("volatility3.plugins.") == Some(name))
    };
    FEATURES
        .iter()
        .map(|(label, plugins)| {
            let missing: Vec<&str> = plugins.iter().filter(|names| !names.iter().any(|name| has(name))).map(|names| names[0]).collect();
            let library = match *label {
                "Account hashes and secrets" => "pycryptodome",
                "File system events in the timeline" => "yara-python",
                _ => "a library that is not installed",
            };
            let note = match missing.first() {
                None => None,
                Some(_) if plugins.iter().flat_map(|names| names.iter()).any(|name| failed(name)) => Some(format!("Needs {library}")),
                Some(_) => Some(format!("This version does not have {}", missing.join(", "))),
            };
            Feature { label, available: missing.is_empty(), note }
        })
        .collect()
}

pub fn save_volatility(executable: &Path) -> Result<(), BridgeError> {
    save_executable(executable, &volatility_config_path(), "Choose the Volatility 3 executable.")
}

pub fn save_volatility2(executable: &Path) -> Result<(), BridgeError> {
    save_executable(executable, &volatility2_config_path(), "Choose the Volatility 2 executable.")
}

fn save_executable(executable: &Path, config: &Path, prompt: &str) -> Result<(), BridgeError> {
    if !executable.is_file() {
        return Err(BridgeError::Message(prompt.into()));
    }
    if let Some(parent) = config.parent() {
        std::fs::create_dir_all(parent).map_err(|source| {
            BridgeError::Message(format!("could not create {}: {source}", parent.display()))
        })?;
    }
    std::fs::write(config, executable.display().to_string())
        .map_err(|source| BridgeError::Message(format!("could not save {}: {source}", config.display())))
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

fn engine(case: &Case) -> Result<Engine, BridgeError> {
    let image = case.image()?.ok_or(BridgeError::NoImage)?;
    Ok(Engine {
        case_dir: case.dir().to_path_buf(),
        dump: image.path,
        body: None,
    })
}

impl Engine {
    fn vol3(&self) -> String {
        resolve_local_vol3(saved_volatility(), std::env::var("VOLTRACE_VOL3").ok())
    }

    /// Everything after the executable.
    fn vol3_args(&self, plugin: &str, extra: &[&str]) -> Vec<String> {
        let cache = data_dir();
        // Volatility separates folders with a semicolon on every system.
        let symbols: Vec<String> = symbol_dirs().iter().map(|dir| dir.display().to_string()).collect();
        let mut args = vec!["-f".into(), self.dump.clone(), "-r".into()];
        match &self.body {
            Some(folder) => args.extend(["none".into(), "-o".into(), folder.display().to_string()]),
            None => args.push("json".into()),
        }
        args.extend([
            "--cache-path".into(),
            cache.display().to_string(),
            "-s".into(),
            symbols.join(";"),
            plugin.into(),
        ]);
        args.extend(extra.iter().map(|part| (*part).to_string()));
        args
    }

    /// The command as recorded for the analyst, quoted where needed.
    fn command(&self, plugin: &str, extra: &[&str]) -> String {
        std::iter::once(self.vol3())
            .chain(self.vol3_args(plugin, extra))
            .map(|part| if part.contains(' ') { format!("\"{part}\"") } else { part })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn run(&self, plugin: &str, extra: &[&str], on_log: impl FnMut(&str)) -> PluginRun {
        let symbols = data_dir().join("symbols");
        if let Err(error) = std::fs::create_dir_all(&symbols) {
            return PluginRun::failed(format!(
                "could not create Volatility cache at {}: {error}",
                symbols.display()
            ));
        }
        let mut command = Command::new(self.vol3());
        command.args(self.vol3_args(plugin, extra));
        let Some(folder) = &self.body else { return self.finish(command, on_log) };
        if let Err(error) = std::fs::create_dir_all(folder) {
            return PluginRun::failed(format!("could not create {}: {error}", folder.display()));
        }
        let mut run = self.finish(command, on_log);
        // The body file is the result, so it is what the case stores.
        let body = std::fs::read(folder.join("volatility.body")).unwrap_or_default();
        run.stdout = String::from_utf8_lossy(&body).into_owned();
        run.replaced = std::str::from_utf8(&body).is_err();
        run.raw_stdout = body;
        let _ = std::fs::remove_dir_all(folder);
        run
    }

    fn run_vol2_args(&self, executable: &str, args: &[&str], on_log: impl FnMut(&str)) -> PluginRun {
        let mut command = Command::new(executable);
        command.arg("-f").arg(&self.dump).args(args);
        self.finish(command, on_log)
    }

    fn finish(&self, command: Command, on_log: impl FnMut(&str)) -> PluginRun {
        run_process(&self.case_dir, command, on_log).unwrap_or_else(PluginRun::failed)
    }
}

fn run_process(case_dir: &Path, mut command: Command, on_log: impl FnMut(&str)) -> Result<PluginRun, String> {
    // Without this, Windows Python writes the ANSI code page and drops characters.
    stop::quiet(&mut command)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUTF8", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    stop::isolate(case_dir, &mut command);
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (captured, status) = stop::supervise(case_dir, child, || read_pipes(stdout, stderr, on_log))
        .map_err(|error| error.to_string())?;
    Ok(PluginRun {
        plugin: String::new(),
        status: status.code().unwrap_or(-1),
        replaced: captured.replaced_bytes(),
        stdout: captured.stdout,
        raw_stdout: captured.raw_stdout,
        stderr: captured.stderr,
    })
}

fn elapsed(started: Instant) -> i64 {
    started.elapsed().as_millis().min(i64::MAX as u128) as i64
}

/// Hash an image and make it the case's image. Replacing one that already has
/// evidence needs `replace`, because the evidence tables are cleared.
pub fn ingest_local(case_dir: &Path, dump: &Path, replace: bool) -> Result<(), BridgeError> {
    let (case, _lock) = open_locked(case_dir)?;
    // A relative path would only work from the folder it was typed in.
    let dump = &std::path::absolute(dump).unwrap_or_else(|_| dump.to_path_buf());
    let job = case.start_job("ingest", &format!("hash {}", dump.display()))?;
    let started = Instant::now();
    let result = case.ingest_local_replacing(dump, replace, &|| stop::stopped(case.dir()));
    let stopped = matches!(result, Err(CaseError::Image(ImageError::Stopped)));
    let (status, log) = match &result {
        Err(_) if stopped => ("stopped", "Stopped. The case was not changed.".to_string()),
        Ok(image) => ("succeeded", format!("{} bytes\n{}", image.size, image.sha256)),
        Err(error) => ("failed", error.to_string()),
    };
    case.finish_job(job, status, &log, elapsed(started))?;
    if stopped {
        return Err(BridgeError::Stopped);
    }
    result.map(|_| ()).map_err(BridgeError::from)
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

    #[test]
    fn features_name_what_is_missing() {
        let help = "Volatility 3 Framework 2.28.2\n    timeliner.Timeliner\n    windows.filescan.FileScan  Scans for files\n    windows.windowstations.WindowStations\n    windows.malfind.Malfind\n    windows.vadinfo.VadInfo\n\nThe following plugins could not be loaded (use -vv to see why):\nvolatility3.plugins.windows.mftscan, volatility3.plugins.windows.registry.cachedump,\nvolatility3.plugins.windows.registry.hashdump";
        let found = features(help);
        let of = |label: &str| found.iter().find(|feature| feature.label == label).unwrap();
        assert!(of("Files").available && of("Injections").available && of("Extra timeline events").available);
        assert_eq!(of("Account hashes and secrets").note.as_deref(), Some("Needs pycryptodome"));
        assert_eq!(of("File system events in the timeline").note.as_deref(), Some("Needs yara-python"));
        // windowstations is a different plugin.
        assert_eq!(of("Window titles").note.as_deref(), Some("This version does not have windows.windows"));
    }
}
