use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use voltrace_bridge::{
    ingest_local, reprocess, run_job, run_job_with_pid, run_selected, save_volatility, save_volatility2,
    configured_volatility, configured_volatility2, stop, stop_all, BridgeError, JobKind, Stoppable, VolatilityCheck,
};
use voltrace_core::{
    app_version, build_and_persist, expand_thread_from_seed, export_case_bundle, generate_narrative,
    latest_narrative, load_ai_config, load_case_brief, load_trace_graph, preview_redaction,
    resolve_evidence, save_ai_config, test_ai_connection, verify_export_bundle, AiNarrative,
    AiProviderConfig, Case, CaseBrief, CaseStatus, EvidenceRecord, EvidenceThread, EvidenceThreadInput,
    ExportResult, GenerateNarrativeRequest, GenerateNarrativeResult, RedactionManifest,
    RedactionOptions, MemoryHits, Snapshot, TraceGraph, ViewExport,
};
use tauri::Manager;

#[tauri::command(async)]
fn reveal_path(path: String) -> Result<(), String> {
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err(format!("Path not found: {path}"));
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&target)
            .status()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(&target)
            .status()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&target)
            .status()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command(async)]
fn cases_dir() -> Result<String, String> {
    let home = if cfg!(windows) {
        std::env::var("USERPROFILE")
    } else {
        std::env::var("HOME")
    }
    .map_err(|error| error.to_string())?;
    let dir = PathBuf::from(home).join("Documents/VolTrace/cases");
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(dir.display().to_string())
}

#[tauri::command(async)]
fn create_case(parent: String, name: String) -> Result<String, String> {
    let clean = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    let clean = clean.trim_matches('-');
    if clean.is_empty() {
        return Err("Give the case a name.".into());
    }
    let dir = PathBuf::from(parent).join(format!("{clean}.voltrace"));
    if dir.exists() {
        return Err(format!("{} already exists.", dir.display()));
    }
    Case::create(&dir).map_err(|error| error.to_string())?;
    Ok(dir.display().to_string())
}

#[tauri::command(async)]
fn open_snapshot(dir: String) -> Result<Snapshot, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.snapshot())
        .map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn case_status(dir: String) -> Result<CaseStatus, String> {
    let path = PathBuf::from(dir);
    // Read this first. A job that ends in between is then reported by the next poll.
    let in_flight = JOBS.lock().is_ok_and(|jobs| jobs.active.contains(&path));
    let mut status = Case::open(&path)
        .and_then(|case| case.status())
        .map_err(|error| error.to_string())?;
    status.busy |= in_flight;
    if !status.busy {
        status.last_error = JOBS.lock().ok().and_then(|jobs| jobs.errors.get(&path).cloned());
    }
    Ok(status)
}

#[tauri::command(async)]
fn dismiss_error(dir: String) {
    if let Ok(mut jobs) = JOBS.lock() {
        jobs.errors.remove(&PathBuf::from(dir));
    }
}

#[tauri::command(async)]
fn raw_row(dir: String, dataset: String, row_id: i64) -> Result<Option<String>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.raw_row(&dataset, row_id))
        .map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn begin_reprocess(dir: String) -> Result<(), String> {
    spawn_job(dir, move |path| reprocess(&path).map_err(|error| error.to_string()))
}

#[tauri::command(async)]
fn stop_job(dir: String) -> bool {
    stop(PathBuf::from(dir).as_path())
}

#[tauri::command(async)]
fn begin_ingest_local(dir: String, dump: String, replace: bool) -> Result<(), String> {
    spawn_job(dir, move |path| {
        ingest_local(&path, PathBuf::from(dump).as_path(), replace).map_err(|error| error.to_string())
    })
}

#[tauri::command(async)]
fn begin_analysis(dir: String, kind: String) -> Result<(), String> {
    let kind = JobKind::parse(&kind).ok_or_else(|| format!("unknown analysis {kind}"))?;
    spawn_job(dir, move |path| run_job(&path, kind).map_err(|error| error.to_string()))
}

#[tauri::command(async)]
fn begin_analysis_many(dir: String, kinds: Vec<String>) -> Result<(), String> {
    let mut parsed = Vec::new();
    for kind in kinds {
        parsed.push(JobKind::parse(&kind).ok_or_else(|| format!("unknown analysis {kind}"))?);
    }
    spawn_job(dir, move |path| {
        run_selected(&path, &parsed).map_err(|error| error.to_string())
    })
}

#[tauri::command(async)]
fn begin_analysis_pid(dir: String, kind: String, pid: i64) -> Result<(), String> {
    let kind = JobKind::parse(&kind).ok_or_else(|| format!("unknown analysis {kind}"))?;
    spawn_job(dir, move |path| {
        run_job_with_pid(&path, kind, pid).map_err(|error| error.to_string())
    })
}

#[tauri::command(async)]
fn volatility2_path() -> Option<String> {
    configured_volatility2()
}

#[tauri::command(async)]
fn set_volatility2_path(executable: String) -> Result<(), String> {
    save_volatility2(PathBuf::from(executable).as_path()).map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn set_vol2_profile(dir: String, profile: String) -> Result<(), String> {
    let profile = profile.trim().to_string();
    if profile.is_empty() {
        return Err("Choose a Volatility 2 profile.".into());
    }
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.set_meta("vol2_profile", &profile))
        .map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn export_case(dir: String) -> Result<ExportResult, String> {
    let dest = PathBuf::from(&dir).join("export");
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    if case.busy().map_err(|e| e.to_string())? {
        return Err("Wait for the running job to finish, then export.".into());
    }
    export_case_bundle(&case, &dest, true).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn verify_export(dir: String) -> Result<voltrace_core::VerifyResult, String> {
    let export_dir = PathBuf::from(&dir).join("export");
    verify_export_bundle(&export_dir).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn resolve_evidence_cmd(dir: String, evidence_id: String) -> Result<EvidenceRecord, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    resolve_evidence(&case, &evidence_id).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn get_latest_narrative(dir: String) -> Result<Option<AiNarrative>, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    latest_narrative(&case).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn save_evidence_thread_revision(
    dir: String,
    input: EvidenceThreadInput,
    id: Option<i64>,
    disposition: Option<String>,
    rationale: Option<String>,
) -> Result<EvidenceThread, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| {
            case.save_evidence_thread_revision(
                &input,
                id,
                disposition.as_deref(),
                rationale.as_deref(),
            )
        })
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn set_analyst_label(dir: String, label: String) -> Result<(), String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.set_analyst_label(&label))
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn process_dlls(dir: String, pid: i64) -> Result<Vec<voltrace_core::DllRow>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.list_dlls_for_pid(pid))
        .map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn process_vads(dir: String, pid: i64) -> Result<Vec<voltrace_core::VadRow>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.list_vads_for_pid(pid))
        .map_err(|error| error.to_string())
}

/// DLLs and memory ranges are not part of the snapshot, so they are searched here.
#[tauri::command(async)]
fn search_memory(dir: String, query: String) -> Result<MemoryHits, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.search_memory(&query, 200))
        .map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn save_view(dir: String, dest: String, view: ViewExport) -> Result<(), String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.save_view(PathBuf::from(dest).as_path(), &view))
        .map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn launch_case() -> Option<String> {
    std::env::args().skip(1).find(|arg| PathBuf::from(arg).join("case.db").is_file())
}

#[tauri::command(async)]
fn volatility_path() -> Option<String> {
    configured_volatility()
}

#[tauri::command(async)]
fn set_volatility_path(executable: String) -> Result<(), String> {
    save_volatility(PathBuf::from(executable).as_path()).map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn check_volatility() -> Result<VolatilityCheck, String> {
    voltrace_bridge::check_volatility().map_err(|error| error.to_string())
}

#[tauri::command(async)]
fn find_volatility() -> Vec<String> {
    voltrace_bridge::find_volatility()
}

#[tauri::command(async)]
fn get_app_version() -> String {
    app_version().to_string()
}

#[tauri::command(async)]
fn build_trace_graph(dir: String) -> Result<TraceGraph, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    let (graph, _) = build_and_persist(&case).map_err(|e| e.to_string())?;
    Ok(graph)
}

#[tauri::command(async)]
fn get_trace_graph(dir: String) -> Result<Option<TraceGraph>, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    load_trace_graph(&case).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn get_case_brief(dir: String) -> Result<Option<CaseBrief>, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    load_case_brief(&case).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn list_evidence_threads(dir: String) -> Result<Vec<EvidenceThread>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.list_evidence_threads())
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn save_evidence_thread(
    dir: String,
    input: EvidenceThreadInput,
    id: Option<i64>,
) -> Result<EvidenceThread, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.save_evidence_thread(&input, id))
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn delete_evidence_thread(dir: String, id: i64) -> Result<(), String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.delete_evidence_thread(id))
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn start_evidence_thread(dir: String, seed_id: String, title: Option<String>) -> Result<EvidenceThread, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    let graph = load_trace_graph(&case)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Build the Memory Trace graph first.".to_string())?;
    let steps = expand_thread_from_seed(&graph, &seed_id);
    let input = EvidenceThreadInput {
        title: title.unwrap_or_else(|| format!("Thread from {seed_id}")),
        seed_id,
        steps,
        notes: None,
    };
    case.save_evidence_thread(&input, None)
        .map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn get_ai_config() -> AiProviderConfig {
    // The key stays in its file. The page only needs to know whether one is set.
    AiProviderConfig {
        api_key: None,
        ..load_ai_config()
    }
}

#[tauri::command(async)]
fn has_ai_key() -> bool {
    load_ai_config().api_key.is_some_and(|key| !key.trim().is_empty())
}

#[tauri::command(async)]
fn set_ai_config(config: AiProviderConfig) -> Result<(), String> {
    save_ai_config(&config).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn test_ai(config: Option<AiProviderConfig>) -> Result<String, String> {
    let saved = load_ai_config();
    let mut config = config.unwrap_or_else(|| saved.clone());
    if config.api_key.as_deref().unwrap_or("").is_empty() {
        config.api_key = saved.api_key;
    }
    test_ai_connection(&config).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn preview_ai_redaction(
    dir: String,
    include_console_excerpts: bool,
) -> Result<(serde_json::Value, RedactionManifest), String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    let options = RedactionOptions {
        include_console_excerpts,
        // The preview shows what a remote provider would receive.
        redact_usernames: true,
        ..RedactionOptions::default()
    };
    preview_redaction(&case, &options).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn generate_ai_narrative(
    dir: String,
    request: GenerateNarrativeRequest,
) -> Result<GenerateNarrativeResult, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    generate_narrative(&case, &request).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn export_trace(dir: String) -> Result<ExportResult, String> {
    let dest = PathBuf::from(&dir).join("export");
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    // Frozen export — do not rebuild Trace.
    if case.busy().map_err(|e| e.to_string())? {
        return Err("Wait for the running job to finish, then export.".into());
    }
    export_case_bundle(&case, &dest, true).map_err(|e| e.to_string())
}

/// Jobs started from this window. The case lock covers other processes, but a
/// job can also fail before it reaches the case, and the UI has to show that.
#[derive(Default)]
struct Jobs {
    active: HashSet<PathBuf>,
    errors: HashMap<PathBuf, String>,
}

static JOBS: LazyLock<Mutex<Jobs>> = LazyLock::new(Mutex::default);

fn spawn_job<F>(dir: String, work: F) -> Result<(), String>
where
    F: FnOnce(PathBuf) -> Result<(), String> + Send + 'static,
{
    let path = PathBuf::from(&dir);
    Case::open(&path).map_err(|error| error.to_string())?;
    {
        let mut jobs = JOBS.lock().map_err(|error| error.to_string())?;
        if !jobs.active.insert(path.clone()) {
            return Err("Another job is already running on this case.".into());
        }
        jobs.errors.remove(&path);
    }
    let stoppable = Stoppable::new(&path);
    std::thread::spawn(move || {
        let _stoppable = stoppable;
        let work_path = path.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(work_path)))
            .unwrap_or_else(|_| Err("The job stopped unexpectedly. See the job log.".into()));
        if let Ok(mut jobs) = JOBS.lock() {
            jobs.active.remove(&path);
            // The analyst asked for a stop, so it is not an error to report.
            if let Err(error) = result.or_else(|error| {
                if error == BridgeError::Stopped.to_string() { Ok(()) } else { Err(error) }
            }) {
                eprintln!("voltrace job: {error}");
                jobs.errors.insert(path, error);
            }
        }
    });
    Ok(())
}

pub fn run() {
    // Before anything reads the settings. They can be entered again if this fails.
    if let Err(error) = voltrace_core::adopt_shared_settings() {
        eprintln!("voltrace settings: {error}");
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title(&format!("VolTrace DFIR {}", app_version()));
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            reveal_path,
            cases_dir,
            create_case,
            open_snapshot,
            case_status,
            dismiss_error,
            raw_row,
            begin_reprocess,
            stop_job,
            begin_ingest_local,
            begin_analysis,
            begin_analysis_many,
            begin_analysis_pid,
            export_case,
            verify_export,
            resolve_evidence_cmd,
            get_latest_narrative,
            save_evidence_thread_revision,
            set_analyst_label,
            process_dlls,
            process_vads,
            search_memory,
            save_view,
            launch_case,
            volatility_path,
            set_volatility_path,
            volatility2_path,
            set_volatility2_path,
            set_vol2_profile,
            check_volatility,
            find_volatility,
            get_app_version,
            build_trace_graph,
            get_trace_graph,
            get_case_brief,
            list_evidence_threads,
            save_evidence_thread,
            delete_evidence_thread,
            start_evidence_thread,
            get_ai_config,
            has_ai_key,
            set_ai_config,
            test_ai,
            preview_ai_redaction,
            generate_ai_narrative,
            export_trace
        ])
        .build(tauri::generate_context!())
        .expect("VolTrace DFIR failed to start")
        .run(|_, event| {
            // Volatility would otherwise keep running with nobody to read it.
            if let tauri::RunEvent::Exit = event {
                stop_all();
            }
        });
}
