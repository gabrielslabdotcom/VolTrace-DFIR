use std::path::PathBuf;

use voltrace_bridge::{
    ingest_local, run_job, run_job_with_pid, run_selected, save_volatility, save_volatility2,
    saved_volatility, saved_volatility2, JobKind,
};
use voltrace_core::{
    app_version, build_and_persist, expand_thread_from_seed, export_case_bundle, generate_narrative,
    latest_narrative, load_ai_config, load_case_brief, load_trace_graph, preview_redaction,
    resolve_evidence, save_ai_config, test_ai_connection, verify_export_bundle, AiNarrative,
    AiProviderConfig, Case, CaseBrief, EvidenceRecord, EvidenceThread, EvidenceThreadInput,
    ExportResult, GenerateNarrativeRequest, GenerateNarrativeResult, RedactionManifest,
    RedactionOptions, Snapshot, TraceGraph,
};
use tauri::Manager;

#[tauri::command]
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

#[tauri::command]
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

#[tauri::command]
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

#[tauri::command]
fn open_snapshot(dir: String) -> Result<Snapshot, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.snapshot())
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn begin_ingest_local(dir: String, dump: String) -> Result<(), String> {
    spawn_job(dir, move |path| {
        ingest_local(&path, PathBuf::from(dump).as_path()).map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn begin_analysis(dir: String, kind: String) -> Result<(), String> {
    let kind = JobKind::parse(&kind).ok_or_else(|| format!("unknown analysis {kind}"))?;
    spawn_job(dir, move |path| run_job(&path, kind).map_err(|error| error.to_string()))
}

#[tauri::command]
fn begin_analysis_many(dir: String, kinds: Vec<String>) -> Result<(), String> {
    let mut parsed = Vec::new();
    for kind in kinds {
        parsed.push(JobKind::parse(&kind).ok_or_else(|| format!("unknown analysis {kind}"))?);
    }
    spawn_job(dir, move |path| {
        run_selected(&path, &parsed).map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn begin_analysis_pid(dir: String, kind: String, pid: i64) -> Result<(), String> {
    let kind = JobKind::parse(&kind).ok_or_else(|| format!("unknown analysis {kind}"))?;
    spawn_job(dir, move |path| {
        run_job_with_pid(&path, kind, pid).map_err(|error| error.to_string())
    })
}

#[tauri::command]
fn volatility2_path() -> Option<String> {
    saved_volatility2()
}

#[tauri::command]
fn set_volatility2_path(executable: String) -> Result<(), String> {
    save_volatility2(PathBuf::from(executable).as_path()).map_err(|error| error.to_string())
}

#[tauri::command]
fn set_vol2_profile(dir: String, profile: String) -> Result<(), String> {
    let profile = profile.trim().to_string();
    if profile.is_empty() {
        return Err("Choose a Volatility 2 profile.".into());
    }
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.set_meta("vol2_profile", &profile))
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn export_case(dir: String) -> Result<ExportResult, String> {
    let dest = PathBuf::from(&dir).join("export");
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    export_case_bundle(&case, &dest, true).map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_export(dir: String) -> Result<voltrace_core::VerifyResult, String> {
    let export_dir = PathBuf::from(&dir).join("export");
    verify_export_bundle(&export_dir).map_err(|e| e.to_string())
}

#[tauri::command]
fn resolve_evidence_cmd(dir: String, evidence_id: String) -> Result<EvidenceRecord, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    resolve_evidence(&case, &evidence_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_latest_narrative(dir: String) -> Result<Option<AiNarrative>, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    latest_narrative(&case).map_err(|e| e.to_string())
}

#[tauri::command]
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

#[tauri::command]
fn set_analyst_label(dir: String, label: String) -> Result<(), String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.set_analyst_label(&label))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn process_dlls(dir: String, pid: i64) -> Result<Vec<voltrace_core::DllRow>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.list_dlls_for_pid(pid))
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn process_vads(dir: String, pid: i64) -> Result<Vec<voltrace_core::VadRow>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.list_vads_for_pid(pid))
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn launch_case() -> Option<String> {
    std::env::args().skip(1).find(|arg| PathBuf::from(arg).join("case.db").is_file())
}

#[tauri::command]
fn volatility_path() -> Option<String> {
    saved_volatility()
}

#[tauri::command]
fn set_volatility_path(executable: String) -> Result<(), String> {
    save_volatility(PathBuf::from(executable).as_path()).map_err(|error| error.to_string())
}

#[tauri::command]
fn get_app_version() -> String {
    app_version().to_string()
}

#[tauri::command]
fn build_trace_graph(dir: String) -> Result<TraceGraph, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    let (graph, _) = build_and_persist(&case).map_err(|e| e.to_string())?;
    Ok(graph)
}

#[tauri::command]
fn get_trace_graph(dir: String) -> Result<Option<TraceGraph>, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    load_trace_graph(&case).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_case_brief(dir: String) -> Result<Option<CaseBrief>, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    load_case_brief(&case).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_evidence_threads(dir: String) -> Result<Vec<EvidenceThread>, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.list_evidence_threads())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn save_evidence_thread(
    dir: String,
    input: EvidenceThreadInput,
    id: Option<i64>,
) -> Result<EvidenceThread, String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.save_evidence_thread(&input, id))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_evidence_thread(dir: String, id: i64) -> Result<(), String> {
    Case::open(PathBuf::from(dir).as_path())
        .and_then(|case| case.delete_evidence_thread(id))
        .map_err(|e| e.to_string())
}

#[tauri::command]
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

#[tauri::command]
fn get_ai_config() -> AiProviderConfig {
    load_ai_config()
}

#[tauri::command]
fn set_ai_config(config: AiProviderConfig) -> Result<(), String> {
    save_ai_config(&config).map_err(|e| e.to_string())
}

#[tauri::command]
fn test_ai(config: Option<AiProviderConfig>) -> Result<String, String> {
    let config = config.unwrap_or_else(load_ai_config);
    test_ai_connection(&config).map_err(|e| e.to_string())
}

#[tauri::command]
fn preview_ai_redaction(
    dir: String,
    include_console_excerpts: bool,
) -> Result<(serde_json::Value, RedactionManifest), String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    let options = RedactionOptions {
        include_console_excerpts,
        ..RedactionOptions::default()
    };
    preview_redaction(&case, &options).map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_ai_narrative(
    dir: String,
    request: GenerateNarrativeRequest,
) -> Result<GenerateNarrativeResult, String> {
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    generate_narrative(&case, &request).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_trace(dir: String) -> Result<ExportResult, String> {
    let dest = PathBuf::from(&dir).join("export");
    let case = Case::open(PathBuf::from(dir).as_path()).map_err(|e| e.to_string())?;
    // Frozen export — do not rebuild Trace.
    export_case_bundle(&case, &dest, true).map_err(|e| e.to_string())
}

fn spawn_job<F>(dir: String, work: F) -> Result<(), String>
where
    F: FnOnce(PathBuf) -> Result<(), String> + Send + 'static,
{
    let path = PathBuf::from(&dir);
    Case::open(&path).map_err(|error| error.to_string())?;
    std::thread::spawn(move || {
        if let Err(error) = work(path) {
            eprintln!("voltrace job: {error}");
        }
    });
    Ok(())
}

pub fn run() {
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
            launch_case,
            volatility_path,
            set_volatility_path,
            volatility2_path,
            set_volatility2_path,
            set_vol2_profile,
            get_app_version,
            build_trace_graph,
            get_trace_graph,
            get_case_brief,
            list_evidence_threads,
            save_evidence_thread,
            delete_evidence_thread,
            start_evidence_thread,
            get_ai_config,
            set_ai_config,
            test_ai,
            preview_ai_redaction,
            generate_ai_narrative,
            export_trace
        ])
        .run(tauri::generate_context!())
        .expect("VolTrace DFIR failed to start");
}
