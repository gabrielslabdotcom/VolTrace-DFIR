use std::path::Path;
use std::process::ExitCode;

use voltrace_bridge::{check_volatility, ingest_local, reprocess, run_job, run_job_with_pid, JobKind};
use voltrace_core::{
    adopt_shared_settings, app_version, build_and_persist, export_trace_bundle, generate_narrative, load_case_brief,
    load_trace_graph, verify_export_bundle, Case, GenerateNarrativeRequest,
};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    if command == "--version" || command == "-V" || command == "version" {
        println!("voltrace-cli {}", app_version());
        return ExitCode::SUCCESS;
    }
    if let Err(error) = adopt_shared_settings() {
        eprintln!("The settings of an earlier version could not be copied: {error}");
    }
    let result = match command.as_str() {
        "check" => check_volatility().map_err(|error| error.to_string()).map(|check| {
            println!("{}", check.version);
            if let Some(tested) = check.tested {
                println!("VolTrace was tested with {tested}. Other versions usually work.");
            }
            for feature in &check.features {
                println!("{}: {}", feature.label, feature.note.as_deref().unwrap_or("available"));
            }
        }),
        "create" => {
            let dir = expect_arg(&mut args, "case directory");
            Case::create(Path::new(&dir))
                .map(|_| ())
                .map_err(|error| error.to_string())
        }
        "ingest-local" => {
            let dir = expect_arg(&mut args, "case directory");
            let dump = expect_arg(&mut args, "dump path");
            let replace = args.any(|arg| arg == "--replace");
            ingest_local(Path::new(&dir), Path::new(&dump), replace).map_err(|error| {
                let hint = if error.to_string().contains("different image") { " Add --replace to continue." } else { "" };
                format!("{error}{hint}")
            })
        }
        "pslist" | "netscan" | "malfind" | "extended" | "cmdline" | "modules" | "dlls" | "dlllist"
        | "persistence" | "consoles" | "fill" | "clipboard" | "sam" | "hashdump" | "lsa"
        | "lsadump" | "cached" | "cachedump" | "suggest" | "connscan" | "filescan" | "timeliner"
        | "wndscan" | "shellbags" | "ldrmodules" | "loader" | "tampering" | "threads" | "logging" | "hidden" | "amcache"
        | "owners" => {
            let dir = expect_arg(&mut args, "case directory");
            let kind = JobKind::parse(&command).ok_or_else(|| format!("unknown analysis {command}"));
            kind.and_then(|kind| run_job(Path::new(&dir), kind).map_err(|error| error.to_string()))
        }
        "vadinfo" => {
            let dir = expect_arg(&mut args, "case directory");
            match expect_arg(&mut args, "pid").parse::<i64>() {
                Ok(pid) => run_job_with_pid(Path::new(&dir), JobKind::VadInfo, pid)
                    .map_err(|error| error.to_string()),
                Err(_) => Err("pid must be a number".into()),
            }
        }
        "reprocess" => {
            let dir = expect_arg(&mut args, "case directory");
            reprocess(Path::new(&dir)).map_err(|error| error.to_string())
        }
        "status" => {
            let dir = expect_arg(&mut args, "case directory");
            status(Path::new(&dir))
        }
        "verify" => {
            let dir = expect_arg(&mut args, "case directory");
            verify(Path::new(&dir))
        }
        "summary" => {
            let dir = expect_arg(&mut args, "case directory");
            summary(Path::new(&dir))
        }
        "trace" | "brief" => {
            let dir = expect_arg(&mut args, "case directory");
            cmd_trace(Path::new(&dir))
        }
        "export-report" => {
            let dir = expect_arg(&mut args, "case directory");
            cmd_export_report(Path::new(&dir))
        }
        "narrative" => {
            let dir = expect_arg(&mut args, "case directory");
            let use_cloud = args.any(|a| a == "--cloud");
            cmd_narrative(Path::new(&dir), use_cloud)
        }
        _ => Err(
            "usage: voltrace-cli <check|create|ingest-local [--replace]|pslist|netscan|malfind|extended|cmdline|modules|dlls|persistence|consoles|fill|clipboard|sam|lsa|cached|suggest|connscan|filescan|timeliner|wndscan|shellbags|ldrmodules|tampering|threads|logging|hidden|amcache|owners|vadinfo|reprocess|status|summary|trace|brief|export-report|verify|narrative [--cloud]|--version> ..."
                .into(),
        ),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}

fn expect_arg(args: &mut impl Iterator<Item = String>, name: &str) -> String {
    match args.next() {
        Some(value) => value,
        None => {
            eprintln!("missing {name}");
            std::process::exit(2);
        }
    }
}

fn cmd_trace(dir: &Path) -> Result<(), String> {
    let case = Case::open(dir).map_err(|error| error.to_string())?;
    let (graph, brief) = build_and_persist(&case).map_err(|error| error.to_string())?;
    println!("voltrace_version {}", app_version());
    println!("graph_hash {}", graph.graph_hash);
    println!("nodes {}", graph.nodes.len());
    println!("edges {}", graph.edges.len());
    println!("gaps {}", brief.gaps.len());
    for gap in &brief.gaps {
        println!("gap {}", gap.message);
    }
    for node in brief.top_nodes.iter().take(15) {
        println!(
            "node {} {} score={} {}",
            node.id, node.kind, node.score, node.label
        );
    }
    Ok(())
}

fn cmd_export_report(dir: &Path) -> Result<(), String> {
    let case = Case::open(dir).map_err(|error| error.to_string())?;
    build_and_persist(&case).map_err(|error| error.to_string())?;
    let dest = dir.join("export");
    export_trace_bundle(&case, &dest).map_err(|error| error.to_string())?;
    println!("{}", dest.display());
    Ok(())
}

fn cmd_narrative(dir: &Path, use_cloud: bool) -> Result<(), String> {
    let case = Case::open(dir).map_err(|error| error.to_string())?;
    build_and_persist(&case).map_err(|error| error.to_string())?;
    let result = generate_narrative(
        &case,
        &GenerateNarrativeRequest {
            use_cloud,
            include_console_excerpts: false,
            // `--cloud` is the consent to send data out.
            confirm_redaction: use_cloud,
            endpoint: if use_cloud {
                Some("https://ollama.com/v1".into())
            } else {
                None
            },
            model: if use_cloud {
                Some("gpt-oss:120b".into())
            } else {
                None
            },
            api_key: None,
        },
    )
    .map_err(|error| error.to_string())?;
    println!("run_id {}", result.run_id);
    println!("model {}", result.narrative.model);
    println!("mode {}", result.narrative.provider_mode);
    println!("report {}", result.report_path);
    Ok(())
}

fn status(dir: &Path) -> Result<(), String> {
    let case = Case::open(dir).map_err(|error| error.to_string())?;
    let status = case.status().map_err(|error| error.to_string())?;
    println!("busy {}", status.busy);
    println!("trace {}", status.trace.state);
    for item in case.coverage().map_err(|error| error.to_string())? {
        println!(
            "{} {} rows={}{}{}",
            item.key,
            item.status,
            item.count,
            if item.earlier_rows { " earlier-run" } else { "" },
            if item.outdated { " outdated-parser" } else { "" }
        );
    }
    Ok(())
}

fn verify(dir: &Path) -> Result<(), String> {
    let result = verify_export_bundle(&dir.join("export")).map_err(|error| error.to_string())?;
    for (label, files) in [
        ("missing", &result.missing),
        ("changed", &result.changed),
        ("unexpected", &result.unexpected),
    ] {
        for file in files {
            println!("{label} {file}");
        }
    }
    if result.ok {
        println!("verified");
        Ok(())
    } else {
        Err("The export does not match its manifest.".into())
    }
}

fn summary(dir: &Path) -> Result<(), String> {
    let case = Case::open(dir).map_err(|error| error.to_string())?;
    let snap = case.snapshot().map_err(|error| error.to_string())?;
    println!("voltrace_version {}", app_version());
    if let Some(version) = case.meta("voltrace_version").map_err(|e| e.to_string())? {
        println!("case_voltrace_version {version}");
    }
    if let Some(format) = case.meta("case_format").map_err(|e| e.to_string())? {
        println!("case_format {format}");
    }
    if let Some(image) = snap.image {
        println!("image {}", image.path);
        println!("size {}", image.size);
        println!("sha256 {}", image.sha256);
        println!("transport {}", image.transport);
        if let Some(banner) = image.os_banner {
            println!("os {banner}");
        }
    } else {
        println!("image none");
    }
    println!("processes {}", snap.processes.len());
    println!("connections {}", snap.connections.len());
    println!("findings {}", snap.findings.len());
    println!("ldr_modules {}", snap.ldr_modules.len());
    println!("detections {}", snap.detections.len());
    println!("command_lines {}", snap.command_lines.len());
    println!("modules {}", snap.modules.len());
    println!(
        "dlls {}",
        case.list_dlls().map_err(|error| error.to_string())?.len()
    );
    println!("timeline {}", snap.timeline.len());
    println!("persistence {}", snap.persistence.len());
    println!("console {}", snap.console_text.len());
    println!("clipboard {}", snap.clipboard.len());
    println!("accounts {}", snap.accounts.len());
    println!("files {}", snap.files.len());
    println!("windows {}", snap.windows.len());
    println!("hidden_scan {}", snap.hidden_scan.unwrap_or_default());
    println!(
        "evidence_threads {}",
        case.list_evidence_threads()
            .map_err(|error| error.to_string())?
            .len()
    );
    if let Ok(Some(graph)) = load_trace_graph(&case) {
        println!("trace_nodes {}", graph.nodes.len());
        println!("graph_hash {}", graph.graph_hash);
    }
    if let Ok(Some(brief)) = load_case_brief(&case) {
        println!("brief_gaps {}", brief.gaps.len());
    }
    for job in snap.jobs {
        println!(
            "job {} {} {} {}ms",
            job.id,
            job.kind,
            job.status,
            job.elapsed_ms.unwrap_or(0)
        );
    }
    if let Some(process) = snap.processes.iter().find(|row| row.pid == Some(4)) {
        println!(
            "pid4 {} {}",
            process.name.as_deref().unwrap_or("?"),
            process.source.as_deref().unwrap_or("?")
        );
    }
    Ok(())
}
