//! Drives the real CLI against a stand-in for Volatility 3 that replays fixed
//! output. Column names match Volatility 3 2.28.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use voltrace_core::{load_trace_graph, Case, Snapshot};

const VOL: &str = if cfg!(windows) { "fake/vol.exe" } else { "fake/vol" };

struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let lab = Self { dir: tempfile::tempdir().unwrap() };
        fs::create_dir(lab.path("fake")).unwrap();
        common::install_stand_in(&lab.path("fake"));
        fs::write(lab.path("image.raw"), vec![7u8; 4096]).unwrap();
        for (plugin, json) in FIXTURES {
            lab.plugin(plugin, json);
        }
        lab.ok(&["create", "case"]);
        lab.ok(&["ingest-local", "case", "image.raw"]);
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn plugin(&self, name: &str, json: impl AsRef<[u8]>) {
        fs::write(self.path(&format!("fake/{name}.json")), json).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_voltrace-cli"))
            .args(args)
            .current_dir(self.dir.path())
            .env("VOLTRACE_HOME", self.path("home"))
            .env("VOLTRACE_VOL3", self.path(VOL))
            .env_remove("VOLTRACE_VOL2")
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} should fail");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn case(&self) -> Case {
        Case::open(&self.path("case")).unwrap()
    }

    fn snapshot(&self) -> Snapshot {
        self.case().snapshot().unwrap()
    }
}

fn labels(snap: &Snapshot, name: &str) -> Vec<String> {
    let row = snap.processes.iter().find(|row| row.name.as_deref() == Some(name)).unwrap();
    row.flags.iter().map(|flag| flag.label.clone()).collect()
}

fn status_of<'a>(snap: &'a Snapshot, key: &str) -> &'a voltrace_core::Coverage {
    snap.coverage.iter().find(|item| item.key == key).unwrap()
}

const FIXTURES: &[(&str, &str)] = &[
    ("windows.info", r#"[{"Variable":"Is64Bit","Value":"True"},{"Variable":"Major/Minor","Value":"15.19041"},{"Variable":"SystemTime","Value":"2024-03-01 12:00:00+00:00"}]"#),
    ("windows.pslist", r#"[
      {"PID":4,"PPID":0,"ImageFileName":"System","Offset(V)":4096,"Threads":100,"Handles":null,"SessionId":null,"Wow64":false,"CreateTime":"2024-03-01T08:00:00+00:00","ExitTime":null},
      {"PID":300,"PPID":4,"ImageFileName":"smss.exe","Offset(V)":8192,"Threads":2,"Handles":null,"SessionId":null,"Wow64":false,"CreateTime":"2024-03-01T08:00:01+00:00","ExitTime":null},
      {"PID":310,"PPID":300,"ImageFileName":"smss.exe","Offset(V)":12288,"Threads":0,"Handles":null,"SessionId":0,"Wow64":false,"CreateTime":"2024-03-01T08:00:02+00:00","ExitTime":"2024-03-01T08:00:03+00:00"},
      {"PID":900,"PPID":4,"ImageFileName":"explorer.exe","Offset(V)":16384,"Threads":40,"Handles":null,"SessionId":1,"Wow64":false,"CreateTime":"2024-03-01T08:01:00+00:00","ExitTime":null},
      {"PID":1000,"PPID":900,"ImageFileName":"cmd.exe","Offset(V)":20480,"Threads":0,"Handles":null,"SessionId":1,"Wow64":false,"CreateTime":"2024-03-01T09:00:00+00:00","ExitTime":"2024-03-01T09:05:00+00:00"},
      {"PID":1000,"PPID":900,"ImageFileName":"evil.exe","Offset(V)":24576,"Threads":3,"Handles":null,"SessionId":1,"Wow64":false,"CreateTime":"2024-03-01T10:00:00+00:00","ExitTime":null}]"#),
    ("windows.malware.psxview", r#"[
      {"Offset(Virtual)":28672,"Name":"rootkit.exe","PID":666,"pslist":false,"psscan":true,"thrdscan":true,"csrss":false,"Exit Time":""},
      {"Offset(Virtual)":32768,"Name":"gone.exe","PID":667,"pslist":false,"psscan":true,"thrdscan":false,"csrss":false,"Exit Time":"2024-03-01 09:00:00+00:00"},
      {"Offset(Virtual)":4096,"Name":"System","PID":4,"pslist":true,"psscan":true,"thrdscan":true,"csrss":false,"Exit Time":""}]"#),
    ("windows.psscan", r#"[{"PID":666,"PPID":900,"ImageFileName":"rootkit.exe","Offset(V)":28672,"Threads":1,"Handles":null,"SessionId":1,"Wow64":false,"CreateTime":"2024-03-01T09:30:00+00:00","ExitTime":null}]"#),
    ("windows.cmdline", r#"[
      {"PID":900,"Process":"explorer.exe","Args":"C:\\Windows\\Explorer.EXE"},
      {"PID":1000,"Process":"evil.exe","Args":"\"C:\\Users\\Public\\evil.exe\" C:\\Windows\\System32"}]"#),
    ("windows.netscan", r#"[
      {"Offset":1,"Proto":"TCPv4","LocalAddr":"0.0.0.0","LocalPort":445,"ForeignAddr":"0.0.0.0","ForeignPort":0,"State":"LISTENING","PID":4,"Owner":"System","Created":"2024-03-01T08:00:05+00:00"},
      {"Offset":2,"Proto":"TCPv4","LocalAddr":"10.0.0.5","LocalPort":50000,"ForeignAddr":"203.0.113.9","ForeignPort":443,"State":"ESTABLISHED","PID":1000,"Owner":"evil.exe","Created":"2024-03-01T10:01:00+00:00"}]"#),
    // Only the name from before Volatility 3 2.27 exists here.
    ("windows.malfind", r#"[{"PID":1000,"Process":"evil.exe","Start VPN":65536,"End VPN":69631,"Tag":"VadS","Protection":"PAGE_EXECUTE_READWRITE","CommitCharge":1,"PrivateMemory":1,"File output":"Disabled","Notes":"MZ header","Hexdump":"4d 5a 90 00","Disasm":"\"0x10000:\tdec\tebp\""}]"#),
    ("windows.vadinfo", r#"[
      {"PID":1000,"Process":"evil.exe","Offset":1,"Start VPN":1048576,"End VPN":1052671,"Tag":"VadS","Protection":"PAGE_READWRITE","CommitCharge":1,"PrivateMemory":1,"Parent":0,"File":null},
      {"PID":1000,"Process":"evil.exe","Offset":2,"Start VPN":65536,"End VPN":69631,"Tag":"VadS","Protection":"PAGE_EXECUTE_READWRITE","CommitCharge":1,"PrivateMemory":1,"Parent":0,"File":null}]"#),
    ("windows.malware.ldrmodules", r#"[
      {"Pid":1000,"Process":"evil.exe","Base":4194304,"InLoad":true,"InInit":false,"InMem":true,"MappedPath":"\\Users\\Public\\evil.exe"},
      {"Pid":1000,"Process":"evil.exe","Base":8388608,"InLoad":false,"InInit":false,"InMem":false,"MappedPath":"\\Users\\Public\\hook.dll"}]"#),
    ("windows.svcscan", r#"[{"Offset":1,"Order":1,"PID":null,"Start":"SERVICE_AUTO_START","State":"SERVICE_STOPPED","Type":"SERVICE_WIN32_OWN_PROCESS","Name":"EvilSvc","Display":"Evil","Binary":"N/A","Binary (Registry)":"C:\\Users\\Public\\evil.exe","Dll":null}]"#),
    ("windows.registry.scheduled_tasks", r#"[{"Task Name":"Updater","Action":"evil.exe","Action Arguments":"-q","Action Type":"Exe","Enabled":true,"Creation Time":"2024-02-01T00:00:00+00:00","Last Run Time":"2024-03-01T10:00:00+00:00","Trigger Type":"Logon"}]"#),
    ("windows.registry.printkey.Microsoft_Windows_CurrentVersion_Run", r#"[{"Last Write Time":"2024-02-02T00:00:00+00:00","Hive Offset":1,"Type":"REG_SZ","Key":"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run","Name":"Evil","Data":"\"C:\\Users\\Public\\evil.exe\"","Volatile":false}]"#),
    ("windows.registry.userassist", "[]"),
    ("windows.shimcachemem", "[]"),
    ("windows.modules", r#"[{"Offset":1,"Base":4096,"Size":4096,"Name":"ntoskrnl.exe","Path":"\\SystemRoot\\system32\\ntoskrnl.exe","File output":"Disabled"}]"#),
    ("windows.dlllist", r#"[{"PID":1000,"Process":"evil.exe","Base":4194304,"Size":4096,"Name":"evil.exe","Path":"C:\\Users\\Public\\evil.exe","LoadTime":"2024-03-01T10:00:00+00:00","File output":"Disabled"}]"#),
];

#[test]
fn rows_flags_and_links_match_the_plugin_output() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.ok(&["extended", "case"]);
    lab.ok(&["persistence", "case"]);
    lab.ok(&["fill", "case"]);
    let snap = lab.snapshot();

    assert!(std::path::Path::new(&snap.image.as_ref().unwrap().path).is_absolute());
    assert!(snap.image.as_ref().unwrap().os_banner.as_ref().unwrap().contains("NT build 19041"));
    assert_eq!(labels(&snap, "explorer.exe"), Vec::<String>::new());
    assert_eq!(labels(&snap, "rootkit.exe"), ["HIDDEN"]);
    assert_eq!(labels(&snap, "evil.exe"), ["INJECTION", "UNUSUAL PATH", "LOADER", "NETWORK"]);
    assert!(!labels(&snap, "smss.exe").contains(&"MULTIPLE".to_string()));
    assert!(snap.processes.iter().all(|row| row.name.as_deref() != Some("gone.exe")));

    // The hidden process got its parent and start time from psscan.
    let hidden = snap.processes.iter().find(|row| row.hidden).unwrap();
    assert_eq!(hidden.ppid, Some(900));
    assert!(hidden.create_time.is_some() && hidden.parent_id.is_some());

    // PID 1000 was used twice. Everything belongs to the second process.
    let evil = snap.processes.iter().find(|row| row.name.as_deref() == Some("evil.exe")).unwrap();
    let evil_id = evil.observation_id.as_deref().unwrap();
    let cmd = snap.processes.iter().find(|row| row.name.as_deref() == Some("cmd.exe")).unwrap();
    assert_eq!(cmd.command_line, None);
    assert_eq!(evil.exe_path.as_deref(), Some(r"C:\Users\Public\evil.exe"));
    for link in [&snap.connections[1].link, &snap.findings[0].link, &snap.ldr_modules[0].link] {
        let link = link.as_ref().unwrap();
        assert_eq!((link.id.as_str(), link.confidence.as_str()), (evil_id, "direct"));
    }

    // A listener is not an external peer.
    let scopes: Vec<_> = snap.connections.iter().filter_map(|row| row.scope.as_deref()).collect();
    assert_eq!(scopes, ["listening", "public"]);

    let by_kind = |kind: &str| snap.persistence.iter().find(|row| row.kind == kind).unwrap();
    assert!(by_kind("service").detail.as_ref().unwrap().starts_with("SERVICE_STOPPED"));
    assert_eq!(by_kind("run").path.as_deref(), Some(r"C:\Users\Public\evil.exe"));
    assert_eq!(by_kind("task").at_meaning.as_deref(), Some("last run"));
    assert_eq!(snap.persistence.len(), 3);

    // Dated events come first, newest at the top. Undated ones follow.
    let times: Vec<_> = snap.timeline.iter().map(|row| row.sort_at.clone()).collect();
    let dated: Vec<_> = times.iter().flatten().cloned().collect();
    assert!(dated.windows(2).all(|pair| pair[0] >= pair[1]));
    assert!(times[dated.len()..].iter().all(Option::is_none));
    assert!(snap.timeline.iter().any(|row| row.meaning.as_deref() == Some("process exited")));
    assert!(snap.timeline.iter().any(|row| row.kind == "injection" && row.sort_at.is_none()));

    // Every dataset says what happened to it.
    assert_eq!(status_of(&snap, "network").status, "found");
    assert_eq!(status_of(&snap, "userassist").status, "empty");
    assert_eq!(status_of(&snap, "clipboard").status, "not_run");
    assert_eq!(status_of(&snap, "injections").plugin.as_deref(), Some("windows.malfind"));
    assert_eq!(status_of(&snap, "ldrmodules").plugin.as_deref(), Some("windows.malware.ldrmodules"));
    assert_eq!(status_of(&snap, "network").tool_version.as_deref(), Some("Volatility 3 2.28.0"));

    // Memory ranges sort by address, not by text.
    let vads = lab.case().list_vads_for_pid(1000).unwrap();
    assert_eq!(vads[0].start_vpn.as_deref(), Some("0x10000"));
    assert_eq!(snap.vad_pids, [1000]);

    // Raw rows stay out of the snapshot and load on demand.
    assert_eq!(evil.raw_json, None);
    let raw = lab.case().raw_row("processes", evil.row_id.unwrap()).unwrap().unwrap();
    assert!(raw.contains("\"ImageFileName\":\"evil.exe\""));
}

#[test]
fn trace_follows_the_evidence_and_export_verifies() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.ok(&["extended", "case"]);
    lab.ok(&["persistence", "case"]);
    lab.ok(&["trace", "case"]);
    let case = lab.case();
    assert_eq!(case.trace_state().unwrap().state, "current");

    let graph = load_trace_graph(&case).unwrap().unwrap();
    let snap = lab.snapshot();
    for edge in &graph.edges {
        for end in [&edge.from, &edge.to] {
            assert!(graph.nodes.iter().any(|node| node.id == *end), "{} has no node {end}", edge.kind);
        }
    }
    // The run key and the service start the same program that is running.
    assert_eq!(graph.edges.iter().filter(|edge| edge.kind == "touched_path").count(), 2);
    // A thread holds the process, its own evidence and its parents. Not its siblings.
    let evil = snap.processes.iter().find(|row| row.name.as_deref() == Some("evil.exe")).unwrap();
    let steps = voltrace_core::expand_thread_from_seed(&graph, evil.observation_id.as_deref().unwrap());
    let has = |name: &str| {
        steps.iter().any(|step| {
            graph.nodes.iter().any(|node| node.id == step.evidence_id && node.label.contains(name))
        })
    };
    for name in ["evil.exe (1000)", "explorer.exe", "System", "Injection", "203.0.113.9", "hook.dll"] {
        assert!(has(name), "{name} is missing");
    }
    for name in ["smss.exe", "rootkit.exe", "cmd.exe", "0.0.0.0"] {
        assert!(!has(name), "{name} is not about evil.exe");
    }
    assert!(steps.iter().any(|step| step.note.as_deref() == Some("Uncertain link")));
    for row in &snap.processes {
        let id = row.observation_id.as_deref().unwrap();
        let record = voltrace_core::resolve_evidence(&case, id).unwrap();
        assert!(record.source_run.is_some() && record.source_artifact.is_some(), "{:?} has no source", row.name);
    }

    lab.ok(&["modules", "case"]);
    let state = case.trace_state().unwrap();
    assert_eq!((state.state.as_str(), state.newer_runs), ("stale", 1));

    // The app exports without rebuilding Trace, so it has to say that Trace is old.
    let old = voltrace_core::export_case_bundle(&case, &lab.path("old-export"), true).unwrap();
    assert!(old.warnings.iter().any(|text| text.contains("Trace is out of date")), "{:?}", old.warnings);

    lab.ok(&["export-report", "case"]);
    assert_eq!(lab.ok(&["verify", "case"]).trim(), "verified");
    // No model is listening on this port, so the report uses the built-in text.
    fs::create_dir_all(lab.path("home")).unwrap();
    fs::write(lab.path("home/ai.json"), r#"{"endpoint":"http://127.0.0.1:9/v1","model":"m","apiKey":null,"mode":"local"}"#).unwrap();
    lab.ok(&["narrative", "case"]);
    assert_eq!(lab.ok(&["verify", "case"]).trim(), "verified");
    fs::write(lab.path("case/export/extra.txt"), "x").unwrap();
    lab.fails(&["verify", "case"]);

    // A remote endpoint needs consent even in local mode.
    fs::write(lab.path("home/ai.json"), r#"{"endpoint":"http://192.0.2.1:11434/v1","model":"m","apiKey":null,"mode":"local"}"#).unwrap();
    assert!(lab.fails(&["narrative", "case"]).contains("another computer"));
}

#[test]
fn a_failed_run_keeps_the_earlier_rows_and_says_so() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.ok(&["netscan", "case"]);
    fs::write(lab.path("fake/windows.netscan.fail"), "").unwrap();
    let error = lab.fails(&["netscan", "case"]);
    assert!(error.contains("windows.netscan"), "{error}");
    assert!(error.contains("invalid choice") || error.contains("validate"), "{error}");
    let snap = lab.snapshot();
    let network = status_of(&snap, "network");
    assert_eq!((network.status.as_str(), network.count, network.earlier_rows), ("failed", 2, true));

    // Cut-off output is an error too, not a shorter table.
    lab.plugin("windows.cmdline", "[{\"PID\":900,\"Process\":\"explorer.exe\",\"Args\":\"x\"},{\"PID\":");
    lab.fails(&["cmdline", "case"]);
    assert_eq!(lab.snapshot().command_lines.len(), 2);

    // A clean run that finds nothing does replace the rows.
    fs::remove_file(lab.path("fake/windows.netscan.fail")).unwrap();
    lab.plugin("windows.netscan", "[]");
    lab.plugin("windows.netstat", "[]");
    lab.ok(&["netscan", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "network").status, "empty");

    // netstat sees less than netscan, so its rows come with a warning.
    lab.plugin("windows.netstat", r#"[{"Proto":"TCPv4","LocalAddr":"0.0.0.0","LocalPort":445,"ForeignAddr":"0.0.0.0","ForeignPort":0,"State":"LISTENING","PID":4,"Owner":"System"}]"#);
    lab.ok(&["netscan", "case"]);
    let gaps = voltrace_core::detect_gaps(&lab.snapshot());
    assert!(gaps.iter().any(|gap| gap.message.contains("may be incomplete")));
}

#[test]
fn output_with_invalid_text_is_kept_and_reported() {
    let lab = Lab::new();
    lab.plugin("windows.modules", b"[{\"Name\":\"bad\xff.sys\",\"Base\":1},{\"Name\":\"ok.sys\",\"Base\":2}]");
    lab.ok(&["modules", "case"]);
    let snap = lab.snapshot();
    assert_eq!(snap.modules.len(), 2);
    assert!(snap.jobs.last().unwrap().log.as_ref().unwrap().contains("not valid text"));
}

#[test]
fn a_different_image_needs_confirmation_and_clears_old_rows() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.ok(&["trace", "case"]);
    fs::copy(lab.path("image.raw"), lab.path("moved.raw")).unwrap();
    fs::write(lab.path("other.raw"), vec![9u8; 4096]).unwrap();

    // The same bytes at a new path keep everything.
    lab.ok(&["ingest-local", "case", "moved.raw"]);
    assert!(!lab.snapshot().processes.is_empty());
    assert!(lab.snapshot().image.unwrap().os_banner.is_some());

    assert!(lab.fails(&["ingest-local", "case", "other.raw"]).contains("--replace"));
    assert!(!lab.snapshot().processes.is_empty());

    lab.ok(&["ingest-local", "case", "other.raw", "--replace"]);
    let snap = lab.snapshot();
    assert!(snap.processes.is_empty() && snap.timeline.is_empty());
    assert!(snap.coverage.iter().all(|item| item.status == "not_run"));
    assert_eq!(lab.case().trace_state().unwrap().state, "missing");
    assert!(!lab.case().list_source_artifacts().unwrap().is_empty());

    // The image must still be the one that was hashed.
    fs::write(lab.path("other.raw"), "short").unwrap();
    assert!(lab.fails(&["pslist", "case"]).contains("changed after it was hashed"));
}

#[test]
fn jobs_are_exclusive_and_a_crash_does_not_block_the_case() {
    let lab = Lab::new();
    let case = lab.case();
    // A job that never finished and whose process is gone.
    case.start_job("network", "vol").unwrap();
    assert!(!case.busy().unwrap());
    assert_eq!(status_of(&lab.snapshot(), "network").status, "interrupted");

    let lock = case.lock_for_jobs().unwrap().unwrap();
    assert!(case.busy().unwrap());
    assert!(lab.fails(&["netscan", "case"]).contains("already running"));
    drop(lock);
    lab.ok(&["pslist", "case"]);
}

#[test]
fn reprocess_reads_stored_output_without_volatility() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.ok(&["extended", "case"]);
    lab.ok(&["persistence", "case"]);
    let before = lab.snapshot();
    fs::remove_file(lab.path(VOL)).unwrap();
    lab.ok(&["reprocess", "case"]);
    let after = lab.snapshot();
    let ids = |snap: &Snapshot| {
        let mut ids: Vec<_> = snap.processes.iter().filter_map(|row| row.observation_id.clone()).collect();
        ids.extend(snap.persistence.iter().filter_map(|row| row.observation_id.clone()));
        ids.sort();
        ids
    };
    assert_eq!(ids(&before), ids(&after));
    assert_eq!(before.connections.len(), after.connections.len());
    assert_eq!(before.vad_pids, after.vad_pids);
    assert_eq!(status_of(&after, "injections").plugin.as_deref(), Some("windows.malfind"));
    assert!(after.coverage.iter().all(|item| !item.outdated));

    // Changed evidence files are refused.
    let artifact = lab.case().list_source_artifacts().unwrap().into_iter()
        .find(|artifact| artifact.relative_path.ends_with("pslist.stdout.json")).unwrap();
    fs::write(lab.path("case").join(artifact.relative_path), "[]").unwrap();
    assert!(lab.fails(&["reprocess", "case"]).contains("no longer matches"));
    assert_eq!(lab.snapshot().processes.len(), before.processes.len());
}

#[test]
fn a_new_process_list_keeps_hidden_processes_until_the_next_scan() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    fs::write(lab.path("fake/windows.malware.psxview.fail"), "").unwrap();
    lab.run(&["pslist", "case"]);
    let snap = lab.snapshot();
    assert_eq!(labels(&snap, "rootkit.exe"), ["HIDDEN"]);
    let hidden = status_of(&snap, "psxview");
    assert_eq!((hidden.status.as_str(), hidden.earlier_rows), ("failed", true));

    // A clean scan that finds nothing does clear them.
    fs::remove_file(lab.path("fake/windows.malware.psxview.fail")).unwrap();
    lab.plugin("windows.malware.psxview", "[]");
    lab.ok(&["pslist", "case"]);
    assert!(lab.snapshot().processes.iter().all(|row| !row.hidden));
}

#[test]
fn an_unsupported_image_is_not_reported_as_nothing_found() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    let refusal = "NotImplementedError: This version of Windows is not supported: 10.0 15.99999!";
    let traceback = format!("  File \"netscan.py\", line 318, in determine_tcpip_version\n    raise NotImplementedError(\n{refusal}");
    fs::write(lab.path("fake/windows.netscan.fail"), &traceback).unwrap();
    fs::write(lab.path("fake/windows.netstat.fail"), &traceback).unwrap();
    let error = lab.fails(&["netscan", "case"]);
    assert!(error.contains("does not support this image") && error.contains("15.99999"), "{error}");
    let snap = lab.snapshot();
    assert_eq!(status_of(&snap, "network").status, "unsupported");
    assert_eq!(snap.jobs.last().unwrap().status, "unsupported");
    assert!(voltrace_core::detect_gaps(&snap).iter().any(|gap| gap.message.contains("does not support this image")));

    // Some plugins only log the reason, then exit normally without rows.
    lab.plugin("windows.modules", "[]");
    fs::write(
        lab.path("fake/windows.modules.stderr"),
        "WARNING  volatility3.plugins.x: This plugin only supports Windows 10 version 15063+ 64bit Windows memory samples",
    )
    .unwrap();
    lab.fails(&["modules", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "modules").status, "unsupported");

    // One plugin that works is enough.
    fs::remove_file(lab.path("fake/windows.netstat.fail")).unwrap();
    lab.plugin("windows.netstat", "[]");
    lab.ok(&["netscan", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "network").status, "empty");
}

#[test]
fn a_case_made_over_ssh_opens_but_does_not_run() {
    let lab = Lab::new();
    lab.ok(&["modules", "case"]);
    let db = rusqlite::Connection::open(lab.path("case/case.db")).unwrap();
    db.execute("UPDATE images SET transport = 'ssh', ssh_host = 'lab', path = 'C:\\\\x.raw'", []).unwrap();
    assert_eq!(lab.snapshot().modules.len(), 1);
    assert!(lab.fails(&["modules", "case"]).contains("no longer supports"));
    // The same image, now on this computer, keeps the results.
    lab.ok(&["ingest-local", "case", "image.raw"]);
    assert_eq!(lab.snapshot().modules.len(), 1);
    lab.ok(&["modules", "case"]);
}

const TAMPERING: &[(&str, &str)] = &[
    // The two "spoofed" columns are swapped in Volatility 2.28 and only compare
    // lengths, so they must not decide anything.
    ("windows.malware.pebmasquerade", r#"[
      {"PID":900,"EPROCESS_ImageFileName":"explorer.exe","EPROCESS_SeAudit_ImageFileName":"\\Device\\HarddiskVolume3\\Windows\\explorer.exe","PEB_ImageFilePath":"C:\\WINDOWS\\Explorer.EXE","PEB_ImageFilePath_Spoofed":true,"PEB_CommandLine_Spoofed":true},
      {"PID":1000,"EPROCESS_ImageFileName":"evil.exe","EPROCESS_SeAudit_ImageFileName":"\\Device\\HarddiskVolume3\\Users\\Public\\evil.exe","PEB_ImageFilePath":"C:\\Windows\\System32\\svchost.exe","PEB_ImageFilePath_Spoofed":false,"PEB_CommandLine_Spoofed":false},
      {"PID":4,"EPROCESS_ImageFileName":"System","EPROCESS_SeAudit_ImageFileName":null,"PEB_ImageFilePath":null,"PEB_ImageFilePath_Spoofed":false,"PEB_CommandLine_Spoofed":false}]"#),
    ("windows.malware.processghosting", r#"[{"PID":1000,"Process":"evil.exe","Base":4194304,"FILE_OBJECT":123,"DeletePending":1,"DeleteOnClose":null,"Path":"\\Users\\Public\\evil.exe"}]"#),
    // Only the older name exists here.
    ("windows.hollowprocesses", r#"[
      {"PID":1000,"Process":"evil.exe","Notes":"The ImageBaseAddress reported from the PEB (0x400000) does not match the process SectionBaseAddress (0x10000)"},
      {"PID":900,"Process":"explorer.exe","Notes":"Unexpected protection (PAGE_READONLY) for DLL in the PEB's load order list (0x5000) with path C:\\Program Files\\Tool\\hook.dll"}]"#),
    ("windows.malware.suspicious_threads", r#"[
      {"Process":"evil.exe","PID":1000,"TID":1004,"Context":"Start","Address":65536,"VAD Path":"<Non-File Backed Region>","Note":"This thread started execution in the VAD starting at base address (0x10000), which is not backed by a file"},
      {"Process":"evil.exe","PID":1000,"TID":1008,"Context":"Start","Address":131072,"VAD Path":"\\Users\\Public\\b.exe","Note":"VAD at base address ({vad_base:#x}) hosting this thread maps an application executable that is not the process executable"}]"#),
    ("windows.etwpatch", r#"[{"PID":1000,"Process":"evil.exe","DLL":"ntdll.dll","Function":"EtwEventWrite","Offset":140703128616960,"Opcode":"c3 (RET)"}]"#),
    ("windows.malware.svcdiff", r#"[{"Offset":4096,"Order":7,"PID":900,"Start":"SERVICE_AUTO_START","State":"SERVICE_RUNNING","Type":"SERVICE_KERNEL_DRIVER","Name":"GhostSvc","Display":"Ghost","Binary":"\\Driver\\Ghost","Binary (Registry)":null,"Dll":null}]"#),
    ("windows.malware.drivermodule", r#"[
      {"Offset":246329744621072,"Known Exception":true,"Driver Name":"RAW","Service Key":null,"Alternative Name":"\\FileSystem\\RAW"},
      {"Offset":246329744621999,"Known Exception":false,"Driver Name":"rk","Service Key":"rk","Alternative Name":"\\Driver\\rk"}]"#),
    ("windows.registry.amcache", r#"[
      {"EntryType":"Program","Path":"C:\\Program Files\\Tool","Company":"Tool Inc","LastModifyTime":"2024-02-01T00:00:00+00:00","LastModifyTime2":null,"InstallTime":null,"CompileTime":null,"SHA1":null,"Service":null,"ProductName":"Tool","ProductVersion":"1.2","__children":[
        {"EntryType":"File","Path":"c:\\users\\public\\evil.exe","Company":null,"LastModifyTime":"2024-03-01T10:00:02+00:00","LastModifyTime2":null,"InstallTime":null,"CompileTime":null,"SHA1":"a60edae518e2b5c3fe7ad2da51a25cbd2ec8f1f","Service":null,"ProductName":null,"ProductVersion":null}]}]"#),
    ("windows.getsids", r#"[
      {"PID":4,"Process":"System","SID":"S-1-5-18","Name":"Local System"},
      {"PID":4,"Process":"System","SID":"S-1-16-16384","Name":"System Mandatory Level"},
      {"PID":300,"Process":"smss.exe","SID":"Token unreadable","Name":""},
      {"PID":1000,"Process":"evil.exe","SID":"S-1-5-21-1-2-3-1001","Name":"alice"},
      {"PID":1000,"Process":"evil.exe","SID":"S-1-5-32-544","Name":"Administrators"},
      {"PID":1000,"Process":"evil.exe","SID":"S-1-16-12288","Name":"High Mandatory Level"}]"#),
];

fn lab_with_tampering() -> Lab {
    let lab = Lab::new();
    for (plugin, json) in TAMPERING {
        lab.plugin(plugin, json);
    }
    lab.ok(&["pslist", "case"]);
    lab.ok(&["persistence", "case"]);
    for job in ["tampering", "threads", "logging", "hidden", "amcache", "owners"] {
        lab.ok(&[job, "case"]);
    }
    lab
}

#[test]
fn tampering_is_flagged_on_the_right_process() {
    let lab = lab_with_tampering();
    let snap = lab.snapshot();
    let evil = snap.processes.iter().find(|row| row.name.as_deref() == Some("evil.exe")).unwrap();
    let found = labels(&snap, "evil.exe");
    for label in ["DISGUISED", "DELETED FILE", "REPLACED", "THREAD", "LOGGING"] {
        assert!(found.contains(&label.to_string()), "{label} is missing from {found:?}");
    }
    // A hidden service must not mark the process that hosts it.
    assert_eq!(labels(&snap, "explorer.exe"), ["REPLACED"]);
    let of = |kind: &str| snap.detections.iter().filter(|row| row.kind == kind).collect::<Vec<_>>();
    assert_eq!(of("masquerade").len(), 1);
    assert_eq!(of("hollowing")[1].flags[0].severity, "medium");
    assert_eq!(of("hollowing")[1].path.as_deref(), Some(r"C:\Program Files\Tool\hook.dll"));
    assert_eq!(of("threads")[0].path, None);
    assert!(!of("threads")[1].detail.as_ref().unwrap().contains("vad_base"));
    assert_eq!(of("svcdiff")[0].link, None);
    let drivers: Vec<_> = of("drivermodule").iter().map(|row| row.flags.len()).collect();
    assert_eq!(drivers, [0, 1], "a driver known to be normal is shown without a flag");
    assert_eq!(status_of(&snap, "hollowing").plugin.as_deref(), Some("windows.hollowprocesses"));
    assert!(snap.jobs.iter().any(|job| job.log.as_ref().unwrap().contains("2 of 3 processes had both paths")));

    let owner = evil.owner.as_ref().unwrap();
    assert_eq!((owner.name.as_deref(), owner.integrity.as_deref()), (Some("alice"), Some("High")));
    assert!(snap.processes.iter().filter(|row| row.pid == Some(300)).all(|row| row.owner.is_none()));

    // Amcache joins the running program and its Run key by path.
    let sha1 = Some("0a60edae518e2b5c3fe7ad2da51a25cbd2ec8f1f");
    assert_eq!(evil.amcache_sha1.as_deref(), sha1);
    let file = snap.persistence.iter().find(|row| row.sha1.is_some()).unwrap();
    assert_eq!((file.name.as_deref(), file.sha1.as_deref()), (Some("evil.exe"), sha1));
    let run = snap.persistence.iter().find(|row| row.kind == "run").unwrap();
    assert_eq!((run.sha1.as_deref(), run.amcache_sha1.as_deref()), (None, sha1));

    lab.ok(&["trace", "case"]);
    let case = lab.case();
    let graph = load_trace_graph(&case).unwrap().unwrap();
    assert_eq!(graph.edges.iter().filter(|edge| edge.kind == "tampered").count(), 7);
    assert!(graph.nodes.iter().any(|node| node.label.starts_with("Hidden driver rk")));
    assert!(!graph.nodes.iter().any(|node| node.label.contains("RAW")));
    for row in &snap.detections {
        let record = voltrace_core::resolve_evidence(&case, row.observation_id.as_deref().unwrap()).unwrap();
        assert!(record.source_artifact.is_some(), "{} has no source", row.kind);
        assert!(case.raw_row("detections", row.row_id.unwrap()).unwrap().is_some());
    }
    lab.ok(&["export-report", "case"]);
    assert_eq!(lab.ok(&["verify", "case"]).trim(), "verified");

    // Stored output gives the same rows without Volatility.
    fs::remove_file(lab.path(VOL)).unwrap();
    lab.ok(&["reprocess", "case"]);
    let again = lab.snapshot();
    let ids = |snap: &Snapshot| snap.detections.iter().map(|row| row.observation_id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&again), ids(&snap));
    assert_eq!(labels(&again, "evil.exe"), found);
}

#[test]
fn detections_that_could_not_run_do_not_look_clean() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    // An older Volatility 3 without these plugins.
    assert!(lab.fails(&["logging", "case"]).contains("does not have windows.etwpatch"));
    assert_eq!(status_of(&lab.snapshot(), "etwpatch").status, "failed");

    lab.plugin("windows.malware.svcdiff", "[]");
    lab.plugin("windows.malware.drivermodule", "[]");
    fs::write(
        lab.path("fake/windows.malware.svcdiff.stderr"),
        "WARNING  volatility3.plugins.windows.svcdiff: This plugin only supports Windows 10 version 15063+ 64bit Windows memory samples",
    )
    .unwrap();
    lab.fails(&["hidden", "case"]);
    let snap = lab.snapshot();
    assert_eq!(status_of(&snap, "svcdiff").status, "unsupported");
    assert_eq!(status_of(&snap, "drivermodule").status, "empty");

    // Without both paths there is nothing to compare.
    lab.plugin("windows.malware.pebmasquerade", r#"[{"PID":4,"EPROCESS_ImageFileName":"System","EPROCESS_SeAudit_ImageFileName":null,"PEB_ImageFilePath":null,"PEB_ImageFilePath_Spoofed":false,"PEB_CommandLine_Spoofed":false}]"#);
    lab.fails(&["tampering", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "masquerade").status, "unsupported");
}

#[test]
fn a_version_4_case_is_backed_up_and_upgraded() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.ok(&["persistence", "case"]);
    let before = lab.snapshot();
    let db = rusqlite::Connection::open(lab.path("case/case.db")).unwrap();
    db.execute_batch("DROP TABLE detections; DROP TABLE process_owners; ALTER TABLE persistence DROP COLUMN sha1; PRAGMA user_version = 4;").unwrap();
    drop(db);
    let after = lab.snapshot();
    let ids = |snap: &Snapshot| snap.persistence.iter().map(|row| row.observation_id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&before), ids(&after));
    assert_eq!(before.processes.len(), after.processes.len());
    assert_eq!(status_of(&after, "hollowing").status, "not_run");
    let backup = fs::read_dir(lab.path("case")).unwrap().flatten().any(|file| file.file_name().to_string_lossy().starts_with("case.db.bak-v4-"));
    assert!(backup);
}

#[test]
fn volatility_2_is_only_a_fallback() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    lab.plugin("windows.filescan", r#"[{"Offset":4096,"Name":"\\Windows\\new.dll"}]"#);
    lab.plugin("filescan", r#"[{"Offset(P)":8192,"Name":"\\Device\\old.dll"}]"#);
    lab.ok(&["filescan", "case"]);
    // Volatility 2 is ready to use from here on.
    fs::create_dir_all(lab.path("home")).unwrap();
    fs::write(lab.path("home/volatility2.txt"), lab.path(VOL).display().to_string()).unwrap();
    lab.case().set_meta("vol2_profile", "Win7SP1x64").unwrap();
    lab.ok(&["filescan", "case"]);
    let files = lab.snapshot().files;
    assert_eq!((files.len(), files[0].source.as_deref()), (1, Some("volatility3")));

    // Finding nothing is a result, not a reason to ask Volatility 2.
    lab.plugin("windows.filescan", "[]");
    lab.ok(&["filescan", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "filescan").status, "empty");

    // Not supporting this Windows is.
    fs::write(lab.path("fake/windows.filescan.fail"), "NotImplementedError: This version of Windows is not supported!").unwrap();
    lab.ok(&["filescan", "case"]);
    let snap = lab.snapshot();
    assert_eq!((snap.files.len(), snap.files[0].source.as_deref()), (1, Some("volatility2")));
    assert_eq!(status_of(&snap, "filescan").plugin.as_deref(), Some("filescan"));
    lab.ok(&["reprocess", "case"]);
    let snap = lab.snapshot();
    assert_eq!(snap.files[0].source.as_deref(), Some("volatility2"));
    assert_eq!(status_of(&snap, "filescan").plugin.as_deref(), Some("filescan"));

    // Any other failure keeps the rows and is not hidden by a fallback.
    fs::write(lab.path("fake/windows.filescan.fail"), "PagedInvalidAddressException").unwrap();
    lab.fails(&["filescan", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "filescan").status, "failed");
}

#[test]
fn timeliner_uses_the_dates_of_the_body_file() {
    let lab = Lab::new();
    lab.ok(&["pslist", "case"]);
    let body = "|ThrdScan - Thread: Tid 5 in Pid 900 (Offset 1)|0|0|0|0|0|0|0|0|1709283700\n|UnloadedModules - Unloaded Module: x.sys|0|0|0|0|0|0|0|1709283800|0\n";
    fs::write(lab.path("fake/timeliner.Timeliner.body"), body).unwrap();
    lab.ok(&["timeliner", "case"]);
    let check = |snap: &Snapshot| {
        let rows: Vec<_> = snap.timeline.iter().filter(|row| row.kind == "timeliner").collect();
        assert_eq!(rows.len(), 2);
        let thread = rows.iter().find(|row| row.pid == Some(900)).unwrap();
        assert_eq!((thread.sort_at.as_deref(), thread.meaning.as_deref()), (Some("2024-03-01T09:01:40.000000Z"), Some("thread started")));
        assert!(thread.process_id.is_some());
    };
    check(&lab.snapshot());
    lab.ok(&["reprocess", "case"]);
    check(&lab.snapshot());
    // Nothing at all means that it could not read the image.
    fs::write(lab.path("fake/timeliner.Timeliner.body"), "").unwrap();
    lab.fails(&["timeliner", "case"]);
    let status = status_of(&lab.snapshot(), "timeliner").clone();
    assert_eq!((status.status.as_str(), status.earlier_rows), ("unsupported", true));
}

#[test]
fn unreadable_secrets_and_windows_are_not_reported_as_none() {
    let lab = Lab::new();
    lab.plugin("windows.windows.Windows", "[]");
    assert!(lab.fails(&["wndscan", "case"]).contains("cannot read this version"));
    assert_eq!(status_of(&lab.snapshot(), "wndscan").status, "unsupported");

    // Not installed, then paged out, then really empty.
    assert!(lab.fails(&["sam", "case"]).contains("needs pycryptodome"));
    lab.plugin("windows.registry.hashdump", "[]");
    fs::write(lab.path("fake/windows.registry.hashdump.stderr"), "WARNING  volatility3.plugins.windows.registry.hashdump: Hbootkey is not valid").unwrap();
    assert!(lab.fails(&["sam", "case"]).contains("could not read data"));
    assert_eq!(status_of(&lab.snapshot(), "sam").status, "failed");
    lab.plugin("windows.registry.cachedump", "[]");
    lab.ok(&["cached", "case"]);
    assert_eq!(status_of(&lab.snapshot(), "cached").status, "empty");
}
