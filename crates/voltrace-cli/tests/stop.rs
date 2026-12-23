//! Stop a plugin the way the app does. One test, because it sets variables for
//! the whole test process.

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use voltrace_bridge::{ingest_local, run_selected, stop, BridgeError, JobKind, Stoppable};
use voltrace_core::Case;

fn alive(pid: &str) -> bool {
    let output = if cfg!(windows) {
        std::process::Command::new("tasklist").args(["/NH", "/FI", &format!("PID eq {pid}")]).output()
    } else {
        std::process::Command::new("ps").args(["-o", "pid=", "-p", pid]).output()
    };
    String::from_utf8_lossy(&output.unwrap().stdout).split_whitespace().any(|word| word == pid)
}

fn wait_for(what: &str, ready: impl Fn() -> bool) {
    let started = Instant::now();
    while !ready() {
        assert!(started.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn stopping_ends_every_process_and_keeps_earlier_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| -> PathBuf { dir.path().join(name) };
    std::fs::create_dir(path("fake")).unwrap();
    let vol = common::install_stand_in(&path("fake"));
    std::env::set_var("VOLTRACE_HOME", path("home"));
    std::env::set_var("VOLTRACE_VOL3", vol);
    std::env::remove_var("VOLTRACE_VOL2");
    std::fs::write(path("image.raw"), [7u8; 4096]).unwrap();
    std::fs::write(path("fake/windows.modules.json"), r#"[{"Name":"a.sys","Base":1}]"#).unwrap();
    std::fs::write(path("fake/windows.cmdline.json"), "[]").unwrap();

    let case_dir = path("case");
    let case = Case::create(&case_dir).unwrap();
    assert!(!stop(&case_dir), "nothing is running yet");
    ingest_local(&case_dir, &path("image.raw"), false).unwrap();
    run_selected(&case_dir, &[JobKind::Modules]).unwrap();

    std::fs::write(path("fake/windows.modules.hang"), "").unwrap();
    let job = {
        let case_dir = case_dir.clone();
        let stoppable = Stoppable::new(&case_dir);
        std::thread::spawn(move || {
            let _stoppable = stoppable;
            run_selected(&case_dir, &[JobKind::Modules, JobKind::CommandLine])
        })
    };
    wait_for("the plugin", || path("fake/child.pid").exists());
    let child = std::fs::read_to_string(path("fake/child.pid")).unwrap();
    assert!(alive(&child));
    assert!(stop(&case_dir));
    assert!(matches!(job.join().unwrap(), Err(BridgeError::Stopped)));
    wait_for("the child to end", || !alive(&child));

    let coverage = case.coverage().unwrap();
    let modules = coverage.iter().find(|item| item.key == "modules").unwrap();
    assert_eq!((modules.status.as_str(), modules.count, modules.earlier_rows), ("stopped", 1, true));
    let cmdline = coverage.iter().find(|item| item.key == "cmdline").unwrap();
    assert_eq!(cmdline.status, "not_run", "the waiting plugin must not start");
    assert!(!case.busy().unwrap());

    // The case can be used again, and the old request to stop is gone.
    std::fs::remove_file(path("fake/windows.modules.hang")).unwrap();
    let _stoppable = Stoppable::new(&case_dir);
    run_selected(&case_dir, &[JobKind::Modules]).unwrap();
    let coverage = case.coverage().unwrap();
    assert_eq!(coverage.iter().find(|item| item.key == "modules").unwrap().status, "found");
}
