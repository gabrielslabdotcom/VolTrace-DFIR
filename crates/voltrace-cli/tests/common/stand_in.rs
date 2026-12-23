//! Stand-in for Volatility 3. Replays the files next to it, for the plugin named
//! in its arguments:
//!   <plugin>.json    rows
//!   <plugin>.stderr  log text printed before the rows
//!   <plugin>.fail    fail, with this text or a default message
//!   <plugin>.body    body file, written to the folder given with -o
//!   help.txt         printed for -h
//!   <plugin>.hang    start a child and never finish

use std::io::Write;
use std::path::Path;
use std::process::{exit, Command};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "--sleep") {
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let me = std::env::current_exe().unwrap();
    let here = me.parent().unwrap();
    let plugin = args.iter().find(|arg| arg.starts_with("windows.") || arg.starts_with("timeliner."))
        // Volatility 2 plugin names have no prefix.
        .or_else(|| args.iter().find(|arg| !arg.contains(['/', '\\']) && here.join(format!("{arg}.json")).is_file()))
        .cloned().unwrap_or_default();
    let key = args.iter().position(|arg| arg == "--key").map(|at| args[at + 1].replace('\\', "_"));
    let text = |name: String| std::fs::read_to_string(here.join(name)).ok();

    if args.iter().any(|arg| arg == "-h") {
        println!("Volatility 3 Framework 2.28.0\n{}", text("help.txt".into()).unwrap_or_default());
        return;
    }
    if let Some(message) = text(format!("{plugin}.fail")) {
        eprintln!("{}", if message.is_empty() { "Unable to validate the plugin requirements" } else { &message });
        exit(1);
    }
    if Path::exists(&here.join(format!("{plugin}.hang"))) {
        // The child keeps the output pipes open, as Volatility's workers do.
        let mut child = Command::new(&me).arg("--sleep").spawn().unwrap();
        std::fs::write(here.join("child.tmp"), child.id().to_string()).unwrap();
        std::fs::rename(here.join("child.tmp"), here.join("child.pid")).unwrap();
        let _ = child.wait();
        exit(1);
    }
    if let (Some(body), Some(at)) = (text(format!("{plugin}.body")), args.iter().position(|arg| arg == "-o")) {
        std::fs::write(Path::new(&args[at + 1]).join("volatility.body"), body).unwrap();
        eprintln!("Volatility 3 Framework 2.28.0");
        return;
    }
    let name = key.as_ref().map_or(plugin.clone(), |key| format!("{plugin}.{key}"));
    let rows = match std::fs::read(here.join(format!("{name}.json"))) {
        Ok(rows) => rows,
        Err(_) if key.is_some() => b"[]".to_vec(),
        Err(_) => {
            eprintln!("volatility: error: argument PLUGIN: invalid choice {plugin} (choose from windows.pslist)");
            exit(2);
        }
    };
    if let Some(log) = text(format!("{plugin}.stderr")) {
        eprintln!("{log}");
    }
    let mut out = std::io::stdout();
    out.write_all(b"Volatility 3 Framework 2.28.0\n\n").unwrap();
    out.write_all(&rows).unwrap();
}
