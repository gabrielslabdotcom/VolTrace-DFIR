//! Stop the plugin that is running on a case.
//!
//! The app registers a case before it starts a job. While the job runs, the
//! Volatility process is kept here so that it can be ended together with any
//! process it started.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

#[derive(Default)]
struct Entry {
    stopped: bool,
    child: Option<Child>,
}

static JOBS: LazyLock<Mutex<HashMap<PathBuf, Entry>>> = LazyLock::new(Mutex::default);

fn jobs() -> MutexGuard<'static, HashMap<PathBuf, Entry>> {
    JOBS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Allows a case's job to be stopped until this is dropped.
pub struct Stoppable(PathBuf);

impl Stoppable {
    pub fn new(case_dir: &Path) -> Self {
        jobs().insert(case_dir.to_path_buf(), Entry::default());
        Self(case_dir.to_path_buf())
    }
}

impl Drop for Stoppable {
    fn drop(&mut self) {
        jobs().remove(&self.0);
    }
}

/// End the running plugin and start no more in this job. False when the case
/// has no job that can be stopped.
pub fn stop(case_dir: &Path) -> bool {
    let mut jobs = jobs();
    let Some(entry) = jobs.get_mut(case_dir) else { return false };
    entry.stopped = true;
    if let Some(child) = &mut entry.child {
        end(child, false);
        let (dir, id) = (case_dir.to_path_buf(), child.id());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            // The child is only removed after it was waited for, so this ID
            // cannot belong to another program.
            if let Some(child) = self::jobs().get_mut(&dir).and_then(|entry| entry.child.as_mut()) {
                if child.id() == id {
                    end(child, true);
                }
            }
        });
    }
    true
}

/// Stop everything, for when the app closes.
pub fn stop_all() {
    for entry in jobs().values_mut() {
        entry.stopped = true;
        if let Some(child) = &mut entry.child {
            end(child, true);
        }
    }
}

pub fn stopped(case_dir: &Path) -> bool {
    jobs().get(case_dir).is_some_and(|entry| entry.stopped)
}

/// Start a console program without a console window. The app has none of its
/// own, so Windows would open one for each plugin.
pub fn quiet(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Put the program in its own group, so its children can be ended with it.
/// Command-line runs stay in the terminal's group, where Ctrl+C reaches them.
pub fn isolate(case_dir: &Path, command: &mut Command) {
    #[cfg(unix)]
    if jobs().contains_key(case_dir) {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = (case_dir, command);
}

/// Wait for a program whose output pipes were taken. `read` consumes its
/// output while `stop` can still reach it.
pub fn supervise<T>(
    case_dir: &Path,
    mut child: Child,
    read: impl FnOnce() -> T,
) -> std::io::Result<(T, ExitStatus)> {
    let mut jobs_now = jobs();
    let Some(entry) = jobs_now.get_mut(case_dir) else {
        drop(jobs_now);
        let output = read();
        return child.wait().map(|status| (output, status));
    };
    if entry.stopped {
        end(&mut child, true);
    }
    entry.child = Some(child);
    drop(jobs_now);
    let output = read();
    loop {
        let mut jobs_now = jobs();
        let Some(child) = jobs_now.get_mut(case_dir).and_then(|entry| entry.child.as_mut()) else {
            return Err(std::io::Error::other("the running plugin was lost"));
        };
        if let Some(status) = child.try_wait()? {
            if let Some(entry) = jobs_now.get_mut(case_dir) {
                entry.child = None;
            }
            return Ok((output, status));
        }
        drop(jobs_now);
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn end(child: &mut Child, force: bool) {
    let signal = if force { "-KILL" } else { "-TERM" };
    let _ = Command::new("/bin/kill").args([signal, "--", &format!("-{}", child.id())]).output();
}

#[cfg(windows)]
fn end(child: &mut Child, _force: bool) {
    // Windows has no polite way to end a console program, so both end it now.
    let _ = quiet(&mut Command::new("taskkill")).args(["/T", "/F", "/PID", &child.id().to_string()]).output();
}
