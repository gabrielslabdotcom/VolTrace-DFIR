//! The user's settings folder.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Copied from the shared folder. Symbols stay there, because they can take
/// hundreds of megabytes, and are read from both places.
const SETTINGS: [&str; 5] = ["volatility.txt", "volatility2.txt", "ai.json", "ai.key", "identifier.cache"];

/// Holds the Volatility paths, symbol cache and AI settings.
/// `VOLTRACE_HOME` overrides it, which keeps tests off the real settings.
pub fn data_dir() -> PathBuf {
    if let Some(home) = variable("VOLTRACE_HOME") {
        return home.into();
    }
    user_dir().unwrap_or_else(shared_dir)
}

/// Where Volatility looks for symbols. New ones are saved in the first.
pub fn symbol_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![data_dir().join("symbols")];
    if let Some(shared) = trusted_shared_dir().map(|dir| dir.join("symbols")) {
        if !dirs.contains(&shared) && shared.is_dir() {
            dirs.push(shared);
        }
    }
    dirs
}

/// Up to 0.6 all users of a computer shared one folder. Take its settings over
/// once. The old folder is not changed.
pub fn adopt_shared_settings() -> std::io::Result<()> {
    match (trusted_shared_dir(), user_dir()) {
        (Some(shared), Some(user)) => adopt(&shared, &user),
        _ => Ok(()),
    }
}

/// The Volatility 3 path that an earlier version saved for all users of a
/// Windows computer. Only a suggestion, see `trusted_shared_dir`.
pub fn earlier_volatility() -> Option<PathBuf> {
    if !cfg!(windows) || variable("VOLTRACE_HOME").is_some() {
        return None;
    }
    let path = std::fs::read_to_string(shared_dir().join("volatility.txt")).ok()?;
    Some(PathBuf::from(path.trim()))
}

/// Only an administrator can create the shared folder on a Mac. On Windows any
/// user can, so its contents could name a program that somebody else chose.
fn trusted_shared_dir() -> Option<PathBuf> {
    (cfg!(target_os = "macos") && variable("VOLTRACE_HOME").is_none()).then(shared_dir)
}

fn adopt(shared: &Path, user: &Path) -> std::io::Result<()> {
    if user.exists() || !SETTINGS.iter().any(|name| shared.join(name).is_file()) {
        return Ok(());
    }
    // Built beside its final place, so a failed copy is not taken for a finished one.
    let draft = user.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::create_dir_all(&draft)?;
    let copied = SETTINGS
        .iter()
        .map(|name| (shared.join(name), draft.join(name)))
        .filter(|(from, _)| from.is_file())
        // This keeps the permissions, which matter for the AI key.
        .try_for_each(|(from, to)| std::fs::copy(from, to).map(|_| ()))
        .and_then(|()| std::fs::rename(&draft, user));
    if copied.is_err() {
        let _ = std::fs::remove_dir_all(&draft);
    }
    copied
}

fn user_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        let local = variable("LOCALAPPDATA").map(PathBuf::from);
        local.or_else(|| Some(PathBuf::from(variable("USERPROFILE")?).join(r"AppData\Local"))).map(|dir| dir.join("VolTrace"))
    } else if cfg!(target_os = "macos") {
        Some(PathBuf::from(variable("HOME")?).join("Library/Application Support/VolTrace"))
    } else {
        let data = variable("XDG_DATA_HOME").map(PathBuf::from);
        data.or_else(|| Some(PathBuf::from(variable("HOME")?).join(".local/share"))).map(|dir| dir.join("voltrace"))
    }
}

fn shared_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\VolTrace")
    } else {
        PathBuf::from("/Library/Application Support/VolTrace")
    }
}

fn variable(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_over_shared_settings_once() {
        let root = std::env::temp_dir().join(format!("voltrace-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (shared, user) = (root.join("shared"), root.join("home/VolTrace"));
        std::fs::create_dir_all(shared.join("symbols")).unwrap();

        adopt(&shared, &user).unwrap();
        assert!(!user.exists(), "there was nothing to take over");

        std::fs::write(shared.join("volatility.txt"), "/old/vol").unwrap();
        std::fs::write(shared.join("ai.key"), "secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(shared.join("ai.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        adopt(&shared, &user).unwrap();
        assert_eq!(std::fs::read_to_string(user.join("volatility.txt")).unwrap(), "/old/vol");
        assert!(!user.join("symbols").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(user.join("ai.key")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        std::fs::write(shared.join("volatility.txt"), "/newer/vol").unwrap();
        adopt(&shared, &user).unwrap();
        assert_eq!(std::fs::read_to_string(user.join("volatility.txt")).unwrap(), "/old/vol", "never overwritten");
        assert_eq!(std::fs::read_dir(root.join("home")).unwrap().count(), 1, "no draft is left behind");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
