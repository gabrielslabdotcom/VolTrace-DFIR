//! Machine-wide settings folder.

use std::path::PathBuf;

/// Holds the Volatility paths, symbol cache and AI settings.
/// `VOLTRACE_HOME` overrides it, which keeps tests off the real settings.
pub fn data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("VOLTRACE_HOME").filter(|value| !value.is_empty()) {
        return PathBuf::from(home);
    }
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\VolTrace")
    } else {
        PathBuf::from("/Library/Application Support/VolTrace")
    }
}
