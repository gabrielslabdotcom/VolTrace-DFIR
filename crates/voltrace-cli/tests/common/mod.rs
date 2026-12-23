use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Compile the stand-in once and put a copy in `dir`. It is a real program, so
/// the tests work on Windows too.
pub fn install_stand_in(dir: &Path) -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    let built = BUILT.get_or_init(|| {
        let out = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("stand-in-{}{}", std::process::id(), std::env::consts::EXE_SUFFIX));
        let status = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition", "2021", "-o"])
            .arg(&out)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/common/stand_in.rs"))
            .status()
            .expect("rustc is needed to build the stand-in");
        assert!(status.success());
        out
    });
    let path = dir.join(format!("vol{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(built, &path).unwrap();
    path
}
