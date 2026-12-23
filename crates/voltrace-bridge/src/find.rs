//! Look for an installed Volatility 3. Nothing found here is started or used
//! until the analyst chooses it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

const PROGRAM: &str = if cfg!(windows) { "vol.exe" } else { "vol" };

pub fn find_volatility() -> Vec<String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    let path = std::env::var_os("PATH").map(|path| std::env::split_paths(&path).collect()).unwrap_or_default();
    let mut found = search(path, &usual_places(home.as_deref()));
    if let Some(earlier) = voltrace_core::earlier_volatility().filter(|path| path.is_absolute() && path.is_file()) {
        let earlier = earlier.display().to_string();
        if !found.contains(&earlier) {
            found.push(earlier);
        }
    }
    found
}

/// An app started from the Dock or the Start menu does not get the PATH that a
/// terminal has, so the places where installers put `vol` are listed here.
/// A `*` stands for any folder that starts with the text before it.
fn usual_places(home: Option<&Path>) -> Vec<PathBuf> {
    let in_home = |rest: &str| home.map(|home| home.join(rest));
    let variable = |name: &str, rest: &str| std::env::var_os(name).map(|dir| PathBuf::from(dir).join(rest));
    let places = if cfg!(windows) {
        vec![
            in_home(r".local\bin"),
            variable("APPDATA", r"Python\Python*\Scripts"),
            variable("LOCALAPPDATA", r"Programs\Python\Python*\Scripts"),
            variable("ProgramFiles", r"Python*\Scripts"),
            Some(PathBuf::from(r"C:\Python*\Scripts")),
        ]
    } else {
        vec![
            in_home(".local/bin"),
            Some("/opt/homebrew/bin".into()),
            Some("/usr/local/bin".into()),
            in_home("Library/Python/*/bin"),
            Some("/Library/Frameworks/Python.framework/Versions/*/bin".into()),
        ]
    };
    places.into_iter().flatten().collect()
}

fn search(path: Vec<PathBuf>, places: &[PathBuf]) -> Vec<String> {
    let mut seen = HashSet::new();
    path.into_iter()
        // A relative entry would depend on where the app was started.
        .filter(|dir| dir.is_absolute())
        .chain(places.iter().flat_map(|place| expand(place)))
        .map(|dir| dir.join(PROGRAM))
        .filter(|program| program.is_file())
        // pipx links to the same program from another folder.
        .filter(|program| seen.insert(program.canonicalize().unwrap_or_else(|_| program.clone())))
        .map(|program| program.display().to_string())
        .collect()
}

fn expand(pattern: &Path) -> Vec<PathBuf> {
    let mut found = vec![PathBuf::new()];
    for part in pattern.components() {
        let name = part.as_os_str().to_string_lossy();
        let Some(start) = name.strip_suffix('*') else {
            found.iter_mut().for_each(|dir| dir.push(part));
            continue;
        };
        found = found
            .iter()
            .filter_map(|dir| std::fs::read_dir(dir).ok())
            .flat_map(|entries| entries.flatten())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(start))
            .map(|entry| entry.path())
            .collect();
        found.sort();
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_each_copy_once() {
        let root = std::env::temp_dir().join(format!("voltrace-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["Python311/Scripts", "Python312/Scripts", "Python313/Scripts", "other/Scripts", "bin"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for dir in ["Python311/Scripts", "Python312/Scripts", "other/Scripts"] {
            std::fs::write(root.join(dir).join(PROGRAM), "").unwrap();
        }
        let first = root.join("Python311/Scripts");
        #[cfg(unix)]
        std::os::unix::fs::symlink(first.join(PROGRAM), root.join("bin").join(PROGRAM)).unwrap();

        let found = search(vec!["relative".into(), first.clone()], &[root.join("bin"), root.join("Python*/Scripts")]);
        let expected = [first, root.join("Python312/Scripts")].map(|dir| dir.join(PROGRAM).canonicalize().unwrap());
        let found: Vec<_> = found.iter().map(|path| Path::new(path).canonicalize().unwrap()).collect();
        assert_eq!(found, expected);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_missing_home_or_folder_is_not_an_error() {
        assert!(search(Vec::new(), &[PathBuf::from("/no/such/*/bin")]).is_empty());
        assert!(!usual_places(None).is_empty());
    }
}
