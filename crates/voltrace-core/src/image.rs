use std::fs::File;
use std::path::Path;

use memmap2::Mmap;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ImageError {
    #[error("failed to open {path}: {source}")]
    Open {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to map {path}: {source}")]
    Map {
        path: String,
        source: std::io::Error,
    },
    #[error("Stopped.")]
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawImage {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// Map a raw dump and hash it. Empty files are hashed without a mapping.
pub fn inspect_raw(path: &Path, stop: &dyn Fn() -> bool) -> Result<RawImage, ImageError> {
    let path_string = path.display().to_string();
    let file = File::open(path).map_err(|source| ImageError::Open {
        path: path_string.clone(),
        source,
    })?;
    let size = file
        .metadata()
        .map_err(|source| ImageError::Open {
            path: path_string.clone(),
            source,
        })?
        .len();

    let sha256 = if size == 0 {
        hex_encode(&Sha256::digest(b""))
    } else {
        let map = unsafe { Mmap::map(&file) }.map_err(|source| ImageError::Map {
            path: path_string.clone(),
            source,
        })?;
        let mut hasher = Sha256::new();
        for chunk in map.chunks(16 * 1024 * 1024) {
            if stop() {
                return Err(ImageError::Stopped);
            }
            hasher.update(chunk);
        }
        hex_encode(&hasher.finalize())
    };

    Ok(RawImage {
        path: path_string,
        size,
        sha256,
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn hashes_mapped_bytes() {
        let dir = std::env::temp_dir().join(format!("voltrace-image-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.raw");
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(b"raw-memory").unwrap();
        }
        let image = inspect_raw(&path, &|| false).unwrap();
        assert_eq!(image.size, 10);
        assert_eq!(image.sha256, hex_encode(&Sha256::digest(b"raw-memory")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashing_can_be_stopped() {
        let dir = std::env::temp_dir().join(format!("voltrace-stop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.raw");
        std::fs::write(&path, b"raw-memory").unwrap();
        assert!(matches!(inspect_raw(&path, &|| true), Err(ImageError::Stopped)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_file_has_known_hash() {
        let dir = std::env::temp_dir().join(format!("voltrace-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("empty.raw");
        File::create(&path).unwrap();
        let image = inspect_raw(&path, &|| false).unwrap();
        assert_eq!(image.size, 0);
        assert_eq!(
            image.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
