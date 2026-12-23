use std::io::Read;
use std::process::{Command, Stdio};

use base64::Engine;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("ssh to {host} failed to start: {source}")]
    Spawn { host: String, source: std::io::Error },
    #[error("ssh to {host} exited {code}: {stderr}")]
    Status {
        host: String,
        code: i32,
        stderr: String,
    },
    #[error("remote metadata was incomplete: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFile {
    pub size: u64,
    pub sha256: String,
    pub modified_utc: Option<String>,
}

/// Hash and stat a file on the SSH host. The bytes stay on that machine.
pub fn stat_and_hash(host: &str, path: &str) -> Result<RemoteFile, RemoteError> {
    let script = format!(
        "$item = Get-Item -LiteralPath {path}\n\
         $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath {path}).Hash.ToLower()\n\
         Write-Output ('{{0}}|{{1}}|{{2}}' -f $item.Length, $hash, $item.LastWriteTimeUtc.ToString('o'))\n",
        path = ps_quote(path)
    );
    let output = powershell(host, &script)?;
    let line = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && line.contains('|'))
        .ok_or_else(|| RemoteError::Parse(output.clone()))?;
    let mut parts = line.splitn(3, '|');
    let size = parts
        .next()
        .unwrap_or("")
        .parse::<u64>()
        .map_err(|_| RemoteError::Parse(line.to_string()))?;
    let sha256 = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RemoteError::Parse(line.to_string()));
    }
    let modified_utc = parts.next().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    Ok(RemoteFile {
        size,
        sha256,
        modified_utc,
    })
}

pub fn powershell(host: &str, script: &str) -> Result<String, RemoteError> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16_le(script));
    let output = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=20",
            host,
            "powershell",
            "-NoProfile",
            "-EncodedCommand",
            &encoded,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| RemoteError::Spawn {
            host: host.to_string(),
            source,
        })?;
    if !output.status.success() {
        return Err(RemoteError::Status {
            host: host.to_string(),
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Run an arbitrary remote command and stream stderr through `on_stderr`.
pub fn capture_ssh(
    host: &str,
    command: &str,
    on_stderr: impl FnMut(&str),
) -> Result<Captured, RemoteError> {
    let mut child = Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=20",
            host,
            command,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| RemoteError::Spawn {
            host: host.to_string(),
            source,
        })?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let captured = read_pipes(stdout, stderr, on_stderr);
    let status = child.wait().map_err(|source| RemoteError::Spawn {
        host: host.to_string(),
        source,
    })?;
    if !status.success() {
        return Err(RemoteError::Status {
            host: host.to_string(),
            code: status.code().unwrap_or(-1),
            stderr: captured.stderr,
        });
    }
    Ok(captured)
}

#[derive(Debug, Clone)]
pub struct Captured {
    /// Decoded output. Invalid bytes are replaced so one bad byte cannot hide
    /// the rest of the output.
    pub stdout: String,
    /// The exact bytes, for hashing and storage.
    pub raw_stdout: Vec<u8>,
    pub stderr: String,
}

impl Captured {
    /// True when some output bytes were not valid UTF-8.
    pub fn replaced_bytes(&self) -> bool {
        self.stdout.as_bytes() != self.raw_stdout
    }
}

pub fn read_pipes(
    stdout: Option<impl Read + Send + 'static>,
    stderr: Option<impl Read + Send + 'static>,
    mut on_stderr: impl FnMut(&str),
) -> Captured {
    let stdout_handle = std::thread::spawn(move || read_all(stdout));
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let stderr_handle = std::thread::spawn(move || {
        let mut collected = String::new();
        if let Some(pipe) = stderr {
            let mut reader = std::io::BufReader::new(pipe);
            let mut chunk = [0u8; 4096];
            let mut pending = String::new();
            loop {
                match std::io::Read::read(&mut reader, &mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(size) => {
                        pending.push_str(&String::from_utf8_lossy(&chunk[..size]));
                        while let Some(pos) = pending.find(['\n', '\r']) {
                            let line: String = pending.drain(..=pos).collect();
                            if line.trim().is_empty() {
                                continue;
                            }
                            collected.push_str(&line);
                            let _ = tx.send(line);
                        }
                    }
                }
            }
            if !pending.trim().is_empty() {
                collected.push_str(&pending);
                let _ = tx.send(pending);
            }
        }
        collected
    });

    let mut live = String::new();
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(150)) {
            Ok(line) => {
                live.push_str(&line);
                on_stderr(&live);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if stderr_handle.is_finished() && stdout_handle.is_finished() {
                    while let Ok(line) = rx.try_recv() {
                        live.push_str(&line);
                        on_stderr(&live);
                    }
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let raw_stdout = stdout_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&raw_stdout).into_owned();
    let stderr = stderr_handle.join().unwrap_or(live);
    Captured { stdout, raw_stdout, stderr }
}

fn read_all(pipe: Option<impl Read>) -> Vec<u8> {
    let mut buffer = Vec::new();
    if let Some(mut pipe) = pipe {
        let _ = pipe.read_to_end(&mut buffer);
    }
    buffer
}

pub fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn utf16_le(script: &str) -> Vec<u8> {
    script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_utf8_keeps_the_rest_of_the_output() {
        let bytes: &[u8] = b"[{\"Name\":\"a\xffb\"}]";
        let captured = read_pipes(Some(bytes), None::<&[u8]>, |_| {});
        assert!(captured.stdout.starts_with("[{\"Name\":\"a"));
        assert!(captured.stdout.ends_with("b\"}]"));
        assert_eq!(captured.raw_stdout, bytes);
        assert!(captured.replaced_bytes());
    }

    #[test]
    fn quotes_powershell_literals() {
        assert_eq!(ps_quote(r"C:\lab\image.raw"), r"'C:\lab\image.raw'");
        assert_eq!(ps_quote("it's"), "'it''s'");
    }
}
