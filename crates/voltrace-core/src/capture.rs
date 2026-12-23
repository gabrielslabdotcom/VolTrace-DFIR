//! Read the output of a running program without losing or changing bytes.

use std::io::Read;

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
}
