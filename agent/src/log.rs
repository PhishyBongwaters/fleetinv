//! Agent log.
//!
//! Every line the agent prints also goes to `<data_dir>/agent.log`, with a UTC
//! timestamp. A systemd timer keeps stderr in the journal, but a Windows
//! Scheduled Task keeps no console output at all: without this file a failed
//! run leaves no record of why it failed.
//!
//! The file does not replace stderr. Both get the same lines, so an interactive
//! run and `journalctl` read exactly what the log holds.
//!
//! Rotation: the file is capped at 1 MiB and one older file is kept
//! (`agent.log.1`). The agent runs once per schedule, so a daily run takes years
//! to fill one file; a bigger history is not worth the code.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

/// Rotate at 1 MiB. Checked once per run, because the agent is a one-shot
/// process: no run can grow the file past its own output.
const MAX_BYTES: u64 = 1024 * 1024;

static LOG: Mutex<Option<File>> = Mutex::new(None);

/// Open `<data_dir>/agent.log` for appending, rotating a full file first.
/// A log that cannot be opened does not stop the agent: it prints to stderr and
/// continues, which is what it did before this file existed.
pub fn init(data_dir: &Path) {
    let path = data_dir.join("agent.log");
    if fs::metadata(&path).map(|m| m.len() >= MAX_BYTES).unwrap_or(false) {
        let old = data_dir.join("agent.log.1");
        // rename() fails when the old file exists on Windows, so remove it first.
        let _ = fs::remove_file(&old);
        let _ = fs::rename(&path, &old);
    }
    match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => {
            if let Ok(mut slot) = LOG.lock() {
                *slot = Some(f);
            }
        }
        Err(e) => eprintln!("fleetinv-agent: cannot open log file {}: {e}", path.display()),
    }
}

/// Print one line and append it to the log. `to_stderr` picks the console
/// stream, so each line keeps the one it used before the file existed.
pub fn write(to_stderr: bool, line: &str) {
    if to_stderr {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
    if let Ok(mut slot) = LOG.lock() {
        if let Some(f) = slot.as_mut() {
            let at = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
            // Flush every line: a Scheduled Task can end the process at any
            // point, and a lost last line is exactly the failure notice.
            let _ = writeln!(f, "{at} {line}");
            let _ = f.flush();
        }
    }
}

/// A normal result: stdout, and the log.
macro_rules! log_say {
    ($($arg:tt)*) => { $crate::log::write(false, &format!($($arg)*)) };
}

/// A problem or a fail-soft reason: stderr, and the log. Named `log_warn`
/// because a macro called `warn` collides with the built-in attribute name.
macro_rules! log_warn {
    ($($arg:tt)*) => { $crate::log::write(true, &format!($($arg)*)) };
}

pub(crate) use log_say;
pub(crate) use log_warn;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_file_keeps_the_lines_and_rotates() {
        let dir = std::env::temp_dir().join(format!("fleetinv-logtest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        init(&dir);
        write(false, "fleetinv-agent: report sent for host1");
        write(true, "fleetinv-agent: send failed (x); queueing report");
        let text = fs::read_to_string(dir.join("agent.log")).unwrap();
        assert!(text.contains("report sent for host1"), "log text: {text}");
        assert!(text.contains("queueing report"), "log text: {text}");
        // Every line starts with a UTC timestamp ending in Z.
        for line in text.lines() {
            let at = line.split(' ').next().unwrap();
            assert!(at.ends_with('Z') && at.len() == 20, "timestamp: {line}");
        }

        // A file at the cap is moved aside and the new log starts empty.
        fs::write(dir.join("agent.log"), vec![b'x'; MAX_BYTES as usize]).unwrap();
        init(&dir);
        assert!(dir.join("agent.log.1").exists(), "full log was not rotated");
        assert_eq!(fs::metadata(dir.join("agent.log")).unwrap().len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
