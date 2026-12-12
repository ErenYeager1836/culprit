//! Pure parsers for the `/proc` text formats `culprit` depends on, plus a
//! thin layer of real filesystem reads. Parsing logic is kept separate from
//! I/O wherever practical so it can be unit-tested against synthetic
//! fixture strings without needing a live `/proc` filesystem (CI runners
//! and sandboxes vary in what's actually readable there).

pub mod exe;
pub mod fd;
pub mod io;
pub mod net;
pub mod stat;
pub mod status;
pub mod sysstat;
pub mod uptime;

/// Read a file as text, replacing any bytes that are not valid UTF-8 with
/// U+FFFD instead of failing.
///
/// Every `/proc` read that feeds detection must go through this rather than
/// `fs::read_to_string`. The kernel does not require process names or
/// command lines to be UTF-8 -- any unprivileged process can write raw bytes
/// to `/proc/self/comm` -- and `read_to_string` rejects such a file outright.
/// Treating that error as "process gone" made renaming yourself to
/// `"\xff..."` a one-line way to vanish from every ranking and heuristic.
/// The same applies to persistence files (crontabs, units, rc files): one
/// stray byte must not hide the whole file from the audit.
pub fn read_lossy(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::read_lossy;

    #[test]
    fn read_lossy_keeps_valid_utf8_unchanged() {
        let dir = std::env::temp_dir().join(format!("culprit-lossy-ok-{}", std::process::id()));
        std::fs::write(&dir, "héllo\n").unwrap();
        assert_eq!(read_lossy(&dir).unwrap(), "héllo\n");
        std::fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn read_lossy_replaces_invalid_bytes_instead_of_failing() {
        let dir = std::env::temp_dir().join(format!("culprit-lossy-bad-{}", std::process::id()));
        std::fs::write(&dir, b"1 (\xff\xfeminer) R").unwrap();
        assert_eq!(read_lossy(&dir).unwrap(), "1 (\u{FFFD}\u{FFFD}miner) R");
        std::fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn read_lossy_still_reports_missing_files() {
        assert!(read_lossy("/definitely/not/a/real/path").is_err());
    }
}
