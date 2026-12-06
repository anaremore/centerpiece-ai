//! A size-bounded log file for processes that run without a console.
//!
//! [`RotatingLogFile`] appends to `<dir>/<name>`. When the next write would take it past its limit,
//! the file becomes `<name>.1` (replacing an older one) and a fresh file starts, so the two files
//! together never hold more than twice the limit. It is a plain [`Write`]; wrap it in a `Mutex` to
//! use it as a `tracing_subscriber` writer.
//!
//! Logs can mention file names and service names, so the directory is owner-only on Unix (`0o700`,
//! files `0o600`), like the rest of the data directory.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Largest size of one log file before it rotates.
pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Name of the log directory inside the data directory.
pub const LOG_DIR_NAME: &str = "logs";

/// `<data_dir>/logs`.
pub fn log_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(LOG_DIR_NAME)
}

/// Creates the log directory (and its parents) if needed, owner-only on Unix.
pub fn create_log_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        builder.mode(0o700);
        builder.create(dir)?;
        // `mode` only applies to directories this call creates.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    builder.create(dir)?;
    Ok(())
}

/// An append-only log file that rotates to `<name>.1` at a size limit.
#[derive(Debug)]
pub struct RotatingLogFile {
    path: PathBuf,
    rotated: PathBuf,
    file: File,
    len: u64,
    max_bytes: u64,
}

impl RotatingLogFile {
    /// Opens `<dir>/<file_name>` for appending with the default [`MAX_LOG_BYTES`] limit, creating the
    /// directory if needed.
    pub fn open(dir: &Path, file_name: &str) -> io::Result<Self> {
        Self::with_limit(dir, file_name, MAX_LOG_BYTES)
    }

    /// Like [`RotatingLogFile::open`] with a chosen limit (at least one byte).
    pub fn with_limit(dir: &Path, file_name: &str, max_bytes: u64) -> io::Result<Self> {
        create_log_dir(dir)?;
        let path = dir.join(file_name);
        let rotated = dir.join(format!("{file_name}.1"));
        let file = open_log(&path, false)?;
        let len = file.metadata()?.len();
        Ok(Self {
            path,
            rotated,
            file,
            len,
            max_bytes: max_bytes.max(1),
        })
    }

    /// Path of the current log file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        // If another process holds `.log.1` or `.log` in a way that prevents remove/rename,
        // truncating in place still keeps the disk bound; only the older half is lost.
        let removed_old = match fs::remove_file(&self.rotated) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        let renamed = removed_old && fs::rename(&self.path, &self.rotated).is_ok();
        self.file = open_log(&self.path, !renamed)?;
        self.len = 0;
        Ok(())
    }
}

impl Write for RotatingLogFile {
    /// Always takes the whole buffer, so one record stays in one file. A record longer than the
    /// limit is cut to the limit.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let limit = usize::try_from(self.max_bytes).unwrap_or(usize::MAX);
        let record = &buf[..buf.len().min(limit)];
        let record_len = record.len() as u64;
        if self.len > 0 && self.len.saturating_add(record_len) > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(record)?;
        self.len = self.len.saturating_add(record_len);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn open_log(path: &Path, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true);
    if truncate {
        options.write(true).truncate(true);
    } else {
        options.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "core-types-logfile-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn size(path: &Path) -> u64 {
        fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    }

    #[test]
    fn creates_missing_nested_directory() {
        let root = temp_dir("create");
        let dir = log_dir(&root.join("nested"));
        assert!(!dir.exists());
        let mut log = RotatingLogFile::with_limit(&dir, "a.log", 100).unwrap();
        log.write_all(b"hello\n").unwrap();
        log.flush().unwrap();
        assert_eq!(fs::read(dir.join("a.log")).unwrap(), b"hello\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(dir.join("a.log"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rotates_to_dot_one_at_the_cap() {
        let dir = temp_dir("rotate");
        let mut log = RotatingLogFile::with_limit(&dir, "a.log", 10).unwrap();
        log.write_all(b"12345\n").unwrap(); // 6 bytes
        log.write_all(b"abc\n").unwrap(); // 10 bytes: exactly at the cap, no rotation
        assert_eq!(fs::read(dir.join("a.log")).unwrap(), b"12345\nabc\n");
        assert!(!dir.join("a.log.1").exists());

        log.write_all(b"next\n").unwrap(); // would exceed: rotate first
        assert_eq!(fs::read(dir.join("a.log.1")).unwrap(), b"12345\nabc\n");
        assert_eq!(fs::read(dir.join("a.log")).unwrap(), b"next\n");

        log.write_all(b"again\n").unwrap(); // 5 + 6 > 10: second rotation replaces `.1`
        assert_eq!(fs::read(dir.join("a.log.1")).unwrap(), b"next\n");
        assert_eq!(fs::read(dir.join("a.log")).unwrap(), b"again\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn total_disk_use_stays_bounded() {
        let dir = temp_dir("bounded");
        let cap = 64;
        let mut log = RotatingLogFile::with_limit(&dir, "a.log", cap).unwrap();
        for i in 0..1000 {
            writeln!(log, "line {i:04} of the log").unwrap();
            let total = size(&dir.join("a.log")) + size(&dir.join("a.log.1"));
            assert!(size(&dir.join("a.log")) <= cap, "current file over cap");
            assert!(total <= 2 * cap, "total {total} over 2 * cap");
        }
        // Nothing but the two files is ever created.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        // A single oversized record is cut to the cap rather than breaking the bound.
        log.write_all(&[b'x'; 500]).unwrap();
        assert_eq!(size(&dir.join("a.log")), cap);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reopening_continues_counting_existing_bytes() {
        let dir = temp_dir("reopen");
        {
            let mut log = RotatingLogFile::with_limit(&dir, "a.log", 10).unwrap();
            log.write_all(b"12345678\n").unwrap();
        }
        let mut log = RotatingLogFile::with_limit(&dir, "a.log", 10).unwrap();
        log.write_all(b"xyz\n").unwrap();
        assert_eq!(fs::read(dir.join("a.log.1")).unwrap(), b"12345678\n");
        assert_eq!(fs::read(dir.join("a.log")).unwrap(), b"xyz\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unwritable_location_is_an_error_not_a_panic() {
        let root = temp_dir("unwritable");
        fs::create_dir_all(&root).unwrap();
        // A regular file where the directory should be.
        let blocker = root.join("blocker");
        fs::write(&blocker, b"").unwrap();
        assert!(RotatingLogFile::open(&blocker.join("logs"), "a.log").is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
