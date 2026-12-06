//! Logging for the tray companion. A release build has no console (`windows_subsystem = "windows"`),
//! so events also go to `<data_dir>/logs/desktop-agent.log`, rotating at
//! [`core_types::MAX_LOG_BYTES`] into `desktop-agent.log.1`.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use core_types::{create_log_dir, log_dir, RotatingLogFile};
use tracing_subscriber::{prelude::*, EnvFilter};

/// File name of this program's log inside `<data_dir>/logs`.
pub const LOG_FILE_NAME: &str = "desktop-agent.log";

/// Whether the command line asks for debug logging (`--verbose` or `-v`). The first argument, the
/// program itself, is skipped.
pub fn verbose_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter()
        .skip(1)
        .any(|arg| matches!(arg.as_ref(), "--verbose" | "-v"))
}

/// Filter used without `RUST_LOG`: this program's own events at `info`, or `debug` when verbose.
/// Libraries stay at `info` so HTTP internals never reach the file.
pub fn default_filter(verbose: bool) -> String {
    if verbose {
        "info,desktop_agent=debug,desktop_agent_lib=debug".to_owned()
    } else {
        "info".to_owned()
    }
}

/// Logs to standard error and, when it can be opened, to the rotating log file. An unwritable log
/// directory never stops startup.
pub fn init(data_dir: &Path, verbose: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_filter(verbose)));
    let file = RotatingLogFile::open(&log_dir(data_dir), LOG_FILE_NAME);
    let (file_layer, file_error) = match file {
        Ok(file) => (
            Some(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(Mutex::new(file)),
            ),
            None,
        ),
        Err(err) => (None, Some(err)),
    };
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(file_layer)
        .with(filter)
        .try_init();
    if let Some(err) = file_error {
        tracing::warn!(kind = ?err.kind(), "cannot open the log file; logging to standard error only");
    }
}

/// Creates `<data_dir>/logs` if needed and opens it in the system file manager.
pub fn open_logs(data_dir: &Path) -> Result<PathBuf, String> {
    let dir = log_dir(data_dir);
    create_log_dir(&dir).map_err(|err| {
        tracing::warn!(kind = ?err.kind(), "cannot create the log folder");
        "Could not create the log folder.".to_owned()
    })?;
    open::that_detached(&dir).map_err(|err| {
        tracing::warn!(kind = ?err.kind(), "cannot open the log folder");
        "Could not open the log folder.".to_owned()
    })?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbose_flag_parsing() {
        assert!(verbose_requested(["desktop-agent", "--verbose"]));
        assert!(verbose_requested(["desktop-agent", "-v"]));
        assert!(verbose_requested(["desktop-agent", "--other", "-v"]));
        assert!(!verbose_requested(["desktop-agent"]));
        assert!(!verbose_requested([
            "desktop-agent",
            "--verbose-ish",
            "-vv"
        ]));
        // The program path itself never counts, even if it is literally `-v`.
        assert!(!verbose_requested(["-v"]));
    }

    #[test]
    fn verbose_filter_is_debug_for_own_crates_only() {
        assert_eq!(default_filter(false), "info");
        let verbose = default_filter(true);
        assert!(verbose.starts_with("info,"));
        assert!(verbose.contains("desktop_agent_lib=debug"));
        assert!(EnvFilter::try_new(&verbose).is_ok());
    }

    #[test]
    fn log_file_lands_in_data_dir_logs() {
        let data_dir = std::env::temp_dir().join(format!(
            "desktop-agent-logging-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&data_dir);
        let file = RotatingLogFile::open(&log_dir(&data_dir), LOG_FILE_NAME).unwrap();
        assert_eq!(file.path(), data_dir.join("logs").join("desktop-agent.log"));
        assert!(data_dir.join("logs").is_dir());
        drop(file);
        std::fs::remove_dir_all(&data_dir).unwrap();
    }
}
