//! Structured logging initialization using `tracing` and daily rolling files.

use std::fs;
use std::path::Path;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;

use crate::error::{EngineError, Result};

/// Initializes `tracing` to write daily rolling logs to `log_dir` (`sopdu.log`).
///
/// Keep the returned [`WorkerGuard`] alive for the lifetime of the application
/// so buffered log lines are flushed on shutdown.
pub fn init_file_logging(log_dir: &Path) -> Result<WorkerGuard> {
    fs::create_dir_all(log_dir).map_err(|e| EngineError::io(log_dir, e))?;

    let file_appender = tracing_appender::rolling::daily(log_dir, "sopdu.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    // Ignore error if a global subscriber was already set (e.g. in tests).
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(non_blocking)
        .with_ansi(false)
        .try_init();

    Ok(guard)
}
