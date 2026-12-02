//! Typed error definitions for `sopdu-engine`.
//!
//! All file parsing, I/O, cryptographic, and database operations return
//! `Result<T, EngineError>` rather than panicking.

use std::path::PathBuf;
use thiserror::Error;

/// Convenience result alias for `sopdu-engine`.
pub type Result<T> = std::result::Result<T, EngineError>;

/// Errors produced by the Sopdu scan engine and quarantine vault.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("configuration error: {0}")]
    Config(String),

    #[error("signature database error: {0}")]
    SignatureDb(String),

    #[error("file {path} exceeds max scan size ({size} > {limit} bytes)")]
    FileTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },

    #[error("quarantine error: {0}")]
    Quarantine(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("scan was cancelled")]
    Cancelled,
}

impl EngineError {
    /// Helper to attach path context to a `std::io::Error`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
