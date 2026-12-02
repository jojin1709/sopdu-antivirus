//! Self-protection: file tamper detection manifests and Windows service/data ACLs.

use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::DEFAULT_MAX_FILE_SIZE_BYTES;
use crate::error::Result;
use crate::hasher::sha256_file;

/// Recommended Windows SCM SDDL for `SopduService`:
/// - `SY` (SYSTEM): full control
/// - `BA` (Built-in Administrators): full control
/// - `AU` (Authenticated Users): query status/config only (cannot stop/delete/modify)
pub const SERVICE_PROTECTION_SDDL: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)";

/// Single file entry in a self-protection integrity manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedFileEntry {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Integrity baseline of Sopdu's own binaries, rules, and databases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityManifest {
    pub created_at: DateTime<Utc>,
    pub files: Vec<ProtectedFileEntry>,
}

/// Result of verifying Sopdu's own files against an [`IntegrityManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub intact: bool,
    pub modified: Vec<PathBuf>,
    pub missing: Vec<PathBuf>,
}

/// Computes an [`IntegrityManifest`] for the given list of existing files.
pub fn compute_integrity_manifest(paths: &[PathBuf]) -> Result<IntegrityManifest> {
    let mut files = Vec::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        let hash = sha256_file(path, DEFAULT_MAX_FILE_SIZE_BYTES)?;
        files.push(ProtectedFileEntry {
            path: path.clone(),
            sha256: hash.sha256,
            size_bytes: hash.bytes_read,
        });
    }
    Ok(IntegrityManifest {
        created_at: Utc::now(),
        files,
    })
}

/// Verifies every file in `manifest` on disk, reporting any modified or missing files.
pub fn verify_integrity(manifest: &IntegrityManifest) -> IntegrityReport {
    let mut modified = Vec::new();
    let mut missing = Vec::new();

    for entry in &manifest.files {
        if !entry.path.exists() {
            missing.push(entry.path.clone());
            continue;
        }
        match sha256_file(&entry.path, DEFAULT_MAX_FILE_SIZE_BYTES) {
            Ok(actual) => {
                if actual.sha256 != entry.sha256 || actual.bytes_read != entry.size_bytes {
                    modified.push(entry.path.clone());
                }
            }
            Err(_) => {
                modified.push(entry.path.clone());
            }
        }
    }

    IntegrityReport {
        intact: modified.is_empty() && missing.is_empty(),
        modified,
        missing,
    }
}

/// Applies restrictive Windows ACLs to `data_dir` (`ProgramData\Sopdu`),
/// granting `SYSTEM` and `Administrators` full control and removing inheritance.
///
/// Intended to be invoked during installation or by the elevated `SYSTEM` service.
pub fn apply_data_dir_acl(data_dir: &Path) -> std::io::Result<bool> {
    if !cfg!(windows) {
        return Ok(true);
    }
    let out = Command::new("icacls")
        .arg(data_dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .output()?;
    Ok(out.status.success())
}
