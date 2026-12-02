//! Safe file system walker and scan mode target resolution.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::config::Exclusions;

/// Supported scan modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanMode {
    /// Scans high-risk user locations (Downloads, Desktop, Temp directories).
    Quick,
    /// Scans all available fixed drives.
    Full,
    /// Scans user-specified files or directories.
    Custom(Vec<PathBuf>),
}

/// Result of walking target roots before hashing.
#[derive(Debug, Default)]
pub struct WalkResult {
    /// Regular files discovered for scanning.
    pub files: Vec<PathBuf>,
    /// Non-fatal walk errors (e.g. permission denied directories).
    pub walk_errors: Vec<String>,
    /// Number of entries skipped due to exclusions.
    pub excluded_count: usize,
}

/// Resolves the root paths for the requested [`ScanMode`].
pub fn resolve_scan_roots(mode: &ScanMode) -> Vec<PathBuf> {
    match mode {
        ScanMode::Quick => quick_scan_roots(),
        ScanMode::Full => full_scan_roots(),
        ScanMode::Custom(paths) => paths.clone(),
    }
}

/// Returns high-risk user and temp directories that exist on this machine.
pub fn quick_scan_roots() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile);
        candidates.push(p.join("Downloads"));
        candidates.push(p.join("Desktop"));
        candidates.push(p.join("Documents"));
        candidates.push(p.join("AppData").join("Local").join("Temp"));
    }
    if let Ok(temp) = std::env::var("TEMP") {
        let t = PathBuf::from(temp);
        if !candidates.contains(&t) {
            candidates.push(t);
        }
    }
    candidates.push(PathBuf::from(r"C:\Windows\Temp"));
    candidates.into_iter().filter(|p| p.exists()).collect()
}

/// Returns existing drive roots (`C:\`, `D:\`, ...) on Windows.
pub fn full_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for letter in b'C'..=b'Z' {
        let drive = PathBuf::from(format!("{}:\\", letter as char));
        if drive.exists() {
            roots.push(drive);
        }
    }
    roots
}

/// Walks `roots` without following symlinks, filtering out exclusions and
/// collecting non-fatal traversal errors.
pub fn collect_scan_targets(roots: &[PathBuf], exclusions: &Exclusions) -> WalkResult {
    let mut result = WalkResult::default();

    for root in roots {
        if exclusions.is_excluded(root) {
            result.excluded_count += 1;
            continue;
        }
        if root.is_file() {
            result.files.push(root.clone());
            continue;
        }

        let walker = WalkDir::new(root).follow_links(false).into_iter();
        for entry_res in walker.filter_entry(|e| !exclusions.is_excluded(e.path())) {
            match entry_res {
                Ok(entry) => {
                    if entry.file_type().is_file() {
                        result.files.push(entry.into_path());
                    }
                }
                Err(err) => {
                    result.walk_errors.push(err.to_string());
                }
            }
        }
    }

    result
}
