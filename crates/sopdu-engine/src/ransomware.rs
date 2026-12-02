//! Ransomware Shield: protected folders and sliding-window mass-modification detection.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Known ransomware encrypted-file extensions.
const RANSOMWARE_EXTENSIONS: &[&str] = &[
    "locked",
    "enc",
    "crypt",
    "crypted",
    "encrypted",
    "lockbit",
    "akira",
    "blackcat",
    "ryuk",
    "wannacry",
    "wcry",
    "cerber",
    "zepto",
];

/// Default number of distinct protected-folder file modifications in `WINDOW`
/// that triggers a mass-modification ransomware alert.
pub const DEFAULT_MASS_MOD_THRESHOLD: usize = 15;

/// Default sliding time window for mass-modification detection.
pub const DEFAULT_MASS_MOD_WINDOW: Duration = Duration::from_secs(10);

/// Alert raised when suspicious ransomware-like activity is observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RansomwareAlert {
    pub reason: String,
    pub protected_folder: PathBuf,
    pub modified_count: usize,
    pub window_secs: u64,
    pub sample_files: Vec<PathBuf>,
}

/// Returns default user folders guarded by the Ransomware Shield
/// (`Documents`, `Desktop`, `Pictures`).
pub fn default_protected_folders() -> Vec<PathBuf> {
    let mut folders = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile);
        for sub in ["Documents", "Desktop", "Pictures"] {
            let candidate = p.join(sub);
            if candidate.exists() {
                folders.push(candidate);
            }
        }
    }
    folders
}

/// Returns `true` if `path` has a known ransomware-associated extension.
pub fn has_ransomware_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    RANSOMWARE_EXTENSIONS.iter().any(|r| *r == lower)
}

/// Sliding-window mass-modification detector for protected folders.
#[derive(Debug)]
pub struct MassModDetector {
    protected_folders: Vec<PathBuf>,
    events: VecDeque<(Instant, PathBuf)>,
    threshold: usize,
    window: Duration,
    last_alert: Option<Instant>,
    alert_cooldown: Duration,
}

impl MassModDetector {
    pub fn new(
        protected_folders: Vec<PathBuf>,
        threshold: usize,
        window: Duration,
    ) -> Self {
        Self {
            protected_folders,
            events: VecDeque::new(),
            threshold: threshold.max(1),
            window,
            last_alert: None,
            alert_cooldown: Duration::from_secs(30),
        }
    }

    /// Returns the matching protected folder if `path` resides inside one.
    pub fn matching_protected_folder(&self, path: &Path) -> Option<&PathBuf> {
        let target_norm = normalize_path(path);
        self.protected_folders.iter().find(|folder| {
            let folder_norm = normalize_path(folder);
            !folder_norm.is_empty() && target_norm.starts_with(&folder_norm)
        })
    }

    /// Records a create/modify/rename event on `path` at `now`.
    /// Returns `Some(RansomwareAlert)` if a ransomware extension or mass-modification
    /// burst is detected inside a protected folder.
    pub fn record_event(&mut self, path: &Path, now: Instant) -> Option<RansomwareAlert> {
        let folder = self.matching_protected_folder(path)?.clone();

        if has_ransomware_extension(path) {
            return Some(RansomwareAlert {
                reason: format!(
                    "Suspicious ransomware-like extension detected in protected folder: {}",
                    path.display()
                ),
                protected_folder: folder,
                modified_count: 1,
                window_secs: self.window.as_secs(),
                sample_files: vec![path.to_path_buf()],
            });
        }

        // Prune expired events
        while let Some((ts, _)) = self.events.front() {
            if now.duration_since(*ts) > self.window {
                self.events.pop_front();
            } else {
                break;
            }
        }

        self.events.push_back((now, path.to_path_buf()));

        // Count distinct files modified in the current window
        let distinct: HashSet<&PathBuf> = self.events.iter().map(|(_, p)| p).collect();
        if distinct.len() >= self.threshold {
            if let Some(prev) = self.last_alert {
                if now.duration_since(prev) < self.alert_cooldown {
                    return None;
                }
            }
            self.last_alert = Some(now);
            let sample_files: Vec<PathBuf> = distinct.into_iter().take(5).cloned().collect();
            return Some(RansomwareAlert {
                reason: format!(
                    "Mass modification detected ({} distinct files in {}s) in protected folder",
                    sample_files.len().max(self.threshold),
                    self.window.as_secs()
                ),
                protected_folder: folder,
                modified_count: self.threshold,
                window_secs: self.window.as_secs(),
                sample_files,
            });
        }

        None
    }
}

fn normalize_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    let trimmed = s.trim_end_matches('\\');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}
