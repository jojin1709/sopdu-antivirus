//! Configuration and exclusion rules (`ProgramData\Sopdu\config.toml`).

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Default maximum file size to scan (100 MiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 100 * 1024 * 1024;

/// Exclusions configuration (paths and file extensions).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Exclusions {
    /// Directory or file path prefixes to skip (case-insensitive on Windows).
    pub paths: Vec<PathBuf>,
    /// File extensions to skip without leading dot (e.g. `"iso"`, `"vhdx"`).
    pub extensions: Vec<String>,
}

impl Exclusions {
    /// Returns `true` if `path` matches any configured path prefix or extension exclusion.
    pub fn is_excluded(&self, path: &Path) -> bool {
        let normalized_target = normalize_for_compare(path);

        for excluded in &self.paths {
            let normalized_excl = normalize_for_compare(excluded);
            if !normalized_excl.is_empty() && normalized_target.starts_with(&normalized_excl) {
                return true;
            }
        }

        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.trim_start_matches('.').to_ascii_lowercase();
            if self
                .extensions
                .iter()
                .any(|e| e.trim_start_matches('.').to_ascii_lowercase() == ext_lower)
            {
                return true;
            }
        }

        false
    }
}

fn normalize_for_compare(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    let trimmed = s.trim_end_matches('\\');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Scheduled scan frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduleFrequency {
    Daily,
    Weekly,
}

/// Scan type used by scheduled scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduledScanMode {
    Quick,
    Full,
}

/// Configuration for automatic scheduled scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduleConfig {
    pub enabled: bool,
    pub frequency: ScheduleFrequency,
    /// Local hour (`0..=23`).
    pub hour: u8,
    /// Local minute (`0..=59`).
    pub minute: u8,
    pub mode: ScheduledScanMode,
    pub last_run_at: Option<DateTime<Utc>>,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            frequency: ScheduleFrequency::Daily,
            hour: 2,
            minute: 0,
            mode: ScheduledScanMode::Quick,
            last_run_at: None,
        }
    }
}

/// Engine and service configuration persisted to `ProgramData\Sopdu\config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct EngineConfig {
    /// Maximum file size in bytes that will be read and hashed.
    pub max_file_size_bytes: u64,
    /// Number of worker threads for scanning (`0` = automatic).
    pub scan_threads: usize,
    /// Path to the sorted signature database file.
    pub signature_db_path: PathBuf,
    /// Directory containing `.yar` / `.yara` rules for YARA-X.
    pub rules_dir: PathBuf,
    /// Directory for encrypted quarantine items and metadata.
    pub quarantine_dir: PathBuf,
    /// Directory for structured `tracing` logs.
    pub log_dir: PathBuf,
    /// Minimum risk score (`0..=100`) to flag a file as a threat.
    pub risk_threshold: u8,
    /// Whether real-time protection is enabled.
    pub real_time_protection: bool,
    /// Whether newly inserted USB/removable drives are scanned automatically.
    pub usb_auto_scan: bool,
    /// Whether Ransomware Shield (protected folders + mass-modification detection) is enabled.
    pub ransomware_shield: bool,
    /// Protected folders guarded by the Ransomware Shield.
    pub protected_folders: Vec<PathBuf>,
    /// Whether optional cloud hash lookup is enabled for unknown files.
    pub cloud_lookup_enabled: bool,
    /// Optional cloud hash lookup endpoint URL.
    pub cloud_lookup_url: Option<String>,
    /// Whether automatic signed signature updates are enabled.
    pub auto_update_enabled: bool,
    /// Optional signed signature update manifest URL.
    pub update_url: Option<String>,
    /// Scheduled scan settings.
    pub schedule: ScheduleConfig,
    /// UI theme preference (`"system"`, `"light"`, `"dark"`).
    pub theme: String,
    /// Scan exclusions.
    pub exclusions: Exclusions,
}

impl Default for EngineConfig {
    fn default() -> Self {
        let base = default_program_data_dir();
        let local_rules = PathBuf::from("rules");
        let rules_dir = if local_rules.exists() {
            local_rules
        } else {
            base.join("rules")
        };
        Self {
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            scan_threads: 0,
            signature_db_path: base.join("signatures.db"),
            rules_dir,
            quarantine_dir: base.join("quarantine"),
            log_dir: base.join("logs"),
            risk_threshold: 50,
            real_time_protection: true,
            usb_auto_scan: true,
            ransomware_shield: true,
            protected_folders: crate::ransomware::default_protected_folders(),
            cloud_lookup_enabled: false,
            cloud_lookup_url: None,
            auto_update_enabled: false,
            update_url: None,
            schedule: ScheduleConfig::default(),
            theme: "system".to_string(),
            exclusions: Exclusions::default(),
        }
    }
}

impl EngineConfig {
    /// Loads configuration from `path`, or returns `EngineConfig::default()` if the file does not exist.
    pub fn load_from(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(contents) => toml::from_str(&contents)
                .map_err(|e| EngineError::Config(format!("failed to parse {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(EngineError::io(path, e)),
        }
    }

    /// Saves configuration to `path`, creating parent directories if needed.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
        }
        let encoded = toml::to_string_pretty(self)
            .map_err(|e| EngineError::Config(format!("failed to serialize config: {e}")))?;
        fs::write(path, encoded).map_err(|e| EngineError::io(path, e))?;
        Ok(())
    }
}

/// Returns the default Sopdu data directory (`C:\ProgramData\Sopdu`).
pub fn default_program_data_dir() -> PathBuf {
    if let Ok(pd) = std::env::var("ProgramData") {
        PathBuf::from(pd).join("Sopdu")
    } else {
        PathBuf::from(r"C:\ProgramData\Sopdu")
    }
}

/// Returns the default config file path (`ProgramData\Sopdu\config.toml`).
pub fn default_config_path() -> PathBuf {
    default_program_data_dir().join("config.toml")
}
