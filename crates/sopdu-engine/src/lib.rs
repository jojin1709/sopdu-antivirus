//! `sopdu-engine` — Core antivirus scan engine, YARA-X rules, PE analysis,
//! risk scoring, ransomware shield, download protection, persistence scanner,
//! cloud hash lookup, signed updates, report export, and encrypted quarantine vault.

pub mod allowlist;
pub mod cloud;
pub mod config;
pub mod downloads;
pub mod error;
pub mod hasher;
pub mod logging;
pub mod pe;
pub mod persistence;
pub mod quarantine;
pub mod ransomware;
pub mod report;
pub mod risk;
pub mod scanner;
pub mod self_protect;
pub mod signatures;
pub mod updater;
pub mod walker;
pub mod yara;

pub use allowlist::{is_allowlisted_signed_windows_binary, TrustedAllowlist};

pub use cloud::{CloudLookupClient, CloudVerdict};
pub use config::{
    default_config_path, default_program_data_dir, EngineConfig, Exclusions, ScheduleConfig,
    ScheduleFrequency, ScheduledScanMode,
};
pub use downloads::{
    is_high_risk_download_extension, is_partial_download, parse_zone_identifier,
    read_zone_identifier, ZoneIdentifier,
};
pub use error::{EngineError, Result};
pub use hasher::{sha256_bytes, sha256_file, HashResult};
pub use logging::init_file_logging;
pub use pe::{
    analyze_pe, shannon_entropy, PeAnalysis, PeParseOutcome, SectionEntropy, SignatureStatus,
    SuspiciousImport,
};
pub use persistence::{
    extract_executable_path, parse_reg_run_output, parse_sc_query_output, parse_schtasks_csv,
    scan_persistence, PersistenceItem, PersistenceKind,
};
pub use quarantine::{QuarantineMetadata, QuarantineVault};
pub use ransomware::{
    default_protected_folders, has_ransomware_extension, MassModDetector, RansomwareAlert,
    DEFAULT_MASS_MOD_THRESHOLD, DEFAULT_MASS_MOD_WINDOW,
};
pub use report::{export_report_html, export_report_json, SecurityReport};
pub use risk::{score_file, score_file_with_path, FileAssessment, DEFAULT_RISK_THRESHOLD};
pub use scanner::{ScanControl, ScanProgressEvent, ScanSummary, Scanner, ThreatMatch};
pub use self_protect::{
    apply_data_dir_acl, compute_integrity_manifest, verify_integrity, IntegrityManifest,
    IntegrityReport, ProtectedFileEntry, SERVICE_PROTECTION_SDDL,
};
pub use signatures::{ImportStats, SignatureDb, SignatureEntry};
pub use updater::{
    fetch_signed_manifest, sign_update_manifest, verify_and_apply_update, SignedUpdateManifest,
    UpdateResult,
};
pub use walker::ScanMode;
pub use yara::{YaraEngine, YaraMatch};

/// Engine crate identifier.
pub const ENGINE_NAME: &str = "sopdu-engine";

/// Supported IPC protocol version.
pub const IPC_PROTOCOL_VERSION: u32 = sopdu_ipc::PROTOCOL_VERSION;
