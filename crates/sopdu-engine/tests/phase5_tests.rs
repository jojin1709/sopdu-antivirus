//! Unit tests for Phase 5 features: Ransomware Shield, Download Protection (MOTW),
//! Persistence Scanner parsers, Cloud Hash Lookup, Signed Auto-Updater, and Report Export.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use ed25519_dalek::SigningKey;
use sopdu_engine::{
    export_report_html, export_report_json, extract_executable_path, has_ransomware_extension,
    is_high_risk_download_extension, is_partial_download, parse_reg_run_output,
    parse_sc_query_output, parse_schtasks_csv, parse_zone_identifier, sign_update_manifest,
    verify_and_apply_update, CloudLookupClient, CloudVerdict, EngineError, MassModDetector,
    PersistenceItem, PersistenceKind, SecurityReport, SignatureDb,
};
use tempfile::tempdir;

#[test]
fn ransomware_shield_detects_extension_and_mass_modification_burst() {
    let protected = PathBuf::from(r"C:\Users\test\Documents");
    assert!(has_ransomware_extension(&protected.join("tax.locked")));
    assert!(!has_ransomware_extension(&protected.join("tax.pdf")));

    let mut detector = MassModDetector::new(vec![protected.clone()], 4, Duration::from_secs(10));
    let t0 = Instant::now();

    // Unprotected folder should never trigger
    assert!(detector
        .record_event(&PathBuf::from(r"C:\Temp\a.locked"), t0)
        .is_none());

    // Suspicious extension inside protected folder triggers immediately
    let ext_alert = detector
        .record_event(&protected.join("doc1.encrypted"), t0)
        .expect("ransomware extension alert");
    assert!(ext_alert.reason.contains("extension"));

    // Mass modification burst (4 distinct files within 10s)
    assert!(detector
        .record_event(&protected.join("f1.docx"), t0 + Duration::from_secs(1))
        .is_none());
    assert!(detector
        .record_event(&protected.join("f2.docx"), t0 + Duration::from_secs(2))
        .is_none());
    assert!(detector
        .record_event(&protected.join("f3.docx"), t0 + Duration::from_secs(3))
        .is_none());
    let burst_alert = detector
        .record_event(&protected.join("f4.docx"), t0 + Duration::from_secs(4))
        .expect("mass modification alert");
    assert_eq!(burst_alert.modified_count, 4);
}

#[test]
fn download_protection_filters_partials_and_parses_motw() {
    assert!(is_partial_download(&PathBuf::from("installer.exe.crdownload")));
    assert!(is_partial_download(&PathBuf::from("archive.part")));
    assert!(!is_partial_download(&PathBuf::from("installer.exe")));

    assert!(is_high_risk_download_extension(&PathBuf::from("payload.ps1")));
    assert!(!is_high_risk_download_extension(&PathBuf::from("photo.png")));

    let motw = "\
[ZoneTransfer]
ZoneId=3
ReferrerUrl=https://example.com/downloads
HostUrl=https://cdn.example.com/setup.exe
";
    let parsed = parse_zone_identifier(motw).expect("parse Zone.Identifier");
    assert_eq!(parsed.zone_id, 3);
    assert!(parsed.is_from_internet());
    assert_eq!(
        parsed.host_url.as_deref(),
        Some("https://cdn.example.com/setup.exe")
    );
}

#[test]
fn persistence_scanner_parses_run_keys_schtasks_and_services() {
    let reg_out = "\
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
    OneDrive    REG_SZ    \"C:\\Program Files\\OneDrive\\OneDrive.exe\" /background
    Updater    REG_EXPAND_SZ    %TEMP%\\updater.exe
";
    let run_items = parse_reg_run_output("HKCU\\...\\Run", reg_out);
    assert_eq!(run_items.len(), 2);
    assert_eq!(run_items[0].name, "OneDrive");
    assert_eq!(
        run_items[0].executable_path,
        Some(PathBuf::from(r"C:\Program Files\OneDrive\OneDrive.exe"))
    );
    assert_eq!(
        extract_executable_path(r"C:\Windows\System32\cmd.exe /c echo hi"),
        Some(PathBuf::from(r"C:\Windows\System32\cmd.exe"))
    );

    let schtasks_out = "\"\\Microsoft\\Windows\\UpdateTask\",\"N/A\",\"Ready\"\n";
    let tasks = parse_schtasks_csv(schtasks_out);
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].kind, PersistenceKind::ScheduledTask);

    let sc_out = "\
SERVICE_NAME: SopduService
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
";
    let services = parse_sc_query_output(sc_out);
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].name, "SopduService");
}

#[test]
fn cloud_lookup_validates_hash_and_returns_cached_verdict() {
    let client = CloudLookupClient::new("https://127.0.0.1:1/unused");
    let err = client
        .lookup_sha256("not-a-hash")
        .expect_err("must reject invalid sha256");
    assert!(matches!(err, EngineError::SignatureDb(_)));

    let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    client.seed_cache(
        hash,
        CloudVerdict::Malicious {
            threat_name: "Cloud.Test".to_string(),
            source: "sopdu-cloud".to_string(),
        },
    );
    let verdict = client.lookup_sha256(hash).expect("cached lookup");
    assert_eq!(
        verdict,
        CloudVerdict::Malicious {
            threat_name: "Cloud.Test".to_string(),
            source: "sopdu-cloud".to_string()
        }
    );
}

#[test]
fn signed_updater_verifies_ed25519_and_rejects_tampering() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("signatures.db");
    let mut db = SignatureDb::from_bundled().expect("bundled db");
    let initial_len = db.len();

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key_bytes = signing_key.verifying_key().to_bytes();

    let tsv = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\tSopdu.SignedUpdateTest\tupdate-v2\n".to_string();
    let manifest = sign_update_manifest(2, Utc::now(), tsv, &signing_key);

    // Tampered payload must be rejected before modifying db
    let mut tampered = manifest.clone();
    tampered.signatures_tsv = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\tEvil.Fake\ttampered\n".to_string();
    let err = verify_and_apply_update(&tampered, &verifying_key_bytes, &mut db, &db_path)
        .expect_err("tampered update must fail");
    assert!(matches!(err, EngineError::Crypto(_)));
    assert_eq!(db.len(), initial_len);

    // Valid signed update succeeds and persists
    let res = verify_and_apply_update(&manifest, &verifying_key_bytes, &mut db, &db_path)
        .expect("valid signed update");
    assert_eq!(res.version, 2);
    assert!(db
        .lookup("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
        .is_some());
    assert!(db_path.exists());
}

#[test]
fn report_exporter_writes_json_and_escaped_html() {
    let dir = tempdir().expect("tempdir");
    let json_path = dir.path().join("report.json");
    let html_path = dir.path().join("report.html");

    let report = SecurityReport {
        generated_at: Utc::now(),
        sopdu_version: "0.1.0".to_string(),
        real_time_enabled: true,
        ransomware_shield_enabled: true,
        usb_auto_scan_enabled: true,
        signature_count: 10,
        yara_rules_count: 1,
        last_scan: None,
        quarantine_items: Vec::new(),
        persistence_findings: vec![PersistenceItem {
            kind: PersistenceKind::RegistryRunKey,
            location: "HKCU\\Run".to_string(),
            name: "<script>alert(1)</script>".to_string(),
            command: "cmd.exe".to_string(),
            executable_path: None,
            risk_score: 10,
            reasons: Vec::new(),
        }],
    };

    export_report_json(&report, &json_path).expect("export json");
    export_report_html(&report, &html_path).expect("export html");

    let json_str = fs::read_to_string(&json_path).expect("read json");
    assert!(json_str.contains("Sopdu") || json_str.contains("0.1.0"));

    let html_str = fs::read_to_string(&html_path).expect("read html");
    assert!(html_str.contains("Sopdu Security Report"));
    assert!(!html_str.contains("<script>alert(1)</script>"));
    assert!(html_str.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}
