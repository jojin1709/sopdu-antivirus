//! Unit and integration tests for `sopdu-engine`, including EICAR detection
//! and encrypted quarantine round-trips.

use std::fs;
use std::path::PathBuf;
use std::sync::{mpsc, Arc};

use sopdu_engine::{
    analyze_pe, score_file, sha256_bytes, sha256_file, shannon_entropy, EngineConfig, EngineError,
    Exclusions, PeAnalysis, PeParseOutcome, QuarantineVault, ScanControl, ScanMode,
    ScanProgressEvent, Scanner, SectionEntropy, SignatureDb, SignatureEntry, SignatureStatus,
    SuspiciousImport, YaraEngine,
};
use tempfile::tempdir;

/// Standard EICAR test string (68 bytes). Used in-memory for hash verification
/// because Windows Defender blocks writing the literal EICAR file to disk (OS error 225).
const EICAR_TEST_STRING: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Harmless synthetic test payload for on-disk scan and quarantine round-trip tests.
const SYNTHETIC_TEST_PAYLOAD: &[u8] = b"SOPDU-SAFE-TEST-PAYLOAD-0001";

#[test]
fn bundled_db_recognizes_eicar_test_string_hash() {
    let db = SignatureDb::from_bundled().expect("load bundled db");
    let eicar_hash = sha256_bytes(EICAR_TEST_STRING);
    let entry = db
        .lookup(&eicar_hash)
        .expect("EICAR hash must be present in bundled DB");
    assert_eq!(entry.threat_name, "EICAR-Test-File");
}

#[test]
fn detects_threat_file_on_disk_and_emits_progress_events() {
    let dir = tempdir().expect("create temp dir");
    let test_threat_path = dir.path().join("sample_threat.bin");
    let clean_path = dir.path().join("clean.txt");
    fs::write(&test_threat_path, SYNTHETIC_TEST_PAYLOAD).expect("write test threat");
    fs::write(&clean_path, b"hello sopdu clean file").expect("write clean");

    let mut db = SignatureDb::from_bundled().expect("load bundled db");
    db.insert(SignatureEntry {
        sha256: sha256_bytes(SYNTHETIC_TEST_PAYLOAD),
        threat_name: "Sopdu.Test.Sample".to_string(),
        source: "unit-test".to_string(),
    })
    .expect("insert test signature");

    let scanner = Scanner::new(Arc::new(db), EngineConfig::default());
    let control = ScanControl::new();
    let (tx, rx) = mpsc::channel();

    let summary = scanner
        .scan(ScanMode::Custom(vec![dir.path().to_path_buf()]), &control, Some(&tx))
        .expect("scan succeeds");
    drop(tx);

    assert_eq!(summary.total_files, 2);
    assert_eq!(summary.scanned_files, 2);
    assert_eq!(summary.skipped_files, 0);
    assert_eq!(summary.threats.len(), 1);
    assert_eq!(summary.threats[0].path, test_threat_path);
    assert_eq!(summary.threats[0].threat_name, "Sopdu.Test.Sample");

    let events: Vec<ScanProgressEvent> = rx.into_iter().collect();
    assert!(events
        .iter()
        .any(|e| matches!(e, ScanProgressEvent::Started { total_files: 2, .. })));
    assert!(events
        .iter()
        .any(|e| matches!(e, ScanProgressEvent::ThreatDetected(t) if t.threat_name == "Sopdu.Test.Sample")));
    assert!(events
        .iter()
        .any(|e| matches!(e, ScanProgressEvent::Completed(_))));
}

#[test]
fn skips_oversized_and_missing_files_without_panicking() {
    let dir = tempdir().expect("create temp dir");
    let big_file = dir.path().join("big.bin");
    fs::write(&big_file, vec![0xAAu8; 2048]).expect("write big file");

    let missing_file = dir.path().join("does_not_exist.bin");
    let err = sha256_file(&missing_file, 4096).expect_err("missing file should return Err");
    assert!(matches!(err, EngineError::Io { .. }));

    let mut config = EngineConfig::default();
    config.max_file_size_bytes = 1024; // 1 KiB cap

    let db = Arc::new(SignatureDb::from_bundled().expect("load bundled db"));
    let scanner = Scanner::new(db, config);
    let control = ScanControl::new();

    let summary = scanner
        .scan(ScanMode::Custom(vec![big_file]), &control, None)
        .expect("scan completes");
    assert_eq!(summary.scanned_files, 0);
    assert_eq!(summary.skipped_files, 1);
    assert!(summary.threats.is_empty());
}

#[test]
fn exclusions_skip_matching_paths_and_extensions() {
    let dir = tempdir().expect("create temp dir");
    let excluded_dir = dir.path().join("ignored_folder");
    fs::create_dir_all(&excluded_dir).expect("create excluded dir");
    fs::write(excluded_dir.join("eicar_inside.txt"), SYNTHETIC_TEST_PAYLOAD).expect("write sample");
    fs::write(dir.path().join("image.iso"), SYNTHETIC_TEST_PAYLOAD).expect("write iso");
    fs::write(dir.path().join("normal.txt"), b"safe").expect("write normal");

    let mut config = EngineConfig::default();
    config.exclusions = Exclusions {
        paths: vec![excluded_dir],
        extensions: vec!["iso".to_string()],
    };

    let db = Arc::new(SignatureDb::from_bundled().expect("load bundled db"));
    let scanner = Scanner::new(db, config);
    let control = ScanControl::new();

    let summary = scanner
        .scan(ScanMode::Custom(vec![dir.path().to_path_buf()]), &control, None)
        .expect("scan completes");

    assert_eq!(summary.total_files, 1);
    assert_eq!(summary.scanned_files, 1);
    assert!(summary.threats.is_empty());
}

#[test]
fn scan_control_cancel_stops_scanning() {
    let dir = tempdir().expect("create temp dir");
    for i in 0..10 {
        fs::write(dir.path().join(format!("file_{i}.txt")), b"data").expect("write file");
    }

    let db = Arc::new(SignatureDb::from_bundled().expect("load bundled db"));
    let scanner = Scanner::new(db, EngineConfig::default());
    let control = ScanControl::new();
    control.cancel();

    let summary = scanner
        .scan(ScanMode::Custom(vec![dir.path().to_path_buf()]), &control, None)
        .expect("cancelled scan returns summary");

    assert!(summary.cancelled);
    assert_eq!(summary.scanned_files, 0);
}

#[test]
fn malwarebazaar_importer_supports_plain_and_csv_and_persists_sorted_db() {
    let dir = tempdir().expect("create temp dir");
    let db_path = dir.path().join("signatures.db");

    let mut db = SignatureDb::from_bundled().expect("bundled db");

    // Plain full_sha256.txt format
    let plain_list = "\
# MalwareBazaar SHA256 list
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
not-a-valid-hash
";
    let stats1 = db.import_malwarebazaar_str(plain_list);
    assert_eq!(stats1.imported, 2);
    assert_eq!(stats1.skipped_invalid, 1);

    // CSV export format
    let csv_list = "\
# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"signature\"
\"2026-01-01 00:00:00\",\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\",\"000\",\"AgentTesla\"
\"2026-01-01 00:00:00\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"000\",\"Dup\"
";
    let stats2 = db.import_malwarebazaar_str(csv_list);
    assert_eq!(stats2.imported, 1);
    assert_eq!(stats2.duplicates, 1);

    db.save_to_file(&db_path).expect("save sorted db");
    let reloaded = SignatureDb::load_from_file(&db_path).expect("reload db");

    assert!(reloaded
        .lookup("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
        .is_some());
    let tesla = reloaded
        .lookup("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        .expect("csv entry present");
    assert_eq!(tesla.threat_name, "MalwareBazaar.AgentTesla");
}

#[test]
fn quarantine_encrypts_restores_and_deletes_safely() {
    let dir = tempdir().expect("create temp dir");
    let target_dir = dir.path().join("targets");
    let vault_dir = dir.path().join("vault");
    fs::create_dir_all(&target_dir).expect("create targets dir");

    let sample_path = target_dir.join("sample_threat.bin");
    fs::write(&sample_path, SYNTHETIC_TEST_PAYLOAD).expect("write sample");

    let vault = QuarantineVault::new(&vault_dir).expect("open vault");
    let meta = vault
        .quarantine_file(&sample_path, "Sopdu.Test.Sample")
        .expect("quarantine succeeds");

    // Original file must be gone
    assert!(!sample_path.exists());

    // Encrypted payload must not contain plaintext marker
    let qdata = fs::read(vault_dir.join(format!("{}.qdata", meta.id))).expect("read qdata");
    assert!(!qdata
        .windows(b"SOPDU-SAFE".len())
        .any(|w| w == b"SOPDU-SAFE"));

    // Listing should return the item
    let list = vault.list().expect("list vault");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, meta.id);
    assert_eq!(list[0].sha256, sha256_bytes(SYNTHETIC_TEST_PAYLOAD));

    // Restore and verify contents
    let restored_path = vault.restore(&meta.id).expect("restore succeeds");
    assert_eq!(restored_path, sample_path);
    assert_eq!(
        fs::read(&sample_path).expect("read restored"),
        SYNTHETIC_TEST_PAYLOAD
    );
    assert!(vault.list().expect("list after restore").is_empty());

    // Quarantine again and permanently delete
    let meta2 = vault
        .quarantine_file(&sample_path, "Sopdu.Test.Sample")
        .expect("second quarantine");
    vault
        .delete_permanent(&meta2.id)
        .expect("permanent delete");
    assert!(vault.list().expect("list after delete").is_empty());
    assert!(!vault_dir.join(format!("{}.qdata", meta2.id)).exists());
    assert!(!vault_dir.join(format!("{}.json", meta2.id)).exists());
}

#[test]
fn config_round_trip_and_default_fallback() {
    let dir = tempdir().expect("create temp dir");
    let cfg_path = dir.path().join("config.toml");

    // Missing file returns defaults
    let default_cfg = EngineConfig::load_from(&cfg_path).expect("default config");
    assert!(default_cfg.real_time_protection);

    let mut custom = default_cfg;
    custom.max_file_size_bytes = 50 * 1024 * 1024;
    custom.exclusions.paths.push(PathBuf::from(r"C:\Games"));
    custom.exclusions.extensions.push("vhdx".to_string());
    custom.save_to(&cfg_path).expect("save config");

    let loaded = EngineConfig::load_from(&cfg_path).expect("reload config");
    assert_eq!(loaded, custom);
}

#[test]
fn yara_engine_compiles_rules_and_handles_invalid_syntax() {
    let dir = tempdir().expect("create temp dir");
    fs::write(
        dir.path().join("test.yar"),
        r#"
        rule Test_Marker {
            strings:
                $m = "SOPDU-YARA-TEST-MARKER-V1"
            condition:
                $m
        }
        "#,
    )
    .expect("write rule");

    let engine = YaraEngine::from_rules_dir(dir.path()).expect("compile rules dir");
    assert_eq!(engine.rule_files_loaded(), 1);

    let matches = engine
        .scan_bytes(b"prefix SOPDU-YARA-TEST-MARKER-V1 suffix")
        .expect("scan bytes");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].rule_name, "Test_Marker");

    let clean = engine.scan_bytes(b"completely normal text").expect("scan clean");
    assert!(clean.is_empty());

    // Invalid YARA syntax must return Err, never panic
    let err = YaraEngine::from_source("rule Broken { condition: ??? }")
        .err()
        .expect("invalid rule must fail");
    assert!(matches!(err, EngineError::SignatureDb(_)));
}

#[test]
fn pe_analyzer_handles_non_pe_corrupt_pe_and_real_pe_binary() {
    assert_eq!(analyze_pe(b"not a pe file"), PeParseOutcome::NotPe);

    // Truncated MZ header must not panic
    match analyze_pe(b"MZ\x90\x00\x03\x00\x00\x00truncated") {
        PeParseOutcome::MalformedPe(_) => {}
        other => panic!("expected MalformedPe, got {other:?}"),
    }

    // Entropy bounds check
    assert_eq!(shannon_entropy(&[]), 0.0);
    assert_eq!(shannon_entropy(&[0u8; 64]), 0.0);
    let uniform: Vec<u8> = (0..=255).collect();
    assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-6);

    // Inspect our own compiled test executable as a real Windows PE
    let exe_path = std::env::current_exe().expect("current exe");
    let exe_bytes = fs::read(&exe_path).expect("read current exe");
    match analyze_pe(&exe_bytes) {
        PeParseOutcome::Analyzed(pe) => {
            assert!(pe.is_64bit);
            assert!(!pe.sections.is_empty());
            assert!(pe.max_entropy > 0.0 && pe.max_entropy <= 8.0);
        }
        other => panic!("expected Analyzed PE for current_exe, got {other:?}"),
    }
}

#[test]
fn risk_scorer_produces_0_to_100_with_reasons() {
    let pe = PeAnalysis {
        is_64bit: true,
        is_dll: false,
        sections: vec![SectionEntropy {
            name: "UPX1".to_string(),
            raw_size: 4096,
            virtual_size: 8192,
            entropy: 7.82,
        }],
        max_entropy: 7.82,
        suspicious_imports: vec![
            SuspiciousImport {
                dll: "kernel32.dll".to_string(),
                function: "VirtualAllocEx".to_string(),
                category: "ProcessInjection".to_string(),
            },
            SuspiciousImport {
                dll: "kernel32.dll".to_string(),
                function: "WriteProcessMemory".to_string(),
                category: "ProcessInjection".to_string(),
            },
        ],
        total_imports: 2,
        detected_packers: vec!["Section 'UPX1' matches known packer".to_string()],
        signature_status: SignatureStatus::Unsigned,
    };

    let (score, reasons) = score_file(None, &[], &PeParseOutcome::Analyzed(pe));
    // 25 (packer) + 20 (entropy >= 7.5) + 16 (2 suspicious imports) + 10 (unsigned) = 71
    assert_eq!(score, 71);
    assert!(reasons.iter().any(|r| r.contains("UPX1")));
    assert!(reasons.iter().any(|r| r.contains("entropy")));
    assert!(reasons.iter().any(|r| r.contains("VirtualAllocEx")));
    assert!(reasons.iter().any(|r| r.contains("unsigned")));
}

#[test]
fn scanner_with_yara_flags_match_and_records_risk_score() {
    let dir = tempdir().expect("create temp dir");
    let target = dir.path().join("script.ps1");
    fs::write(&target, b"powershell -ExecutionPolicy Bypass -EncodedCommand AAAA").expect("write");

    let yara = YaraEngine::from_source(
        r#"
        rule Suspicious_PS {
            strings:
                $a = "powershell" nocase
                $b = "-EncodedCommand" nocase
            condition:
                $a and $b
        }
        "#,
    )
    .expect("compile yara");

    let db = Arc::new(SignatureDb::from_bundled().expect("bundled db"));
    let scanner = Scanner::new(db, EngineConfig::default()).with_yara(Arc::new(yara));
    let control = ScanControl::new();

    let summary = scanner
        .scan(ScanMode::Custom(vec![target.clone()]), &control, None)
        .expect("scan");

    assert_eq!(summary.threats.len(), 1);
    assert_eq!(summary.threats[0].threat_name, "YARA.Suspicious_PS");
    assert!(summary.threats[0].risk_score >= 65);
    assert!(!summary.threats[0].reasons.is_empty());
}

#[test]
fn zero_byte_empty_files_are_never_flagged() {
    let dir = tempdir().expect("create temp dir");
    let empty_file = dir.path().join("empty.dat");
    fs::write(&empty_file, b"").expect("write empty file");

    let db = Arc::new(
        SignatureDb::parse_tsv(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\tSopdu.Test.EmptyMarker.Disabled\tbundled\n",
        )
        .expect("parse tsv"),
    );
    let scanner = Scanner::new(db, EngineConfig::default());
    let control = ScanControl::new();

    let summary = scanner
        .scan(ScanMode::Custom(vec![empty_file]), &control, None)
        .expect("scan");
    assert!(summary.threats.is_empty());
}
