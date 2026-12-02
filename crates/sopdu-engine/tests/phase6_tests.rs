//! Unit tests for Phase 6 features: false-positive allowlist for signed
//! Microsoft/Windows binaries and self-protection integrity verification.

use std::fs;
use std::path::PathBuf;

use sopdu_engine::{
    compute_integrity_manifest, is_allowlisted_signed_windows_binary, score_file_with_path,
    sha256_bytes, verify_integrity, PeAnalysis, PeParseOutcome, SignatureEntry, SignatureStatus,
    SuspiciousImport, TrustedAllowlist,
};
use tempfile::tempdir;

#[test]
fn allowlist_suppresses_heuristic_false_positives_for_signed_windows_system_binaries() {
    let sys_path = PathBuf::from(r"C:\Windows\System32\svchost.exe");
    let user_path = PathBuf::from(r"C:\Users\test\Downloads\suspicious.exe");

    let signed_pe = PeParseOutcome::Analyzed(PeAnalysis {
        is_64bit: true,
        is_dll: false,
        sections: Vec::new(),
        max_entropy: 7.6,
        suspicious_imports: vec![SuspiciousImport {
            dll: "kernel32.dll".to_string(),
            function: "OpenProcess".to_string(),
            category: "ProcessAccess".to_string(),
        }],
        total_imports: 1,
        detected_packers: Vec::new(),
        signature_status: SignatureStatus::EmbeddedCertificate { size_bytes: 4096 },
    });

    assert!(is_allowlisted_signed_windows_binary(&sys_path, &signed_pe));
    assert!(!is_allowlisted_signed_windows_binary(&user_path, &signed_pe));

    // Signed Windows system binary without known malicious hash -> suppressed to 0
    let (score, reasons) = score_file_with_path(Some(&sys_path), None, &[], &signed_pe);
    assert_eq!(score, 0);
    assert!(reasons[0].contains("Allowlisted"));

    // Known malicious hash ALWAYS overrides allowlist
    let bad_entry = SignatureEntry {
        sha256: "a".repeat(64),
        threat_name: "Trojan.Confirmed".to_string(),
        source: "local".to_string(),
    };
    let (bad_score, _) = score_file_with_path(Some(&sys_path), Some(&bad_entry), &[], &signed_pe);
    assert_eq!(bad_score, 100);
}

#[test]
fn trusted_hash_allowlist_normalizes_case() {
    let mut allowlist = TrustedAllowlist::new();
    let hash = sha256_bytes(b"trusted-microsoft-binary");
    allowlist.insert_hash(&hash.to_ascii_uppercase());
    assert!(allowlist.contains_hash(&hash));
}

#[test]
fn self_protection_integrity_manifest_detects_tampering_and_missing_files() {
    let dir = tempdir().expect("tempdir");
    let f1 = dir.path().join("sopdu_rule.yar");
    let f2 = dir.path().join("signatures.db");
    fs::write(&f1, b"rule A { condition: true }").expect("write f1");
    fs::write(&f2, b"# db v1\n").expect("write f2");

    let manifest = compute_integrity_manifest(&[f1.clone(), f2.clone()]).expect("manifest");
    assert_eq!(manifest.files.len(), 2);

    let report_ok = verify_integrity(&manifest);
    assert!(report_ok.intact);
    assert!(report_ok.modified.is_empty());
    assert!(report_ok.missing.is_empty());

    // Tamper with f1 and delete f2
    fs::write(&f1, b"rule A { condition: false }").expect("tamper f1");
    fs::remove_file(&f2).expect("remove f2");

    let report_tampered = verify_integrity(&manifest);
    assert!(!report_tampered.intact);
    assert_eq!(report_tampered.modified, vec![f1]);
    assert_eq!(report_tampered.missing, vec![f2]);
}
