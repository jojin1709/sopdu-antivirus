//! Per-file risk scoring (0–100) combining hash signatures, YARA-X matches,
//! and static PE heuristics.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::allowlist::is_allowlisted_signed_windows_binary;
use crate::pe::{PeParseOutcome, SignatureStatus};
use crate::signatures::SignatureEntry;
use crate::yara::YaraMatch;

/// Default risk score threshold (`0..=100`) at which a file is flagged as a threat.
pub const DEFAULT_RISK_THRESHOLD: u8 = 50;

/// Complete static assessment of a single file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileAssessment {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    /// Risk score from `0` (benign) to `100` (confirmed/critical threat).
    pub risk_score: u8,
    /// Human-readable reasons contributing to `risk_score`.
    pub reasons: Vec<String>,
    pub hash_match: Option<SignatureEntry>,
    pub yara_matches: Vec<YaraMatch>,
    pub pe_outcome: PeParseOutcome,
}

/// Computes a deterministic `0..=100` risk score and explanatory reasons
/// from hash lookup, YARA-X matches, and PE analysis.
pub fn score_file(
    hash_match: Option<&SignatureEntry>,
    yara_matches: &[YaraMatch],
    pe_outcome: &PeParseOutcome,
) -> (u8, Vec<String>) {
    score_file_with_path(None, hash_match, yara_matches, pe_outcome)
}

/// Path-aware risk scoring that applies false-positive safeguards for signed
/// Windows system binaries when no known malicious hash matched.
pub fn score_file_with_path(
    path: Option<&std::path::Path>,
    hash_match: Option<&SignatureEntry>,
    yara_matches: &[YaraMatch],
    pe_outcome: &PeParseOutcome,
) -> (u8, Vec<String>) {
    let mut score: u32 = 0;
    let mut reasons = Vec::new();

    if let Some(entry) = hash_match {
        score += 100;
        reasons.push(format!(
            "Known malicious SHA-256 hash ({}, source: {})",
            entry.threat_name, entry.source
        ));
    }

    // False-positive safeguard: signed Microsoft/Windows system binaries without a malicious hash
    if hash_match.is_none() {
        if let Some(p) = path {
            if is_allowlisted_signed_windows_binary(p, pe_outcome) {
                return (
                    0,
                    vec!["Allowlisted: signed Windows system binary (+0)".to_string()],
                );
            }
        }
    }

    if !yara_matches.is_empty() {
        for (idx, m) in yara_matches.iter().enumerate() {
            let pts = if idx == 0 { 65 } else { 15 };
            score += pts;
            reasons.push(format!(
                "Matched YARA rule '{}' (namespace: {}) (+{pts})",
                m.rule_name, m.namespace
            ));
        }
    }

    match pe_outcome {
        PeParseOutcome::NotPe => {}
        PeParseOutcome::MalformedPe(err) => {
            score += 20;
            reasons.push(format!("Malformed/corrupt PE header: {err} (+20)"));
        }
        PeParseOutcome::Analyzed(pe) => {
            for packer in &pe.detected_packers {
                score += 25;
                reasons.push(format!("Packer indicator: {packer} (+25)"));
            }

            if pe.max_entropy >= 7.5 {
                score += 20;
                reasons.push(format!(
                    "Very high PE section entropy ({:.2} bits/byte) (+20)",
                    pe.max_entropy
                ));
            } else if pe.max_entropy >= 7.0 {
                score += 10;
                reasons.push(format!(
                    "Elevated PE section entropy ({:.2} bits/byte) (+10)",
                    pe.max_entropy
                ));
            }

            if !pe.suspicious_imports.is_empty() {
                let imp_pts = ((pe.suspicious_imports.len() as u32) * 8).min(30);
                score += imp_pts;
                let preview: Vec<String> = pe
                    .suspicious_imports
                    .iter()
                    .take(4)
                    .map(|i| format!("{}!{}", i.dll, i.function))
                    .collect();
                reasons.push(format!(
                    "{} suspicious PE import(s): {} (+{imp_pts})",
                    pe.suspicious_imports.len(),
                    preview.join(", ")
                ));
            }

            match &pe.signature_status {
                SignatureStatus::Unsigned => {
                    // Unsigned PE adds a small baseline signal only if other PE anomalies exist,
                    // or a minor 5-pt note so clean unsigned tools aren't flagged alone.
                    let pts = if score > 0 { 10 } else { 5 };
                    score += pts;
                    reasons.push(format!("PE executable is unsigned (+{pts})"));
                }
                SignatureStatus::MalformedCertificateTable => {
                    score += 20;
                    reasons.push("PE Authenticode certificate table is malformed (+20)".to_string());
                }
                SignatureStatus::EmbeddedCertificate { size_bytes } => {
                    reasons.push(format!(
                        "PE has embedded Authenticode certificate ({size_bytes} bytes) (+0)"
                    ));
                }
            }
        }
    }

    (score.min(100) as u8, reasons)
}
