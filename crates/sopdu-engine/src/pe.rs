//! Panic-free PE (Portable Executable) static analysis using `goblin`:
//! section Shannon entropy, suspicious import detection, packer heuristics,
//! and embedded Authenticode signature status.

use goblin::pe::PE;
use serde::{Deserialize, Serialize};

/// Known packer section names (case-insensitive prefix/exact match).
const KNOWN_PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".vmp0", ".vmp1", ".vmp2", ".themida", ".enigma",
    "mew", "pec2", ".petite", ".nsp0", ".nsp1", ".packed",
];

/// High-risk Windows API imports grouped by behavioral category.
const SUSPICIOUS_APIS: &[(&str, &str)] = &[
    // Process injection & memory manipulation
    ("VirtualAllocEx", "ProcessInjection"),
    ("WriteProcessMemory", "ProcessInjection"),
    ("CreateRemoteThread", "ProcessInjection"),
    ("CreateRemoteThreadEx", "ProcessInjection"),
    ("NtUnmapViewOfSection", "ProcessHollowing"),
    ("ZwUnmapViewOfSection", "ProcessHollowing"),
    ("QueueUserAPC", "ProcessInjection"),
    ("SetThreadContext", "ProcessInjection"),
    ("VirtualProtectEx", "MemoryManipulation"),
    // Anti-debug & evasion
    ("IsDebuggerPresent", "AntiDebug"),
    ("CheckRemoteDebuggerPresent", "AntiDebug"),
    ("NtQueryInformationProcess", "AntiDebug"),
    // Privilege & credential access
    ("AdjustTokenPrivileges", "PrivilegeEscalation"),
    ("OpenProcess", "ProcessAccess"),
    // Execution & downloaders
    ("URLDownloadToFileA", "NetworkDownload"),
    ("URLDownloadToFileW", "NetworkDownload"),
    ("WinExec", "Execution"),
    ("ShellExecuteA", "Execution"),
    ("ShellExecuteW", "Execution"),
    ("CreateProcessA", "Execution"),
    ("CreateProcessW", "Execution"),
];

/// Per-section entropy measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionEntropy {
    pub name: String,
    pub raw_size: u32,
    pub virtual_size: u32,
    /// Shannon entropy in bits per byte ($0.0$ to $8.0$).
    pub entropy: f64,
}

/// Suspicious import finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspiciousImport {
    pub dll: String,
    pub function: String,
    pub category: String,
}

/// Embedded Authenticode signature status from the PE Certificate Table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    /// PE has an embedded Authenticode certificate table (`IMAGE_DIRECTORY_ENTRY_SECURITY`).
    EmbeddedCertificate { size_bytes: u32 },
    /// PE has no embedded Authenticode certificate table.
    Unsigned,
    /// Certificate table directory points out of bounds or is malformed.
    MalformedCertificateTable,
}

/// Static PE analysis report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeAnalysis {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub sections: Vec<SectionEntropy>,
    pub max_entropy: f64,
    pub suspicious_imports: Vec<SuspiciousImport>,
    pub total_imports: usize,
    pub detected_packers: Vec<String>,
    pub signature_status: SignatureStatus,
}

/// Outcome of inspecting a buffer for PE structure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PeParseOutcome {
    /// File does not start with `MZ` (not a PE executable).
    NotPe,
    /// Valid PE parsed and analyzed.
    Analyzed(PeAnalysis),
    /// File has `MZ` header but failed PE parsing (corrupt/truncated).
    MalformedPe(String),
}

/// Computes Shannon entropy ($0.0..=8.0$) of `data`. Empty slices return `0.0`.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Analyzes `bytes` as a Windows PE executable without panicking on malformed input.
pub fn analyze_pe(bytes: &[u8]) -> PeParseOutcome {
    if bytes.len() < 2 || &bytes[..2] != b"MZ" {
        return PeParseOutcome::NotPe;
    }

    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(e) => return PeParseOutcome::MalformedPe(e.to_string()),
    };

    let mut sections = Vec::with_capacity(pe.sections.len());
    let mut max_entropy = 0.0f64;
    let mut detected_packers = Vec::new();

    for sec in &pe.sections {
        let name = sec.name().unwrap_or("<invalid>").to_string();
        let start = sec.pointer_to_raw_data as usize;
        let raw_len = sec.size_of_raw_data as usize;
        let slice = if start < bytes.len() && raw_len > 0 {
            let end = start.saturating_add(raw_len).min(bytes.len());
            &bytes[start..end]
        } else {
            &[]
        };

        let entropy = shannon_entropy(slice);
        if entropy > max_entropy {
            max_entropy = entropy;
        }

        let name_lower = name.trim_end_matches('\0').to_ascii_lowercase();
        if KNOWN_PACKER_SECTIONS
            .iter()
            .any(|p| name_lower == *p || name_lower.starts_with(p))
        {
            detected_packers.push(format!("Section '{name}' matches known packer"));
        }

        sections.push(SectionEntropy {
            name,
            raw_size: sec.size_of_raw_data,
            virtual_size: sec.virtual_size,
            entropy,
        });
    }

    let total_imports = pe.imports.len();
    let mut suspicious_imports = Vec::new();
    for imp in &pe.imports {
        let fn_name = imp.name.as_ref();
        if let Some((_, category)) = SUSPICIOUS_APIS.iter().find(|(api, _)| *api == fn_name) {
            suspicious_imports.push(SuspiciousImport {
                dll: imp.dll.to_string(),
                function: fn_name.to_string(),
                category: (*category).to_string(),
            });
        }
    }

    // Heuristic: very high entropy + minimal import table often indicates a custom packer/crypter
    if max_entropy >= 7.3 && total_imports <= 5 && detected_packers.is_empty() {
        detected_packers.push(format!(
            "High-entropy ({max_entropy:.2}) with minimal imports ({total_imports})"
        ));
    }

    let signature_status = match pe
        .header
        .optional_header
        .and_then(|opt| opt.data_directories.get_certificate_table().copied())
    {
        Some(dir) if dir.size > 0 => {
            let start = dir.virtual_address as usize;
            let end = start.saturating_add(dir.size as usize);
            if start < bytes.len() && end <= bytes.len() {
                SignatureStatus::EmbeddedCertificate {
                    size_bytes: dir.size,
                }
            } else {
                SignatureStatus::MalformedCertificateTable
            }
        }
        _ => SignatureStatus::Unsigned,
    };

    PeParseOutcome::Analyzed(PeAnalysis {
        is_64bit: pe.is_64,
        is_dll: pe.is_lib,
        sections,
        max_entropy,
        suspicious_imports,
        total_imports,
        detected_packers,
        signature_status,
    })
}
