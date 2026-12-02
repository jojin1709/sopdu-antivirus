//! False-positive safeguards: trusted SHA-256 allowlist and signed Windows
//! system binary detection.

use std::collections::HashSet;
use std::path::Path;

use crate::pe::{PeParseOutcome, SignatureStatus};

/// Windows system directories where signed Microsoft binaries reside.
const WINDOWS_SYSTEM_DIRS: &[&str] = &[
    r"c:\windows\system32\",
    r"c:\windows\syswow64\",
    r"c:\windows\winsxs\",
    r"c:\program files\windows defender\",
];

/// Allowlist of known-good SHA-256 digests and signed system binary checks.
#[derive(Debug, Clone, Default)]
pub struct TrustedAllowlist {
    hashes: HashSet<String>,
}

impl TrustedAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a lowercase/uppercase 64-char SHA-256 hex digest to the allowlist.
    pub fn insert_hash(&mut self, sha256: &str) {
        let norm = sha256.trim().to_ascii_lowercase();
        if norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.hashes.insert(norm);
        }
    }

    /// Returns `true` if `sha256` is explicitly allowlisted.
    pub fn contains_hash(&self, sha256: &str) -> bool {
        self.hashes.contains(&sha256.trim().to_ascii_lowercase())
    }
}

/// Returns `true` if `path` is inside a protected Windows system directory and
/// `pe_outcome` confirms an embedded Authenticode certificate table.
///
/// Note: Callers must still reject files that match a known malicious SHA-256 hash.
pub fn is_allowlisted_signed_windows_binary(path: &Path, pe_outcome: &PeParseOutcome) -> bool {
    let PeParseOutcome::Analyzed(pe) = pe_outcome else {
        return false;
    };
    if !matches!(
        pe.signature_status,
        SignatureStatus::EmbeddedCertificate { .. }
    ) {
        return false;
    }

    let normalized = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    WINDOWS_SYSTEM_DIRS
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
}
