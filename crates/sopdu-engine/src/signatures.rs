//! Sorted SHA-256 signature database and MalwareBazaar hash list importer.

use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Bundled sample signature database (includes EICAR test signature).
const BUNDLED_DB: &str = include_str!("../data/sample_signatures.db");

/// A single malware hash signature entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEntry {
    /// Lowercase 64-character SHA-256 hex digest.
    pub sha256: String,
    /// Human-readable threat or family name.
    pub threat_name: String,
    /// Origin of this signature (e.g. `"bundled"`, `"malwarebazaar"`).
    pub source: String,
}

/// Statistics returned after importing a hash list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportStats {
    pub imported: usize,
    pub duplicates: usize,
    pub skipped_invalid: usize,
}

/// In-memory sorted SHA-256 signature database backed by a flat sorted TSV file.
///
/// Lookups run in $O(\log N)$ via binary search.
#[derive(Debug, Clone, Default)]
pub struct SignatureDb {
    entries: Vec<SignatureEntry>,
}

impl SignatureDb {
    /// Creates an empty signature database.
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Loads the bundled sample signature database (contains the EICAR test hash).
    ///
    /// Note: The empty-file placeholder entry (`e3b0c442...`) is excluded from
    /// active detection so zero-byte files are not flagged.
    pub fn from_bundled() -> Result<Self> {
        let mut db = Self::parse_tsv(BUNDLED_DB)?;
        db.entries
            .retain(|e| !e.threat_name.ends_with(".Disabled"));
        Ok(db)
    }

    /// Loads a signature database from a TSV file on disk (`sha256\tthreat_name\tsource`).
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|e| EngineError::io(path, e))?;
        Self::parse_tsv(&content)
    }

    /// Loads from `path` if it exists, otherwise initializes from the bundled sample DB.
    pub fn load_or_bundled(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load_from_file(path)
        } else {
            Self::from_bundled()
        }
    }

    /// Parses TSV content (`sha256\tthreat_name[\tsource]`), ignoring `#` comments and blank lines.
    pub fn parse_tsv(content: &str) -> Result<Self> {
        let mut entries = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split('\t');
            let Some(raw_hash) = parts.next() else {
                continue;
            };
            let Some(normalized) = normalize_sha256(raw_hash) else {
                continue;
            };
            let threat_name = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Malware.Generic")
                .to_string();
            if threat_name.ends_with(".Disabled") {
                continue;
            }
            let source = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local")
                .to_string();

            entries.push(SignatureEntry {
                sha256: normalized,
                threat_name,
                source,
            });
        }

        let mut db = Self { entries };
        db.sort_and_dedup();
        Ok(db)
    }

    /// Saves the sorted signature database to `path`.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
        }
        let tmp_path = path.with_extension("db.tmp");
        {
            let file = fs::File::create(&tmp_path).map_err(|e| EngineError::io(&tmp_path, e))?;
            let mut writer = BufWriter::new(file);
            writeln!(writer, "# Sopdu Sorted Signature Database")
                .map_err(|e| EngineError::io(&tmp_path, e))?;
            for entry in &self.entries {
                writeln!(
                    writer,
                    "{}\t{}\t{}",
                    entry.sha256,
                    sanitize_tsv(&entry.threat_name),
                    sanitize_tsv(&entry.source)
                )
                .map_err(|e| EngineError::io(&tmp_path, e))?;
            }
            writer.flush().map_err(|e| EngineError::io(&tmp_path, e))?;
        }
        fs::rename(&tmp_path, path).map_err(|e| EngineError::io(path, e))?;
        Ok(())
    }

    /// Imports hashes from a MalwareBazaar export file (`full_sha256.txt` or CSV export).
    pub fn import_malwarebazaar_file(&mut self, path: &Path) -> Result<ImportStats> {
        let content = fs::read_to_string(path).map_err(|e| EngineError::io(path, e))?;
        Ok(self.import_malwarebazaar_str(&content))
    }

    /// Imports hashes from a MalwareBazaar `full_sha256.txt` (one hash per line)
    /// or MalwareBazaar CSV export (`"first_seen_utc","sha256_hash",...,"signature",...`).
    pub fn import_malwarebazaar_str(&mut self, content: &str) -> ImportStats {
        let mut stats = ImportStats::default();
        let mut new_entries = Vec::new();
        let mut csv_hash_col: Option<usize> = None;
        let mut csv_sig_col: Option<usize> = None;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                // MalwareBazaar CSV header is often commented out with `# "first_seen_utc","sha256_hash",...`
                if trimmed.contains("sha256_hash") {
                    let cols: Vec<String> = trimmed
                        .trim_start_matches('#')
                        .split(',')
                        .map(|c| c.trim().trim_matches('"').to_string())
                        .collect();
                    csv_hash_col = cols.iter().position(|c| c == "sha256_hash");
                    csv_sig_col = cols.iter().position(|c| c == "signature");
                }
                continue;
            }

            // Detect un-commented CSV header
            if csv_hash_col.is_none() && trimmed.contains("sha256_hash") && trimmed.contains(',') {
                let cols: Vec<String> = trimmed
                    .split(',')
                    .map(|c| c.trim().trim_matches('"').to_string())
                    .collect();
                csv_hash_col = cols.iter().position(|c| c == "sha256_hash");
                csv_sig_col = cols.iter().position(|c| c == "signature");
                continue;
            }

            if let Some(hash_idx) = csv_hash_col {
                let cols: Vec<&str> = trimmed.split(',').collect();
                let Some(raw_hash) = cols.get(hash_idx) else {
                    stats.skipped_invalid += 1;
                    continue;
                };
                let cleaned_hash = raw_hash.trim().trim_matches('"');
                let Some(sha256) = normalize_sha256(cleaned_hash) else {
                    stats.skipped_invalid += 1;
                    continue;
                };
                let threat_name = csv_sig_col
                    .and_then(|idx| cols.get(idx))
                    .map(|s| s.trim().trim_matches('"'))
                    .filter(|s| !s.is_empty() && *s != "n/a")
                    .map(|s| format!("MalwareBazaar.{s}"))
                    .unwrap_or_else(|| "MalwareBazaar.Generic".to_string());

                new_entries.push(SignatureEntry {
                    sha256,
                    threat_name,
                    source: "malwarebazaar".to_string(),
                });
            } else {
                // Plain hash-per-line (`full_sha256.txt`)
                let token = trimmed.split_whitespace().next().unwrap_or("");
                if let Some(sha256) = normalize_sha256(token) {
                    new_entries.push(SignatureEntry {
                        sha256,
                        threat_name: "MalwareBazaar.Generic".to_string(),
                        source: "malwarebazaar".to_string(),
                    });
                } else {
                    stats.skipped_invalid += 1;
                }
            }
        }

        let before = self.entries.len();
        let attempted = new_entries.len();
        self.entries.extend(new_entries);
        self.sort_and_dedup();
        let after = self.entries.len();

        stats.imported = after.saturating_sub(before);
        stats.duplicates = attempted.saturating_sub(stats.imported);
        stats
    }

    /// Inserts or updates a single signature entry while keeping the database sorted.
    pub fn insert(&mut self, entry: SignatureEntry) -> Result<()> {
        let normalized = normalize_sha256(&entry.sha256).ok_or_else(|| {
            EngineError::SignatureDb(format!("invalid SHA-256 hex: {}", entry.sha256))
        })?;
        let entry = SignatureEntry {
            sha256: normalized,
            ..entry
        };
        match self
            .entries
            .binary_search_by(|e| e.sha256.cmp(&entry.sha256))
        {
            Ok(idx) => self.entries[idx] = entry,
            Err(idx) => self.entries.insert(idx, entry),
        }
        Ok(())
    }

    /// Looks up a lowercase or uppercase 64-char SHA-256 hex string in $O(\log N)$ time.
    pub fn lookup(&self, sha256_hex: &str) -> Option<&SignatureEntry> {
        let normalized = normalize_sha256(sha256_hex)?;
        self.entries
            .binary_search_by(|e| e.sha256.cmp(&normalized))
            .ok()
            .map(|idx| &self.entries[idx])
    }

    /// Returns the number of signatures in the database.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the database contains no signatures.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a slice of all sorted signature entries.
    pub fn entries_slice(&self) -> &[SignatureEntry] {
        &self.entries
    }

    fn sort_and_dedup(&mut self) {
        self.entries.sort_by(|a, b| a.sha256.cmp(&b.sha256));
        self.entries.dedup_by(|a, b| a.sha256 == b.sha256);
    }
}

fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn sanitize_tsv(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}
