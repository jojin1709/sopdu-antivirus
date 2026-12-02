//! YARA-X rule compilation and thread-safe scanning.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::{EngineError, Result};

/// A single YARA rule match on a scanned buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule_name: String,
    pub namespace: String,
    pub tags: Vec<String>,
}

/// Compiled YARA-X ruleset (`Send + Sync`, safe to share across scanner threads).
pub struct YaraEngine {
    rules: yara_x::Rules,
    rule_files_loaded: usize,
}

impl YaraEngine {
    /// Compiles all `.yar` and `.yara` files found in `rules_dir`.
    ///
    /// Returns an empty engine if `rules_dir` does not exist. Invalid rules
    /// return `Err(EngineError::SignatureDb)` without panicking.
    pub fn from_rules_dir(rules_dir: &Path) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        let mut loaded = 0usize;

        if !rules_dir.exists() {
            warn!(dir = %rules_dir.display(), "YARA rules directory does not exist; using empty ruleset");
            return Ok(Self {
                rules: compiler.build(),
                rule_files_loaded: 0,
            });
        }

        let mut rule_paths: Vec<PathBuf> = Vec::new();
        let entries = fs::read_dir(rules_dir).map_err(|e| EngineError::io(rules_dir, e))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| EngineError::io(rules_dir, e))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            if matches!(ext.as_deref(), Some("yar") | Some("yara")) {
                rule_paths.push(path);
            }
        }
        rule_paths.sort();

        for path in rule_paths {
            let src = fs::read_to_string(&path).map_err(|e| EngineError::io(&path, e))?;
            let ns = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("default");
            compiler.new_namespace(ns);
            compiler.add_source(src.as_str()).map_err(|e| {
                EngineError::SignatureDb(format!("YARA compile error in {}: {e}", path.display()))
            })?;
            loaded += 1;
        }

        info!(rules_dir = %rules_dir.display(), files = loaded, "compiled YARA-X rules");
        Ok(Self {
            rules: compiler.build(),
            rule_files_loaded: loaded,
        })
    }

    /// Compiles a single in-memory YARA rule source string (useful for tests).
    pub fn from_source(source: &str) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source)
            .map_err(|e| EngineError::SignatureDb(format!("YARA compile error: {e}")))?;
        Ok(Self {
            rules: compiler.build(),
            rule_files_loaded: 1,
        })
    }

    /// Returns the number of `.yar`/`.yara` files compiled.
    pub fn rule_files_loaded(&self) -> usize {
        self.rule_files_loaded
    }

    /// Scans an in-memory byte slice against the compiled YARA-X ruleset.
    pub fn scan_bytes(&self, data: &[u8]) -> Result<Vec<YaraMatch>> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let results = scanner
            .scan(data)
            .map_err(|e| EngineError::SignatureDb(format!("YARA scan error: {e}")))?;

        let matches = results
            .matching_rules()
            .map(|r| YaraMatch {
                rule_name: r.identifier().to_string(),
                namespace: r.namespace().to_string(),
                tags: r.tags().map(|t| t.identifier().to_string()).collect(),
            })
            .collect();

        Ok(matches)
    }
}
