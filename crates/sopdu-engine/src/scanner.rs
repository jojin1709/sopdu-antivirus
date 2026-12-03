//! Multi-threaded scan engine with YARA-X, PE heuristics, risk scoring,
//! progress channel, and pause/cancel controls.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::allowlist::TrustedAllowlist;
use crate::config::EngineConfig;
use crate::error::{EngineError, Result};
use crate::hasher::sha256_bytes;
use crate::pe::{analyze_pe, PeParseOutcome};
use crate::risk::{score_file_with_path, FileAssessment};
use crate::signatures::SignatureDb;
use crate::walker::{collect_scan_targets, resolve_scan_roots, ScanMode};
use crate::yara::YaraEngine;

const READ_CHUNK_SIZE: usize = 64 * 1024;

/// Details of a detected threat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatMatch {
    pub path: PathBuf,
    pub sha256: String,
    pub threat_name: String,
    pub size_bytes: u64,
    pub risk_score: u8,
    pub reasons: Vec<String>,
}

/// Summary produced when a scan finishes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub mode: ScanMode,
    pub total_files: usize,
    pub scanned_files: usize,
    pub skipped_files: usize,
    pub bytes_scanned: u64,
    pub threats: Vec<ThreatMatch>,
    pub walk_errors: usize,
    pub cancelled: bool,
    pub duration_ms: u64,
}

/// Progress events emitted over a channel during scanning.
#[derive(Debug, Clone)]
pub enum ScanProgressEvent {
    Started {
        mode: ScanMode,
        total_files: usize,
    },
    FileScanned {
        path: PathBuf,
        scanned: usize,
        total: usize,
        threats_found: usize,
    },
    ThreatDetected(ThreatMatch),
    FileSkipped {
        path: PathBuf,
        reason: String,
    },
    Completed(ScanSummary),
}

/// Thread-safe pause/resume/cancel handle for an active scan.
#[derive(Debug, Default)]
pub struct ScanControl {
    paused: AtomicBool,
    cancelled: AtomicBool,
}

impl ScanControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Blocks while paused, waking periodically to check for resume or cancel.
    fn wait_if_paused(&self) -> bool {
        while self.is_paused() {
            if self.is_cancelled() {
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.is_cancelled()
    }
}

/// Core Sopdu scan engine.
pub struct Scanner {
    signatures: Arc<SignatureDb>,
    yara: Option<Arc<YaraEngine>>,
    allowlist: Arc<TrustedAllowlist>,
    config: EngineConfig,
}

impl Scanner {
    /// Creates a new [`Scanner`] with the given signature database and config.
    pub fn new(signatures: Arc<SignatureDb>, config: EngineConfig) -> Self {
        Self {
            signatures,
            yara: None,
            allowlist: Arc::new(TrustedAllowlist::new()),
            config,
        }
    }

    /// Attaches a compiled [`YaraEngine`] to this scanner.
    pub fn with_yara(mut self, yara: Arc<YaraEngine>) -> Self {
        self.yara = Some(yara);
        self
    }

    /// Attaches a [`TrustedAllowlist`] for false-positive suppression.
    pub fn with_allowlist(mut self, allowlist: Arc<TrustedAllowlist>) -> Self {
        self.allowlist = allowlist;
        self
    }

    /// Returns a reference to the loaded signature database.
    pub fn signatures(&self) -> &SignatureDb {
        &self.signatures
    }

    /// Returns the active engine configuration.
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Performs full static assessment (SHA-256, YARA-X, PE heuristics, 0–100 risk score)
    /// on a single file without panicking on corrupt, locked, or oversized files.
    pub fn assess_file(&self, path: &Path) -> Result<FileAssessment> {
        let data = read_bounded(path, self.config.max_file_size_bytes)?;
        let size_bytes = data.len() as u64;
        let sha256 = sha256_bytes(&data);

        // Empty 0-byte files cannot contain executable or script payloads
        if data.is_empty() {
            return Ok(FileAssessment {
                path: path.to_path_buf(),
                sha256,
                size_bytes: 0,
                risk_score: 0,
                reasons: Vec::new(),
                hash_match: None,
                yara_matches: Vec::new(),
                pe_outcome: PeParseOutcome::NotPe,
            });
        }

        if self.allowlist.contains_hash(&sha256) {
            return Ok(FileAssessment {
                path: path.to_path_buf(),
                sha256,
                size_bytes,
                risk_score: 0,
                reasons: vec!["Allowlisted: trusted SHA-256 hash (+0)".to_string()],
                hash_match: None,
                yara_matches: Vec::new(),
                pe_outcome: PeParseOutcome::NotPe,
            });
        }

        let hash_match = self.signatures.lookup(&sha256).cloned();

        let yara_matches = match &self.yara {
            Some(engine) => engine.scan_bytes(&data)?,
            None => Vec::new(),
        };

        let pe_outcome = analyze_pe(&data);
        let (risk_score, reasons) =
            score_file_with_path(Some(path), hash_match.as_ref(), &yara_matches, &pe_outcome);

        Ok(FileAssessment {
            path: path.to_path_buf(),
            sha256,
            size_bytes,
            risk_score,
            reasons,
            hash_match,
            yara_matches,
            pe_outcome,
        })
    }

    /// Runs a scan in the requested [`ScanMode`], streaming progress events to `tx`.
    pub fn scan(
        &self,
        mode: ScanMode,
        control: &ScanControl,
        tx: Option<&mpsc::Sender<ScanProgressEvent>>,
    ) -> Result<ScanSummary> {
        let start = Instant::now();
        let roots = resolve_scan_roots(&mode);
        let walk = collect_scan_targets(&roots, &self.config.exclusions);
        let total_files = walk.files.len();

        info!(
            ?mode,
            total_files,
            walk_errors = walk.walk_errors.len(),
            "starting scan"
        );

        emit(
            tx,
            ScanProgressEvent::Started {
                mode: mode.clone(),
                total_files,
            },
        );

        let scanned_count = AtomicUsize::new(0);
        let skipped_count = AtomicUsize::new(0);
        let bytes_scanned = AtomicU64::new(0);
        let threats_count = AtomicUsize::new(0);
        let threats = Mutex::new(Vec::<ThreatMatch>::new());

        let work = || {
            walk.files.par_iter().for_each(|path| {
                if control.wait_if_paused() {
                    return;
                }

                match self.assess_file(path) {
                    Ok(assessment) => {
                        bytes_scanned.fetch_add(assessment.size_bytes, Ordering::Relaxed);
                        let flagged = assessment.hash_match.is_some()
                            || !assessment.yara_matches.is_empty()
                            || assessment.risk_score >= self.config.risk_threshold;

                        if flagged {
                            let threat_name = if let Some(h) = &assessment.hash_match {
                                h.threat_name.clone()
                            } else if let Some(y) = assessment.yara_matches.first() {
                                format!("YARA.{}", y.rule_name)
                            } else {
                                format!("Heuristic.RiskScore{}", assessment.risk_score)
                            };

                            let finding = ThreatMatch {
                                path: path.clone(),
                                sha256: assessment.sha256,
                                threat_name,
                                size_bytes: assessment.size_bytes,
                                risk_score: assessment.risk_score,
                                reasons: assessment.reasons,
                            };
                            warn!(
                                path = %finding.path.display(),
                                threat = %finding.threat_name,
                                score = finding.risk_score,
                                sha256 = %finding.sha256,
                                "threat detected"
                            );
                            threats_count.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut guard) = threats.lock() {
                                guard.push(finding.clone());
                            }
                            emit(tx, ScanProgressEvent::ThreatDetected(finding));
                        }

                        let done = scanned_count.fetch_add(1, Ordering::Relaxed) + 1;
                        emit(
                            tx,
                            ScanProgressEvent::FileScanned {
                                path: path.clone(),
                                scanned: done,
                                total: total_files,
                                threats_found: threats_count.load(Ordering::Relaxed),
                            },
                        );
                    }
                    Err(err) => {
                        skipped_count.fetch_add(1, Ordering::Relaxed);
                        debug!(path = %path.display(), error = %err, "skipped file");
                        emit(
                            tx,
                            ScanProgressEvent::FileSkipped {
                                path: path.clone(),
                                reason: err.to_string(),
                            },
                        );
                    }
                }
            });
        };

        if self.config.scan_threads > 0 {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(self.config.scan_threads)
                .build()
                .map_err(|e| EngineError::Config(format!("failed to build thread pool: {e}")))?;
            pool.install(work);
        } else {
            work();
        }

        let summary = ScanSummary {
            mode,
            total_files,
            scanned_files: scanned_count.load(Ordering::Relaxed),
            skipped_files: skipped_count.load(Ordering::Relaxed),
            bytes_scanned: bytes_scanned.load(Ordering::Relaxed),
            threats: threats.into_inner().unwrap_or_default(),
            walk_errors: walk.walk_errors.len(),
            cancelled: control.is_cancelled(),
            duration_ms: start.elapsed().as_millis() as u64,
        };

        info!(
            scanned = summary.scanned_files,
            skipped = summary.skipped_files,
            threats = summary.threats.len(),
            cancelled = summary.cancelled,
            duration_ms = summary.duration_ms,
            "scan finished"
        );

        emit(tx, ScanProgressEvent::Completed(summary.clone()));
        Ok(summary)
    }
}

/// Reads up to `max_bytes` from `path` without panicking on huge or growing files.
fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|e| EngineError::io(path, e))?;
    let meta = file.metadata().map_err(|e| EngineError::io(path, e))?;
    if meta.len() > max_bytes {
        return Err(EngineError::FileTooLarge {
            path: path.to_path_buf(),
            size: meta.len(),
            limit: max_bytes,
        });
    }

    let mut reader = BufReader::with_capacity(READ_CHUNK_SIZE, file);
    let mut out = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut buf = [0u8; READ_CHUNK_SIZE];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf).map_err(|e| EngineError::io(path, e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(EngineError::FileTooLarge {
                path: path.to_path_buf(),
                size: total,
                limit: max_bytes,
            });
        }
        out.extend_from_slice(&buf[..n]);
    }

    Ok(out)
}

fn emit(tx: Option<&mpsc::Sender<ScanProgressEvent>>, event: ScanProgressEvent) {
    if let Some(sender) = tx {
        let _ = sender.send(event);
    }
}

/// Helper to check if a PE outcome has any findings (used by callers).
pub fn is_pe(outcome: &PeParseOutcome) -> bool {
    matches!(outcome, PeParseOutcome::Analyzed(_))
}
