//! Core service state owning the scan engine, quarantine vault, config,
//! active scan lifecycle, and scan history.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;

use chrono::{DateTime, Utc};
use sopdu_engine::{
    export_report_html, export_report_json, scan_persistence, EngineConfig, QuarantineVault,
    RansomwareAlert, ScanControl, ScanMode, ScanProgressEvent, ScanSummary, Scanner,
    ScheduleConfig, ScheduleFrequency, SecurityReport, SignatureDb, YaraEngine,
};
use sopdu_ipc::{
    ClientRequest, ConfigDto, HistoryEntryDto, PersistenceItemDto, ProtectionStateDto,
    QuarantineItemDto, ScanModeDto, ScanProgressDto, ScanSummaryDto, ServiceMessage,
    ServiceStatusDto, ThreatDto, PROTOCOL_VERSION,
};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

struct ActiveScan {
    control: Arc<ScanControl>,
    progress: ScanProgressDto,
}

/// Shared service state accessed by the named-pipe IPC server and real-time watcher.
pub struct ServiceCore {
    config_path: PathBuf,
    history_path: PathBuf,
    config: RwLock<EngineConfig>,
    signatures: Arc<SignatureDb>,
    yara: Option<Arc<YaraEngine>>,
    vault: Arc<QuarantineVault>,
    active_scan: Mutex<Option<ActiveScan>>,
    history: Mutex<Vec<HistoryEntryDto>>,
    real_time_enabled: AtomicBool,
    usb_auto_scan_enabled: AtomicBool,
    ransomware_shield_enabled: AtomicBool,
    threats_detected_total: AtomicUsize,
    last_scan_at: Mutex<Option<DateTime<Utc>>>,
    last_scan_summary: Mutex<Option<ScanSummary>>,
    events_tx: broadcast::Sender<ServiceMessage>,
}

impl ServiceCore {
    /// Initializes `ServiceCore` from `config_path`, loading signatures, YARA rules,
    /// quarantine vault, and persisted history.
    pub fn new(config_path: PathBuf) -> sopdu_engine::Result<Arc<Self>> {
        let config = EngineConfig::load_from(&config_path)?;
        let signatures = Arc::new(SignatureDb::load_or_bundled(&config.signature_db_path)?);
        let yara = match YaraEngine::from_rules_dir(&config.rules_dir) {
            Ok(engine) => Some(Arc::new(engine)),
            Err(e) => {
                warn!(error = %e, "failed to load YARA rules; continuing with hash/PE engine");
                None
            }
        };
        let vault = Arc::new(
            QuarantineVault::new(&config.quarantine_dir)?
                .with_max_file_size(config.max_file_size_bytes),
        );

        let history_path = config_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("history.json");
        let history = load_history(&history_path);
        let rt_enabled = config.real_time_protection;
        let usb_enabled = config.usb_auto_scan;
        let ransom_enabled = config.ransomware_shield;
        let (events_tx, _) = broadcast::channel(256);

        Ok(Arc::new(Self {
            config_path,
            history_path,
            config: RwLock::new(config),
            signatures,
            yara,
            vault,
            active_scan: Mutex::new(None),
            history: Mutex::new(history),
            real_time_enabled: AtomicBool::new(rt_enabled),
            usb_auto_scan_enabled: AtomicBool::new(usb_enabled),
            ransomware_shield_enabled: AtomicBool::new(ransom_enabled),
            threats_detected_total: AtomicUsize::new(0),
            last_scan_at: Mutex::new(None),
            last_scan_summary: Mutex::new(None),
            events_tx,
        }))
    }

    /// Subscribes to live [`ServiceMessage`] broadcast events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ServiceMessage> {
        self.events_tx.subscribe()
    }

    /// Returns whether real-time protection is currently enabled.
    pub fn is_real_time_enabled(&self) -> bool {
        self.real_time_enabled.load(Ordering::SeqCst)
    }

    /// Returns whether USB auto-scan on insert is enabled.
    pub fn is_usb_auto_scan_enabled(&self) -> bool {
        self.usb_auto_scan_enabled.load(Ordering::SeqCst)
    }

    /// Returns whether the Ransomware Shield is enabled.
    pub fn is_ransomware_shield_enabled(&self) -> bool {
        self.ransomware_shield_enabled.load(Ordering::SeqCst)
    }

    /// Returns the configured protected folders for the Ransomware Shield.
    pub fn protected_folders(&self) -> Vec<PathBuf> {
        self.config
            .read()
            .map(|g| g.protected_folders.clone())
            .unwrap_or_default()
    }

    /// Returns a snapshot of the current schedule configuration.
    pub fn schedule_config(&self) -> ScheduleConfig {
        self.config
            .read()
            .map(|g| g.schedule.clone())
            .unwrap_or_default()
    }

    /// Records the timestamp of the most recent scheduled scan run.
    pub fn mark_schedule_ran(&self, at: DateTime<Utc>) {
        if let Ok(mut cfg) = self.config.write() {
            cfg.schedule.last_run_at = Some(at);
            let _ = cfg.save_to(&self.config_path);
        }
    }

    /// Triggers a background scan if no scan is currently active.
    pub fn trigger_background_scan(self: &Arc<Self>, mode: ScanModeDto, source_label: &str) -> bool {
        match self.start_scan(mode) {
            ServiceMessage::Ack { .. } => {
                info!(source = source_label, "background scan started");
                true
            }
            _ => false,
        }
    }

    /// Builds a [`Scanner`] using the current configuration and loaded rules.
    pub fn build_scanner(&self) -> Scanner {
        let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
        let mut scanner = Scanner::new(Arc::clone(&self.signatures), cfg);
        if let Some(y) = &self.yara {
            scanner = scanner.with_yara(Arc::clone(y));
        }
        scanner
    }

    /// Handles a single [`ClientRequest`] from `sopdu-ui` and returns a [`ServiceMessage`].
    pub fn handle_request(self: &Arc<Self>, req: ClientRequest) -> ServiceMessage {
        match req {
            ClientRequest::Ping => ServiceMessage::Pong,
            ClientRequest::Subscribe => ServiceMessage::Ack {
                message: "subscribed".to_string(),
            },
            ClientRequest::GetStatus => ServiceMessage::Status(self.status_snapshot()),
            ClientRequest::StartScan { mode } => self.start_scan(mode),
            ClientRequest::PauseScan => self.pause_scan(),
            ClientRequest::ResumeScan => self.resume_scan(),
            ClientRequest::CancelScan => self.cancel_scan(),
            ClientRequest::SetRealTimeProtection { enabled } => self.set_real_time(enabled),
            ClientRequest::SetUsbAutoScan { enabled } => self.set_usb_auto_scan(enabled),
            ClientRequest::SetRansomwareShield { enabled } => self.set_ransomware_shield(enabled),
            ClientRequest::UpdateSchedule {
                enabled,
                daily,
                hour,
                minute,
            } => self.update_schedule(enabled, daily, hour, minute),
            ClientRequest::ListQuarantine => self.list_quarantine(),
            ClientRequest::RestoreQuarantine { id } => self.restore_quarantine(&id),
            ClientRequest::DeleteQuarantine { id } => self.delete_quarantine(&id),
            ClientRequest::ScanPersistence => self.run_persistence_scan(),
            ClientRequest::ExportReport { path, html } => self.export_report(&path, html),
            ClientRequest::GetHistory => {
                let items = self.history.lock().map(|g| g.clone()).unwrap_or_default();
                ServiceMessage::HistoryList(items)
            }
            ClientRequest::GetConfig => ServiceMessage::Config(self.config_dto()),
            ClientRequest::UpdateExclusions { paths, extensions } => {
                self.update_exclusions(paths, extensions)
            }
        }
    }

    /// Processes a file flagged by real-time protection: quarantines if possible,
    /// records history, and broadcasts [`ServiceMessage::ThreatDetected`].
    pub fn handle_realtime_threat(
        &self,
        path: &std::path::Path,
        threat_name: &str,
        risk_score: u8,
        reasons: Vec<String>,
        sha256: String,
    ) {
        let quarantined_id = match self.vault.quarantine_file(path, threat_name) {
            Ok(meta) => Some(meta.id),
            Err(e) => {
                warn!(path = %path.display(), error = %e, "real-time quarantine failed");
                None
            }
        };

        self.threats_detected_total.fetch_add(1, Ordering::Relaxed);
        self.push_history(HistoryEntryDto {
            timestamp: Utc::now(),
            kind: "RealTimeDetection".to_string(),
            summary: format!("{threat_name} detected at {}", path.display()),
            threats_count: 1,
        });

        let _ = self.events_tx.send(ServiceMessage::ThreatDetected(ThreatDto {
            path: path.display().to_string(),
            threat_name: threat_name.to_string(),
            risk_score,
            reasons,
            sha256,
            quarantined_id,
        }));
    }

    /// Handles a Ransomware Shield alert by logging, recording history, and broadcasting to UI.
    pub fn handle_ransomware_alert(&self, alert: RansomwareAlert) {
        warn!(
            folder = %alert.protected_folder.display(),
            count = alert.modified_count,
            reason = %alert.reason,
            "Ransomware Shield alert triggered"
        );
        self.threats_detected_total.fetch_add(1, Ordering::Relaxed);
        self.push_history(HistoryEntryDto {
            timestamp: Utc::now(),
            kind: "RansomwareShield".to_string(),
            summary: alert.reason.clone(),
            threats_count: 1,
        });
        let sample_path = alert
            .sample_files
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| alert.protected_folder.display().to_string());
        let _ = self.events_tx.send(ServiceMessage::ThreatDetected(ThreatDto {
            path: sample_path,
            threat_name: "Ransomware.Behavior".to_string(),
            risk_score: 95,
            reasons: vec![alert.reason],
            sha256: String::new(),
            quarantined_id: None,
        }));
    }

    fn status_snapshot(&self) -> ServiceStatusDto {
        let active_scan = self
            .active_scan
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|a| a.progress.clone()));
        let rt_enabled = self.is_real_time_enabled();
        let quarantine_count = self.vault.list().map(|v| v.len()).unwrap_or(0);
        let threats_total = self.threats_detected_total.load(Ordering::Relaxed);

        let protection_state = if active_scan.is_some() {
            ProtectionStateDto::Scanning
        } else if !rt_enabled {
            ProtectionStateDto::AtRisk
        } else {
            ProtectionStateDto::Protected
        };

        ServiceStatusDto {
            protocol_version: PROTOCOL_VERSION,
            protection_state,
            real_time_enabled: rt_enabled,
            active_scan,
            quarantine_count,
            signature_count: self.signatures.len(),
            yara_rules_count: self.yara.as_ref().map(|y| y.rule_files_loaded()).unwrap_or(0),
            threats_detected_total: threats_total,
            last_scan_at: self.last_scan_at.lock().ok().and_then(|g| *g),
        }
    }

    fn start_scan(self: &Arc<Self>, mode_dto: ScanModeDto) -> ServiceMessage {
        {
            let mut guard = match self.active_scan.lock() {
                Ok(g) => g,
                Err(_) => {
                    return ServiceMessage::Error {
                        message: "internal scan lock error".to_string(),
                    };
                }
            };
            if guard.is_some() {
                return ServiceMessage::Error {
                    message: "a scan is already in progress".to_string(),
                };
            }
            let control = ScanControl::new();
            let initial = ScanProgressDto {
                scanning: true,
                paused: false,
                mode: mode_dto.clone(),
                current_file: "Preparing scan targets...".to_string(),
                scanned: 0,
                total: 0,
                threats_found: 0,
                progress_percent: 0.0,
            };
            *guard = Some(ActiveScan {
                control: Arc::clone(&control),
                progress: initial.clone(),
            });
            let _ = self.events_tx.send(ServiceMessage::ScanProgress(initial));
        }

        let core = Arc::clone(self);
        thread::spawn(move || {
            let engine_mode = match &mode_dto {
                ScanModeDto::Quick => ScanMode::Quick,
                ScanModeDto::Full => ScanMode::Full,
                ScanModeDto::Custom(paths) => {
                    ScanMode::Custom(paths.iter().map(PathBuf::from).collect())
                }
            };

            let control = core
                .active_scan
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|a| Arc::clone(&a.control)))
                .unwrap_or_else(ScanControl::new);

            let (tx, rx) = mpsc::channel::<ScanProgressEvent>();
            let core_ev = Arc::clone(&core);
            let mode_for_ev = mode_dto.clone();

            let ev_thread = thread::spawn(move || {
                for ev in rx {
                    match ev {
                        ScanProgressEvent::Started { total_files, .. } => {
                            let dto = ScanProgressDto {
                                scanning: true,
                                paused: false,
                                mode: mode_for_ev.clone(),
                                current_file: String::new(),
                                scanned: 0,
                                total: total_files,
                                threats_found: 0,
                                progress_percent: 0.0,
                            };
                            core_ev.update_active_progress(dto.clone());
                            let _ = core_ev.events_tx.send(ServiceMessage::ScanProgress(dto));
                        }
                        ScanProgressEvent::FileScanned {
                            path,
                            scanned,
                            total,
                            threats_found,
                        } => {
                            let pct = if total > 0 {
                                (scanned as f32 / total as f32) * 100.0
                            } else {
                                100.0
                            };
                            let paused = core_ev
                                .active_scan
                                .lock()
                                .ok()
                                .and_then(|g| g.as_ref().map(|a| a.control.is_paused()))
                                .unwrap_or(false);
                            let dto = ScanProgressDto {
                                scanning: true,
                                paused,
                                mode: mode_for_ev.clone(),
                                current_file: path.display().to_string(),
                                scanned,
                                total,
                                threats_found,
                                progress_percent: pct.min(100.0),
                            };
                            core_ev.update_active_progress(dto.clone());
                            let _ = core_ev.events_tx.send(ServiceMessage::ScanProgress(dto));
                        }
                        ScanProgressEvent::ThreatDetected(t) => {
                            let quarantined_id =
                                match core_ev.vault.quarantine_file(&t.path, &t.threat_name) {
                                    Ok(meta) => Some(meta.id),
                                    Err(e) => {
                                        warn!(path = %t.path.display(), error = %e, "auto-quarantine failed");
                                        None
                                    }
                                };
                            core_ev
                                .threats_detected_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = core_ev.events_tx.send(ServiceMessage::ThreatDetected(
                                ThreatDto {
                                    path: t.path.display().to_string(),
                                    threat_name: t.threat_name,
                                    risk_score: t.risk_score,
                                    reasons: t.reasons,
                                    sha256: t.sha256,
                                    quarantined_id,
                                },
                            ));
                        }
                        ScanProgressEvent::Completed(summary) => {
                            if let Ok(mut last) = core_ev.last_scan_at.lock() {
                                *last = Some(Utc::now());
                            }
                            if let Ok(mut last_sum) = core_ev.last_scan_summary.lock() {
                                *last_sum = Some(summary.clone());
                            }
                            core_ev.push_history(HistoryEntryDto {
                                timestamp: Utc::now(),
                                kind: format!("{:?}Scan", mode_for_ev),
                                summary: format!(
                                    "Scanned {} files ({} skipped) in {} ms",
                                    summary.scanned_files, summary.skipped_files, summary.duration_ms
                                ),
                                threats_count: summary.threats.len(),
                            });
                            let _ = core_ev.events_tx.send(ServiceMessage::ScanCompleted(
                                ScanSummaryDto {
                                    mode: mode_for_ev.clone(),
                                    total_files: summary.total_files,
                                    scanned_files: summary.scanned_files,
                                    skipped_files: summary.skipped_files,
                                    threats_found: summary.threats.len(),
                                    cancelled: summary.cancelled,
                                    duration_ms: summary.duration_ms,
                                },
                            ));
                        }
                        ScanProgressEvent::FileSkipped { .. } => {}
                    }
                }
            });

            let scanner = core.build_scanner();
            if let Err(e) = scanner.scan(engine_mode, &control, Some(&tx)) {
                error!(error = %e, "background scan error");
                let _ = core.events_tx.send(ServiceMessage::Error {
                    message: e.to_string(),
                });
            }
            drop(tx);
            let _ = ev_thread.join();

            if let Ok(mut guard) = core.active_scan.lock() {
                *guard = None;
            }
        });

        ServiceMessage::Ack {
            message: "scan started".to_string(),
        }
    }

    fn update_active_progress(&self, dto: ScanProgressDto) {
        if let Ok(mut guard) = self.active_scan.lock() {
            if let Some(active) = guard.as_mut() {
                active.progress = dto;
            }
        }
    }

    fn pause_scan(&self) -> ServiceMessage {
        if let Ok(mut guard) = self.active_scan.lock() {
            if let Some(active) = guard.as_mut() {
                active.control.pause();
                active.progress.paused = true;
                let _ = self
                    .events_tx
                    .send(ServiceMessage::ScanProgress(active.progress.clone()));
                return ServiceMessage::Ack {
                    message: "scan paused".to_string(),
                };
            }
        }
        ServiceMessage::Error {
            message: "no active scan to pause".to_string(),
        }
    }

    fn resume_scan(&self) -> ServiceMessage {
        if let Ok(mut guard) = self.active_scan.lock() {
            if let Some(active) = guard.as_mut() {
                active.control.resume();
                active.progress.paused = false;
                let _ = self
                    .events_tx
                    .send(ServiceMessage::ScanProgress(active.progress.clone()));
                return ServiceMessage::Ack {
                    message: "scan resumed".to_string(),
                };
            }
        }
        ServiceMessage::Error {
            message: "no active scan to resume".to_string(),
        }
    }

    fn cancel_scan(&self) -> ServiceMessage {
        if let Ok(guard) = self.active_scan.lock() {
            if let Some(active) = guard.as_ref() {
                active.control.cancel();
                return ServiceMessage::Ack {
                    message: "scan cancellation requested".to_string(),
                };
            }
        }
        ServiceMessage::Error {
            message: "no active scan to cancel".to_string(),
        }
    }

    fn set_real_time(&self, enabled: bool) -> ServiceMessage {
        self.real_time_enabled.store(enabled, Ordering::SeqCst);
        if let Ok(mut cfg) = self.config.write() {
            cfg.real_time_protection = enabled;
            let _ = cfg.save_to(&self.config_path);
        }
        info!(enabled, "real-time protection toggled");
        ServiceMessage::Status(self.status_snapshot())
    }

    fn list_quarantine(&self) -> ServiceMessage {
        match self.vault.list() {
            Ok(items) => {
                let dtos = items
                    .into_iter()
                    .map(|m| QuarantineItemDto {
                        id: m.id,
                        original_path: m.original_path.display().to_string(),
                        sha256: m.sha256,
                        threat_name: m.threat_name,
                        quarantined_at: m.quarantined_at,
                        original_size: m.original_size,
                    })
                    .collect();
                ServiceMessage::QuarantineList(dtos)
            }
            Err(e) => ServiceMessage::Error {
                message: e.to_string(),
            },
        }
    }

    fn restore_quarantine(&self, id: &str) -> ServiceMessage {
        match self.vault.restore(id) {
            Ok(path) => {
                self.push_history(HistoryEntryDto {
                    timestamp: Utc::now(),
                    kind: "QuarantineRestore".to_string(),
                    summary: format!("Restored {} to {}", id, path.display()),
                    threats_count: 0,
                });
                ServiceMessage::QuarantineRestored {
                    id: id.to_string(),
                    restored_path: path.display().to_string(),
                }
            }
            Err(e) => ServiceMessage::Error {
                message: e.to_string(),
            },
        }
    }

    fn delete_quarantine(&self, id: &str) -> ServiceMessage {
        match self.vault.delete_permanent(id) {
            Ok(()) => {
                self.push_history(HistoryEntryDto {
                    timestamp: Utc::now(),
                    kind: "QuarantineDelete".to_string(),
                    summary: format!("Permanently deleted quarantined item {id}"),
                    threats_count: 0,
                });
                ServiceMessage::QuarantineDeleted { id: id.to_string() }
            }
            Err(e) => ServiceMessage::Error {
                message: e.to_string(),
            },
        }
    }

    fn set_usb_auto_scan(&self, enabled: bool) -> ServiceMessage {
        self.usb_auto_scan_enabled.store(enabled, Ordering::SeqCst);
        if let Ok(mut cfg) = self.config.write() {
            cfg.usb_auto_scan = enabled;
            let _ = cfg.save_to(&self.config_path);
        }
        info!(enabled, "USB auto-scan toggled");
        ServiceMessage::Config(self.config_dto())
    }

    fn set_ransomware_shield(&self, enabled: bool) -> ServiceMessage {
        self.ransomware_shield_enabled
            .store(enabled, Ordering::SeqCst);
        if let Ok(mut cfg) = self.config.write() {
            cfg.ransomware_shield = enabled;
            let _ = cfg.save_to(&self.config_path);
        }
        info!(enabled, "Ransomware Shield toggled");
        ServiceMessage::Config(self.config_dto())
    }

    fn run_persistence_scan(&self) -> ServiceMessage {
        let scanner = self.build_scanner();
        let items = scan_persistence(Some(&scanner));
        let dtos: Vec<PersistenceItemDto> = items
            .into_iter()
            .map(|i| PersistenceItemDto {
                kind: format!("{:?}", i.kind),
                location: i.location,
                name: i.name,
                command: i.command,
                risk_score: i.risk_score,
            })
            .collect();
        ServiceMessage::PersistenceResults(dtos)
    }

    fn export_report(&self, path: &str, html: bool) -> ServiceMessage {
        let scanner = self.build_scanner();
        let persistence_findings = scan_persistence(None);
        let quarantine_items = self.vault.list().unwrap_or_default();
        let last_scan = self
            .last_scan_summary
            .lock()
            .ok()
            .and_then(|g| g.clone());

        let report = SecurityReport {
            generated_at: Utc::now(),
            sopdu_version: env!("CARGO_PKG_VERSION").to_string(),
            real_time_enabled: self.is_real_time_enabled(),
            ransomware_shield_enabled: self.is_ransomware_shield_enabled(),
            usb_auto_scan_enabled: self.is_usb_auto_scan_enabled(),
            signature_count: self.signatures.len(),
            yara_rules_count: self.yara.as_ref().map(|y| y.rule_files_loaded()).unwrap_or(0),
            last_scan,
            quarantine_items,
            persistence_findings,
        };
        let _ = scanner;
        let out_path = PathBuf::from(path);
        let res = if html {
            export_report_html(&report, &out_path)
        } else {
            export_report_json(&report, &out_path)
        };
        match res {
            Ok(()) => ServiceMessage::ReportExported {
                path: out_path.display().to_string(),
            },
            Err(e) => ServiceMessage::Error {
                message: e.to_string(),
            },
        }
    }

    fn update_schedule(
        &self,
        enabled: bool,
        daily: bool,
        hour: u8,
        minute: u8,
    ) -> ServiceMessage {
        if let Ok(mut cfg) = self.config.write() {
            cfg.schedule.enabled = enabled;
            cfg.schedule.frequency = if daily {
                ScheduleFrequency::Daily
            } else {
                ScheduleFrequency::Weekly
            };
            cfg.schedule.hour = hour.min(23);
            cfg.schedule.minute = minute.min(59);
            if let Err(e) = cfg.save_to(&self.config_path) {
                return ServiceMessage::Error {
                    message: e.to_string(),
                };
            }
        }
        info!(enabled, daily, hour, minute, "scheduled scan updated");
        ServiceMessage::Config(self.config_dto())
    }

    fn config_dto(&self) -> ConfigDto {
        let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
        ConfigDto {
            real_time_protection: self.is_real_time_enabled(),
            usb_auto_scan: self.is_usb_auto_scan_enabled(),
            ransomware_shield: self.is_ransomware_shield_enabled(),
            schedule_enabled: cfg.schedule.enabled,
            schedule_daily: cfg.schedule.frequency == ScheduleFrequency::Daily,
            schedule_hour: cfg.schedule.hour,
            schedule_minute: cfg.schedule.minute,
            max_file_size_bytes: cfg.max_file_size_bytes,
            risk_threshold: cfg.risk_threshold,
            excluded_paths: cfg
                .exclusions
                .paths
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            excluded_extensions: cfg.exclusions.extensions,
        }
    }

    fn update_exclusions(&self, paths: Vec<String>, extensions: Vec<String>) -> ServiceMessage {
        if let Ok(mut cfg) = self.config.write() {
            cfg.exclusions.paths = paths.into_iter().map(PathBuf::from).collect();
            cfg.exclusions.extensions = extensions;
            if let Err(e) = cfg.save_to(&self.config_path) {
                return ServiceMessage::Error {
                    message: e.to_string(),
                };
            }
        }
        ServiceMessage::Config(self.config_dto())
    }

    fn push_history(&self, entry: HistoryEntryDto) {
        if let Ok(mut guard) = self.history.lock() {
            guard.insert(0, entry);
            if guard.len() > 200 {
                guard.truncate(200);
            }
            if let Ok(json) = serde_json::to_string_pretty(&*guard) {
                if let Some(parent) = self.history_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&self.history_path, json);
            }
        }
    }
}

fn load_history(path: &std::path::Path) -> Vec<HistoryEntryDto> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}
