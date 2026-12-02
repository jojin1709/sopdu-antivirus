//! Real-time user-mode filesystem watcher with bounded debounce queue and
//! low-priority worker thread to keep CPU usage minimal.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sopdu_engine::downloads::{
    is_high_risk_download_extension, is_partial_download, read_zone_identifier,
};
use sopdu_engine::ransomware::{
    MassModDetector, DEFAULT_MASS_MOD_THRESHOLD, DEFAULT_MASS_MOD_WINDOW,
};
use sopdu_engine::walker::quick_scan_roots;
use tracing::{debug, info, warn};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
};

use crate::state::ServiceCore;

/// Maximum pending paths in the debounce queue to bound memory and CPU under bursts.
pub const MAX_QUEUE_SIZE: usize = 512;
/// Minimum settle time after last write/create before scanning a file.
pub const DEBOUNCE_SETTLE: Duration = Duration::from_millis(400);
/// Minimum cooldown between scans of the same path.
pub const SCAN_COOLDOWN: Duration = Duration::from_secs(5);

/// Bounded, deduplicated debounce queue for real-time file events.
#[derive(Debug)]
pub struct DebounceQueue {
    pending: VecDeque<(PathBuf, Instant)>,
    last_scanned: HashMap<PathBuf, Instant>,
    max_size: usize,
    settle: Duration,
    cooldown: Duration,
}

impl DebounceQueue {
    pub fn new(max_size: usize, settle: Duration, cooldown: Duration) -> Self {
        Self {
            pending: VecDeque::new(),
            last_scanned: HashMap::new(),
            max_size,
            settle,
            cooldown,
        }
    }

    /// Enqueues `path` if not recently scanned and within capacity.
    /// If already queued, updates its timestamp so burst writes settle first.
    pub fn push(&mut self, path: PathBuf, now: Instant) -> bool {
        if let Some(prev) = self.last_scanned.get(&path) {
            if now.duration_since(*prev) < self.cooldown {
                return false;
            }
        }
        if let Some(existing) = self.pending.iter_mut().find(|(p, _)| *p == path) {
            existing.1 = now;
            return true;
        }
        if self.pending.len() >= self.max_size {
            return false;
        }
        self.pending.push_back((path, now));
        true
    }

    /// Pops the next path whose settle window has elapsed.
    pub fn pop_ready(&mut self, now: Instant) -> Option<PathBuf> {
        self.last_scanned
            .retain(|_, ts| now.duration_since(*ts) < self.cooldown);

        let pos = self
            .pending
            .iter()
            .position(|(_, ts)| now.duration_since(*ts) >= self.settle)?;
        let (path, _) = self.pending.remove(pos)?;
        self.last_scanned.insert(path.clone(), now);
        Some(path)
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Lowers the current thread's scheduling priority on Windows so background
/// real-time scanning never starves foreground apps.
pub fn set_low_thread_priority() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

/// Starts a background real-time watcher over high-risk execute-adjacent directories
/// (`Downloads`, `Desktop`, `Documents`, `Temp`).
pub fn start_realtime_watcher(core: Arc<ServiceCore>) -> Option<RecommendedWatcher> {
    let (tx, rx) = mpsc::channel();
    let mut watcher = match notify::recommended_watcher(tx) {
        Ok(w) => w,
        Err(e) => {
            warn!(error = %e, "failed to initialize real-time file watcher");
            return None;
        }
    };

    let roots = quick_scan_roots();
    for root in &roots {
        if let Err(e) = watcher.watch(root, RecursiveMode::Recursive) {
            warn!(path = %root.display(), error = %e, "failed to watch directory");
        } else {
            info!(path = %root.display(), "real-time watcher active");
        }
    }

    let queue_pair = Arc::new((
        Mutex::new(DebounceQueue::new(
            MAX_QUEUE_SIZE,
            DEBOUNCE_SETTLE,
            SCAN_COOLDOWN,
        )),
        Condvar::new(),
    ));

    let protected_folders = core.protected_folders();
    let mut ransom_detector = MassModDetector::new(
        protected_folders,
        DEFAULT_MASS_MOD_THRESHOLD,
        DEFAULT_MASS_MOD_WINDOW,
    );

    // Producer thread: filters, checks ransomware mass-mods, & enqueues notify events without blocking
    let qp_prod = Arc::clone(&queue_pair);
    let core_prod = Arc::clone(&core);
    thread::spawn(move || {
        for res in rx {
            if !core_prod.is_real_time_enabled() {
                continue;
            }
            let Ok(event) = res else { continue };
            if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                continue;
            }

            let scanner = core_prod.build_scanner();
            let now = Instant::now();

            if core_prod.is_ransomware_shield_enabled() {
                for path in &event.paths {
                    if let Some(alert) = ransom_detector.record_event(path, now) {
                        core_prod.handle_ransomware_alert(alert);
                    }
                }
            }

            let (lock, cvar) = &*qp_prod;
            if let Ok(mut q) = lock.lock() {
                let mut added = false;
                for path in event.paths {
                    if !path.is_file() || is_partial_download(&path) {
                        continue;
                    }
                    if scanner.config().exclusions.is_excluded(&path) {
                        continue;
                    }
                    if path.starts_with(&scanner.config().quarantine_dir)
                        || path.starts_with(&scanner.config().log_dir)
                    {
                        continue;
                    }
                    if q.push(path, now) {
                        added = true;
                    }
                }
                if added {
                    cvar.notify_one();
                }
            }
        }
    });

    // Low-priority consumer thread: drains settled items cleanly
    let qp_cons = queue_pair;
    thread::spawn(move || {
        set_low_thread_priority();
        let (lock, cvar) = &*qp_cons;
        loop {
            let next_path = {
                let Ok(mut q) = lock.lock() else {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                };
                if q.is_empty() {
                    let _ = cvar.wait_timeout(q, Duration::from_secs(1));
                    continue;
                }
                q.pop_ready(Instant::now())
            };

            let Some(path) = next_path else {
                thread::sleep(Duration::from_millis(120));
                continue;
            };

            if !core.is_real_time_enabled() || !path.is_file() {
                continue;
            }

            let scanner = core.build_scanner();
            match scanner.assess_file(&path) {
                Ok(mut assessment) => {
                    // Download Protection: inspect Mark-of-the-Web for internet-originated executables
                    if is_high_risk_download_extension(&path) {
                        if let Some(zone) = read_zone_identifier(&path) {
                            if zone.is_from_internet() {
                                assessment.risk_score = assessment.risk_score.saturating_add(10);
                                assessment.reasons.push(format!(
                                    "Downloaded from Internet (ZoneId={}) (+10)",
                                    zone.zone_id
                                ));
                            }
                        }
                    }
                    let flagged = assessment.hash_match.is_some()
                        || !assessment.yara_matches.is_empty()
                        || assessment.risk_score >= scanner.config().risk_threshold;
                    if flagged {
                        let threat_name = if let Some(h) = &assessment.hash_match {
                            h.threat_name.clone()
                        } else if let Some(y) = assessment.yara_matches.first() {
                            format!("YARA.{}", y.rule_name)
                        } else {
                            format!("Heuristic.RiskScore{}", assessment.risk_score)
                        };
                        core.handle_realtime_threat(
                            &path,
                            &threat_name,
                            assessment.risk_score,
                            assessment.reasons,
                            assessment.sha256,
                        );
                    }
                }
                Err(e) => {
                    debug!(path = %path.display(), error = %e, "real-time scan skipped file");
                }
            }
        }
    });

    Some(watcher)
}
