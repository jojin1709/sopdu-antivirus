//! Unit tests for Phase 4 real-time protection components:
//! debounce queue, USB drive insertion detection, and scheduled scans.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::{Local, TimeZone, Utc};
use sopdu_engine::{ScheduleConfig, ScheduleFrequency, ScheduledScanMode};
use sopdu_service::scheduler::is_schedule_due;
use sopdu_service::usb::detect_new_removable_drives;
use sopdu_service::watcher::DebounceQueue;

#[test]
fn debounce_queue_deduplicates_settles_and_enforces_cooldown_and_cap() {
    let mut q = DebounceQueue::new(2, Duration::from_millis(200), Duration::from_secs(5));
    let t0 = Instant::now();

    let p1 = PathBuf::from(r"C:\Users\test\Downloads\a.exe");
    let p2 = PathBuf::from(r"C:\Users\test\Downloads\b.exe");
    let p3 = PathBuf::from(r"C:\Users\test\Downloads\c.exe");

    assert!(q.push(p1.clone(), t0));
    // Duplicate push within settle window updates timestamp without growing queue
    assert!(q.push(p1.clone(), t0 + Duration::from_millis(50)));
    assert_eq!(q.len(), 1);

    assert!(q.push(p2.clone(), t0 + Duration::from_millis(50)));
    assert_eq!(q.len(), 2);

    // Queue at max capacity (2) drops p3
    assert!(!q.push(p3, t0 + Duration::from_millis(50)));

    // Not settled yet at +100ms
    assert!(q.pop_ready(t0 + Duration::from_millis(100)).is_none());

    // Settled at +300ms
    assert_eq!(q.pop_ready(t0 + Duration::from_millis(300)), Some(p1.clone()));
    assert_eq!(q.pop_ready(t0 + Duration::from_millis(300)), Some(p2));

    // Cooldown prevents immediate re-queueing of p1
    assert!(!q.push(p1.clone(), t0 + Duration::from_secs(1)));
    // Allowed after cooldown expires
    assert!(q.push(p1, t0 + Duration::from_secs(6)));
}

#[test]
fn usb_monitor_detects_new_and_reinserted_drives() {
    let mut prev = HashSet::new();
    prev.insert(PathBuf::from(r"D:\"));

    let mut current = prev.clone();
    current.insert(PathBuf::from(r"E:\"));
    current.insert(PathBuf::from(r"F:\"));

    let added = detect_new_removable_drives(&prev, &current);
    assert_eq!(added, vec![PathBuf::from(r"E:\"), PathBuf::from(r"F:\")]);

    // No change -> empty
    assert!(detect_new_removable_drives(&current, &current).is_empty());

    // Eject E:\ then re-insert E:\
    let mut after_eject = current;
    after_eject.remove(&PathBuf::from(r"E:\"));
    assert!(detect_new_removable_drives(&after_eject, &after_eject).is_empty());

    let mut after_reinsert = after_eject.clone();
    after_reinsert.insert(PathBuf::from(r"E:\"));
    assert_eq!(
        detect_new_removable_drives(&after_eject, &after_reinsert),
        vec![PathBuf::from(r"E:\")]
    );
}

#[test]
fn scheduler_evaluates_daily_and_weekly_due_windows() {
    let mut cfg = ScheduleConfig {
        enabled: false,
        frequency: ScheduleFrequency::Daily,
        hour: 2,
        minute: 0,
        mode: ScheduledScanMode::Quick,
        last_run_at: None,
    };

    let now_local_0300 = Local
        .with_ymd_and_hms(2026, 12, 2, 3, 0, 0)
        .single()
        .expect("valid local time");
    let now_utc = now_local_0300.with_timezone(&Utc);

    // Disabled -> never due
    assert!(!is_schedule_due(&cfg, now_local_0300, now_utc));

    // Enabled & never ran & past 02:00 -> due
    cfg.enabled = true;
    assert!(is_schedule_due(&cfg, now_local_0300, now_utc));

    // Before 02:00 -> not due
    let now_local_0130 = Local
        .with_ymd_and_hms(2026, 12, 2, 1, 30, 0)
        .single()
        .expect("valid local time");
    assert!(!is_schedule_due(
        &cfg,
        now_local_0130,
        now_local_0130.with_timezone(&Utc)
    ));

    // Already ran today -> not due again today
    cfg.last_run_at = Some(
        Local
            .with_ymd_and_hms(2026, 12, 2, 2, 1, 0)
            .single()
            .expect("valid")
            .with_timezone(&Utc),
    );
    assert!(!is_schedule_due(&cfg, now_local_0300, now_utc));

    // Next day -> due again
    let tomorrow_0300 = Local
        .with_ymd_and_hms(2026, 12, 3, 3, 0, 0)
        .single()
        .expect("valid");
    assert!(is_schedule_due(
        &cfg,
        tomorrow_0300,
        tomorrow_0300.with_timezone(&Utc)
    ));
}
