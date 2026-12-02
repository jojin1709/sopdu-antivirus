//! Low-CPU scheduled scan runner.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::{DateTime, Datelike, Local, Timelike, Utc};
use sopdu_engine::{ScheduleConfig, ScheduleFrequency, ScheduledScanMode};
use sopdu_ipc::ScanModeDto;
use tracing::info;

use crate::state::ServiceCore;
use crate::watcher::set_low_thread_priority;

/// Determines whether a scheduled scan should run now based on `schedule`,
/// `now_local`, and `now_utc`.
pub fn is_schedule_due(
    schedule: &ScheduleConfig,
    now_local: DateTime<Local>,
    now_utc: DateTime<Utc>,
) -> bool {
    if !schedule.enabled {
        return false;
    }

    let target_hour = u32::from(schedule.hour.min(23));
    let target_min = u32::from(schedule.minute.min(59));

    if now_local.hour() < target_hour
        || (now_local.hour() == target_hour && now_local.minute() < target_min)
    {
        return false;
    }

    let Some(last) = schedule.last_run_at else {
        return true;
    };

    let last_local = last.with_timezone(&Local);
    match schedule.frequency {
        ScheduleFrequency::Daily => last_local.date_naive() < now_local.date_naive(),
        ScheduleFrequency::Weekly => {
            now_utc.signed_duration_since(last).num_days() >= 7
                && last_local.iso_week() != now_local.iso_week()
        }
    }
}

/// Spawns a low-priority background thread that checks every 30 seconds whether
/// a scheduled scan is due.
pub fn start_scheduler(core: Arc<ServiceCore>) {
    thread::spawn(move || {
        set_low_thread_priority();
        info!("scheduled scan runner started");

        loop {
            thread::sleep(Duration::from_secs(30));
            let schedule = core.schedule_config();
            let now_local = Local::now();
            let now_utc = Utc::now();

            if is_schedule_due(&schedule, now_local, now_utc) {
                let mode = match schedule.mode {
                    ScheduledScanMode::Quick => ScanModeDto::Quick,
                    ScheduledScanMode::Full => ScanModeDto::Full,
                };
                info!(?mode, "scheduled scan is due; launching");
                if core.trigger_background_scan(mode, "ScheduledScan") {
                    core.mark_schedule_ran(now_utc);
                }
            }
        }
    });
}
