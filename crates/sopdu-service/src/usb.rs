//! USB / removable drive insertion monitor for automatic scanning.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use sopdu_ipc::ScanModeDto;
use tracing::info;
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

use crate::state::ServiceCore;
use crate::watcher::set_low_thread_priority;

/// Windows `DRIVE_REMOVABLE` constant returned by `GetDriveTypeW`.
const DRIVE_REMOVABLE_TYPE: u32 = 2;

/// Returns all currently mounted removable drive roots (`D:\`..`Z:\`).
pub fn list_removable_drives() -> HashSet<PathBuf> {
    let mut drives = HashSet::new();
    for letter in b'D'..=b'Z' {
        let root_str = format!("{}:\\", letter as char);
        let wide: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
        let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if drive_type == DRIVE_REMOVABLE_TYPE {
            let p = PathBuf::from(&root_str);
            if p.exists() {
                drives.insert(p);
            }
        }
    }
    drives
}

/// Computes newly inserted removable drives by comparing `prev` and `current` drive sets.
pub fn detect_new_removable_drives(
    prev: &HashSet<PathBuf>,
    current: &HashSet<PathBuf>,
) -> Vec<PathBuf> {
    let mut added: Vec<PathBuf> = current.difference(prev).cloned().collect();
    added.sort();
    added
}

/// Spawns a low-priority background thread that polls for USB/removable drive
/// insertion every 3 seconds and triggers a custom scan on new drives.
pub fn start_usb_monitor(core: Arc<ServiceCore>) {
    thread::spawn(move || {
        set_low_thread_priority();
        let mut known = list_removable_drives();
        info!(count = known.len(), "USB auto-scan monitor started");

        loop {
            thread::sleep(Duration::from_secs(3));
            if !core.is_real_time_enabled() || !core.is_usb_auto_scan_enabled() {
                known = list_removable_drives();
                continue;
            }

            let current = list_removable_drives();
            let newly_inserted = detect_new_removable_drives(&known, &current);
            known = current;

            if !newly_inserted.is_empty() {
                let paths: Vec<String> = newly_inserted
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                info!(?paths, "removable drive inserted; starting USB auto-scan");
                core.trigger_background_scan(ScanModeDto::Custom(paths), "UsbAutoScan");
            }
        }
    });
}
