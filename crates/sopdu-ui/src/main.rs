#![windows_subsystem = "windows"]
//! `sopdu-ui` — Unprivileged Slint desktop application for Sopdu.
//!
//! Communicates with `sopdu-service` exclusively over the Windows named pipe
//! using `sopdu-ipc` types. Closing the UI leaves real-time protection running.

mod ipc_client;
mod toast;
mod tray;

use std::time::Duration;

use slint::{Timer, TimerMode};
use sopdu_ipc::{ClientRequest, ScanModeDto};

slint::include_modules!();

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    let cmd_tx = ipc_client::start_ipc_client(ui.as_weak());

    {
        let tx = cmd_tx.clone();
        ui.on_start_quick_scan(move || {
            let _ = tx.send(ClientRequest::StartScan {
                mode: ScanModeDto::Quick,
            });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_start_full_scan(move || {
            let _ = tx.send(ClientRequest::StartScan {
                mode: ScanModeDto::Full,
            });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_start_custom_scan(move |path| {
            let trimmed = path.trim().to_string();
            if !trimmed.is_empty() {
                let _ = tx.send(ClientRequest::StartScan {
                    mode: ScanModeDto::Custom(vec![trimmed]),
                });
            }
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_pause_scan(move || {
            let _ = tx.send(ClientRequest::PauseScan);
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_resume_scan(move || {
            let _ = tx.send(ClientRequest::ResumeScan);
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_cancel_scan(move || {
            let _ = tx.send(ClientRequest::CancelScan);
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_toggle_real_time(move |enabled| {
            let _ = tx.send(ClientRequest::SetRealTimeProtection { enabled });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_toggle_usb_auto_scan(move |enabled| {
            let _ = tx.send(ClientRequest::SetUsbAutoScan { enabled });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_toggle_ransomware_shield(move |enabled| {
            let _ = tx.send(ClientRequest::SetRansomwareShield { enabled });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_scan_persistence(move || {
            let _ = tx.send(ClientRequest::ScanPersistence);
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_export_report(move |path, html| {
            let trimmed = path.trim().to_string();
            if !trimmed.is_empty() {
                let _ = tx.send(ClientRequest::ExportReport {
                    path: trimmed,
                    html,
                });
            }
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_toggle_schedule(move |enabled| {
            let _ = tx.send(ClientRequest::UpdateSchedule {
                enabled,
                daily: true,
                hour: 2,
                minute: 0,
            });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_save_exclusions(move |paths_str, exts_str| {
            let paths = paths_str
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let extensions = exts_str
                .split(',')
                .map(|s| s.trim().trim_start_matches('.').to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let _ = tx.send(ClientRequest::UpdateExclusions { paths, extensions });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_refresh_quarantine(move || {
            let _ = tx.send(ClientRequest::ListQuarantine);
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_restore_quarantine(move |id| {
            let _ = tx.send(ClientRequest::RestoreQuarantine { id: id.to_string() });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_delete_quarantine(move |id| {
            let _ = tx.send(ClientRequest::DeleteQuarantine { id: id.to_string() });
        });
    }
    {
        let tx = cmd_tx.clone();
        ui.on_refresh_history(move || {
            let _ = tx.send(ClientRequest::GetHistory);
        });
    }

    // System tray polling timer
    let tray_handles = tray::create_tray();
    let tray_timer = Timer::default();
    if let Some(handles) = tray_handles {
        let ui_weak = ui.as_weak();
        let tx_tray = cmd_tx;
        tray_timer.start(TimerMode::Repeated, Duration::from_millis(120), move || {
            if let Some(action) = tray::poll_tray_action(&handles) {
                match action {
                    tray::TrayAction::OpenWindow => {
                        if let Some(win) = ui_weak.upgrade() {
                            let _ = win.show();
                        }
                    }
                    tray::TrayAction::QuickScan => {
                        if let Some(win) = ui_weak.upgrade() {
                            win.set_active_tab(1);
                            let _ = win.show();
                        }
                        let _ = tx_tray.send(ClientRequest::StartScan {
                            mode: ScanModeDto::Quick,
                        });
                    }
                    tray::TrayAction::QuitUi => {
                        let _ = slint::quit_event_loop();
                    }
                }
            }
        });
    }

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::ipc_client::format_bytes;

    #[test]
    fn byte_formatter_formats_b_kb_mb() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
    }
}
