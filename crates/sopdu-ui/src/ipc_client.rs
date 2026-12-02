//! Background named-pipe IPC client connecting `sopdu-ui` to `sopdu-service`.

use std::fs::{File, OpenOptions};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use slint::{ModelRc, SharedString, VecModel, Weak};
use sopdu_ipc::{
    read_frame, write_frame, ClientRequest, ProtectionStateDto, QuarantineItemDto,
    ServiceMessage, PIPE_NAME,
};

use crate::toast::show_toast;
use crate::{AppWindow, HistoryRow, PersistenceRow, QuarantineRow};

/// Spawns the background IPC command & event-subscription threads.
/// Returns a sender for dispatching [`ClientRequest`]s from UI callbacks.
pub fn start_ipc_client(ui_weak: Weak<AppWindow>) -> mpsc::Sender<ClientRequest> {
    let (cmd_tx, cmd_rx) = mpsc::channel::<ClientRequest>();

    // Command/RPC thread
    let ui_cmd = ui_weak.clone();
    thread::spawn(move || {
        let mut pipe: Option<File> = None;
        for req in cmd_rx {
            if pipe.is_none() {
                pipe = connect_pipe();
            }
            let Some(stream) = pipe.as_mut() else {
                set_connected(&ui_cmd, false);
                continue;
            };
            if write_frame(stream, &req).is_err() {
                pipe = None;
                set_connected(&ui_cmd, false);
                continue;
            }
            match read_frame::<_, ServiceMessage>(stream) {
                Ok(msg) => {
                    set_connected(&ui_cmd, true);
                    apply_service_message(&ui_cmd, msg);
                }
                Err(_) => {
                    pipe = None;
                    set_connected(&ui_cmd, false);
                }
            }
        }
    });

    // Live event subscription thread (auto-reconnects if service restarts)
    let ui_ev = ui_weak;
    let cmd_tx_init = cmd_tx.clone();
    thread::spawn(move || loop {
        let Some(mut stream) = connect_pipe() else {
            set_connected(&ui_ev, false);
            thread::sleep(Duration::from_secs(2));
            continue;
        };

        if write_frame(&mut stream, &ClientRequest::Subscribe).is_err() {
            set_connected(&ui_ev, false);
            thread::sleep(Duration::from_secs(2));
            continue;
        }

        set_connected(&ui_ev, true);
        let _ = cmd_tx_init.send(ClientRequest::GetStatus);
        let _ = cmd_tx_init.send(ClientRequest::GetConfig);
        let _ = cmd_tx_init.send(ClientRequest::ListQuarantine);
        let _ = cmd_tx_init.send(ClientRequest::GetHistory);

        loop {
            match read_frame::<_, ServiceMessage>(&mut stream) {
                Ok(msg) => apply_service_message(&ui_ev, msg),
                Err(_) => {
                    set_connected(&ui_ev, false);
                    break;
                }
            }
        }

        thread::sleep(Duration::from_secs(2));
    });

    cmd_tx
}

fn connect_pipe() -> Option<File> {
    OpenOptions::new().read(true).write(true).open(PIPE_NAME).ok()
}

fn set_connected(ui_weak: &Weak<AppWindow>, connected: bool) {
    let weak = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_service_connected(connected);
            if !connected {
                ui.set_protection_state(1);
                ui.set_status_banner(SharedString::from(
                    "Service offline — start SopduService to enable protection",
                ));
            }
        }
    });
}

/// Maps incoming [`ServiceMessage`]s onto the Slint [`AppWindow`] properties
/// and triggers toast notifications for threats and completed scans.
pub fn apply_service_message(ui_weak: &Weak<AppWindow>, msg: ServiceMessage) {
    match msg {
        ServiceMessage::Status(st) => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    let state_int = match st.protection_state {
                        ProtectionStateDto::Protected => 0,
                        ProtectionStateDto::AtRisk => 1,
                        ProtectionStateDto::Scanning => 2,
                    };
                    ui.set_protection_state(state_int);
                    ui.set_real_time_enabled(st.real_time_enabled);
                    ui.set_quarantine_count(st.quarantine_count as i32);
                    ui.set_signature_count(st.signature_count as i32);
                    ui.set_yara_rules_count(st.yara_rules_count as i32);
                    ui.set_threats_total(st.threats_detected_total as i32);
                    let last_scan_str = match st.last_scan_at {
                        Some(dt) => format!("Last scan: {}", dt.format("%Y-%m-%d %H:%M UTC")),
                        None => "Last scan: Not yet run".to_string(),
                    };
                    ui.set_last_scan_label(SharedString::from(last_scan_str));
                    ui.set_status_banner(SharedString::from(if st.real_time_enabled {
                        "All real-time shields active"
                    } else {
                        "Real-time protection is turned off"
                    }));
                    if let Some(scan) = st.active_scan {
                        ui.set_scan_active(scan.scanning);
                        ui.set_scan_paused(scan.paused);
                        ui.set_scan_progress(scan.progress_percent);
                        ui.set_scan_current_file(SharedString::from(scan.current_file));
                        ui.set_scan_files_done(scan.scanned as i32);
                        ui.set_scan_files_total(scan.total as i32);
                        ui.set_scan_threats_found(scan.threats_found as i32);
                    }
                }
            });
        }
        ServiceMessage::ScanProgress(p) => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_protection_state(2);
                    ui.set_scan_active(p.scanning);
                    ui.set_scan_paused(p.paused);
                    ui.set_scan_progress(p.progress_percent);
                    ui.set_scan_current_file(SharedString::from(p.current_file));
                    ui.set_scan_files_done(p.scanned as i32);
                    ui.set_scan_files_total(p.total as i32);
                    ui.set_scan_threats_found(p.threats_found as i32);
                }
            });
        }
        ServiceMessage::ThreatDetected(t) => {
            show_toast(
                "Sopdu Threat Detected",
                &format!("{} (risk {}/100) at {}", t.threat_name, t.risk_score, t.path),
            );
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_threats_total(ui.get_threats_total() + 1);
                    if t.quarantined_id.is_some() {
                        ui.set_quarantine_count(ui.get_quarantine_count() + 1);
                    }
                }
            });
        }
        ServiceMessage::ScanCompleted(summary) => {
            show_toast(
                "Sopdu Scan Complete",
                &format!(
                    "Scanned {} files — {} threat(s) found.",
                    summary.scanned_files, summary.threats_found
                ),
            );
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_scan_active(false);
                    ui.set_scan_paused(false);
                    ui.set_scan_progress(if summary.cancelled { 0.0 } else { 100.0 });
                    ui.set_scan_current_file(SharedString::from(if summary.cancelled {
                        "Scan cancelled"
                    } else {
                        "Scan completed"
                    }));
                    ui.set_protection_state(if ui.get_real_time_enabled() { 0 } else { 1 });
                }
            });
        }
        ServiceMessage::QuarantineList(items) => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_quarantine_count(items.len() as i32);
                    let rows: Vec<QuarantineRow> = items.iter().map(map_quarantine_row).collect();
                    ui.set_quarantine_items(ModelRc::new(VecModel::from(rows)));
                }
            });
        }
        ServiceMessage::QuarantineRestored { .. } | ServiceMessage::QuarantineDeleted { .. } => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.invoke_refresh_quarantine();
                }
            });
        }
        ServiceMessage::HistoryList(entries) => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    let rows: Vec<HistoryRow> = entries
                        .into_iter()
                        .map(|e| HistoryRow {
                            timestamp: SharedString::from(e.timestamp.format("%Y-%m-%d %H:%M:%S").to_string()),
                            kind: SharedString::from(e.kind),
                            summary: SharedString::from(e.summary),
                            threats_count: e.threats_count as i32,
                        })
                        .collect();
                    ui.set_history_items(ModelRc::new(VecModel::from(rows)));
                }
            });
        }
        ServiceMessage::Config(cfg) => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_real_time_enabled(cfg.real_time_protection);
                    ui.set_usb_auto_scan_enabled(cfg.usb_auto_scan);
                    ui.set_ransomware_shield_enabled(cfg.ransomware_shield);
                    ui.set_schedule_enabled(cfg.schedule_enabled);
                    ui.set_excluded_paths_text(SharedString::from(cfg.excluded_paths.join(", ")));
                    ui.set_excluded_exts_text(SharedString::from(cfg.excluded_extensions.join(", ")));
                }
            });
        }
        ServiceMessage::PersistenceResults(items) => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_tools_status(SharedString::from(format!(
                        "Found {} persistence item(s)",
                        items.len()
                    )));
                    let rows: Vec<PersistenceRow> = items
                        .into_iter()
                        .map(|p| PersistenceRow {
                            kind: SharedString::from(p.kind),
                            name: SharedString::from(p.name),
                            command: SharedString::from(p.command),
                            risk_score: p.risk_score as i32,
                        })
                        .collect();
                    ui.set_persistence_items(ModelRc::new(VecModel::from(rows)));
                }
            });
        }
        ServiceMessage::ReportExported { path } => {
            let weak = ui_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_tools_status(SharedString::from(format!("Exported: {path}")));
                }
            });
        }
        ServiceMessage::Pong
        | ServiceMessage::Ack { .. }
        | ServiceMessage::Error { .. } => {}
    }
}

pub fn map_quarantine_row(item: &QuarantineItemDto) -> QuarantineRow {
    QuarantineRow {
        id: SharedString::from(&item.id),
        threat_name: SharedString::from(&item.threat_name),
        original_path: SharedString::from(&item.original_path),
        quarantined_at: SharedString::from(item.quarantined_at.format("%Y-%m-%d %H:%M:%S").to_string()),
        size_label: SharedString::from(format_bytes(item.original_size)),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}
