//! System tray icon and menu for Sopdu UI.

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// Identifiers for tray menu actions.
pub struct TrayHandles {
    pub _tray: TrayIcon,
    pub open_id: MenuId,
    pub quick_scan_id: MenuId,
    pub quit_id: MenuId,
}

/// Actions triggered from the system tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenWindow,
    QuickScan,
    QuitUi,
}

/// Creates the Windows system tray icon with a calm-blue shield graphic.
pub fn create_tray() -> Option<TrayHandles> {
    let menu = Menu::new();
    let open_item = MenuItem::new("Open Sopdu", true, None);
    let scan_item = MenuItem::new("Quick Scan", true, None);
    let quit_item = MenuItem::new("Quit UI (Protection keeps running)", true, None);

    let open_id = open_item.id().clone();
    let quick_scan_id = scan_item.id().clone();
    let quit_id = quit_item.id().clone();

    let _ = menu.append(&open_item);
    let _ = menu.append(&scan_item);
    let _ = menu.append(&quit_item);

    let icon = build_shield_icon().ok()?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Sopdu — Guardian of your frontier.")
        .with_icon(icon)
        .build()
        .ok()?;

    Some(TrayHandles {
        _tray: tray,
        open_id,
        quick_scan_id,
        quit_id,
    })
}

/// Polls pending tray menu or icon click events without blocking.
pub fn poll_tray_action(handles: &TrayHandles) -> Option<TrayAction> {
    if let Ok(ev) = MenuEvent::receiver().try_recv() {
        if ev.id == handles.open_id {
            return Some(TrayAction::OpenWindow);
        } else if ev.id == handles.quick_scan_id {
            return Some(TrayAction::QuickScan);
        } else if ev.id == handles.quit_id {
            return Some(TrayAction::QuitUi);
        }
    }
    if let Ok(TrayIconEvent::DoubleClick { .. }) = TrayIconEvent::receiver().try_recv() {
        return Some(TrayAction::OpenWindow);
    }
    None
}

/// Generates a crisp 16x16 RGBA calm-blue shield icon in memory.
fn build_shield_icon() -> Result<Icon, tray_icon::BadIcon> {
    let size = 16usize;
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 - 7.5).abs();
            let in_shield = if y < 2 {
                false
            } else if y < 9 {
                dx <= 5.5
            } else {
                let taper = (y - 8) as f32 * 0.85;
                dx <= (5.5 - taper).max(0.0)
            };
            if in_shield {
                let idx = (y * size + x) * 4;
                rgba[idx] = 10; // R (#0A84FF)
                rgba[idx + 1] = 132; // G
                rgba[idx + 2] = 255; // B
                rgba[idx + 3] = 255; // A
            }
        }
    }
    Icon::from_rgba(rgba, size as u32, size as u32)
}
