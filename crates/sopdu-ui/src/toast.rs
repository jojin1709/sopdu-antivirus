//! Windows native toast notifications via `winrt-notification`.

use winrt_notification::{Duration, Sound, Toast};

/// Sends a Windows toast notification (best-effort; never panics if unavailable).
pub fn show_toast(title: &str, body: &str) {
    let _ = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(title)
        .text1(body)
        .sound(Some(Sound::Default))
        .duration(Duration::Short)
        .show();
}
