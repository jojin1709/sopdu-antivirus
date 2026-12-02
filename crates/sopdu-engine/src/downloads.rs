//! Download protection: partial-download filtering, Mark-of-the-Web (MOTW)
//! `Zone.Identifier` inspection, and high-risk downloaded file classification.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Browser temporary/partial download extensions that should settle before scanning.
const PARTIAL_DOWNLOAD_EXTS: &[&str] = &["crdownload", "part", "tmp", "download", "opdownload"];

/// Executable/script extensions considered high-risk when originating from the Internet.
const HIGH_RISK_DOWNLOAD_EXTS: &[&str] = &[
    "exe", "dll", "msi", "msix", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "scr",
    "pif", "lnk", "iso", "img",
];

/// Parsed Windows Mark-of-the-Web (`Zone.Identifier` ADS) metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneIdentifier {
    /// Windows security zone (`3` = Internet, `4` = Restricted Sites).
    pub zone_id: u32,
    pub referrer_url: Option<String>,
    pub host_url: Option<String>,
}

impl ZoneIdentifier {
    /// Returns `true` if the file originated from the Internet (`ZoneId >= 3`).
    pub fn is_from_internet(&self) -> bool {
        self.zone_id >= 3
    }
}

/// Returns `true` if `path` looks like an in-progress browser download.
pub fn is_partial_download(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    PARTIAL_DOWNLOAD_EXTS.iter().any(|p| *p == lower)
}

/// Returns `true` if `path` has an executable or script extension commonly abused in drive-by downloads.
pub fn is_high_risk_download_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    HIGH_RISK_DOWNLOAD_EXTS.iter().any(|e| *e == lower)
}

/// Parses the contents of a Windows `Zone.Identifier` Alternate Data Stream.
pub fn parse_zone_identifier(content: &str) -> Option<ZoneIdentifier> {
    let mut zone_id: Option<u32> = None;
    let mut referrer_url = None;
    let mut host_url = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "ZoneId" => {
                    zone_id = v.trim().parse::<u32>().ok();
                }
                "ReferrerUrl" => {
                    let val = v.trim();
                    if !val.is_empty() {
                        referrer_url = Some(val.to_string());
                    }
                }
                "HostUrl" => {
                    let val = v.trim();
                    if !val.is_empty() {
                        host_url = Some(val.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    zone_id.map(|id| ZoneIdentifier {
        zone_id: id,
        referrer_url,
        host_url,
    })
}

/// Attempts to read `<path>:Zone.Identifier` on Windows, returning `None` if absent.
pub fn read_zone_identifier(path: &Path) -> Option<ZoneIdentifier> {
    let ads_path = format!("{}:Zone.Identifier", path.display());
    let content = fs::read_to_string(ads_path).ok()?;
    parse_zone_identifier(&content)
}
