//! Windows startup and persistence scanner (Registry Run/RunOnce keys,
//! Startup folder, Scheduled Tasks, and Windows Services).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::scanner::Scanner;

/// Category of Windows persistence mechanism.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceKind {
    RegistryRunKey,
    StartupFolder,
    ScheduledTask,
    WindowsService,
}

/// A discovered startup or persistence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceItem {
    pub kind: PersistenceKind,
    pub location: String,
    pub name: String,
    pub command: String,
    pub executable_path: Option<PathBuf>,
    pub risk_score: u8,
    pub reasons: Vec<String>,
}

const RUN_KEYS: &[&str] = &[
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
];

/// Scans Registry Run keys, Startup folder, Scheduled Tasks, and Windows Services.
/// Optionally runs `scanner` against discovered executables on disk.
pub fn scan_persistence(scanner: Option<&Scanner>) -> Vec<PersistenceItem> {
    let mut items = Vec::new();

    for key in RUN_KEYS {
        if let Ok(out) = Command::new("reg").args(["query", key]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                items.extend(parse_reg_run_output(key, &text));
            }
        }
    }

    if let Ok(appdata) = std::env::var("APPDATA") {
        let startup = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if let Ok(entries) = fs::read_dir(&startup) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown")
                        .to_string();
                    items.push(PersistenceItem {
                        kind: PersistenceKind::StartupFolder,
                        location: startup.display().to_string(),
                        name,
                        command: p.display().to_string(),
                        executable_path: Some(p),
                        risk_score: 0,
                        reasons: Vec::new(),
                    });
                }
            }
        }
    }

    if let Ok(out) = Command::new("schtasks")
        .args(["/query", "/fo", "CSV", "/nh"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            items.extend(parse_schtasks_csv(&text));
        }
    }

    if let Ok(out) = Command::new("sc")
        .args(["query", "type=", "service", "state=", "all"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            items.extend(parse_sc_query_output(&text));
        }
    }

    for item in &mut items {
        score_persistence_item(item, scanner);
    }

    items
}

/// Parses `reg query <key>` output into [`PersistenceItem`]s.
pub fn parse_reg_run_output(hive_key: &str, output: &str) -> Vec<PersistenceItem> {
    let mut items = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
            continue;
        }
        // Format: <Name>    REG_SZ|REG_EXPAND_SZ    <Command>
        let mut parts = trimmed.splitn(3, "    ");
        let Some(name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(_reg_type) = parts.next() else {
            continue;
        };
        let command = parts.next().map(str::trim).unwrap_or("").to_string();
        if command.is_empty() {
            continue;
        }
        let executable_path = extract_executable_path(&command);
        items.push(PersistenceItem {
            kind: PersistenceKind::RegistryRunKey,
            location: hive_key.to_string(),
            name: name.to_string(),
            command,
            executable_path,
            risk_score: 0,
            reasons: Vec::new(),
        });
    }
    items
}

/// Parses `schtasks /query /fo CSV /nh` output into [`PersistenceItem`]s.
pub fn parse_schtasks_csv(output: &str) -> Vec<PersistenceItem> {
    let mut items = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .split("\",\"")
            .map(|c| c.trim_matches('"'))
            .collect();
        if cols.is_empty() {
            continue;
        }
        let task_name = cols[0].trim();
        if task_name.is_empty() || task_name == "TaskName" {
            continue;
        }
        let status = cols.get(2).copied().unwrap_or("");
        items.push(PersistenceItem {
            kind: PersistenceKind::ScheduledTask,
            location: "Task Scheduler".to_string(),
            name: task_name.to_string(),
            command: status.to_string(),
            executable_path: None,
            risk_score: 0,
            reasons: Vec::new(),
        });
    }
    items
}

/// Parses `sc query` output into [`PersistenceItem`]s.
pub fn parse_sc_query_output(output: &str) -> Vec<PersistenceItem> {
    let mut items = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_state = String::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SERVICE_NAME:") {
            if let Some(name) = current_name.take() {
                items.push(PersistenceItem {
                    kind: PersistenceKind::WindowsService,
                    location: "SCM".to_string(),
                    name,
                    command: current_state.clone(),
                    executable_path: None,
                    risk_score: 0,
                    reasons: Vec::new(),
                });
            }
            current_name = Some(rest.trim().to_string());
            current_state.clear();
        } else if let Some(rest) = trimmed.strip_prefix("STATE") {
            current_state = rest.trim_start_matches(':').trim().to_string();
        }
    }

    if let Some(name) = current_name {
        items.push(PersistenceItem {
            kind: PersistenceKind::WindowsService,
            location: "SCM".to_string(),
            name,
            command: current_state,
            executable_path: None,
            risk_score: 0,
            reasons: Vec::new(),
        });
    }

    items
}

/// Extracts a probable executable path from a quoted or unquoted Windows command line.
pub fn extract_executable_path(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let candidate = &rest[..end];
        if !candidate.is_empty() {
            return Some(PathBuf::from(candidate));
        }
        return None;
    }
    let first = trimmed.split_whitespace().next()?;
    Some(PathBuf::from(first))
}

fn score_persistence_item(item: &mut PersistenceItem, scanner: Option<&Scanner>) {
    let cmd_lower = item.command.to_ascii_lowercase();
    let mut score: u32 = 0;

    if cmd_lower.contains("\\temp\\") || cmd_lower.contains("\\appdata\\local\\temp\\") {
        score += 30;
        item.reasons
            .push("Launches from a temporary directory (+30)".to_string());
    }
    if cmd_lower.contains("-encodedcommand") || cmd_lower.contains(" -enc ") {
        score += 55;
        item.reasons
            .push("Contains encoded PowerShell command flag (+55)".to_string());
    }

    if let (Some(sc), Some(exe)) = (scanner, item.executable_path.as_ref()) {
        if Path::new(exe).is_file() {
            if let Ok(assessment) = sc.assess_file(exe) {
                score = score.max(u32::from(assessment.risk_score));
                item.reasons.extend(assessment.reasons);
            }
        }
    }

    item.risk_score = score.min(100) as u8;
}
