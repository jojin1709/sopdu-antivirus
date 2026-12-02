//! Structured JSON and HTML security report export.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};
use crate::persistence::PersistenceItem;
use crate::quarantine::QuarantineMetadata;
use crate::scanner::ScanSummary;

/// Complete security posture & scan report for export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub generated_at: DateTime<Utc>,
    pub sopdu_version: String,
    pub real_time_enabled: bool,
    pub ransomware_shield_enabled: bool,
    pub usb_auto_scan_enabled: bool,
    pub signature_count: usize,
    pub yara_rules_count: usize,
    pub last_scan: Option<ScanSummary>,
    pub quarantine_items: Vec<QuarantineMetadata>,
    pub persistence_findings: Vec<PersistenceItem>,
}

/// Exports `report` as pretty-printed JSON to `path`.
pub fn export_report_json(report: &SecurityReport, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
    }
    let json = serde_json::to_string_pretty(report)
        .map_err(|e| EngineError::Config(format!("failed to serialize report: {e}")))?;
    fs::write(path, json).map_err(|e| EngineError::io(path, e))?;
    Ok(())
}

/// Exports `report` as a clean, calm blue/white HTML document to `path`.
pub fn export_report_html(report: &SecurityReport, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
    }

    let mut html = String::with_capacity(4096);
    let _ = writeln!(
        html,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
        <title>Sopdu Security Report</title>\
        <style>\
        body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#F5F7FA;color:#0F172A;margin:32px;}}\
        .card{{background:#FFF;border:1px solid #E2E8F0;border-radius:12px;padding:20px;margin-bottom:18px;}}\
        h1{{margin:0 0 4px 0;color:#0A84FF;}} .sub{{color:#64748B;margin-bottom:20px;}}\
        table{{width:100%;border-collapse:collapse;font-size:13px;}}\
        th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #E2E8F0;}}\
        th{{color:#64748B;font-weight:600;}}\
        </style></head><body>"
    );
    let _ = writeln!(
        html,
        "<h1>Sopdu Security Report</h1><div class=\"sub\">Guardian of your frontier. • Generated {} • v{}</div>",
        escape_html(&report.generated_at.to_rfc3339()),
        escape_html(&report.sopdu_version)
    );
    let _ = writeln!(
        html,
        "<div class=\"card\"><h2>Protection Status</h2>\
        <p>Real-Time: <b>{}</b> | Ransomware Shield: <b>{}</b> | USB Auto-Scan: <b>{}</b> | Signatures: <b>{}</b> | YARA Rules: <b>{}</b></p></div>",
        report.real_time_enabled,
        report.ransomware_shield_enabled,
        report.usb_auto_scan_enabled,
        report.signature_count,
        report.yara_rules_count
    );

    if let Some(scan) = &report.last_scan {
        let _ = writeln!(
            html,
            "<div class=\"card\"><h2>Last Scan Summary</h2>\
            <p>Scanned {} files ({} skipped) in {} ms — <b>{} threat(s)</b></p>",
            scan.scanned_files,
            scan.skipped_files,
            scan.duration_ms,
            scan.threats.len()
        );
        if !scan.threats.is_empty() {
            html.push_str("<table><tr><th>Threat</th><th>Score</th><th>Path</th></tr>");
            for t in &scan.threats {
                let _ = writeln!(
                    html,
                    "<tr><td>{}</td><td>{}/100</td><td>{}</td></tr>",
                    escape_html(&t.threat_name),
                    t.risk_score,
                    escape_html(&t.path.display().to_string())
                );
            }
            html.push_str("</table>");
        }
        html.push_str("</div>");
    }

    let _ = writeln!(
        html,
        "<div class=\"card\"><h2>Quarantine ({} item(s))</h2>",
        report.quarantine_items.len()
    );
    if !report.quarantine_items.is_empty() {
        html.push_str("<table><tr><th>Threat</th><th>Original Path</th><th>Date</th></tr>");
        for q in &report.quarantine_items {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&q.threat_name),
                escape_html(&q.original_path.display().to_string()),
                escape_html(&q.quarantined_at.to_rfc3339())
            );
        }
        html.push_str("</table>");
    }
    html.push_str("</div>");

    let _ = writeln!(
        html,
        "<div class=\"card\"><h2>Startup & Persistence Findings ({})</h2>",
        report.persistence_findings.len()
    );
    if !report.persistence_findings.is_empty() {
        html.push_str("<table><tr><th>Kind</th><th>Name</th><th>Score</th><th>Command</th></tr>");
        for p in &report.persistence_findings {
            let _ = writeln!(
                html,
                "<tr><td>{:?}</td><td>{}</td><td>{}/100</td><td>{}</td></tr>",
                p.kind,
                escape_html(&p.name),
                p.risk_score,
                escape_html(&p.command)
            );
        }
        html.push_str("</table>");
    }
    html.push_str("</div></body></html>");

    fs::write(path, html).map_err(|e| EngineError::io(path, e))?;
    Ok(())
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
