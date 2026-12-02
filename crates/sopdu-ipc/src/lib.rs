//! `sopdu-ipc` — Shared `serde` message types and length-prefixed JSON framing
//! for named-pipe communication between `sopdu-ui` and `sopdu-service`.

use std::io::{self, Read, Write};

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Protocol version identifier for named-pipe communication.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default Windows named pipe path hosted by `sopdu-service`.
pub const PIPE_NAME: &str = r"\\.\pipe\SopduService";

/// Maximum allowed IPC frame payload size (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Requested scan mode over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanModeDto {
    Quick,
    Full,
    Custom(Vec<String>),
}

/// Overall protection status shown on the Dashboard shield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtectionStateDto {
    Protected,
    AtRisk,
    Scanning,
}

/// Live scan progress snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanProgressDto {
    pub scanning: bool,
    pub paused: bool,
    pub mode: ScanModeDto,
    pub current_file: String,
    pub scanned: usize,
    pub total: usize,
    pub threats_found: usize,
    pub progress_percent: f32,
}

/// Overall service status snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceStatusDto {
    pub protocol_version: u32,
    pub protection_state: ProtectionStateDto,
    pub real_time_enabled: bool,
    pub active_scan: Option<ScanProgressDto>,
    pub quarantine_count: usize,
    pub signature_count: usize,
    pub yara_rules_count: usize,
    pub threats_detected_total: usize,
    pub last_scan_at: Option<DateTime<Utc>>,
}

/// Threat finding emitted during a scan or real-time detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatDto {
    pub path: String,
    pub threat_name: String,
    pub risk_score: u8,
    pub reasons: Vec<String>,
    pub sha256: String,
    pub quarantined_id: Option<String>,
}

/// Summary emitted when a scan completes or is cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummaryDto {
    pub mode: ScanModeDto,
    pub total_files: usize,
    pub scanned_files: usize,
    pub skipped_files: usize,
    pub threats_found: usize,
    pub cancelled: bool,
    pub duration_ms: u64,
}

/// Quarantined item metadata returned to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItemDto {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
    pub original_size: u64,
}

/// Historical scan or detection event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntryDto {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub summary: String,
    pub threats_count: usize,
}

/// Startup/persistence finding returned by `ScanPersistence`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceItemDto {
    pub kind: String,
    pub location: String,
    pub name: String,
    pub command: String,
    pub risk_score: u8,
}

/// Service configuration subset exposed to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDto {
    pub real_time_protection: bool,
    pub usb_auto_scan: bool,
    pub ransomware_shield: bool,
    pub schedule_enabled: bool,
    pub schedule_daily: bool,
    pub schedule_hour: u8,
    pub schedule_minute: u8,
    pub max_file_size_bytes: u64,
    pub risk_threshold: u8,
    pub excluded_paths: Vec<String>,
    pub excluded_extensions: Vec<String>,
}

/// Requests sent from `sopdu-ui` to `sopdu-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientRequest {
    Ping,
    Subscribe,
    GetStatus,
    StartScan { mode: ScanModeDto },
    PauseScan,
    ResumeScan,
    CancelScan,
    SetRealTimeProtection { enabled: bool },
    SetUsbAutoScan { enabled: bool },
    SetRansomwareShield { enabled: bool },
    UpdateSchedule {
        enabled: bool,
        daily: bool,
        hour: u8,
        minute: u8,
    },
    ListQuarantine,
    RestoreQuarantine { id: String },
    DeleteQuarantine { id: String },
    ScanPersistence,
    ExportReport { path: String, html: bool },
    GetHistory,
    GetConfig,
    UpdateExclusions {
        paths: Vec<String>,
        extensions: Vec<String>,
    },
}

/// Responses and live events sent from `sopdu-service` to `sopdu-ui`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ServiceMessage {
    Pong,
    Status(ServiceStatusDto),
    ScanProgress(ScanProgressDto),
    ThreatDetected(ThreatDto),
    ScanCompleted(ScanSummaryDto),
    QuarantineList(Vec<QuarantineItemDto>),
    QuarantineRestored { id: String, restored_path: String },
    QuarantineDeleted { id: String },
    PersistenceResults(Vec<PersistenceItemDto>),
    ReportExported { path: String },
    HistoryList(Vec<HistoryEntryDto>),
    Config(ConfigDto),
    Ack { message: String },
    Error { message: String },
}

/// Encodes a serializable message into a 4-byte little-endian length-prefixed JSON frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame exceeds MAX_FRAME_BYTES ({})", payload.len()),
        ));
    }
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Writes a length-prefixed JSON frame to a synchronous `Write` stream.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let frame = encode_frame(msg)?;
    writer.write_all(&frame)?;
    writer.flush()
}

/// Reads and deserializes a length-prefixed JSON frame from a synchronous `Read` stream.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming frame too large: {len} bytes"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn protocol_version_is_nonzero() {
        assert_ne!(PROTOCOL_VERSION, 0);
    }

    #[test]
    fn request_and_message_frame_round_trip() {
        let req = ClientRequest::StartScan {
            mode: ScanModeDto::Custom(vec![r"C:\Temp".to_string()]),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).expect("write request frame");

        let mut cursor = Cursor::new(buf);
        let decoded: ClientRequest = read_frame(&mut cursor).expect("read request frame");
        assert_eq!(decoded, req);

        let msg = ServiceMessage::ScanProgress(ScanProgressDto {
            scanning: true,
            paused: false,
            mode: ScanModeDto::Quick,
            current_file: r"C:\Users\test\file.exe".to_string(),
            scanned: 12,
            total: 100,
            threats_found: 1,
            progress_percent: 12.0,
        });
        let mut msg_buf = Vec::new();
        write_frame(&mut msg_buf, &msg).expect("write message frame");
        let mut msg_cursor = Cursor::new(msg_buf);
        let decoded_msg: ServiceMessage = read_frame(&mut msg_cursor).expect("read message frame");
        assert_eq!(decoded_msg, msg);
    }

    #[test]
    fn rejects_oversized_incoming_frame() {
        let bogus_len = (MAX_FRAME_BYTES as u32) + 1;
        let mut cursor = Cursor::new(bogus_len.to_le_bytes());
        let err = read_frame::<_, ClientRequest>(&mut cursor).expect_err("must reject oversized frame");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
