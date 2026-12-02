//! Bounded, panic-free SHA-256 file and buffer hashing.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{EngineError, Result};

const CHUNK_SIZE: usize = 64 * 1024;

/// Result of hashing a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashResult {
    /// Lowercase 64-character hex SHA-256 digest.
    pub sha256: String,
    /// Total bytes read while hashing.
    pub bytes_read: u64,
}

/// Computes the lowercase hex SHA-256 digest of an in-memory byte slice.
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

/// Streams `path` in 64 KiB chunks and computes its SHA-256 digest,
/// refusing files larger than `max_bytes`.
///
/// Checks both initial file metadata and cumulative bytes read so a file
/// growing concurrently cannot bypass the cap.
pub fn sha256_file(path: &Path, max_bytes: u64) -> Result<HashResult> {
    let file = File::open(path).map_err(|e| EngineError::io(path, e))?;
    let meta = file.metadata().map_err(|e| EngineError::io(path, e))?;

    if meta.len() > max_bytes {
        return Err(EngineError::FileTooLarge {
            path: path.to_path_buf(),
            size: meta.len(),
            limit: max_bytes,
        });
    }

    let mut reader = BufReader::with_capacity(CHUNK_SIZE, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];
    let mut total_read: u64 = 0;

    loop {
        let n = reader.read(&mut buf).map_err(|e| EngineError::io(path, e))?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > max_bytes {
            return Err(EngineError::FileTooLarge {
                path: path.to_path_buf(),
                size: total_read,
                limit: max_bytes,
            });
        }
        hasher.update(&buf[..n]);
    }

    Ok(HashResult {
        sha256: hex_lower(&hasher.finalize()),
        bytes_read: total_read,
    })
}

/// Formats bytes as lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a lowercase/uppercase hex string into bytes, returning `None` on invalid input.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
