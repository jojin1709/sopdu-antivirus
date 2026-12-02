//! Encrypted quarantine vault with metadata JSON, execute-right stripping,
//! restore (with integrity verification), and permanent deletion.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::DEFAULT_MAX_FILE_SIZE_BYTES;
use crate::error::{EngineError, Result};
use crate::hasher::{decode_hex, hex_lower, sha256_bytes};

const KEY_FILE_NAME: &str = ".vault.key";

/// Metadata stored alongside each quarantined file (`<id>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineMetadata {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
    pub original_size: u64,
    pub nonce_hex: String,
}

/// Encrypted quarantine vault backed by a directory on disk.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    max_file_size_bytes: u64,
}

impl QuarantineVault {
    /// Opens or initializes a quarantine vault at `vault_dir`.
    pub fn new(vault_dir: impl Into<PathBuf>) -> Result<Self> {
        let vault_dir = vault_dir.into();
        fs::create_dir_all(&vault_dir).map_err(|e| EngineError::io(&vault_dir, e))?;
        Ok(Self {
            vault_dir,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
        })
    }

    /// Sets the maximum file size allowed into quarantine.
    pub fn with_max_file_size(mut self, max_bytes: u64) -> Self {
        self.max_file_size_bytes = max_bytes;
        self
    }

    /// Returns the vault directory path.
    pub fn dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Quarantines `path`: encrypts its contents with AES-256-GCM, strips execute
    /// permissions on the vault payload, writes `<id>.json` metadata, and removes
    /// the original file.
    pub fn quarantine_file(
        &self,
        path: &Path,
        threat_name: &str,
    ) -> Result<QuarantineMetadata> {
        fs::create_dir_all(&self.vault_dir).map_err(|e| EngineError::io(&self.vault_dir, e))?;

        let meta = fs::metadata(path).map_err(|e| EngineError::io(path, e))?;
        if meta.len() > self.max_file_size_bytes {
            return Err(EngineError::FileTooLarge {
                path: path.to_path_buf(),
                size: meta.len(),
                limit: self.max_file_size_bytes,
            });
        }

        let plaintext = fs::read(path).map_err(|e| EngineError::io(path, e))?;
        let sha256 = sha256_bytes(&plaintext);
        let original_size = plaintext.len() as u64;

        let key_bytes = self.load_or_create_key()?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| EngineError::Crypto(format!("AES-GCM encryption failed: {e}")))?;

        let id = Uuid::new_v4().to_string();
        let data_path = self.data_path(&id);
        let meta_path = self.meta_path(&id);

        fs::write(&data_path, &ciphertext).map_err(|e| EngineError::io(&data_path, e))?;
        strip_execute_rights(&data_path);

        let metadata = QuarantineMetadata {
            id: id.clone(),
            original_path: path.to_path_buf(),
            sha256,
            threat_name: threat_name.to_string(),
            quarantined_at: Utc::now(),
            original_size,
            nonce_hex: hex_lower(&nonce_bytes),
        };

        let meta_json = serde_json::to_string_pretty(&metadata)
            .map_err(|e| EngineError::Quarantine(format!("failed to serialize metadata: {e}")))?;
        if let Err(e) = fs::write(&meta_path, meta_json) {
            let _ = remove_protected_file(&data_path);
            return Err(EngineError::io(&meta_path, e));
        }

        if let Err(e) = fs::remove_file(path) {
            let _ = remove_protected_file(&data_path);
            let _ = fs::remove_file(&meta_path);
            return Err(EngineError::io(path, e));
        }

        info!(
            id = %metadata.id,
            original = %metadata.original_path.display(),
            threat = %metadata.threat_name,
            "file quarantined"
        );
        Ok(metadata)
    }

    /// Lists all valid quarantine entries, sorted newest-first.
    pub fn list(&self) -> Result<Vec<QuarantineMetadata>> {
        if !self.vault_dir.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.vault_dir).map_err(|e| EngineError::io(&self.vault_dir, e))?;
        let mut items = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else { continue };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<QuarantineMetadata>(&raw) {
                    Ok(meta) => items.push(meta),
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "ignoring corrupt quarantine metadata");
                    }
                },
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed to read quarantine metadata");
                }
            }
        }
        items.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
        Ok(items)
    }

    /// Decrypts and restores a quarantined item to its original path after verifying its SHA-256.
    pub fn restore(&self, id: &str) -> Result<PathBuf> {
        let metadata = self.read_metadata(id)?;
        let data_path = self.data_path(id);
        let meta_path = self.meta_path(id);

        let ciphertext = fs::read(&data_path).map_err(|e| EngineError::io(&data_path, e))?;
        let nonce_bytes = decode_hex(&metadata.nonce_hex)
            .filter(|b| b.len() == 12)
            .ok_or_else(|| EngineError::Quarantine(format!("invalid nonce for item {id}")))?;

        let key_bytes = self.load_or_create_key()?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|e| EngineError::Crypto(format!("AES-GCM decryption failed: {e}")))?;

        let actual_sha256 = sha256_bytes(&plaintext);
        if actual_sha256 != metadata.sha256 {
            return Err(EngineError::Crypto(format!(
                "integrity check failed for {id}: expected {}, got {actual_sha256}",
                metadata.sha256
            )));
        }

        if let Some(parent) = metadata.original_path.parent() {
            fs::create_dir_all(parent).map_err(|e| EngineError::io(parent, e))?;
        }
        fs::write(&metadata.original_path, &plaintext)
            .map_err(|e| EngineError::io(&metadata.original_path, e))?;

        remove_protected_file(&data_path)?;
        fs::remove_file(&meta_path).map_err(|e| EngineError::io(&meta_path, e))?;

        info!(
            id = %id,
            restored_to = %metadata.original_path.display(),
            "quarantined file restored"
        );
        Ok(metadata.original_path)
    }

    /// Permanently deletes a quarantined item's encrypted payload and metadata.
    pub fn delete_permanent(&self, id: &str) -> Result<()> {
        let data_path = self.data_path(id);
        let meta_path = self.meta_path(id);

        if !data_path.exists() && !meta_path.exists() {
            return Err(EngineError::Quarantine(format!(
                "quarantine item {id} not found"
            )));
        }

        if data_path.exists() {
            remove_protected_file(&data_path)?;
        }
        if meta_path.exists() {
            fs::remove_file(&meta_path).map_err(|e| EngineError::io(&meta_path, e))?;
        }

        info!(id = %id, "quarantined file permanently deleted");
        Ok(())
    }

    fn read_metadata(&self, id: &str) -> Result<QuarantineMetadata> {
        let meta_path = self.meta_path(id);
        let raw = fs::read_to_string(&meta_path).map_err(|e| EngineError::io(&meta_path, e))?;
        serde_json::from_str(&raw)
            .map_err(|e| EngineError::Quarantine(format!("corrupt metadata for {id}: {e}")))
    }

    fn data_path(&self, id: &str) -> PathBuf {
        self.vault_dir.join(format!("{id}.qdata"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.vault_dir.join(format!("{id}.json"))
    }

    fn load_or_create_key(&self) -> Result<[u8; 32]> {
        let key_path = self.vault_dir.join(KEY_FILE_NAME);
        if key_path.exists() {
            let bytes = fs::read(&key_path).map_err(|e| EngineError::io(&key_path, e))?;
            if bytes.len() != 32 {
                return Err(EngineError::Crypto(format!(
                    "invalid vault key length ({} bytes)",
                    bytes.len()
                )));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }

        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        fs::write(&key_path, key).map_err(|e| EngineError::io(&key_path, e))?;
        strip_execute_rights(&key_path);
        Ok(key)
    }
}

/// Strips execute permissions and marks the file read-only so it cannot be executed.
fn strip_execute_rights(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(path, perms);
    }

    if cfg!(windows) {
        // Deny execute (X) to Everyone (*S-1-1-0) while leaving read/delete intact for owner/SYSTEM.
        let _ = Command::new("icacls")
            .arg(path)
            .args(["/deny", "*S-1-1-0:(X)"])
            .output();
    }
}

/// Clears read-only / deny-execute flags and removes a protected vault file.
fn remove_protected_file(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
    if cfg!(windows) {
        let _ = Command::new("icacls")
            .arg(path)
            .args(["/remove:d", "*S-1-1-0"])
            .output();
    }
    fs::remove_file(path).map_err(|e| EngineError::io(path, e))
}
