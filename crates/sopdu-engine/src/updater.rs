//! Integrity-verified (Ed25519-signed) signature database updates.

use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::error::{EngineError, Result};
use crate::hasher::{decode_hex, hex_lower, sha256_bytes};
use crate::signatures::SignatureDb;

/// Signed signature update manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpdateManifest {
    pub version: u64,
    pub published_at: DateTime<Utc>,
    /// TSV signature entries (`sha256\tthreat_name\tsource`).
    pub signatures_tsv: String,
    /// Expected SHA-256 hex digest of `signatures_tsv`.
    pub payload_sha256: String,
    /// Hex-encoded 64-byte Ed25519 signature over canonical manifest bytes.
    pub signature_hex: String,
}

/// Result of applying a verified signature update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    pub version: u64,
    pub added_or_updated: usize,
    pub total_signatures: usize,
}

/// Canonical message signed by the update publisher.
fn canonical_signing_bytes(version: u64, published_at: DateTime<Utc>, payload_sha256: &str) -> Vec<u8> {
    format!("sopdu-sig-update:v1:{version}:{}:{payload_sha256}", published_at.to_rfc3339())
        .into_bytes()
}

/// Signs a signature TSV payload with an Ed25519 [`SigningKey`].
pub fn sign_update_manifest(
    version: u64,
    published_at: DateTime<Utc>,
    signatures_tsv: String,
    signing_key: &SigningKey,
) -> SignedUpdateManifest {
    let payload_sha256 = sha256_bytes(signatures_tsv.as_bytes());
    let msg = canonical_signing_bytes(version, published_at, &payload_sha256);
    let sig: Signature = signing_key.sign(&msg);
    SignedUpdateManifest {
        version,
        published_at,
        signatures_tsv,
        payload_sha256,
        signature_hex: hex_lower(&sig.to_bytes()),
    }
}

/// Verifies the SHA-256 payload digest and Ed25519 signature of `manifest`,
/// then merges the signatures into `db` and persists to `db_path`.
///
/// Rejects tampered payloads or invalid signatures before modifying `db`.
pub fn verify_and_apply_update(
    manifest: &SignedUpdateManifest,
    verifying_key_bytes: &[u8; 32],
    db: &mut SignatureDb,
    db_path: &Path,
) -> Result<UpdateResult> {
    let actual_hash = sha256_bytes(manifest.signatures_tsv.as_bytes());
    if actual_hash != manifest.payload_sha256.to_ascii_lowercase() {
        return Err(EngineError::Crypto(
            "update payload SHA-256 mismatch".to_string(),
        ));
    }

    let sig_bytes = decode_hex(&manifest.signature_hex)
        .filter(|b| b.len() == 64)
        .ok_or_else(|| EngineError::Crypto("invalid Ed25519 signature hex length".to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| EngineError::Crypto("invalid Ed25519 signature bytes".to_string()))?;
    let signature = Signature::from_bytes(&sig_arr);

    let vk = VerifyingKey::from_bytes(verifying_key_bytes)
        .map_err(|e| EngineError::Crypto(format!("invalid Ed25519 verifying key: {e}")))?;
    let msg = canonical_signing_bytes(
        manifest.version,
        manifest.published_at,
        &manifest.payload_sha256,
    );

    vk.verify(&msg, &signature)
        .map_err(|e| EngineError::Crypto(format!("update signature verification failed: {e}")))?;

    let incoming = SignatureDb::parse_tsv(&manifest.signatures_tsv)?;
    let before = db.len();
    let stats = db.import_malwarebazaar_str(&manifest.signatures_tsv);
    // Also merge parsed TSV entries so threat names & sources from TSV are preserved
    let _ = stats;
    for entry in incoming.entries_slice() {
        db.insert(entry.clone())?;
    }
    db.save_to_file(db_path)?;

    let added = db.len().saturating_sub(before);
    info!(
        version = manifest.version,
        added,
        total = db.len(),
        "applied signed signature update"
    );

    Ok(UpdateResult {
        version: manifest.version,
        added_or_updated: incoming.len(),
        total_signatures: db.len(),
    })
}

/// Downloads a [`SignedUpdateManifest`] from `url` with a short timeout.
pub fn fetch_signed_manifest(url: &str) -> Result<SignedUpdateManifest> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| EngineError::Config(format!("failed to fetch update manifest: {e}")))?;
    resp.into_json::<SignedUpdateManifest>()
        .map_err(|e| EngineError::Config(format!("invalid update manifest JSON: {e}")))
}
