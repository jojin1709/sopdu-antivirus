//! Optional cloud hash lookup client with short timeout and in-memory cache.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{EngineError, Result};

/// Verdict returned by a cloud threat-intelligence hash lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudVerdict {
    Clean,
    Malicious { threat_name: String, source: String },
    Unknown,
}

#[derive(Debug, Deserialize)]
struct CloudLookupResponse {
    status: String,
    threat_name: Option<String>,
    source: Option<String>,
}

/// HTTP client for optional SHA-256 cloud reputation lookups.
pub struct CloudLookupClient {
    endpoint_url: String,
    agent: ureq::Agent,
    cache: Mutex<HashMap<String, CloudVerdict>>,
}

impl CloudLookupClient {
    /// Creates a new [`CloudLookupClient`] with a 3-second request timeout.
    pub fn new(endpoint_url: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(3))
            .build();
        Self {
            endpoint_url: endpoint_url.into(),
            agent,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Looks up `sha256` (case-insensitive) in the cache, or queries the configured
    /// HTTP endpoint (`POST {"sha256": "..."}`).
    pub fn lookup_sha256(&self, sha256: &str) -> Result<CloudVerdict> {
        let key = sha256.trim().to_ascii_lowercase();
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EngineError::SignatureDb(format!(
                "invalid SHA-256 for cloud lookup: {sha256}"
            )));
        }

        if let Ok(guard) = self.cache.lock() {
            if let Some(cached) = guard.get(&key) {
                return Ok(cached.clone());
            }
        }

        let resp = self
            .agent
            .post(&self.endpoint_url)
            .send_json(serde_json::json!({ "sha256": key }))
            .map_err(|e| EngineError::Config(format!("cloud lookup failed: {e}")))?;

        let parsed: CloudLookupResponse = resp
            .into_json()
            .map_err(|e| EngineError::Config(format!("invalid cloud lookup JSON: {e}")))?;

        let verdict = match parsed.status.to_ascii_lowercase().as_str() {
            "malicious" => CloudVerdict::Malicious {
                threat_name: parsed
                    .threat_name
                    .unwrap_or_else(|| "Cloud.Generic".to_string()),
                source: parsed.source.unwrap_or_else(|| "cloud".to_string()),
            },
            "clean" => CloudVerdict::Clean,
            _ => CloudVerdict::Unknown,
        };

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() > 4096 {
                guard.clear();
            }
            guard.insert(key, verdict.clone());
        }

        Ok(verdict)
    }

    /// Pre-populates the cache (useful for testing or offline seeding).
    pub fn seed_cache(&self, sha256: &str, verdict: CloudVerdict) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(sha256.trim().to_ascii_lowercase(), verdict);
        }
    }
}
