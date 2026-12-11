//! Agent identity registry and key lifecycle checks.
//!
//! The registry is intentionally simple, portable TOML. It is not a key
//! management system; private seeds live outside this file and are managed by
//! the CLI for laboratory use only.

use std::fmt;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::fingerprint;
use crate::error::{Error, Result};

pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    Active,
    Rotated,
    Revoked,
}

impl fmt::Display for IdentityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Active => "active",
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
        };
        f.write_str(text)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub signature_algorithm: String,
    /// Hex-encoded ML-DSA verifying key.
    pub public_key: String,
    pub status: IdentityStatus,
    #[serde(default)]
    pub key_version: u32,
    #[serde(default)]
    pub not_before: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub revoked_reason: Option<String>,
    #[serde(default)]
    pub rotated_at: Option<String>,
}

impl Identity {
    pub fn fingerprint(&self) -> String {
        hex::decode(self.public_key.trim())
            .map(|bytes| fingerprint(&bytes))
            .unwrap_or_else(|_| "invalid-public-key".to_string())
    }

    pub fn not_before_unix(&self) -> Result<Option<i64>> {
        parse_optional_time(self.not_before.as_deref())
    }

    pub fn not_after_unix(&self) -> Result<Option<i64>> {
        parse_optional_time(self.not_after.as_deref())
    }
}

fn parse_optional_time(value: Option<&str>) -> Result<Option<i64>> {
    match value {
        None | Some("") => Ok(None),
        Some(raw) => DateTime::parse_from_rfc3339(raw)
            .map(|dt| Some(dt.timestamp()))
            .map_err(|e| Error::invalid(format!("invalid RFC 3339 timestamp `{raw}`: {e}"))),
    }
}

/// Deterministic identity validation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityCheck {
    pub identity: String,
    pub accepted: bool,
    pub status: Option<IdentityStatus>,
    pub key_fingerprint: Option<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    pub schema_version: u32,
    #[serde(default)]
    pub identities: Vec<Identity>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            identities: Vec::new(),
        }
    }
}

impl Registry {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("reading registry {}: {e}", path.as_ref().display()),
            ))
        })?;
        let registry: Registry = toml::from_str(&raw)?;
        registry.validate()?;
        Ok(registry)
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        let raw = toml::to_string_pretty(self)?;
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path.as_ref(), raw)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != REGISTRY_SCHEMA_VERSION {
            return Err(Error::invalid(format!(
                "unsupported registry schema_version {}",
                self.schema_version
            )));
        }
        let mut ids = std::collections::HashSet::new();
        for identity in &self.identities {
            if identity.id.trim().is_empty() {
                return Err(Error::invalid("identity id must not be empty"));
            }
            if !ids.insert(identity.id.clone()) {
                return Err(Error::invalid(format!(
                    "duplicate identity id `{}`",
                    identity.id
                )));
            }
            if identity.public_key.trim().is_empty() {
                return Err(Error::invalid(format!(
                    "identity `{}` has an empty public key",
                    identity.id
                )));
            }
            if let Err(e) = hex::decode(identity.public_key.trim()) {
                return Err(Error::invalid(format!(
                    "identity `{}` public key is not hex: {e}",
                    identity.id
                )));
            }
            identity.not_before_unix()?;
            identity.not_after_unix()?;
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Identity> {
        self.identities.iter().find(|i| i.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Identity> {
        self.identities.iter_mut().find(|i| i.id == id)
    }

    pub fn upsert(&mut self, identity: Identity) {
        if let Some(existing) = self.get_mut(&identity.id) {
            *existing = identity;
        } else {
            self.identities.push(identity);
        }
        self.identities.sort_by(|a, b| a.id.cmp(&b.id));
    }

    pub fn revoke(&mut self, id: &str, reason: &str, now: DateTime<Utc>) -> Result<()> {
        let identity = self
            .get_mut(id)
            .ok_or_else(|| Error::identity(format!("unknown identity `{id}`")))?;
        identity.status = IdentityStatus::Revoked;
        identity.revoked_at = Some(now.to_rfc3339());
        identity.revoked_reason = Some(reason.to_string());
        Ok(())
    }

    /// Validate identity status and credential validity at `now_unix`.
    pub fn check_identity(&self, id: &str, now_unix: i64, require_active: bool) -> IdentityCheck {
        let Some(identity) = self.get(id) else {
            return IdentityCheck {
                identity: id.to_string(),
                accepted: false,
                status: None,
                key_fingerprint: None,
                reasons: vec![format!("identity `{id}` is not registered")],
            };
        };
        let mut reasons = Vec::new();
        if require_active && identity.status != IdentityStatus::Active {
            reasons.push(format!("identity status is {}", identity.status));
        }
        match identity.not_before_unix() {
            Ok(Some(not_before)) if now_unix < not_before => {
                reasons.push("credential is not yet valid".to_string());
            }
            Err(e) => reasons.push(e.to_string()),
            _ => {}
        }
        match identity.not_after_unix() {
            Ok(Some(not_after)) if now_unix > not_after => {
                reasons.push("credential has expired".to_string());
            }
            Err(e) => reasons.push(e.to_string()),
            _ => {}
        }
        IdentityCheck {
            identity: id.to_string(),
            accepted: reasons.is_empty(),
            status: Some(identity.status),
            key_fingerprint: Some(identity.fingerprint()),
            reasons,
        }
    }

    pub fn verifying_key(&self, id: &str) -> Option<&str> {
        self.get(id).map(|i| i.public_key.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn identity(id: &str, status: IdentityStatus) -> Identity {
        Identity {
            id: id.to_string(),
            signature_algorithm: "ml-dsa-65".to_string(),
            public_key: "00".repeat(1952),
            status,
            key_version: 1,
            not_before: Some("2026-01-01T00:00:00Z".to_string()),
            not_after: Some("2027-01-01T00:00:00Z".to_string()),
            revoked_at: None,
            revoked_reason: None,
            rotated_at: None,
        }
    }

    #[test]
    fn lifecycle_states_are_enforced() {
        let now = Utc
            .with_ymd_and_hms(2026, 6, 1, 0, 0, 0)
            .unwrap()
            .timestamp();
        let mut registry = Registry::default();
        registry.upsert(identity("server", IdentityStatus::Active));
        assert!(registry.check_identity("server", now, true).accepted);
        assert!(!registry.check_identity("missing", now, true).accepted);
        registry
            .revoke("server", "test revocation", Utc::now())
            .unwrap();
        let check = registry.check_identity("server", now, true);
        assert!(!check.accepted);
        assert!(check.reasons.iter().any(|r| r.contains("revoked")));
    }

    #[test]
    fn expired_credentials_are_rejected() {
        let now = Utc
            .with_ymd_and_hms(2027, 6, 1, 0, 0, 0)
            .unwrap()
            .timestamp();
        let mut registry = Registry::default();
        registry.upsert(identity("server", IdentityStatus::Active));
        let check = registry.check_identity("server", now, true);
        assert!(!check.accepted);
        assert!(check.reasons.iter().any(|r| r.contains("expired")));
    }

    #[test]
    fn registry_round_trips_toml() {
        let mut registry = Registry::default();
        registry.upsert(identity("client", IdentityStatus::Active));
        let raw = toml::to_string_pretty(&registry).unwrap();
        let parsed: Registry = toml::from_str(&raw).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.identities.len(), 1);
    }
}
