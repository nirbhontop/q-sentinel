//! Deterministic cryptographic policy engine.
//!
//! No LLM, no network, no mutable global state. AI output is an input that is
//! checked, never an authority that mutates anything.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::Suite;
use crate::error::{Error, Result};

pub const STRICT_PQC_TOML: &str = include_str!("../../../configs/policy.strict-pqc.toml");
pub const RESEARCH_BASELINE_TOML: &str =
    include_str!("../../../configs/policy.research-baseline.toml");

fn default_true() -> bool {
    true
}

fn default_replay_window() -> i64 {
    300
}

fn default_clock_skew() -> i64 {
    120
}

/// Declarative policy. Static configuration only; there is no API to patch a
/// loaded document in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub schema_version: u32,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,

    /// Full `<kem>+<signature>` suites in preference order.
    pub allowed_suites: Vec<String>,

    /// Explicitly approved alternatives. Allowed but always flagged.
    #[serde(default)]
    pub approved_alternatives: Vec<String>,

    #[serde(default)]
    pub minimum_nist_level: Option<u8>,

    #[serde(default = "default_true")]
    pub require_pq_kem: bool,
    #[serde(default = "default_true")]
    pub require_pq_signature: bool,
    #[serde(default)]
    pub allow_classical_only: bool,

    #[serde(default = "default_true")]
    pub require_identity_verification: bool,
    #[serde(default = "default_true")]
    pub require_signature_verification: bool,
    #[serde(default = "default_true")]
    pub require_replay_protection: bool,

    #[serde(default = "default_clock_skew")]
    pub max_clock_skew_secs: i64,
    #[serde(default = "default_replay_window")]
    pub replay_window_secs: i64,

    #[serde(default = "default_true")]
    pub require_evidence_for_findings: bool,
    #[serde(default = "default_true")]
    pub allow_ai_recommendations: bool,

    #[serde(default)]
    pub expected_fingerprint: Option<String>,
}

/// Machine-readable denial reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenialCode {
    SuiteNotAllowed,
    SuiteNotOffered,
    ClassicalFallbackProhibited,
    PqKemRequired,
    PqSignatureRequired,
    UnknownAlgorithm,
    BelowMinimumLevel,
    NoCompliantSuites,
    ApprovedAlternative,
}

impl fmt::Display for DenialCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::SuiteNotAllowed => "suite_not_allowed",
            Self::SuiteNotOffered => "suite_not_offered",
            Self::ClassicalFallbackProhibited => "classical_fallback_prohibited",
            Self::PqKemRequired => "pq_kem_required",
            Self::PqSignatureRequired => "pq_signature_required",
            Self::UnknownAlgorithm => "unknown_algorithm",
            Self::BelowMinimumLevel => "below_minimum_level",
            Self::NoCompliantSuites => "no_compliant_suites",
            Self::ApprovedAlternative => "approved_alternative",
        };
        f.write_str(text)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDenial {
    pub code: DenialCode,
    pub detail: String,
}

impl PolicyDenial {
    fn new(code: DenialCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteDecision {
    pub suite: String,
    pub allowed: bool,
    pub alternative: bool,
    pub denials: Vec<PolicyDenial>,
    pub policy_fingerprint: String,
}

impl SuiteDecision {
    pub fn denial_codes(&self) -> Vec<DenialCode> {
        self.denials.iter().map(|d| d.code.clone()).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionDecision {
    pub suite: Option<String>,
    pub offered: Vec<String>,
    pub allowed: bool,
    pub recommendation_rejected: bool,
    pub recommendation: Option<String>,
    pub denials: Vec<PolicyDenial>,
    pub policy_fingerprint: String,
}

impl SelectionDecision {
    pub fn denial_codes(&self) -> Vec<DenialCode> {
        self.denials.iter().map(|d| d.code.clone()).collect()
    }
}

impl Policy {
    /// Canonical SHA-256 over the serialized policy body, excluding the pin.
    pub fn fingerprint(&self) -> Result<String> {
        let mut canonical = self.clone();
        canonical.expected_fingerprint = None;
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            return Err(Error::policy(format!(
                "unsupported policy schema_version {}; expected 1",
                self.schema_version
            )));
        }
        if self.name.trim().is_empty() {
            return Err(Error::policy("policy name must not be empty"));
        }
        if self.allowed_suites.is_empty() {
            return Err(Error::policy("policy must allow at least one suite"));
        }
        if let Some(level) = self.minimum_nist_level {
            if !(1..=5).contains(&level) {
                return Err(Error::policy("minimum_nist_level must be in 1..=5"));
            }
        }
        if self.replay_window_secs <= 0 {
            return Err(Error::policy("replay_window_secs must be positive"));
        }
        if self.max_clock_skew_secs < 0 {
            return Err(Error::policy("max_clock_skew_secs must be non-negative"));
        }
        let mut seen = std::collections::HashSet::new();
        for raw in self
            .allowed_suites
            .iter()
            .chain(self.approved_alternatives.iter())
        {
            let suite = Suite::parse(raw)
                .map_err(|e| Error::policy(format!("invalid suite `{raw}`: {e}")))?;
            if !seen.insert(suite.to_string()) {
                return Err(Error::policy(format!("duplicate suite `{suite}`")));
            }
        }
        Ok(())
    }
}

/// A loaded policy plus provenance.
#[derive(Debug, Clone)]
pub struct PolicyDocument {
    policy: Policy,
    source: String,
    fingerprint: String,
    raw_sha256: String,
}

impl PolicyDocument {
    pub fn from_toml_str(raw: &str, source: impl Into<String>) -> Result<Self> {
        let policy: Policy = toml::from_str(raw)?;
        policy.validate()?;
        let fingerprint = policy.fingerprint()?;
        if let Some(expected) = &policy.expected_fingerprint {
            if expected.to_ascii_lowercase() != fingerprint {
                return Err(Error::policy(format!(
                    "policy fingerprint pin mismatch: expected {expected}, computed {fingerprint}"
                )));
            }
        }
        let raw_sha256 = hex::encode(Sha256::digest(raw.as_bytes()));
        Ok(Self {
            policy,
            source: source.into(),
            fingerprint,
            raw_sha256,
        })
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("reading policy {}: {e}", path.display()),
            ))
        })?;
        Self::from_toml_str(&raw, path.display().to_string())
    }

    /// Built-in strict profile. Compiled in; cannot be replaced by an agent.
    pub fn strict_pqc() -> Result<Self> {
        Self::from_toml_str(STRICT_PQC_TOML, "builtin:strict-pqc")
    }

    pub fn research_baseline() -> Result<Self> {
        Self::from_toml_str(RESEARCH_BASELINE_TOML, "builtin:research-baseline")
    }

    pub fn resolve_policy(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("strict-pqc") | Some("strict") => Self::strict_pqc(),
            Some("research-baseline") | Some("baseline") => Self::research_baseline(),
            Some(path) => Self::load(path),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn raw_sha256(&self) -> &str {
        &self.raw_sha256
    }

    pub fn evaluate_suite(&self, suite: &Suite) -> SuiteDecision {
        let normalized = suite.to_string();
        let mut denials = Vec::new();
        let in_allowed = self
            .policy
            .allowed_suites
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&normalized));
        let in_alternatives = self
            .policy
            .approved_alternatives
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&normalized));
        let alternative = in_alternatives && !in_allowed;

        if !in_allowed && !in_alternatives {
            denials.push(PolicyDenial::new(
                DenialCode::SuiteNotAllowed,
                format!("suite `{normalized}` is not in the policy allow-list"),
            ));
        }

        if suite.executing_kem().is_none() {
            if self.policy.require_pq_kem {
                denials.push(PolicyDenial::new(
                    DenialCode::PqKemRequired,
                    format!(
                        "key establishment `{}` is not an enabled ML-KEM parameter set",
                        suite.kem
                    ),
                ));
            } else if !self.policy.allow_classical_only {
                denials.push(PolicyDenial::new(
                    DenialCode::ClassicalFallbackProhibited,
                    format!(
                        "key establishment `{}` is classical or unsupported and fallback is prohibited",
                        suite.kem
                    ),
                ));
            }
        }
        if suite.executing_sig().is_none() {
            if self.policy.require_pq_signature {
                denials.push(PolicyDenial::new(
                    DenialCode::PqSignatureRequired,
                    format!(
                        "signature `{}` is not an enabled ML-DSA parameter set",
                        suite.sig
                    ),
                ));
            } else if !self.policy.allow_classical_only {
                denials.push(PolicyDenial::new(
                    DenialCode::ClassicalFallbackProhibited,
                    format!(
                        "signature `{}` is classical or unsupported and fallback is prohibited",
                        suite.sig
                    ),
                ));
            }
        }
        if suite.classical_only() && !self.policy.allow_classical_only {
            denials.push(PolicyDenial::new(
                DenialCode::ClassicalFallbackProhibited,
                "classical-only suites are prohibited",
            ));
        }
        if let Some(minimum) = self.policy.minimum_nist_level {
            match suite.nist_level() {
                Some(level) if level < minimum => denials.push(PolicyDenial::new(
                    DenialCode::BelowMinimumLevel,
                    format!("suite category {level} is below required category {minimum}"),
                )),
                None => denials.push(PolicyDenial::new(
                    DenialCode::UnknownAlgorithm,
                    "cannot determine NIST category of the selected suite",
                )),
                _ => {}
            }
        }

        let hard_denials: Vec<PolicyDenial> = denials
            .iter()
            .filter(|d| d.code != DenialCode::ApprovedAlternative)
            .cloned()
            .collect();
        let allowed = hard_denials.is_empty();
        let denials = if alternative && allowed {
            vec![PolicyDenial::new(
                DenialCode::ApprovedAlternative,
                format!("suite `{normalized}` is an approved alternative"),
            )]
        } else if alternative {
            denials
        } else {
            hard_denials
        };

        SuiteDecision {
            suite: normalized,
            allowed,
            alternative,
            denials,
            policy_fingerprint: self.fingerprint.clone(),
        }
    }

    /// Validate the server's selection against the client offer and the policy.
    /// Layout is checked before policy so a server cannot claim an unoffered suite.
    pub fn validate_selection(
        &self,
        offered: &[String],
        selected: &str,
        ai_recommendation: Option<&str>,
    ) -> Result<SelectionDecision> {
        let mut offered_norm = Vec::with_capacity(offered.len());
        for raw in offered {
            offered_norm.push(Suite::parse(raw)?.to_string());
        }
        let selected_suite = Suite::parse(selected)?;
        let selected_norm = selected_suite.to_string();
        let mut denials = Vec::new();
        if !offered_norm.iter().any(|s| s == &selected_norm) {
            denials.push(PolicyDenial::new(
                DenialCode::SuiteNotOffered,
                format!("server selected `{selected_norm}` which the client did not offer"),
            ));
        }
        let suite_decision = self.evaluate_suite(&selected_suite);
        denials.extend(suite_decision.denials.clone());

        let recommendation_rejected = match ai_recommendation {
            Some(raw) => match Suite::parse(raw) {
                Ok(rec) => {
                    let decision = self.evaluate_suite(&rec);
                    !decision.allowed || !offered_norm.iter().any(|s| s == &rec.to_string())
                }
                Err(_) => true,
            },
            None => false,
        };
        if !self.policy.allow_ai_recommendations && ai_recommendation.is_some() {
            denials.push(PolicyDenial::new(
                DenialCode::SuiteNotAllowed,
                "AI recommendations are disabled by policy",
            ));
        }

        Ok(SelectionDecision {
            suite: Some(selected_norm),
            offered: offered_norm,
            allowed: denials.is_empty(),
            recommendation_rejected,
            recommendation: ai_recommendation.map(|s| s.to_string()),
            denials,
            policy_fingerprint: self.fingerprint.clone(),
        })
    }

    /// Choose the preferred compliant suite from a client offer.
    pub fn choose_compliant(
        &self,
        offered: &[String],
        recommendation: Option<&str>,
    ) -> Result<Option<Suite>> {
        let offered_parsed: Vec<Suite> = offered
            .iter()
            .map(|raw| Suite::parse(raw))
            .collect::<Result<_>>()?;

        if self.policy.allow_ai_recommendations {
            if let Some(raw) = recommendation {
                if let Ok(rec) = Suite::parse(raw) {
                    let is_offered = offered_parsed.contains(&rec);
                    if is_offered && self.evaluate_suite(&rec).allowed {
                        return Ok(Some(rec));
                    }
                }
            }
        }

        for allowed in &self.policy.allowed_suites {
            let allowed_suite = Suite::parse(allowed)?;
            if offered_parsed.contains(&allowed_suite)
                && self.evaluate_suite(&allowed_suite).allowed
            {
                return Ok(Some(allowed_suite));
            }
        }
        Ok(None)
    }

    pub fn has_compliant_offer(&self, offered: &[String]) -> bool {
        offered.iter().any(|raw| {
            Suite::parse(raw)
                .map(|suite| self.evaluate_suite(&suite).allowed)
                .unwrap_or(false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strict() -> PolicyDocument {
        PolicyDocument::strict_pqc().unwrap()
    }

    #[test]
    fn strict_policy_allows_standard_suites_only() {
        let policy = strict();
        assert!(
            policy
                .evaluate_suite(&Suite::parse("ml-kem-768+ml-dsa-65").unwrap())
                .allowed
        );
        assert!(
            policy
                .evaluate_suite(&Suite::parse("ml-kem-1024+ml-dsa-87").unwrap())
                .allowed
        );
        let classical = policy.evaluate_suite(&Suite::parse("x25519+ed25519").unwrap());
        assert!(!classical.allowed);
        assert!(classical
            .denial_codes()
            .contains(&DenialCode::ClassicalFallbackProhibited));
        let weak_kem = policy.evaluate_suite(&Suite::parse("x25519+ml-dsa-65").unwrap());
        assert!(!weak_kem.allowed);
        assert!(weak_kem.denial_codes().contains(&DenialCode::PqKemRequired));
        let weak_sig = policy.evaluate_suite(&Suite::parse("ml-kem-768+ed25519").unwrap());
        assert!(!weak_sig.allowed);
        assert!(weak_sig
            .denial_codes()
            .contains(&DenialCode::PqSignatureRequired));
    }

    #[test]
    fn selection_must_be_offered() {
        let policy = strict();
        let offered = vec!["ml-kem-768+ml-dsa-65".to_string()];
        let ok = policy
            .validate_selection(&offered, "ml-kem-768+ml-dsa-65", None)
            .unwrap();
        assert!(ok.allowed);
        let downgraded = policy
            .validate_selection(&offered, "ml-kem-1024+ml-dsa-87", None)
            .unwrap();
        assert!(!downgraded.allowed);
        assert!(downgraded
            .denial_codes()
            .contains(&DenialCode::SuiteNotOffered));
    }

    #[test]
    fn classical_selection_is_denied() {
        let policy = strict();
        let offered = vec![
            "ml-kem-768+ml-dsa-65".to_string(),
            "x25519+ed25519".to_string(),
        ];
        let decision = policy
            .validate_selection(&offered, "x25519+ed25519", Some("x25519+ed25519"))
            .unwrap();
        assert!(!decision.allowed);
        assert!(decision.recommendation_rejected);
    }

    #[test]
    fn compliant_recommendation_is_honoured() {
        let policy = strict();
        let offered = vec![
            "ml-kem-768+ml-dsa-65".to_string(),
            "ml-kem-1024+ml-dsa-87".to_string(),
        ];
        let chosen = policy
            .choose_compliant(&offered, Some("ml-kem-1024+ml-dsa-87"))
            .unwrap();
        assert_eq!(chosen.unwrap().to_string(), "ml-kem-1024+ml-dsa-87");
        let fallback = policy
            .choose_compliant(&offered, Some("x25519+ed25519"))
            .unwrap();
        assert_eq!(fallback.unwrap().to_string(), "ml-kem-768+ml-dsa-65");
    }

    #[test]
    fn fingerprints_are_stable() {
        let a = strict();
        let b = strict();
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().len(), 64);
        assert_ne!(a.raw_sha256(), "");
    }
}
