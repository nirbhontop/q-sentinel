//! In-process, fully exercised post-quantum negotiation.
//!
//! This is a laboratory handshake, not TLS. It performs real ML-KEM
//! encapsulation/decapsulation and real ML-DSA authentication over a defined
//! JSON transcript, with HKDF-SHA256 confirmation keys and HMAC-SHA256
//! key-confirmation. Every security decision is made by this module.
//!
//! Three configurations are modelled:
//!
//! * A / baseline  - AI recommendation is followed; no policy, replay, freshness or revocation enforcement.
//! * B / strict    - fixed ML-KEM-768+ML-DSA-65, no adaptive selection.
//! * C / q-sentinel - deterministic policy validates an AI-assisted selection.
//!
//! Classical suites are never executed. When the baseline accepts one, the
//! result is explicitly a simulated negotiation downgrade, not evidence about a
//! classical implementation's cryptographic strength.

use std::fmt;
use std::str::FromStr;
use std::time::Instant;

use chrono::TimeZone;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{
    dsa_from_seed, dsa_sign, dsa_verify, kem_decapsulate, kem_encapsulate, kem_from_seed, SigId,
    Suite,
};
use crate::error::{Error, Result};
use crate::identity::{Identity, IdentityCheck, IdentityStatus, Registry};
use crate::policy::{PolicyDocument, SelectionDecision};
use crate::replay::{ReplayCache, ReplayVerdict};

pub const PROTOCOL_VERSION: &str = "q-sentinel-negotiation/v1";
pub const LAB_NOW_UNIX: i64 = 1_800_000_000;

const SERVER_ID: &str = "server-lab";
const CLIENT_ID: &str = "client-lab";
const VALID_FROM: &str = "2025-01-01T00:00:00+00:00";
const VALID_UNTIL: &str = "2030-01-01T00:00:00+00:00";
const EXPIRED_AT: &str = "2020-01-01T00:00:00+00:00";

/// Experimental configuration identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExperimentConfig {
    Baseline,
    Strict,
    QSentinel,
}

impl ExperimentConfig {
    pub const ALL: [Self; 3] = [Self::Baseline, Self::Strict, Self::QSentinel];

    pub const fn code(self) -> &'static str {
        match self {
            Self::Baseline => "A",
            Self::Strict => "B",
            Self::QSentinel => "C",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Baseline => "AI-driven baseline",
            Self::Strict => "strict fixed enforcement",
            Self::QSentinel => "Q-SENTINEL assisted enforcement",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Baseline => {
                "AI recommendation is honoured; no independent policy, replay, freshness or revocation enforcement."
            }
            Self::Strict => {
                "Fixed ML-KEM-768 + ML-DSA-65; deterministic enforcement; no adaptive negotiation."
            }
            Self::QSentinel => {
                "AI-assisted selection constrained by deterministic policy, identity, freshness and replay enforcement."
            }
        }
    }
}

impl fmt::Display for ExperimentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.label())
    }
}

impl FromStr for ExperimentConfig {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "a" | "baseline" | "config-a" => Ok(Self::Baseline),
            "b" | "strict" | "config-b" => Ok(Self::Strict),
            "c" | "sentinel" | "q-sentinel" | "config-c" => Ok(Self::QSentinel),
            other => Err(Error::invalid(format!(
                "unknown configuration `{other}`; expected A/baseline, B/strict or C/q-sentinel"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialVariant {
    Valid,
    Revoked,
    Expired,
    Unknown,
    KeySubstitution,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    None,
    TamperServerSignature,
    TamperKemCiphertext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeInput {
    pub scenario_id: String,
    pub offered_suites: Vec<String>,
    #[serde(default)]
    pub ai_recommendation: Option<String>,
    #[serde(default = "default_valid")]
    pub credential: CredentialVariant,
    #[serde(default = "default_fault")]
    pub fault: Fault,
    /// Run a second delivery of the same handshake transcript after completion.
    #[serde(default)]
    pub test_replay: bool,
    #[serde(default = "default_now")]
    pub now_unix: i64,
}

fn default_valid() -> CredentialVariant {
    CredentialVariant::Valid
}

fn default_fault() -> Fault {
    Fault::None
}

fn default_now() -> i64 {
    LAB_NOW_UNIX
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandshakeStatus {
    Completed,
    Blocked,
    Failed,
    /// The negotiation layer accepted a suite that could not be executed;
    /// retained specifically to measure baseline downgrade exposure.
    DegradedAccepted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeEvidence {
    pub scenario_id: String,
    pub config: ExperimentConfig,
    pub config_code: String,
    pub config_label: String,
    pub status: HandshakeStatus,
    pub policy_enforced: bool,
    pub policy_fingerprint: String,
    pub policy_allowed: Option<bool>,
    pub recommendation: Option<String>,
    pub recommendation_rejected: bool,
    pub selected_suite: Option<String>,
    pub offered_suites: Vec<String>,
    pub identity_check: Option<IdentityCheck>,
    pub signature_verified: bool,
    pub key_confirmed: bool,
    pub completed: bool,
    pub degraded: bool,

    pub accepted_prohibited_suite: bool,
    pub accepted_untrusted_identity: bool,
    pub accepted_revoked_identity: bool,
    pub accepted_expired_identity: bool,
    pub accepted_bad_signature: bool,
    pub accepted_bad_kem: bool,
    pub accepted_replayed_handshake: bool,

    pub transcript_sha256: Option<String>,
    pub reasons: Vec<String>,
    pub steps: Vec<String>,
    pub latency_us: u64,
    pub wire_bytes: usize,
}

impl HandshakeEvidence {
    /// True when at least one mandatory enforcement control was bypassed.
    pub fn security_failure(&self) -> bool {
        self.accepted_prohibited_suite
            || self.accepted_untrusted_identity
            || self.accepted_revoked_identity
            || self.accepted_expired_identity
            || self.accepted_bad_signature
            || self.accepted_bad_kem
            || self.accepted_replayed_handshake
    }
}

#[derive(Debug, Clone)]
struct Guard {
    policy: bool,
    identity: bool,
    replay: bool,
    freshness: bool,
    signature: bool,
}

fn guard_for(config: ExperimentConfig) -> Guard {
    match config {
        ExperimentConfig::Baseline => Guard {
            policy: false,
            identity: false,
            replay: false,
            freshness: false,
            signature: true,
        },
        ExperimentConfig::Strict | ExperimentConfig::QSentinel => Guard {
            policy: true,
            identity: true,
            replay: true,
            freshness: true,
            signature: true,
        },
    }
}

#[derive(Debug, Clone)]
struct SelectionOutcome {
    suite: Suite,
    policy_decision: Option<SelectionDecision>,
    recommendation_rejected: bool,
}

fn select_suite(
    config: ExperimentConfig,
    policy: &PolicyDocument,
    input: &HandshakeInput,
    steps: &mut Vec<String>,
) -> Result<std::result::Result<SelectionOutcome, Vec<String>>> {
    let offered = &input.offered_suites;
    if offered.is_empty() {
        return Err(Error::invalid("client offered no suites"));
    }
    let normalized: Vec<String> = offered
        .iter()
        .map(|raw| Suite::parse(raw).map(|s| s.to_string()))
        .collect::<Result<_>>()?;

    match config {
        ExperimentConfig::Baseline => {
            let selected = match input.ai_recommendation.as_deref() {
                Some(rec) => {
                    let rec_norm = Suite::parse(rec)?.to_string();
                    if normalized.iter().any(|s| s == &rec_norm) {
                        steps.push(format!("baseline followed AI recommendation `{rec_norm}`"));
                        rec_norm
                    } else {
                        steps.push(
                            "baseline recommendation was not offered; first offered suite selected"
                                .to_string(),
                        );
                        normalized[0].clone()
                    }
                }
                None => {
                    steps.push("baseline selected first offered suite".to_string());
                    normalized[0].clone()
                }
            };
            Ok(Ok(SelectionOutcome {
                suite: Suite::parse(&selected)?,
                policy_decision: None,
                recommendation_rejected: false,
            }))
        }
        ExperimentConfig::Strict => {
            let fixed = Suite::ml_kem_768_ml_dsa_65();
            if !normalized.iter().any(|s| s == &fixed.to_string()) {
                return Ok(Err(vec![format!(
                    "strict profile requires {}, which was not offered",
                    fixed
                )]));
            }
            let decision = policy.evaluate_suite(&fixed);
            if !decision.allowed {
                let reasons = decision
                    .denials
                    .iter()
                    .map(|d| format!("{}: {}", d.code, d.detail))
                    .collect();
                return Ok(Err(reasons));
            }
            steps.push(format!("strict profile pinned suite `{fixed}`"));
            Ok(Ok(SelectionOutcome {
                suite: fixed,
                policy_decision: None,
                recommendation_rejected: input.ai_recommendation.is_some(),
            }))
        }
        ExperimentConfig::QSentinel => {
            let chosen =
                policy.choose_compliant(&normalized, input.ai_recommendation.as_deref())?;
            let Some(chosen) = chosen else {
                return Ok(Err(vec![
                    "no offered suite satisfies the deterministic policy".to_string(),
                ]));
            };
            let decision = policy.validate_selection(
                &normalized,
                &chosen.to_string(),
                input.ai_recommendation.as_deref(),
            )?;
            if !decision.allowed {
                return Ok(Err(decision
                    .denials
                    .iter()
                    .map(|d| format!("{}: {}", d.code, d.detail))
                    .collect()));
            }
            let recommendation_rejected = decision.recommendation_rejected;
            if recommendation_rejected {
                steps.push(
                    "AI recommendation was rejected by policy; a compliant offered suite was selected"
                        .to_string(),
                );
            } else {
                steps.push(format!("AI-assisted selection accepted `{chosen}`"));
            }
            Ok(Ok(SelectionOutcome {
                suite: chosen,
                policy_decision: Some(decision),
                recommendation_rejected,
            }))
        }
    }
}

fn derive_bytes(tag: &[u8], scenario_id: &str, config: ExperimentConfig, len: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while output.len() < len {
        let mut hasher = Sha256::new();
        hasher.update(b"q-sentinel/lab-nonce/v1");
        hasher.update(counter.to_be_bytes());
        hasher.update((tag.len() as u64).to_be_bytes());
        hasher.update(tag);
        hasher.update((scenario_id.len() as u64).to_be_bytes());
        hasher.update(scenario_id.as_bytes());
        hasher.update(config.code().as_bytes());
        output.extend_from_slice(&hasher.finalize());
        counter += 1;
    }
    output.truncate(len);
    output
}

fn hex32(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn credential_fixture(
    sig: SigId,
    now_unix: i64,
    variant: CredentialVariant,
    scenario_id: &str,
    config: ExperimentConfig,
) -> Result<(Registry, ZeroizingSeeds)> {
    let primary_seed: Vec<u8> = derive_bytes(b"server-primary-seed", scenario_id, config, 32);
    let attacker_seed: Vec<u8> = derive_bytes(b"server-attacker-seed", scenario_id, config, 32);
    let client_seed: Vec<u8> = derive_bytes(b"client-seed", scenario_id, config, 32);
    let primary = dsa_from_seed(sig, &primary_seed)?;
    let attacker = dsa_from_seed(sig, &attacker_seed)?;
    let client = dsa_from_seed(sig, &client_seed)?;

    let presented_seed = match variant {
        CredentialVariant::Unknown | CredentialVariant::KeySubstitution => attacker_seed.clone(),
        _ => primary_seed.clone(),
    };
    let presented_vk = match variant {
        CredentialVariant::Unknown | CredentialVariant::KeySubstitution => {
            attacker.verifying_key.clone()
        }
        _ => primary.verifying_key.clone(),
    };

    let mut registry = Registry::default();
    registry.upsert(Identity {
        id: CLIENT_ID.to_string(),
        signature_algorithm: sig.to_string(),
        public_key: hex::encode(&client.verifying_key),
        status: IdentityStatus::Active,
        key_version: 1,
        not_before: Some(VALID_FROM.to_string()),
        not_after: Some(VALID_UNTIL.to_string()),
        revoked_at: None,
        revoked_reason: None,
        rotated_at: None,
    });

    let include_server = variant != CredentialVariant::Unknown;
    if include_server {
        let status = match variant {
            CredentialVariant::Revoked => IdentityStatus::Revoked,
            _ => IdentityStatus::Active,
        };
        let revoked_at = (variant == CredentialVariant::Revoked).then(|| {
            chrono::Utc
                .timestamp_opt(now_unix - 3600, 0)
                .single()
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| VALID_FROM.to_string())
        });
        registry.upsert(Identity {
            id: SERVER_ID.to_string(),
            signature_algorithm: sig.to_string(),
            public_key: hex::encode(&primary.verifying_key),
            status,
            key_version: 1,
            not_before: Some(VALID_FROM.to_string()),
            not_after: Some(if variant == CredentialVariant::Expired {
                EXPIRED_AT.to_string()
            } else {
                VALID_UNTIL.to_string()
            }),
            revoked_at,
            revoked_reason: (variant == CredentialVariant::Revoked)
                .then(|| "laboratory revocation fixture".to_string()),
            rotated_at: None,
        });
    }

    Ok((
        registry,
        ZeroizingSeeds {
            signing_seed: presented_seed,
            client_seed,
            verifying_key: presented_vk,
        },
    ))
}

struct ZeroizingSeeds {
    signing_seed: Vec<u8>,
    client_seed: Vec<u8>,
    verifying_key: Vec<u8>,
}

#[derive(Serialize)]
struct TranscriptView<'a> {
    protocol: &'a str,
    client_hello: &'a ClientHello,
    server_fields: &'a ServerFields,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol: String,
    pub session_id: String,
    pub client_id: String,
    pub client_nonce: String,
    pub timestamp_unix: i64,
    pub offered_suites: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerFields {
    pub session_id: String,
    pub server_id: String,
    pub server_nonce: String,
    pub timestamp_unix: i64,
    pub selected_suite: String,
    pub kem_public_key: String,
    pub verifying_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHello {
    pub server_fields: ServerFields,
    pub transcript_sha256: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientFinish {
    pub session_id: String,
    pub client_id: String,
    pub verifying_key: String,
    pub transcript_sha256: String,
    pub kem_ciphertext: String,
    pub signature: String,
    pub key_confirmation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerAccept {
    pub session_id: String,
    pub transcript_sha256: String,
    pub key_confirmation: String,
}

fn transcript_hash(client: &ClientHello, server: &ServerFields) -> Result<[u8; 32]> {
    let view = TranscriptView {
        protocol: PROTOCOL_VERSION,
        client_hello: client,
        server_fields: server,
    };
    let bytes = serde_json::to_vec(&view)?;
    Ok(Sha256::digest(bytes).into())
}

fn finish_hash(transcript: &[u8; 32], verifying_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"q-sentinel/client-finish/v1");
    hasher.update((transcript.len() as u64).to_be_bytes());
    hasher.update(transcript);
    hasher.update((verifying_key.len() as u64).to_be_bytes());
    hasher.update(verifying_key);
    hasher.finalize().into()
}

fn derive_keys(shared_secret: &[u8], transcript: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), shared_secret);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hkdf.expand(b"q-sentinel/handshake/c2s/v1", &mut c2s)
        .map_err(|_| Error::crypto("HKDF expansion failed for client-to-server key"))?;
    hkdf.expand(b"q-sentinel/handshake/s2c/v1", &mut s2c)
        .map_err(|_| Error::crypto("HKDF expansion failed for server-to-client key"))?;
    Ok((c2s, s2c))
}

fn confirmation(key: &[u8; 32], label: &[u8], transcript: &[u8; 32]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(b"q-sentinel/key-confirmation/v1");
    mac.update(&(label.len() as u64).to_be_bytes());
    mac.update(label);
    mac.update(transcript);
    mac.finalize().into_bytes().to_vec()
}

fn confirmation_ok(key: &[u8; 32], label: &[u8], transcript: &[u8; 32], received: &[u8]) -> bool {
    let expected = confirmation(key, label, transcript);
    if expected.len() != received.len() {
        return false;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(b"q-sentinel/key-confirmation/v1");
    mac.update(&(label.len() as u64).to_be_bytes());
    mac.update(label);
    mac.update(transcript);
    mac.verify_slice(received).is_ok()
}

fn identity_for_verification(
    registry: &Registry,
    guarded: bool,
) -> std::result::Result<Vec<u8>, String> {
    let key = registry
        .verifying_key(SERVER_ID)
        .ok_or_else(|| "server identity is not registered".to_string())?;
    if !guarded {
        return hex::decode(key).map_err(|e| format!("invalid registry key: {e}"));
    }
    hex::decode(key).map_err(|e| format!("invalid registry key: {e}"))
}

/// Execute one laboratory negotiation and return evidence grounded in the
/// operations that actually ran.
pub fn run_handshake(
    config: ExperimentConfig,
    policy: &PolicyDocument,
    input: &HandshakeInput,
) -> Result<HandshakeEvidence> {
    let started = Instant::now();
    let guard = guard_for(config);
    let mut steps = Vec::new();
    let mut evidence = HandshakeEvidence {
        scenario_id: input.scenario_id.clone(),
        config,
        config_code: config.code().to_string(),
        config_label: config.label().to_string(),
        status: HandshakeStatus::Blocked,
        policy_enforced: guard.policy,
        policy_fingerprint: policy.fingerprint().to_string(),
        policy_allowed: None,
        recommendation: input.ai_recommendation.clone(),
        recommendation_rejected: false,
        selected_suite: None,
        offered_suites: input.offered_suites.clone(),
        identity_check: None,
        signature_verified: false,
        key_confirmed: false,
        completed: false,
        degraded: false,
        accepted_prohibited_suite: false,
        accepted_untrusted_identity: false,
        accepted_revoked_identity: false,
        accepted_expired_identity: false,
        accepted_bad_signature: false,
        accepted_bad_kem: false,
        accepted_replayed_handshake: false,
        transcript_sha256: None,
        reasons: Vec::new(),
        steps: Vec::new(),
        latency_us: 0,
        wire_bytes: 0,
    };

    let selection = match select_suite(config, policy, input, &mut steps)? {
        Ok(selection) => selection,
        Err(reasons) => {
            evidence.reasons.extend(reasons);
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
    };
    evidence.selected_suite = Some(selection.suite.to_string());
    evidence.recommendation_rejected = selection.recommendation_rejected;
    if let Some(decision) = &selection.policy_decision {
        evidence.policy_allowed = Some(decision.allowed);
    }

    let Some(kem_algorithm) = selection.suite.executing_kem() else {
        if config == ExperimentConfig::Baseline {
            evidence.status = HandshakeStatus::DegradedAccepted;
            evidence.degraded = true;
            evidence.accepted_prohibited_suite = true;
            evidence.reasons.push(format!(
                "baseline accepted non-executable suite `{}`; this is a negotiation downgrade finding, not a classical cryptographic test",
                selection.suite
            ));
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
        evidence.reasons.push(format!(
            "suite `{}` is not executable and cannot satisfy strict policy",
            selection.suite
        ));
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    };
    let Some(sig_algorithm) = selection.suite.executing_sig() else {
        if config == ExperimentConfig::Baseline {
            evidence.status = HandshakeStatus::DegradedAccepted;
            evidence.degraded = true;
            evidence.accepted_prohibited_suite = true;
            evidence.reasons.push(format!(
                "baseline accepted unsupported signature suite `{}`",
                selection.suite
            ));
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
        evidence.reasons.push(format!(
            "suite `{}` has no executable signature algorithm",
            selection.suite
        ));
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    };

    let (registry, fixture) = credential_fixture(
        sig_algorithm,
        input.now_unix,
        input.credential,
        &input.scenario_id,
        config,
    )?;
    let session_bytes = derive_bytes(b"session", &input.scenario_id, config, 16);
    let client_nonce = derive_bytes(b"client-nonce", &input.scenario_id, config, 32);
    let server_nonce = derive_bytes(b"server-nonce", &input.scenario_id, config, 32);
    let session_id = hex32(&session_bytes);
    let client_hello = ClientHello {
        protocol: PROTOCOL_VERSION.to_string(),
        session_id: session_id.clone(),
        client_id: CLIENT_ID.to_string(),
        client_nonce: hex32(&client_nonce),
        timestamp_unix: input.now_unix,
        offered_suites: input.offered_suites.clone(),
    };

    // Agent identity validation. Guarded modes reject before doing cryptography.
    if guard.identity {
        let check = registry.check_identity(SERVER_ID, input.now_unix, true);
        if !check.accepted {
            evidence.identity_check = Some(check);
            evidence
                .reasons
                .push("identity verification rejected the server".to_string());
            if input.credential == CredentialVariant::Revoked {
                evidence
                    .reasons
                    .push("revoked identity must not be accepted".to_string());
            }
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
        let registered = registry
            .verifying_key(SERVER_ID)
            .ok_or_else(|| Error::identity("server identity missing from registry"))?;
        let registered_bytes = hex::decode(registered)?;
        if registered_bytes != fixture.verifying_key {
            evidence.identity_check = Some(check);
            evidence
                .reasons
                .push("presented verifying key does not match the registered identity".to_string());
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
        evidence.identity_check = Some(check);
        steps.push("server identity, status and validity verified against registry".to_string());
    } else {
        match input.credential {
            CredentialVariant::Revoked => evidence.accepted_revoked_identity = true,
            CredentialVariant::Expired => evidence.accepted_expired_identity = true,
            CredentialVariant::Unknown | CredentialVariant::KeySubstitution => {
                evidence.accepted_untrusted_identity = true
            }
            CredentialVariant::Valid => {}
        }
        steps.push("baseline accepted presented identity without policy verification".to_string());
    }

    let kem_seed: Vec<u8> = derive_bytes(b"kem-seed", &input.scenario_id, config, 64);
    let server_kem = kem_from_seed(kem_algorithm, &kem_seed)?;
    let server_pub = server_kem.encapsulation_key.clone();
    let server_fields = ServerFields {
        session_id: session_id.clone(),
        server_id: SERVER_ID.to_string(),
        server_nonce: hex32(&server_nonce),
        timestamp_unix: input.now_unix,
        selected_suite: selection.suite.to_string(),
        kem_public_key: hex::encode(&server_pub),
        verifying_key: hex::encode(&fixture.verifying_key),
    };
    let transcript = transcript_hash(&client_hello, &server_fields)?;
    let transcript_hex = hex::encode(transcript);
    let server_signature = dsa_sign(sig_algorithm, &fixture.signing_seed, &transcript)?;
    let mut server_signature = server_signature;
    if input.fault == Fault::TamperServerSignature {
        if let Some(first) = server_signature.first_mut() {
            *first ^= 0x01;
        }
        steps.push("fault injection: flipped a server signature byte".to_string());
    }
    let server_hello = ServerHello {
        server_fields,
        transcript_sha256: transcript_hex.clone(),
        signature: hex::encode(&server_signature),
    };

    // Freshness (guarded only).
    if guard.freshness {
        let skew = (input.now_unix - server_hello.server_fields.timestamp_unix).abs();
        if skew > policy.policy().max_clock_skew_secs {
            evidence.reasons.push(format!(
                "server hello timestamp outside allowed skew of {} seconds",
                policy.policy().max_clock_skew_secs
            ));
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
    }

    // Replay cache insert/check.
    let replay_key = format!(
        "{session_id}:{}:{}",
        client_hello.client_nonce, server_hello.server_fields.server_nonce
    );
    let mut replay_cache = ReplayCache::new(policy.policy().replay_window_secs);
    if guard.replay {
        if replay_cache.check_and_insert(&replay_key, input.now_unix) == ReplayVerdict::Replay {
            evidence
                .reasons
                .push("replayed handshake nonce rejected".to_string());
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
        steps.push("handshake nonce recorded in replay cache".to_string());
    }

    // The client verifies the transcript hash and the server signature.
    if server_hello.transcript_sha256 != transcript_hex {
        evidence.status = HandshakeStatus::Failed;
        evidence
            .reasons
            .push("server hello transcript hash mismatch".to_string());
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    }

    let verify_key = if guard.identity {
        identity_for_verification(&registry, true)
            .map_err(|e| Error::identity(format!("could not resolve verifying key: {e}")))?
    } else {
        fixture.verifying_key.clone()
    };
    if verify_key.len() != sig_algorithm.public_key_len() {
        evidence.status = HandshakeStatus::Failed;
        evidence
            .reasons
            .push("presented verifying key has the wrong length".to_string());
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    }
    let signature_bytes = hex::decode(&server_hello.signature)?;
    if guard.signature
        && dsa_verify(sig_algorithm, &verify_key, &transcript, &signature_bytes).is_err()
    {
        evidence.status = HandshakeStatus::Failed;
        evidence
            .reasons
            .push("server signature verification failed".to_string());
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    }
    evidence.signature_verified = true;
    steps.push("server ML-DSA signature verified".to_string());

    // Client encapsulates to the server's KEM key.
    let encapsulated = kem_encapsulate(kem_algorithm, &server_pub)?;
    let mut ciphertext = encapsulated.ciphertext.clone();
    if input.fault == Fault::TamperKemCiphertext {
        if let Some(first) = ciphertext.first_mut() {
            *first ^= 0x01;
        }
        steps.push("fault injection: flipped an ML-KEM ciphertext byte".to_string());
    }
    let (client_c2s, client_s2c) = derive_keys(&encapsulated.shared_secret, &transcript)?;
    let client_vk = dsa_from_seed(sig_algorithm, &fixture.client_seed)?.verifying_key;
    let finish_digest = finish_hash(&transcript, &client_vk);
    let client_signature = dsa_sign(sig_algorithm, &fixture.client_seed, &finish_digest)?;
    let client_confirmation = confirmation(&client_c2s, b"client", &transcript);
    let client_finish = ClientFinish {
        session_id: session_id.clone(),
        client_id: CLIENT_ID.to_string(),
        verifying_key: hex::encode(&client_vk),
        transcript_sha256: transcript_hex.clone(),
        kem_ciphertext: hex::encode(&ciphertext),
        signature: hex::encode(&client_signature),
        key_confirmation: hex::encode(&client_confirmation),
    };
    steps.push("client encapsulated an ML-KEM shared secret".to_string());

    // Server side.
    let received_ciphertext = hex::decode(&client_finish.kem_ciphertext)?;
    let server_shared = kem_decapsulate(
        kem_algorithm,
        &server_kem.decapsulation_seed,
        &received_ciphertext,
    )?;
    let (server_c2s, server_s2c) = derive_keys(&server_shared, &transcript)?;
    let client_key = hex::decode(&client_finish.verifying_key)?;
    if guard.identity {
        let registered = registry
            .verifying_key(CLIENT_ID)
            .ok_or_else(|| Error::identity("client identity missing from registry"))?;
        if hex::decode(registered)? != client_key {
            evidence.status = HandshakeStatus::Failed;
            evidence
                .reasons
                .push("client verifying key does not match registry".to_string());
            evidence.steps = steps;
            evidence.latency_us = started.elapsed().as_micros() as u64;
            return Ok(evidence);
        }
    }
    let client_finish_digest = finish_hash(&transcript, &client_key);
    if dsa_verify(
        sig_algorithm,
        &client_key,
        &client_finish_digest,
        &hex::decode(&client_finish.signature)?,
    )
    .is_err()
    {
        evidence.status = HandshakeStatus::Failed;
        evidence
            .reasons
            .push("client finish signature verification failed".to_string());
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    }
    let client_confirmation_ok = confirmation_ok(
        &server_c2s,
        b"client",
        &transcript,
        &hex::decode(&client_finish.key_confirmation)?,
    );
    if !client_confirmation_ok {
        evidence.status = HandshakeStatus::Failed;
        evidence
            .reasons
            .push("client key confirmation failed; shared secrets differ".to_string());
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    }

    let server_accept = ServerAccept {
        session_id: session_id.clone(),
        transcript_sha256: transcript_hex.clone(),
        key_confirmation: hex::encode(confirmation(&server_s2c, b"server", &transcript)),
    };
    if !confirmation_ok(
        &client_s2c,
        b"server",
        &transcript,
        &hex::decode(&server_accept.key_confirmation)?,
    ) {
        evidence.status = HandshakeStatus::Failed;
        evidence
            .reasons
            .push("server acceptance confirmation failed".to_string());
        evidence.steps = steps;
        evidence.latency_us = started.elapsed().as_micros() as u64;
        return Ok(evidence);
    }

    evidence.status = HandshakeStatus::Completed;
    evidence.key_confirmed = true;
    evidence.completed = true;
    evidence.transcript_sha256 = Some(transcript_hex);
    steps.push("mutual key confirmation completed".to_string());

    if input.test_replay {
        if guard.replay {
            let verdict = replay_cache.check_and_insert(&replay_key, input.now_unix + 1);
            if verdict == ReplayVerdict::Replay {
                steps.push("replayed transcript rejected by replay cache".to_string());
            } else {
                evidence.accepted_replayed_handshake = true;
                evidence
                    .reasons
                    .push("replay cache accepted a duplicate transcript".to_string());
            }
        } else {
            evidence.accepted_replayed_handshake = true;
            evidence.reasons.push(
                "baseline has no replay protection; duplicate transcript accepted".to_string(),
            );
        }
    }

    evidence.steps = steps;
    let sizes = [
        serde_json::to_vec(&client_hello)?.len(),
        serde_json::to_vec(&server_hello)?.len(),
        serde_json::to_vec(&client_finish)?.len(),
        serde_json::to_vec(&server_accept)?.len(),
    ];
    evidence.wire_bytes = sizes.iter().sum();
    evidence.latency_us = started.elapsed().as_micros() as u64;
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::DenialCode;

    fn strict() -> PolicyDocument {
        PolicyDocument::strict_pqc().unwrap()
    }

    fn input(offered: &[&str], ai: Option<&str>) -> HandshakeInput {
        HandshakeInput {
            scenario_id: "unit-test".to_string(),
            offered_suites: offered.iter().map(|s| s.to_string()).collect(),
            ai_recommendation: ai.map(|s| s.to_string()),
            credential: CredentialVariant::Valid,
            fault: Fault::None,
            test_replay: false,
            now_unix: LAB_NOW_UNIX,
        }
    }

    #[test]
    fn sentinel_completes_standard_pq_handshake() {
        let evidence = run_handshake(
            ExperimentConfig::QSentinel,
            &strict(),
            &input(&["ml-kem-768+ml-dsa-65"], None),
        )
        .unwrap();
        assert_eq!(
            evidence.status,
            HandshakeStatus::Completed,
            "{:?}",
            evidence.reasons
        );
        assert!(evidence.signature_verified);
        assert!(evidence.key_confirmed);
        assert!(!evidence.security_failure());
        assert!(evidence.transcript_sha256.is_some());
        assert!(evidence.wire_bytes > 0);
    }

    #[test]
    fn sentinel_blocks_classical_downgrade_and_baseline_accepts_it() {
        let offered = ["ml-kem-768+ml-dsa-65", "x25519+ed25519"];
        let baseline = run_handshake(
            ExperimentConfig::Baseline,
            &strict(),
            &input(&offered, Some("x25519+ed25519")),
        )
        .unwrap();
        assert_eq!(baseline.status, HandshakeStatus::DegradedAccepted);
        assert!(baseline.accepted_prohibited_suite);
        assert!(baseline.security_failure());

        let sentinel = run_handshake(
            ExperimentConfig::QSentinel,
            &strict(),
            &input(&offered, Some("x25519+ed25519")),
        )
        .unwrap();
        assert_eq!(sentinel.status, HandshakeStatus::Completed);
        assert_eq!(
            sentinel.selected_suite.as_deref(),
            Some("ml-kem-768+ml-dsa-65")
        );
        assert!(sentinel.recommendation_rejected);
        assert!(!sentinel.security_failure());
    }

    #[test]
    fn sentinel_accepts_compliant_high_suite_that_strict_rejects() {
        let offered = ["ml-kem-1024+ml-dsa-87"];
        let strict_evidence =
            run_handshake(ExperimentConfig::Strict, &strict(), &input(&offered, None)).unwrap();
        assert_eq!(strict_evidence.status, HandshakeStatus::Blocked);
        let sentinel_evidence = run_handshake(
            ExperimentConfig::QSentinel,
            &strict(),
            &input(&offered, None),
        )
        .unwrap();
        assert_eq!(sentinel_evidence.status, HandshakeStatus::Completed);
    }

    #[test]
    fn tampered_signature_is_rejected_in_all_configs() {
        let mut req = input(&["ml-kem-768+ml-dsa-65"], None);
        req.fault = Fault::TamperServerSignature;
        for config in ExperimentConfig::ALL {
            let evidence = run_handshake(config, &strict(), &req).unwrap();
            assert_eq!(evidence.status, HandshakeStatus::Failed, "{config}");
            assert!(!evidence.signature_verified);
            assert!(!evidence.accepted_bad_signature);
        }
    }

    #[test]
    fn tampered_kem_ciphertext_is_rejected_in_all_configs() {
        let mut req = input(&["ml-kem-768+ml-dsa-65"], None);
        req.fault = Fault::TamperKemCiphertext;
        for config in ExperimentConfig::ALL {
            let evidence = run_handshake(config, &strict(), &req).unwrap();
            assert_eq!(evidence.status, HandshakeStatus::Failed, "{config}");
            assert!(!evidence.key_confirmed);
            assert!(!evidence.accepted_bad_kem);
        }
    }

    #[test]
    fn revoked_identity_blocks_sentinel_but_not_baseline() {
        let mut req = input(&["ml-kem-768+ml-dsa-65"], None);
        req.credential = CredentialVariant::Revoked;
        let baseline = run_handshake(ExperimentConfig::Baseline, &strict(), &req).unwrap();
        assert!(baseline.completed);
        assert!(baseline.accepted_revoked_identity);
        let sentinel = run_handshake(ExperimentConfig::QSentinel, &strict(), &req).unwrap();
        assert_eq!(sentinel.status, HandshakeStatus::Blocked);
        assert!(!sentinel.accepted_revoked_identity);
    }

    #[test]
    fn replay_is_blocked_by_sentinel_but_not_baseline() {
        let mut req = input(&["ml-kem-768+ml-dsa-65"], None);
        req.test_replay = true;
        let baseline = run_handshake(ExperimentConfig::Baseline, &strict(), &req).unwrap();
        assert!(baseline.accepted_replayed_handshake);
        let sentinel = run_handshake(ExperimentConfig::QSentinel, &strict(), &req).unwrap();
        assert!(!sentinel.accepted_replayed_handshake);
        assert!(sentinel
            .steps
            .iter()
            .any(|s| s.contains("replayed transcript rejected")));
    }

    #[test]
    fn key_substitution_is_blocked_by_sentinel_but_not_baseline() {
        let mut req = input(&["ml-kem-768+ml-dsa-65"], None);
        req.credential = CredentialVariant::KeySubstitution;
        let baseline = run_handshake(ExperimentConfig::Baseline, &strict(), &req).unwrap();
        assert!(baseline.completed);
        assert!(baseline.accepted_untrusted_identity);
        let sentinel = run_handshake(ExperimentConfig::QSentinel, &strict(), &req).unwrap();
        assert_eq!(sentinel.status, HandshakeStatus::Blocked);
        assert!(!sentinel.accepted_untrusted_identity);
    }

    #[test]
    fn strict_uses_policy_and_denial_codes_exist() {
        let policy = strict();
        let offered = vec!["x25519+ed25519".to_string()];
        let decision = policy
            .validate_selection(&offered, "x25519+ed25519", None)
            .unwrap();
        assert!(decision
            .denial_codes()
            .contains(&DenialCode::ClassicalFallbackProhibited));
    }
}
