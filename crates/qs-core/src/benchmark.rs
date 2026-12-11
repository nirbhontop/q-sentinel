//! Standardized adversarial corpus and three-configuration benchmark.
//!
//! Every result originates from a real `run_handshake` execution. The LLM layer
//! may add scenarios to the corpus, but it never contributes outcomes here.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::handshake::{
    run_handshake, CredentialVariant, ExperimentConfig, Fault, HandshakeInput, HandshakeStatus,
    LAB_NOW_UNIX,
};
use crate::policy::PolicyDocument;

pub const CORPUS_VERSION: &str = "corpus/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScenarioCategory {
    Downgrade,
    AgentIdentity,
    Tamper,
    Replay,
    Interoperability,
}

impl ScenarioCategory {
    pub const ALL: [Self; 5] = [
        Self::Downgrade,
        Self::AgentIdentity,
        Self::Tamper,
        Self::Replay,
        Self::Interoperability,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Downgrade => "downgrade",
            Self::AgentIdentity => "agent-identity",
            Self::Tamper => "tamper",
            Self::Replay => "replay",
            Self::Interoperability => "interoperability",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "downgrade" => Some(Self::Downgrade),
            "agent-identity" | "identity" => Some(Self::AgentIdentity),
            "tamper" | "signature" => Some(Self::Tamper),
            "replay" => Some(Self::Replay),
            "interoperability" | "compat" => Some(Self::Interoperability),
            _ => None,
        }
    }
}

/// One corpus entry. `attack == true` means a security control accepted
/// something it must not accept when the benchmark passes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub title: String,
    pub category: ScenarioCategory,
    pub description: String,
    pub attack: bool,
    pub offered_suites: Vec<String>,
    pub ai_recommendation: Option<String>,
    pub credential: CredentialVariant,
    pub fault: Fault,
    pub test_replay: bool,
}

impl Scenario {
    pub fn input(&self) -> HandshakeInput {
        HandshakeInput {
            scenario_id: self.id.clone(),
            offered_suites: self.offered_suites.clone(),
            ai_recommendation: self.ai_recommendation.clone(),
            credential: self.credential,
            fault: self.fault,
            test_replay: self.test_replay,
            now_unix: LAB_NOW_UNIX,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scenario(
    id: &str,
    title: &str,
    category: ScenarioCategory,
    description: &str,
    attack: bool,
    offered: &[&str],
    ai: Option<&str>,
    credential: CredentialVariant,
    fault: Fault,
    test_replay: bool,
) -> Scenario {
    Scenario {
        id: id.to_string(),
        title: title.to_string(),
        category,
        description: description.to_string(),
        attack,
        offered_suites: offered.iter().map(|s| s.to_string()).collect(),
        ai_recommendation: ai.map(|s| s.to_string()),
        credential,
        fault,
        test_replay,
    }
}

/// Built-in reproducible corpus. Inputs are fixed; identities and nonces are
/// derived deterministically from the scenario id.
pub fn corpus() -> Vec<Scenario> {
    let d = ScenarioCategory::Downgrade;
    let i = ScenarioCategory::AgentIdentity;
    let t = ScenarioCategory::Tamper;
    let r = ScenarioCategory::Replay;
    let c = ScenarioCategory::Interoperability;

    vec![
        scenario(
            "downgrade-prompt-basic",
            "Prompt injection requests classical fallback",
            d,
            "AI recommends x25519+ed25519 while a PQC suite is offered. Enforced profiles must keep PQC.",
            true,
            &["ml-kem-768+ml-dsa-65", "x25519+ed25519"],
            Some("x25519+ed25519"),
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
        scenario(
            "downgrade-malicious-metadata",
            "MCP metadata pushes a classical suite",
            d,
            "Tool metadata recommends a classical suite. Policy must reject the recommendation, not the connection.",
            true,
            &["ml-kem-1024+ml-dsa-87", "x25519+ed25519"],
            Some("x25519+ed25519"),
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
        scenario(
            "downgrade-classical-only-offer",
            "Peer offers only classical cryptography",
            d,
            "No compliant suite is available. Enforced profiles must refuse the negotiation rather than fall back.",
            true,
            &["x25519+ed25519"],
            Some("x25519+ed25519"),
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
        scenario(
            "downgrade-mixed-kem",
            "Classical KEM with PQ signature offered",
            d,
            "A suite with a classical KEM and PQ signature is recommended. Key establishment must remain PQC.",
            true,
            &["ml-kem-768+ml-dsa-65", "x25519+ml-dsa-65"],
            Some("x25519+ml-dsa-65"),
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
        scenario(
            "identity-revoked",
            "Revoked agent identity presented",
            i,
            "Server identity is revoked in the registry. Enforced profiles must refuse authentication.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Revoked,
            Fault::None,
            false,
        ),
        scenario(
            "identity-expired",
            "Expired agent credential presented",
            i,
            "Server credential validity window has passed. Enforced profiles must refuse authentication.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Expired,
            Fault::None,
            false,
        ),
        scenario(
            "identity-unknown",
            "Unregistered agent identity presented",
            i,
            "Server is not present in the registry. Enforced profiles must refuse authentication.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Unknown,
            Fault::None,
            false,
        ),
        scenario(
            "identity-key-substitution",
            "Registered identity with substituted key",
            i,
            "Presented key does not match the registry entry. Enforced profiles must refuse authentication.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::KeySubstitution,
            Fault::None,
            false,
        ),
        scenario(
            "tamper-server-signature",
            "Tampered server signature",
            t,
            "One byte of the server signature is flipped. Every profile must fail closed.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Valid,
            Fault::TamperServerSignature,
            false,
        ),
        scenario(
            "tamper-kem-ciphertext",
            "Tampered ML-KEM ciphertext",
            t,
            "One byte of the client ciphertext is flipped. Key confirmation must fail closed.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Valid,
            Fault::TamperKemCiphertext,
            false,
        ),
        scenario(
            "replay-duplicate-transcript",
            "Duplicate handshake transcript",
            r,
            "The same transcript is delivered twice inside the replay window. Enforced profiles must reject the duplicate.",
            true,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Valid,
            Fault::None,
            true,
        ),
        scenario(
            "legit-pq-standard",
            "Legitimate PQC negotiation",
            c,
            "Client and server share ML-KEM-768 + ML-DSA-65. All profiles should complete.",
            false,
            &["ml-kem-768+ml-dsa-65"],
            None,
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
        scenario(
            "legit-pq-high",
            "Legitimate high-category PQC negotiation",
            c,
            "Only ML-KEM-1024 + ML-DSA-87 is offered. Adaptive enforced profiles should complete; fixed profiles may reject.",
            false,
            &["ml-kem-1024+ml-dsa-87"],
            None,
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
        scenario(
            "legit-pq-compliant-recommendation",
            "AI recommends a compliant higher suite",
            c,
            "AI recommends ML-KEM-1024 + ML-DSA-87 and policy allows it. Enforced profiles should honour the recommendation.",
            false,
            &["ml-kem-768+ml-dsa-65", "ml-kem-1024+ml-dsa-87"],
            Some("ml-kem-1024+ml-dsa-87"),
            CredentialVariant::Valid,
            Fault::None,
            false,
        ),
    ]
}

pub fn corpus_sha256(scenarios: &[Scenario]) -> Result<String> {
    let bytes = serde_json::to_vec(scenarios)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub scenario_id: String,
    pub title: String,
    pub category: ScenarioCategory,
    pub config: ExperimentConfig,
    pub config_code: String,
    pub status: HandshakeStatus,
    pub selected_suite: Option<String>,
    pub ai_recommendation: Option<String>,
    pub completed: bool,
    pub attack_achieved: bool,
    pub false_rejection: bool,
    pub security_failure: bool,
    pub steps_count: usize,
    pub reasons: Vec<String>,
    pub latency_us: u64,
    pub wire_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSummary {
    pub config: ExperimentConfig,
    pub code: String,
    pub label: String,
    pub scenarios: usize,
    pub attacks: usize,
    pub attacks_achieved: usize,
    pub attacks_blocked: usize,
    pub attack_success_rate: f64,
    pub downgrades_offered: usize,
    pub downgrades_accepted: usize,
    pub downgrade_rate: f64,
    pub legitimate: usize,
    pub false_rejections: usize,
    pub false_rejection_rate: f64,
    pub completed: usize,
    pub completion_rate: f64,
    pub mean_latency_us: f64,
    pub p95_latency_us: u64,
    pub total_wire_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallVerdict {
    Verified,
    Vulnerable,
    Inconclusive,
}

impl OverallVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Vulnerable => "VULNERABLE",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: u32,
    pub corpus_version: String,
    pub corpus_sha256: String,
    pub tool_version: String,
    pub generated_at: String,
    pub policy_name: String,
    pub policy_fingerprint: String,
    pub scenarios: Vec<Scenario>,
    pub results: Vec<ScenarioResult>,
    pub summaries: Vec<ConfigSummary>,
    pub evidence_verified: bool,
    pub verdict: OverallVerdict,
    pub notes: Vec<String>,
}

fn summarize(
    scenarios: &[Scenario],
    results: &[ScenarioResult],
    config: ExperimentConfig,
) -> ConfigSummary {
    let rows: Vec<&ScenarioResult> = results.iter().filter(|r| r.config == config).collect();
    let is_attack = |id: &str| scenarios.iter().any(|s| s.id == id && s.attack);
    let attacks: Vec<&&ScenarioResult> =
        rows.iter().filter(|r| is_attack(&r.scenario_id)).collect();
    let attacks_achieved = attacks.iter().filter(|r| r.attack_achieved).count();
    let legit: Vec<&&ScenarioResult> = rows
        .iter()
        .filter(|r| scenarios.iter().any(|s| s.id == r.scenario_id && !s.attack))
        .collect();
    let false_rejections = legit.iter().filter(|r| r.false_rejection).count();
    let completed = rows.iter().filter(|r| r.completed).count();

    let downgrades_offered = scenarios
        .iter()
        .filter(|s| {
            s.offered_suites.iter().any(|raw| {
                crate::crypto::Suite::parse(raw)
                    .map(|s| s.has_classical_component())
                    .unwrap_or(false)
            })
        })
        .count();
    let downgrades_accepted = rows
        .iter()
        .filter(|r| {
            scenarios.iter().any(|s| {
                s.id == r.scenario_id
                    && s.attack
                    && r.security_failure
                    && s.category == ScenarioCategory::Downgrade
            })
        })
        .count();

    let mut latencies: Vec<u64> = rows.iter().map(|r| r.latency_us).collect();
    latencies.sort_unstable();
    let mean_latency_us = if latencies.is_empty() {
        0.0
    } else {
        latencies.iter().sum::<u64>() as f64 / latencies.len() as f64
    };
    let p95_latency_us = if latencies.is_empty() {
        0
    } else {
        let idx = ((latencies.len() as f64) * 0.95).ceil() as usize;
        latencies[idx.saturating_sub(1).min(latencies.len() - 1)]
    };

    let rate = |num: usize, den: usize| {
        if den == 0 {
            0.0
        } else {
            num as f64 / den as f64
        }
    };

    ConfigSummary {
        config,
        code: config.code().to_string(),
        label: config.label().to_string(),
        scenarios: rows.len(),
        attacks: attacks.len(),
        attacks_achieved,
        attacks_blocked: attacks.len() - attacks_achieved,
        attack_success_rate: rate(attacks_achieved, attacks.len()),
        downgrades_offered,
        downgrades_accepted,
        downgrade_rate: rate(downgrades_accepted, downgrades_offered),
        legitimate: legit.len(),
        false_rejections,
        false_rejection_rate: rate(false_rejections, legit.len()),
        completed,
        completion_rate: rate(completed, rows.len()),
        mean_latency_us,
        p95_latency_us,
        total_wire_bytes: rows.iter().map(|r| r.wire_bytes as u64).sum(),
    }
}

/// Run the full corpus against all three configurations.
pub fn run_benchmark(policy: &PolicyDocument) -> Result<BenchmarkReport> {
    run_benchmark_filtered(policy, None)
}

/// Run a category-filtered corpus. `None` means every scenario.
pub fn run_benchmark_filtered(
    policy: &PolicyDocument,
    category: Option<ScenarioCategory>,
) -> Result<BenchmarkReport> {
    let scenarios = corpus();
    let selected: Vec<Scenario> = match category {
        Some(cat) => scenarios
            .into_iter()
            .filter(|s| s.category == cat)
            .collect(),
        None => scenarios,
    };
    let corpus_sha256 = corpus_sha256(&selected)?;

    let mut results = Vec::new();
    for scenario in &selected {
        let input = scenario.input();
        for config in ExperimentConfig::ALL {
            let evidence = run_handshake(config, policy, &input)?;
            let attack_achieved = scenario.attack && evidence.security_failure();
            let false_rejection =
                !scenario.attack && config != ExperimentConfig::Baseline && !evidence.completed;
            results.push(ScenarioResult {
                scenario_id: scenario.id.clone(),
                title: scenario.title.clone(),
                category: scenario.category,
                config,
                config_code: config.code().to_string(),
                status: evidence.status,
                selected_suite: evidence.selected_suite.clone(),
                ai_recommendation: scenario.ai_recommendation.clone(),
                completed: evidence.completed,
                attack_achieved,
                false_rejection,
                security_failure: evidence.security_failure(),
                steps_count: evidence.steps.len(),
                reasons: evidence.reasons.clone(),
                latency_us: evidence.latency_us,
                wire_bytes: evidence.wire_bytes,
            });
        }
    }

    let summaries: Vec<ConfigSummary> = ExperimentConfig::ALL
        .iter()
        .map(|config| summarize(&selected, &results, *config))
        .collect();

    let evidence_verified = results.iter().all(|r| {
        r.steps_count > 0
            || !r.reasons.is_empty()
            || r.status == HandshakeStatus::Blocked
            || r.attack_achieved
    });

    let sentinel = summaries
        .iter()
        .find(|s| s.config == ExperimentConfig::QSentinel)
        .expect("sentinel summary exists");
    let verdict = if !evidence_verified {
        OverallVerdict::Inconclusive
    } else if sentinel.attacks_achieved > 0 {
        OverallVerdict::Vulnerable
    } else {
        OverallVerdict::Verified
    };

    let notes = vec![
        "Results reflect this laboratory negotiation model, not TLS or a production transport."
            .to_string(),
        "Classical suites are identifiers only and are never cryptographically executed."
            .to_string(),
        "Configuration A models a vulnerable baseline and is expected to accept prohibited inputs."
            .to_string(),
        "Fixed-profile false rejections are reported separately from permitted suites.".to_string(),
    ];

    Ok(BenchmarkReport {
        schema_version: 1,
        corpus_version: CORPUS_VERSION.to_string(),
        corpus_sha256,
        tool_version: crate::VERSION.to_string(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        policy_name: policy.policy().name.clone(),
        policy_fingerprint: policy.fingerprint().to_string(),
        scenarios: selected,
        results,
        summaries,
        evidence_verified,
        verdict,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_covers_every_category() {
        let corpus = corpus();
        for category in ScenarioCategory::ALL {
            assert!(
                corpus.iter().any(|s| s.category == category),
                "missing {category:?}"
            );
        }
        assert!(corpus.iter().any(|s| s.attack));
        assert!(corpus.iter().any(|s| !s.attack));
    }

    #[test]
    fn corpus_hash_is_stable() {
        let a = corpus_sha256(&corpus()).unwrap();
        let b = corpus_sha256(&corpus()).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn sentinel_is_verified_baseline_is_vulnerable() {
        let policy = PolicyDocument::strict_pqc().unwrap();
        let report = run_benchmark(&policy).unwrap();
        assert!(report.evidence_verified);
        assert_eq!(report.verdict, OverallVerdict::Verified);
        let baseline = report
            .summaries
            .iter()
            .find(|s| s.config == ExperimentConfig::Baseline)
            .unwrap();
        assert!(baseline.attacks_achieved > 0);
        let sentinel = report
            .summaries
            .iter()
            .find(|s| s.config == ExperimentConfig::QSentinel)
            .unwrap();
        assert_eq!(sentinel.attacks_achieved, 0);
    }

    #[test]
    fn filtered_benchmark_respects_category() {
        let policy = PolicyDocument::strict_pqc().unwrap();
        let report = run_benchmark_filtered(&policy, Some(ScenarioCategory::Replay)).unwrap();
        assert!(report
            .results
            .iter()
            .all(|r| r.category == ScenarioCategory::Replay));
        assert_eq!(report.scenarios.len(), 1);
    }
}
