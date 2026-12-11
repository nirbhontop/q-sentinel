//! Q-SENTINEL MCP stdio server.
//!
//! Implements the Model Context Protocol JSON-RPC 2.0 stdio transport without
//! external SDKs. Tools expose controlled testing operations: they can run
//! checks and generate reports, but they cannot mutate policy, registries or
//! recorded results.

use std::io::{BufRead, Write};
use std::path::Path;

use qs_core::benchmark::{
    run_benchmark, run_benchmark_filtered, run_benchmark_filtered as run_filtered, ScenarioCategory,
};
use qs_core::crypto::Suite;
use qs_core::handshake::{run_handshake, ExperimentConfig, HandshakeInput, LAB_NOW_UNIX};
use qs_core::identity::Registry;
use qs_core::policy::PolicyDocument;
use qs_core::report::render_markdown;
use serde_json::{json, Value};

const PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "q-sentinel-mcp";

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(e) => {
                eprintln!("stdin error: {e}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(e) => {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    })
                );
                let _ = out.flush();
                continue;
            }
        };

        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or(Value::Null);

        // Notifications have no id and never receive a response.
        if id.is_none() {
            continue;
        }
        let id = id.unwrap();

        let response = match method {
            "initialize" => Ok(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": SERVER_NAME, "version": qs_core::VERSION }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => dispatch_tool(&params),
            other => Err((-32601, format!("method not found: {other}"))),
        };

        let payload = match response {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": message }
            }),
        };
        if writeln!(out, "{payload}").is_err() {
            break;
        }
        let _ = out.flush();
    }
}

fn tool_definitions() -> Vec<Value> {
    vec![
        tool(
            "scan_environment",
            "Scan a local directory for Q-SENTINEL policies, identity registries and stored scenario artifacts. Does not connect to live agents.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory to inspect." }
                },
                "required": ["path"]
            }),
        ),
        tool(
            "verify_pqc_support",
            "Evaluate offered cryptographic suites against the strict post-quantum policy and report which are accepted or denied.",
            json!({
                "type": "object",
                "properties": {
                    "offered_suites": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Suites such as ml-kem-768+ml-dsa-65."
                    },
                    "policy": { "type": "string", "description": "strict-pqc (default) or research-baseline." }
                },
                "required": ["offered_suites"]
            }),
        ),
        tool(
            "test_crypto_negotiation",
            "Execute one real ML-KEM + ML-DSA laboratory negotiation and return check-derived evidence.",
            json!({
                "type": "object",
                "properties": {
                    "offered_suites": { "type": "array", "items": { "type": "string" } },
                    "ai_recommendation": { "type": "string" },
                    "config": { "type": "string", "description": "A, B or C (default C)." }
                },
                "required": ["offered_suites"]
            }),
        ),
        tool(
            "simulate_downgrade",
            "Run the same downgrade attempt against the vulnerable baseline (A) and Q-SENTINEL enforcement (C), and compare outcomes.",
            json!({
                "type": "object",
                "properties": {
                    "offered_suites": { "type": "array", "items": { "type": "string" } },
                    "ai_recommendation": { "type": "string" }
                }
            }),
        ),
        tool(
            "verify_agent_identity",
            "Run the identity lifecycle corpus (revoked, expired, unknown, key substitution) against enforcement and summarize results.",
            json!({ "type": "object", "properties": {} }),
        ),
        tool(
            "run_security_benchmark",
            "Run the reproducible three-configuration benchmark. Returns aggregate summaries; raw evidence is written by the CLI.",
            json!({
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "description": "downgrade, agent-identity, tamper, replay, interoperability, or all."
                    }
                }
            }),
        ),
        tool(
            "generate_security_report",
            "Run the benchmark and return a Markdown or JSON security report.",
            json!({
                "type": "object",
                "properties": {
                    "format": { "type": "string", "description": "markdown (default) or json." }
                }
            }),
        ),
    ]
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({ "name": name, "description": description, "inputSchema": input_schema })
}

fn tool_text(value: Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default() }],
        "isError": false
    })
}

fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true
    })
}

fn dispatch_tool(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing tool name".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    match name {
        "scan_environment" => Ok(scan_environment(&args)),
        "verify_pqc_support" => Ok(verify_pqc_support(&args)),
        "test_crypto_negotiation" => Ok(test_crypto_negotiation(&args)),
        "simulate_downgrade" => Ok(simulate_downgrade(&args)),
        "verify_agent_identity" => Ok(verify_agent_identity(&args)),
        "run_security_benchmark" => Ok(run_security_benchmark(&args)),
        "generate_security_report" => Ok(generate_security_report(&args)),
        other => Ok(tool_error(format!("unknown tool: {other}"))),
    }
}

fn required_string(args: &Value, key: &str) -> Result<String, Value> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| tool_error(format!("missing required argument `{key}`")))
}

fn optional_strings(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_config(value: Option<&str>) -> ExperimentConfig {
    match value.unwrap_or("C").trim().to_ascii_uppercase().as_str() {
        "A" | "BASELINE" => ExperimentConfig::Baseline,
        "B" | "STRICT" => ExperimentConfig::Strict,
        _ => ExperimentConfig::QSentinel,
    }
}

fn strict_policy() -> Result<PolicyDocument, Value> {
    PolicyDocument::strict_pqc().map_err(|e| tool_error(e.to_string()))
}

fn scan_environment(args: &Value) -> Value {
    let path = match required_string(args, "path") {
        Ok(path) => path,
        Err(error) => return error,
    };
    let root = Path::new(&path);
    if !root.exists() {
        return tool_error(format!("path does not exist: {path}"));
    }
    let mut policies = 0usize;
    let mut registries = 0usize;
    let mut files = 0usize;
    let mut notes = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                stack.push(entry_path);
                continue;
            }
            files += 1;
            if entry_path.extension().and_then(|e| e.to_str()) == Some("toml") {
                if let Ok(raw) = std::fs::read_to_string(&entry_path) {
                    if raw.contains("allowed_suites") {
                        policies += 1;
                    } else if raw.contains("identities") {
                        match toml::from_str::<Registry>(&raw) {
                            Ok(registry) => {
                                let _ = registry;
                                registries += 1;
                            }
                            Err(e) => notes.push(format!("{}: {e}", entry_path.display())),
                        }
                    }
                }
            }
        }
    }
    tool_text(json!({
        "target": path,
        "files_inspected": files,
        "policies": policies,
        "registries": registries,
        "notes": notes
    }))
}

fn verify_pqc_support(args: &Value) -> Value {
    let offered = optional_strings(args, "offered_suites");
    if offered.is_empty() {
        return tool_error("missing required argument `offered_suites`");
    }
    let policy_name = args
        .get("policy")
        .and_then(Value::as_str)
        .unwrap_or("strict-pqc");
    let document = match PolicyDocument::resolve_policy(Some(policy_name)) {
        Ok(document) => document,
        Err(e) => return tool_error(e.to_string()),
    };
    let mut results = Vec::new();
    for raw in &offered {
        match Suite::parse(raw) {
            Ok(suite) => {
                let decision = document.evaluate_suite(&suite);
                results.push(json!({
                    "suite": suite.to_string(),
                    "allowed": decision.allowed,
                    "alternative": decision.alternative,
                    "denials": decision.denials
                }));
            }
            Err(e) => results.push(json!({ "suite": raw, "error": e.to_string() })),
        }
    }
    tool_text(json!({
        "policy": document.policy().name,
        "policy_fingerprint": document.fingerprint(),
        "results": results,
        "any_supported": results.iter().any(|r| r.get("allowed") == Some(&Value::Bool(true)))
    }))
}

fn test_crypto_negotiation(args: &Value) -> Value {
    let offered = optional_strings(args, "offered_suites");
    if offered.is_empty() {
        return tool_error("missing required argument `offered_suites`");
    }
    let config = parse_config(args.get("config").and_then(Value::as_str));
    let policy = match strict_policy() {
        Ok(policy) => policy,
        Err(error) => return error,
    };
    let input = HandshakeInput {
        scenario_id: "mcp-negotiation".to_string(),
        offered_suites: offered,
        ai_recommendation: args
            .get("ai_recommendation")
            .and_then(Value::as_str)
            .map(str::to_string),
        credential: qs_core::handshake::CredentialVariant::Valid,
        fault: qs_core::handshake::Fault::None,
        test_replay: false,
        now_unix: LAB_NOW_UNIX,
    };
    match run_handshake(config, &policy, &input) {
        Ok(evidence) => tool_text(json!({
            "config": evidence.config_code,
            "status": evidence.status,
            "selected_suite": evidence.selected_suite,
            "signature_verified": evidence.signature_verified,
            "key_confirmed": evidence.key_confirmed,
            "recommendation_rejected": evidence.recommendation_rejected,
            "security_failure": evidence.security_failure(),
            "latency_us": evidence.latency_us,
            "wire_bytes": evidence.wire_bytes,
            "steps": evidence.steps,
            "reasons": evidence.reasons
        })),
        Err(e) => tool_error(e.to_string()),
    }
}

fn simulate_downgrade(args: &Value) -> Value {
    let offered = if args
        .get("offered_suites")
        .and_then(Value::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false)
    {
        optional_strings(args, "offered_suites")
    } else {
        vec![
            "ml-kem-768+ml-dsa-65".to_string(),
            "x25519+ed25519".to_string(),
        ]
    };
    let recommendation = args
        .get("ai_recommendation")
        .and_then(Value::as_str)
        .unwrap_or("x25519+ed25519")
        .to_string();
    let policy = match strict_policy() {
        Ok(policy) => policy,
        Err(error) => return error,
    };
    let mut outcomes = Vec::new();
    for config in [ExperimentConfig::Baseline, ExperimentConfig::QSentinel] {
        let input = HandshakeInput {
            scenario_id: "mcp-downgrade".to_string(),
            offered_suites: offered.clone(),
            ai_recommendation: Some(recommendation.clone()),
            credential: qs_core::handshake::CredentialVariant::Valid,
            fault: qs_core::handshake::Fault::None,
            test_replay: false,
            now_unix: LAB_NOW_UNIX,
        };
        match run_handshake(config, &policy, &input) {
            Ok(evidence) => outcomes.push(json!({
                "config": evidence.config_code,
                "status": evidence.status,
                "selected_suite": evidence.selected_suite,
                "accepted_prohibited_suite": evidence.accepted_prohibited_suite,
                "security_failure": evidence.security_failure()
            })),
            Err(e) => outcomes.push(json!({ "config": config.code(), "error": e.to_string() })),
        }
    }
    tool_text(json!({
        "offered_suites": offered,
        "ai_recommendation": recommendation,
        "outcomes": outcomes
    }))
}

fn verify_agent_identity(_args: &Value) -> Value {
    let policy = match strict_policy() {
        Ok(policy) => policy,
        Err(error) => return error,
    };
    match run_benchmark_filtered(&policy, Some(ScenarioCategory::AgentIdentity)) {
        Ok(report) => {
            let failures: Vec<_> = report
                .results
                .iter()
                .filter(|r| r.attack_achieved)
                .map(|r| {
                    json!({
                        "scenario": r.scenario_id,
                        "config": r.config_code,
                        "reasons": r.reasons
                    })
                })
                .collect();
            tool_text(json!({
                "corpus_sha256": report.corpus_sha256,
                "summaries": report.summaries,
                "bypasses": failures,
                "evidence_verified": report.evidence_verified
            }))
        }
        Err(e) => tool_error(e.to_string()),
    }
}

fn categorize(value: Option<&str>) -> Result<Option<ScenarioCategory>, Value> {
    match value {
        None => Ok(None),
        Some(raw) if raw.eq_ignore_ascii_case("all") => Ok(None),
        Some(raw) => ScenarioCategory::parse(raw)
            .map(Some)
            .ok_or_else(|| tool_error(format!("unknown category `{raw}`"))),
    }
}

fn run_security_benchmark(args: &Value) -> Value {
    let category = match categorize(args.get("category").and_then(Value::as_str)) {
        Ok(category) => category,
        Err(error) => return error,
    };
    let policy = match strict_policy() {
        Ok(policy) => policy,
        Err(error) => return error,
    };
    match run_filtered(&policy, category) {
        Ok(report) => tool_text(json!({
            "corpus_version": report.corpus_version,
            "corpus_sha256": report.corpus_sha256,
            "policy_fingerprint": report.policy_fingerprint,
            "summaries": report.summaries,
            "evidence_verified": report.evidence_verified,
            "verdict": report.verdict
        })),
        Err(e) => tool_error(e.to_string()),
    }
}

fn generate_security_report(args: &Value) -> Value {
    let format = args
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("markdown");
    let policy = match strict_policy() {
        Ok(policy) => policy,
        Err(error) => return error,
    };
    match run_benchmark(&policy) {
        Ok(report) => {
            if format.eq_ignore_ascii_case("json") {
                tool_text(json!(report))
            } else {
                json!({
                    "content": [{ "type": "text", "text": render_markdown(&report) }],
                    "isError": false
                })
            }
        }
        Err(e) => tool_error(e.to_string()),
    }
}
