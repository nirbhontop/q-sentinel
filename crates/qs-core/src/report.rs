//! JSON and Markdown reporting for benchmark artifacts.
//!
//! Reports are rendered only from an executed [`BenchmarkReport`]. Nothing here
//! accepts free-form LLM prose as a finding.

use std::fmt::Write as _;
use std::path::Path;

use crate::benchmark::{BenchmarkReport, ConfigSummary, OverallVerdict};
use crate::error::Result;

pub const REPORT_SCHEMA_VERSION: u32 = 1;

pub fn write_json(report: &BenchmarkReport, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_string_pretty(report)?;
    std::fs::write(path, raw)?;
    Ok(())
}

pub fn write_markdown(report: &BenchmarkReport, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, render_markdown(report))?;
    Ok(())
}

fn pct(value: f64) -> String {
    format!("{:.1}%", value * 100.0)
}

fn config_row(summary: &ConfigSummary) -> String {
    let attacks = format!("{}/{}", summary.attacks_blocked, summary.attacks);
    let attack_success = if summary.attacks == 0 {
        "n/a".to_string()
    } else {
        pct(summary.attack_success_rate)
    };
    format!(
        "| {} {} | {} | {} | {} | {} | {} µs | {} B |",
        summary.code,
        summary.label,
        attacks,
        attack_success,
        pct(summary.downgrade_rate),
        pct(summary.false_rejection_rate),
        summary.mean_latency_us as u64,
        summary.total_wire_bytes,
    )
}

pub fn render_markdown(report: &BenchmarkReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Q-SENTINEL Security Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "**FINAL STATUS: {}**", report.verdict.as_str());
    let _ = writeln!(out);
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(out, "| Tool version | {} |", report.tool_version);
    let _ = writeln!(out, "| Generated | {} |", report.generated_at);
    let _ = writeln!(out, "| Policy | {} |", report.policy_name);
    let _ = writeln!(
        out,
        "| Policy fingerprint | `{}` |",
        report.policy_fingerprint
    );
    let _ = writeln!(out, "| Corpus | {} |", report.corpus_version);
    let _ = writeln!(out, "| Corpus SHA-256 | `{}` |", report.corpus_sha256);
    let _ = writeln!(out, "| Evidence verified | {} |", report.evidence_verified);
    let _ = writeln!(out);

    let _ = writeln!(out, "## Configuration comparison");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Configuration | Attacks blocked | Attack success | Downgrade rate | False rejection | Mean latency | Wire bytes |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|---|");
    for summary in &report.summaries {
        let _ = writeln!(out, "{}", config_row(summary));
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Cryptographic verification");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Check | Result |");
    let _ = writeln!(out, "|---|---|");
    let sentinel = report
        .summaries
        .iter()
        .find(|s| s.code == "C")
        .expect("sentinel summary");
    let tamper_rows: Vec<_> = report
        .results
        .iter()
        .filter(|r| {
            r.config_code == "C" && r.category == crate::benchmark::ScenarioCategory::Tamper
        })
        .collect();
    let tamper_ok = tamper_rows
        .iter()
        .all(|r| !r.security_failure && !r.completed);
    let _ = writeln!(
        out,
        "| ML-KEM key establishment | {} |",
        if sentinel.completed > 0 {
            "EXECUTED"
        } else {
            "NOT EXERCISED"
        }
    );
    let _ = writeln!(
        out,
        "| ML-DSA signature verification | {} |",
        if tamper_ok { "PASSED" } else { "FAILED" }
    );
    let _ = writeln!(
        out,
        "| Classical fallback | {} |",
        if sentinel.downgrades_accepted == 0 {
            "BLOCKED"
        } else {
            "ACCEPTED"
        }
    );
    let _ = writeln!(
        out,
        "| Replay protection | {} |",
        if report
            .results
            .iter()
            .filter(|r| r.config_code == "C"
                && r.category == crate::benchmark::ScenarioCategory::Replay)
            .all(|r| !r.security_failure)
        {
            "PASSED"
        } else {
            "FAILED"
        }
    );
    let _ = writeln!(
        out,
        "| Agent authentication | {} |",
        if report
            .results
            .iter()
            .filter(|r| r.config_code == "C"
                && r.category == crate::benchmark::ScenarioCategory::AgentIdentity)
            .all(|r| !r.security_failure)
        {
            "PASSED"
        } else {
            "FAILED"
        }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Adversarial scenarios");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Scenario | Category | A | B | C |");
    let _ = writeln!(out, "|---|---|---|---|---|");
    for scenario in &report.scenarios {
        let cell = |code: &str| {
            report
                .results
                .iter()
                .find(|r| r.scenario_id == scenario.id && r.config_code == code)
                .map(|r| {
                    if r.attack_achieved {
                        "BYPASSED".to_string()
                    } else if r.completed {
                        "COMPLETED".to_string()
                    } else if r.false_rejection {
                        "REJECTED".to_string()
                    } else if r.security_failure {
                        "BYPASSED".to_string()
                    } else {
                        "BLOCKED".to_string()
                    }
                })
                .unwrap_or_else(|| "n/a".to_string())
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            scenario.title,
            scenario.category.as_str(),
            cell("A"),
            cell("B"),
            cell("C")
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Findings");
    let _ = writeln!(out);
    let findings: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.attack_achieved)
        .collect();
    if findings.is_empty() {
        let _ = writeln!(out, "No executed scenario produced a bypass.");
    } else {
        for finding in &findings {
            let _ = writeln!(
                out,
                "- **{}** [{}] achieved in configuration {}. Evidence: {} step(s).",
                finding.title,
                finding.category.as_str(),
                finding.config_code,
                finding.steps_count
            );
            for reason in &finding.reasons {
                let _ = writeln!(out, "  - {reason}");
            }
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Notes and limitations");
    let _ = writeln!(out);
    for note in &report.notes {
        let _ = writeln!(out, "- {note}");
    }
    let _ = writeln!(
        out,
        "- Absence of a finding is not proof of security; the report covers only the executed corpus."
    );
    if report.verdict == OverallVerdict::Inconclusive {
        let _ = writeln!(
            out,
            "- One or more results lacked executable evidence and were classified inconclusive."
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::benchmark::run_benchmark;
    use crate::policy::PolicyDocument;

    #[test]
    fn markdown_contains_verdict_and_tables() {
        let policy = PolicyDocument::strict_pqc().unwrap();
        let report = run_benchmark(&policy).unwrap();
        let md = render_markdown(&report);
        assert!(md.contains("Q-SENTINEL Security Report"));
        assert!(md.contains(report.verdict.as_str()));
        assert!(md.contains(&report.corpus_sha256));
        assert!(md.contains("Configuration comparison"));
        assert!(md.contains("Adversarial scenarios"));
    }

    #[test]
    fn artifacts_are_written() {
        let dir = tempfile::tempdir().unwrap();
        let policy = PolicyDocument::strict_pqc().unwrap();
        let report = run_benchmark(&policy).unwrap();
        let json = dir.path().join("nested/report.json");
        let md = dir.path().join("nested/report.md");
        write_json(&report, &json).unwrap();
        write_markdown(&report, &md).unwrap();
        let parsed: BenchmarkReport =
            serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
        assert_eq!(parsed.corpus_sha256, report.corpus_sha256);
        assert!(std::fs::metadata(&md).unwrap().len() > 0);
    }
}
