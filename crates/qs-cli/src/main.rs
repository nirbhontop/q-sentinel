use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{Parser, Subcommand};
use qs_core::benchmark::{corpus, run_benchmark, run_benchmark_filtered, ScenarioCategory};
use qs_core::crypto::Suite;
use qs_core::identity::Registry;
use qs_core::policy::PolicyDocument;
use qs_core::report::{write_json, write_markdown};
use serde::Serialize;

/// Q-SENTINEL: deterministic post-quantum cryptographic policy testing.
#[derive(Debug, Parser)]
#[command(name = "q-sentinel", version, about, long_about = None)]
struct Cli {
    /// Directory for generated artifacts.
    #[arg(long, global = true, default_value = "q-sentinel-artifacts")]
    artifacts: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a directory for policy, registry and scenario artifacts.
    Scan {
        /// Directory to inspect.
        path: PathBuf,
        /// Emit the summary as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Load a policy profile and optionally evaluate offered suites.
    Verify {
        /// Built-in profile (`strict-pqc`, `research-baseline`) or a TOML path.
        #[arg(long, default_value = "strict-pqc")]
        policy: String,
        /// Offered suite to evaluate, repeatable (e.g. ml-kem-768+ml-dsa-65).
        #[arg(long = "offer")]
        offers: Vec<String>,
    },
    /// Run an adversarial suite across configurations A, B and C.
    Attack {
        /// Suite: downgrade, agent-identity, tamper, replay, interoperability, all.
        #[arg(long, default_value = "downgrade")]
        suite: String,
        /// Policy profile.
        #[arg(long, default_value = "strict-pqc")]
        policy: String,
    },
    /// Run the full reproducible three-configuration benchmark.
    Benchmark {
        /// Output format: `json`, `markdown`, or `both`.
        #[arg(long, default_value = "both")]
        format: String,
        /// Policy profile.
        #[arg(long, default_value = "strict-pqc")]
        policy: String,
    },
    /// Re-render a stored benchmark JSON artifact.
    Report {
        /// Input benchmark JSON (defaults to `<artifacts>/benchmark.json`).
        #[arg(long)]
        input: Option<PathBuf>,
        /// Output format: `json`, `markdown`, or `both`.
        #[arg(long, default_value = "markdown")]
        format: String,
    },
    /// List the built-in scenario corpus.
    Corpus {
        /// Emit the corpus as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct ArtifactEntry {
    path: String,
    kind: String,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ScanSummary {
    target: String,
    files_inspected: usize,
    policies: usize,
    registries: usize,
    scenario_files: usize,
    artifacts: Vec<ArtifactEntry>,
    notes: Vec<String>,
}

fn collect_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn scan_directory(root: &Path) -> anyhow::Result<ScanSummary> {
    anyhow::ensure!(
        root.exists(),
        "scan target does not exist: {}",
        root.display()
    );
    let files = collect_files(root).context("walking scan target")?;
    let mut summary = ScanSummary {
        target: root.display().to_string(),
        files_inspected: files.len(),
        policies: 0,
        registries: 0,
        scenario_files: 0,
        artifacts: Vec::new(),
        notes: vec![
            "Scan parses artifacts locally; it does not connect to live agents.".to_string(),
            "Use `attack` or `benchmark` to execute checks against the laboratory protocol."
                .to_string(),
        ],
    };

    for path in &files {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let display = path.display().to_string();
        match ext.as_str() {
            "toml" => {
                let raw = std::fs::read_to_string(path)?;
                if raw.contains("allowed_suites") {
                    match PolicyDocument::from_toml_str(&raw, display.clone()) {
                        Ok(policy) => {
                            summary.policies += 1;
                            summary.artifacts.push(ArtifactEntry {
                                path: display,
                                kind: "policy".to_string(),
                                detail: format!(
                                    "{} fingerprint={}",
                                    policy.policy().name,
                                    policy.fingerprint()
                                ),
                            });
                        }
                        Err(e) => summary.notes.push(format!("{}: {e}", display)),
                    }
                } else if raw.contains("schema_version") && raw.contains("identities") {
                    match toml::from_str::<Registry>(&raw) {
                        Ok(registry) => {
                            summary.registries += 1;
                            summary.artifacts.push(ArtifactEntry {
                                path: display,
                                kind: "registry".to_string(),
                                detail: format!("{} identities", registry.identities.len()),
                            });
                        }
                        Err(e) => summary.notes.push(format!("{}: {e}", display)),
                    }
                }
            }
            "json" => {
                let raw = std::fs::read_to_string(path)?;
                if raw.contains("\"corpus_sha256\"") {
                    summary.scenario_files += 1;
                    summary.artifacts.push(ArtifactEntry {
                        path: display,
                        kind: "benchmark-report".to_string(),
                        detail: "stored benchmark artifact".to_string(),
                    });
                } else if raw.contains("\"offered_suites\"") {
                    summary.scenario_files += 1;
                    summary.artifacts.push(ArtifactEntry {
                        path: display,
                        kind: "scenario".to_string(),
                        detail: "scenario input file".to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(summary)
}

fn resolve_policy(name: &str) -> anyhow::Result<PolicyDocument> {
    PolicyDocument::resolve_policy(Some(name)).map_err(Into::into)
}

fn write_scan(summary: &ScanSummary, artifacts: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(artifacts)?;
    let path = artifacts.join("scan.json");
    std::fs::write(&path, serde_json::to_string_pretty(summary)?)?;
    Ok(())
}

fn print_summary_line(summary: &qs_core::benchmark::ConfigSummary) {
    println!(
        "{} {} | attacks blocked {}/{} | downgrade {:.1}% | false rejection {:.1}% | p95 {} us",
        summary.code,
        summary.label,
        summary.attacks_blocked,
        summary.attacks,
        summary.downgrade_rate * 100.0,
        summary.false_rejection_rate * 100.0,
        summary.p95_latency_us
    );
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path, json } => {
            let summary = scan_directory(&path)?;
            write_scan(&summary, &cli.artifacts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("scan: {}", summary.target);
                println!(
                    "files {} | policies {} | registries {} | scenario files {}",
                    summary.files_inspected,
                    summary.policies,
                    summary.registries,
                    summary.scenario_files
                );
                for artifact in &summary.artifacts {
                    println!(
                        "  [{}] {} ({})",
                        artifact.kind, artifact.path, artifact.detail
                    );
                }
                for note in &summary.notes {
                    println!("note: {note}");
                }
                println!("wrote {}", cli.artifacts.join("scan.json").display());
            }
        }
        Command::Verify { policy, offers } => {
            let document = resolve_policy(&policy)?;
            println!("policy:      {}", document.policy().name);
            println!("source:      {}", document.source());
            println!("fingerprint: {}", document.fingerprint());
            println!(
                "allowed:     {}",
                document.policy().allowed_suites.join(", ")
            );
            let mut denied = false;
            for raw in &offers {
                let suite = Suite::parse(raw)?;
                let decision = document.evaluate_suite(&suite);
                println!(
                    "offer:       {} -> {}",
                    suite,
                    if decision.allowed {
                        "ALLOWED"
                    } else {
                        denied = true;
                        "DENIED"
                    }
                );
                for denial in &decision.denials {
                    println!("  {}: {}", denial.code, denial.detail);
                }
            }
            if denied {
                std::process::exit(2);
            }
        }
        Command::Attack { suite, policy } => {
            let document = resolve_policy(&policy)?;
            let category = if suite.eq_ignore_ascii_case("all") {
                None
            } else {
                Some(
                    ScenarioCategory::parse(&suite)
                        .ok_or_else(|| anyhow::anyhow!("unknown suite `{suite}`"))?,
                )
            };
            let report = run_benchmark_filtered(&document, category)?;
            for summary in &report.summaries {
                print_summary_line(summary);
            }
            println!("verdict: {}", report.verdict.as_str());
            write_json(&report, cli.artifacts.join("attack.json"))?;
            write_markdown(&report, cli.artifacts.join("attack.md"))?;
            println!("wrote {}", cli.artifacts.join("attack.{json,md}").display());
        }
        Command::Benchmark { format, policy } => {
            let document = resolve_policy(&policy)?;
            let report = run_benchmark(&document)?;
            for summary in &report.summaries {
                print_summary_line(summary);
            }
            println!("verdict: {}", report.verdict.as_str());
            match format.as_str() {
                "json" => {
                    write_json(&report, cli.artifacts.join("benchmark.json"))?;
                    println!("wrote {}", cli.artifacts.join("benchmark.json").display());
                }
                "markdown" | "md" => {
                    write_markdown(&report, cli.artifacts.join("benchmark.md"))?;
                    println!("wrote {}", cli.artifacts.join("benchmark.md").display());
                }
                "both" => {
                    write_json(&report, cli.artifacts.join("benchmark.json"))?;
                    write_markdown(&report, cli.artifacts.join("benchmark.md"))?;
                    println!(
                        "wrote {} and {}",
                        cli.artifacts.join("benchmark.json").display(),
                        cli.artifacts.join("benchmark.md").display()
                    );
                }
                other => anyhow::bail!("unknown format `{other}`; use json, markdown or both"),
            }
        }
        Command::Report { input, format } => {
            let input = input.unwrap_or_else(|| cli.artifacts.join("benchmark.json"));
            let raw = std::fs::read_to_string(&input)
                .with_context(|| format!("reading {}", input.display()))?;
            let report: qs_core::BenchmarkReport = serde_json::from_str(&raw)?;
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&report)?),
                "markdown" | "md" => println!("{}", qs_core::report::render_markdown(&report)),
                other => anyhow::bail!("unknown format `{other}`; use json or markdown"),
            }
        }
        Command::Corpus { json } => {
            let scenarios = corpus();
            if json {
                println!("{}", serde_json::to_string_pretty(&scenarios)?);
            } else {
                for scenario in &scenarios {
                    println!(
                        "{} [{}] attack={} offered={}",
                        scenario.id,
                        scenario.category.as_str(),
                        scenario.attack,
                        scenario.offered_suites.join(",")
                    );
                }
            }
        }
    }
    Ok(())
}
