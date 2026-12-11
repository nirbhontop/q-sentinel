use clap::{Parser, Subcommand};

/// Q-SENTINEL: deterministic post-quantum cryptographic policy testing.
#[derive(Debug, Parser)]
#[command(name = "q-sentinel", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan an agent network directory for negotiation artifacts.
    Scan {
        /// Directory containing agent network configuration.
        path: String,
    },
    /// Verify a policy profile is loadable and enforce its rules.
    Verify {
        /// Built-in profile (`strict-pqc`, `research-baseline`) or a TOML path.
        #[arg(long, default_value = "strict-pqc")]
        policy: String,
    },
    /// Run an adversarial test suite.
    Attack {
        /// Suite name, e.g. `downgrade` or `agent-identity`.
        #[arg(long, default_value = "downgrade")]
        suite: String,
    },
    /// Run the reproducible three-configuration benchmark.
    Benchmark {
        /// Output format: `json` or `markdown`.
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Generate a report from the latest benchmark artifacts.
    Report {
        /// Output format: `json` or `markdown`.
        #[arg(long, default_value = "markdown")]
        format: String,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path } => {
            anyhow::bail!("`scan` is not implemented yet (target: {path})")
        }
        Command::Verify { policy } => {
            let document = qs_core::policy::PolicyDocument::resolve_policy(Some(&policy))?;
            println!("policy:      {}", document.policy().name);
            println!("source:      {}", document.source());
            println!("fingerprint: {}", document.fingerprint());
            println!("allowed:     {}", document.policy().allowed_suites.join(", "));
        }
        Command::Attack { suite } => {
            anyhow::bail!("`attack --suite {suite}` is not implemented yet")
        }
        Command::Benchmark { format } => {
            anyhow::bail!("`benchmark --format {format}` is not implemented yet")
        }
        Command::Report { format } => {
            anyhow::bail!("`report --format {format}` is not implemented yet")
        }
    }
    Ok(())
}
