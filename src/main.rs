//! Command-line interface for q-sentinel.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use q_sentinel::audit::{verify_chain, AuditLog};
use q_sentinel::crypto::{self, EnvelopeKeypair};
use q_sentinel::policy::Policy;
use q_sentinel::proxy::{self, ProxyConfig};

/// Local enforcing proxy and ML-DSA-65 envelope verifier for MCP JSON-RPC.
#[derive(Debug, Parser)]
#[command(name = "q-sentinel", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate an ML-DSA-65 keypair for envelope signing.
    Keygen {
        /// Directory that receives agent.priv and agent.pub.
        #[arg(long, default_value = "./keys")]
        out_dir: PathBuf,
    },
    /// Run the enforcing proxy.
    Proxy {
        /// Immutable policy document loaded once at startup.
        #[arg(long, default_value = "./policy.toml")]
        policy: PathBuf,
        /// Local listen address.
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: std::net::SocketAddr,
        /// Upstream MCP server; must be an https:// URL.
        #[arg(long)]
        upstream: String,
        /// Hash-chained audit log for blocked requests.
        #[arg(long, default_value = "audit.jsonl")]
        audit_log: PathBuf,
    },
    /// Sign a request body and print the envelope headers.
    Sign {
        /// Private seed file written by `keygen`.
        #[arg(long)]
        privkey: PathBuf,
        /// File containing the exact JSON-RPC request body to sign.
        #[arg(long)]
        file: PathBuf,
    },
    /// Verify the audit log hash chain.
    AuditCheck {
        /// Audit log to verify.
        #[arg(long, default_value = "audit.jsonl")]
        log: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("q-sentinel: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { out_dir } => keygen(&out_dir),
        Command::Proxy {
            policy,
            listen,
            upstream,
            audit_log,
        } => {
            let policy = std::sync::Arc::new(Policy::load(&policy)?);
            let audit = std::sync::Arc::new(AuditLog::open(&audit_log)?);
            proxy::run(ProxyConfig {
                policy,
                listen,
                upstream,
                audit,
            })
            .await?;
            Ok(())
        }
        Command::Sign { privkey, file } => sign(&privkey, &file),
        Command::AuditCheck { log } => {
            let report = verify_chain(&log)?;
            println!("audit chain OK: {} entries", report.entries);
            println!("last hash: {}", report.last_hash);
            Ok(())
        }
    }
}

fn keygen(out_dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(out_dir)?;
    let private_path = out_dir.join("agent.priv");
    let public_path = out_dir.join("agent.pub");
    if private_path.exists() || public_path.exists() {
        return Err(format!(
            "refusing to overwrite an existing keypair in {}",
            out_dir.display()
        )
        .into());
    }

    let keypair = EnvelopeKeypair::generate();
    std::fs::write(&private_path, format!("{}\n", keypair.seed_hex()))?;
    std::fs::write(&public_path, format!("{}\n", keypair.public_key_hex()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&private_path, std::fs::Permissions::from_mode(0o600))?;
    }

    println!("ML-DSA-65 keypair generated");
    println!("private: {}", private_path.display());
    println!("public:  {}", public_path.display());
    println!("fingerprint (sha3-256): {}", keypair.fingerprint_sha3());
    Ok(())
}

fn sign(
    private_path: &std::path::Path,
    file: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let seed_hex = std::fs::read_to_string(private_path)?;
    let seed = hex::decode(seed_hex.trim())?;
    let keypair = EnvelopeKeypair::from_seed(&seed)?;

    let body = std::fs::read(file)?;
    let timestamp = crypto::unix_now();
    let nonce = crypto::generate_nonce();
    let nonce_hex = hex::encode(nonce);
    let signature = keypair.sign(timestamp, &nonce_hex, &body)?;

    println!("X-QSentinel-Sig: {}", hex::encode(signature));
    println!("X-QSentinel-PubKey: {}", keypair.public_key_hex());
    println!("X-QSentinel-Timestamp: {timestamp}");
    println!("X-QSentinel-Nonce: {nonce_hex}");
    Ok(())
}
