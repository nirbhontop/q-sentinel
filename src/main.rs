//! Command-line interface for q-sentinel.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use q_sentinel::audit::{verify_chain, verify_chain_anchored, AuditLog};
use q_sentinel::crypto::{self, EnvelopeContext, EnvelopeKeypair};
use q_sentinel::policy::Policy;
use q_sentinel::proxy::{self, ProxyConfig};
use zeroize::Zeroize;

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
    /// Policy inspection commands.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Run the enforcing proxy.
    Proxy {
        /// Immutable policy document loaded once at startup.
        #[arg(long, default_value = "./policy.toml")]
        policy: PathBuf,
        /// Local listen address. Non-loopback addresses require
        /// --allow-remote-listen; the incoming listener is plain HTTP.
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: std::net::SocketAddr,
        /// Deliberate opt-in for a non-loopback listener. Client-to-proxy
        /// traffic is neither encrypted nor authenticated by q-sentinel.
        #[arg(long)]
        allow_remote_listen: bool,
        /// Upstream MCP server; must be an https:// URL.
        #[arg(long)]
        upstream: String,
        /// Hash-chained audit log for blocked requests.
        #[arg(long, default_value = "audit.jsonl")]
        audit_log: PathBuf,
    },
    /// Sign a request and print the envelope v2 headers.
    Sign {
        /// Private seed file written by `keygen`.
        #[arg(long)]
        privkey: PathBuf,
        /// File containing the exact JSON-RPC request body to sign.
        #[arg(long)]
        file: PathBuf,
        /// HTTP method bound into the signature.
        #[arg(long, default_value = "POST")]
        method: String,
        /// Request path bound into the signature.
        #[arg(long, default_value = "/mcp")]
        path: String,
        /// Query string without the leading '?', bound into the signature.
        #[arg(long, default_value = "")]
        query: String,
        /// Exact Content-Type header value bound into the signature.
        #[arg(long, default_value = "application/json")]
        content_type: String,
    },
    /// Verify the audit log hash chain.
    AuditCheck {
        /// Audit log to verify.
        #[arg(long, default_value = "audit.jsonl")]
        log: PathBuf,
        /// Optional terminal hash held out of band. Without this anchor the
        /// check detects interior edits but not a full, recomputed rewrite.
        #[arg(long)]
        expect_hash: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyAction {
    /// Validate a policy file and print a summary. Exits non-zero on any error.
    Validate {
        /// Policy file to validate.
        #[arg(long, default_value = "./policy.toml")]
        policy: PathBuf,
    },
    /// Explain the effective settings of a policy file.
    Explain {
        /// Policy file to explain.
        #[arg(long, default_value = "./policy.toml")]
        policy: PathBuf,
        /// JSON-RPC method to check authorization for.
        #[arg(long)]
        method: Option<String>,
        /// Tool name for a `tools/call` check.
        #[arg(long)]
        tool: Option<String>,
        /// Key fingerprint (SHA3-256 hex) to check authorization for.
        #[arg(long)]
        fingerprint: Option<String>,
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
        Command::Policy { action } => policy_command(&action),
        Command::Proxy {
            policy,
            listen,
            allow_remote_listen,
            upstream,
            audit_log,
        } => {
            let policy = std::sync::Arc::new(Policy::load(&policy)?);
            let audit = std::sync::Arc::new(AuditLog::open(&audit_log)?);
            proxy::run(ProxyConfig {
                policy,
                listen,
                allow_remote_listen,
                upstream,
                audit,
            })
            .await?;
            Ok(())
        }
        Command::Sign {
            privkey,
            file,
            method,
            path,
            query,
            content_type,
        } => sign(&privkey, &file, &method, &path, &query, &content_type),
        Command::AuditCheck { log, expect_hash } => {
            let report = match expect_hash {
                Some(anchor) => verify_chain_anchored(&log, &anchor)?,
                None => verify_chain(&log)?,
            };
            println!("audit chain OK: {} entries", report.entries);
            println!("last hash: {}", report.last_hash);
            Ok(())
        }
    }
}

fn policy_command(action: &PolicyAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        PolicyAction::Validate { policy } => {
            let p = Policy::load(policy)?;
            println!("policy OK");
            println!("  schema_version:    {}", p.schema_version());
            println!("  deployment_mode:   {:?}", p.deployment_mode());
            println!("  require_ml_dsa:    {}", p.require_ml_dsa());
            println!(
                "  trusted_keys:      {}",
                if p.allowed_key_sha3().is_empty() && p.identities().is_empty() {
                    "any non-revoked key (development mode open allowlist)".to_string()
                } else {
                    format!(
                        "{} in allowed_key_sha3, {} identit{}",
                        p.allowed_key_sha3().len(),
                        p.identities().len(),
                        if p.identities().len() == 1 {
                            "y"
                        } else {
                            "ies"
                        }
                    )
                }
            );
            println!("  revoked_keys:      {}", p.revoked_key_sha3().len());
            println!(
                "  allowed_methods:   {} method(s){}",
                p.allowed_methods().len(),
                if p.allowed_methods().is_empty() {
                    " - ALL requests denied"
                } else {
                    ""
                }
            );
            println!(
                "  allowed_tools:     {}",
                match p.allowed_tools() {
                    Some(tools) => format!("{} tool(s)", tools.len()),
                    None if p.is_secure_mode() =>
                        "none (tools/call denied unless an identity lists tools)".to_string(),
                    None => "any (development mode, no tool list)".to_string(),
                }
            );
            println!(
                "  replay_state_path: {}",
                p.replay_state_path().map_or(
                    "none (in memory; replays possible after restart)".to_string(),
                    |path| path.display().to_string()
                )
            );
            println!("  sha3_hex:          {}", p.sha3_hex());
            Ok(())
        }
        PolicyAction::Explain {
            policy,
            method,
            tool,
            fingerprint,
        } => {
            let p = Policy::load(policy)?;
            println!("policy: {}", policy.display());
            println!("deployment_mode: {:?}", p.deployment_mode());

            if let Some(fp) = fingerprint {
                let identity = p.identity_for(fp).map(|i| i.name().to_string());
                println!("\nkey fingerprint: {fp}");
                println!("  revoked:  {}", p.is_revoked(fp));
                println!("  trusted:  {}", p.is_key_allowed(fp));
                println!(
                    "  identity: {}",
                    identity.as_deref().unwrap_or("(none: global lists apply)")
                );
            }

            if let Some(m) = method {
                if !fingerprint.as_ref().is_none_or(|fp| p.is_key_allowed(fp)) {
                    println!("\n{m}: DENIED (key is not trusted)");
                    return Ok(());
                }
                match p.authorize(fingerprint.as_deref(), m, tool.as_deref()) {
                    Ok(_) => println!(
                        "\n{m}{}: PERMITTED",
                        tool.as_ref()
                            .map_or(String::new(), |t| format!(" tool={t}"))
                    ),
                    Err(denial) => println!("\n{m}: DENIED ({})", denial.detail()),
                }
            }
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
    let mut seed_hex = keypair.seed_hex();
    let public_hex = keypair.public_key_hex();

    // Create both files exclusively. The private file is mode 0600 from the
    // moment it exists (Unix); neither file is ever truncated or replaced.
    let write_result = write_new_private(&private_path, seed_hex.as_bytes())
        .and_then(|()| write_new_public(&public_path, public_hex.as_bytes()));
    seed_hex.zeroize();

    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&private_path);
        let _ = std::fs::remove_file(&public_path);
        return Err(format!("failed to create keypair: {error}").into());
    }

    // Read the pair back and confirm the public key matches the seed, so a
    // partially written or mismatched pair is never reported as success.
    let restored = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut stored_seed = std::fs::read_to_string(&private_path)?;
        let mut seed = hex::decode(stored_seed.trim())?;
        let restored = EnvelopeKeypair::from_seed(&seed)?;
        seed.zeroize();
        stored_seed.zeroize();
        let stored_public = std::fs::read_to_string(&public_path)?;
        if stored_public.trim() != restored.public_key_hex() {
            return Err("stored keypair is inconsistent".into());
        }
        Ok(())
    })();

    if let Err(error) = restored {
        let _ = std::fs::remove_file(&private_path);
        let _ = std::fs::remove_file(&public_path);
        return Err(error);
    }

    println!("ML-DSA-65 keypair generated");
    println!("private: {}", private_path.display());
    println!("public:  {}", public_path.display());
    println!("fingerprint (sha3-256): {}", keypair.fingerprint_sha3());
    Ok(())
}

fn write_new_private(path: &std::path::Path, seed_hex: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(seed_hex)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn write_new_public(path: &std::path::Path, public_hex: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let mut file = options.open(path)?;
    file.write_all(public_hex)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn sign(
    private_path: &std::path::Path,
    file: &std::path::Path,
    method: &str,
    path: &str,
    query: &str,
    content_type: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut seed_hex = std::fs::read_to_string(private_path)?;
    let mut seed = hex::decode(seed_hex.trim())?;
    let keypair = EnvelopeKeypair::from_seed(&seed)?;
    seed.zeroize();
    seed_hex.zeroize();

    let body = std::fs::read(file)?;
    let timestamp = crypto::unix_now()?;
    let nonce_hex = hex::encode(crypto::generate_nonce());
    let context = EnvelopeContext {
        method,
        path,
        query,
        content_type,
        timestamp,
        nonce: &nonce_hex,
        body: &body,
    };
    let signature = keypair.sign(&context)?;

    println!("X-QSentinel-Version: {}", crypto::ENVELOPE_VERSION);
    println!("X-QSentinel-Sig: {}", hex::encode(signature));
    println!("X-QSentinel-PubKey: {}", keypair.public_key_hex());
    println!("X-QSentinel-Timestamp: {timestamp}");
    println!("X-QSentinel-Nonce: {nonce_hex}");
    Ok(())
}
