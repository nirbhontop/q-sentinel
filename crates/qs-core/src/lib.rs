//! Q-SENTINEL core.
//!
//! Deterministic cryptographic policy enforcement for post-quantum AI agent
//! systems. AI components may propose inputs; only code in this crate decides
//! whether a negotiated security configuration is acceptable and whether
//! evidence is trustworthy.

pub mod benchmark;
pub mod crypto;
pub mod error;
pub mod handshake;
pub mod identity;
pub mod policy;
pub mod replay;
pub mod report;

pub use benchmark::{
    corpus, run_benchmark, run_benchmark_filtered, BenchmarkReport, OverallVerdict,
    ScenarioCategory,
};
pub use error::{Error, Result};
pub use handshake::{ExperimentConfig, HandshakeEvidence, HandshakeInput, HandshakeStatus};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const TOOL_NAME: &str = "q-sentinel";
