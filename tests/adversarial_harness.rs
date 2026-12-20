//! Live-socket adversarial tests.
//!
//! Each test starts a real TLS mock upstream (rustls + hyper), generates a real
//! ML-DSA-65 keypair through the `keygen` command, starts the real proxy binary
//! on an ephemeral port, and drives it over TCP with HTTP requests. Nothing is
//! simulated: the TLS handshake, the signature checks, and the audit chain are
//! the production code paths.

#[path = "adversarial_harness/helpers.rs"]
mod helpers;

#[path = "adversarial_harness/audit_fail_closed.rs"]
mod audit_fail_closed;
#[path = "adversarial_harness/downgrade.rs"]
mod downgrade;
#[path = "adversarial_harness/forged_identity.rs"]
mod forged_identity;
#[path = "adversarial_harness/framing_bounds.rs"]
mod framing_bounds;
#[path = "adversarial_harness/latency.rs"]
mod latency;
#[path = "adversarial_harness/policy_bypass.rs"]
mod policy_bypass;
#[path = "adversarial_harness/replay.rs"]
mod replay;
#[path = "adversarial_harness/secure_mode.rs"]
mod secure_mode;
#[path = "adversarial_harness/transport.rs"]
mod transport;
