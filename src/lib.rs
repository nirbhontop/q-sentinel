//! q-sentinel: an enforcing local proxy for MCP JSON-RPC traffic.
//!
//! The library is split into five modules:
//!
//! * [`policy`] loads and validates the immutable policy document.
//! * [`crypto`] implements ML-DSA-65 envelope signing, verification, and the
//!   bounded replay guard.
//! * [`audit`] writes and verifies the hash-chained JSONL audit log.
//! * [`jsonrpc`] parses request bodies strictly for authorization.
//! * [`proxy`] runs the HTTP server that enforces policy on every request.

#![forbid(unsafe_code)]

pub mod audit;
mod bounded_io;
pub mod crypto;
mod durable;
pub mod jsonrpc;
pub mod policy;
pub mod proxy;
