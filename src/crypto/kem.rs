//! ML-KEM-768 (FIPS 203) hybrid key encapsulation.
//!
//! No ML-KEM code exists in this crate yet. TLS key exchange uses
//! `X25519MLKEM768` via `rustls`/`aws-lc-rs`; this module is a placeholder
//! for any future application-layer KEM operations (e.g. key transport for
//! offline signing keys). Do not add code here without updating the threat
//! model and test suite.
