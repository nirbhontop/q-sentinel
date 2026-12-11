use std::fmt;

/// Errors surfaced by the Q-SENTINEL core.
///
/// The variants deliberately separate cryptographic failures, policy denials,
/// protocol violations and operator/IO mistakes so reports can classify evidence
/// without heuristics.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("policy denied the operation: {0}")]
    Policy(String),

    #[error("identity verification failed: {0}")]
    Identity(String),

    #[error("protocol violation: {0}")]
    Protocol(String),

    #[error("replay detected: {0}")]
    Replay(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("toml decode error: {0}")]
    TomlDecode(#[from] toml::de::Error),

    #[error("toml encode error: {0}")]
    TomlEncode(#[from] toml::ser::Error),

    #[error("hex decoding failed: {0}")]
    Hex(#[from] hex::FromHexError),
}

impl Error {
    pub fn crypto(msg: impl fmt::Display) -> Self {
        Self::Crypto(msg.to_string())
    }

    pub fn policy(msg: impl fmt::Display) -> Self {
        Self::Policy(msg.to_string())
    }

    pub fn identity(msg: impl fmt::Display) -> Self {
        Self::Identity(msg.to_string())
    }

    pub fn protocol(msg: impl fmt::Display) -> Self {
        Self::Protocol(msg.to_string())
    }

    pub fn invalid(msg: impl fmt::Display) -> Self {
        Self::InvalidInput(msg.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
