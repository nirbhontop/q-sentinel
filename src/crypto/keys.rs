use sha3::{Digest as _, Sha3_256};

/// SHA3-256 of the raw public key bytes, hex encoded. This is the identifier
/// used by `revoked_key_sha3` policy entries.
pub fn fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha3_256::digest(public_key))
}

/// SHA3-256 of a request body, as bound into the signed message.
pub fn body_digest(body: &[u8]) -> [u8; 32] {
    Sha3_256::digest(body).into()
}
