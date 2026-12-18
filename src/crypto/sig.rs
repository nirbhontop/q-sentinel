use std::collections::HashMap;
use std::sync::Mutex;

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Signature as MlDsaSignature,
    Signer, SigningKey, Verifier, VerifyingKey,
};

use super::envelope::envelope_message;
use super::{CryptoError, EnvelopeContext, ML_DSA_65_SEED_LEN};

const KEY_CACHE_CAP: usize = 64;

type KeyCache = Mutex<HashMap<Vec<u8>, std::sync::Arc<VerifyingKey<MlDsa65>>>>;

/// Decoding a verifying key expands the public matrix, which costs a real
/// slice of each verification. Callers reuse a handful of keys, so decoded keys
/// are cached (bounded; cleared when full so attacker-chosen keys cannot grow
/// memory). The cache holds public data only and never changes a verdict.
fn cached_verifying_key(
    public_key: &[u8],
) -> Result<std::sync::Arc<VerifyingKey<MlDsa65>>, CryptoError> {
    static CACHE: std::sync::OnceLock<KeyCache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some(key) = map.get(public_key) {
            return Ok(std::sync::Arc::clone(key));
        }
    }
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| CryptoError::PublicKeyLength)?;
    let key = std::sync::Arc::new(VerifyingKey::<MlDsa65>::decode(&encoded_key));
    if let Ok(mut map) = cache.lock() {
        if map.len() >= KEY_CACHE_CAP {
            map.clear();
        }
        map.insert(public_key.to_vec(), std::sync::Arc::clone(&key));
    }
    Ok(key)
}

/// Verify a detached ML-DSA-65 signature over the canonical v2 envelope.
pub fn verify_signature(
    public_key: &[u8],
    context: &EnvelopeContext<'_>,
    signature: &[u8],
) -> Result<(), CryptoError> {
    let verifying_key = cached_verifying_key(public_key)?;

    let encoded_signature = EncodedSignature::<MlDsa65>::try_from(signature)
        .map_err(|_| CryptoError::SignatureLength)?;
    let signature = MlDsaSignature::<MlDsa65>::decode(&encoded_signature)
        .ok_or(CryptoError::SignatureEncoding)?;

    let message = envelope_message(context)?;
    verifying_key
        .verify(&message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// A generated ML-DSA-65 keypair. The seed is the only secret; the verifying
/// key is stored encoded exactly as it travels in the header.
pub struct EnvelopeKeypair {
    seed: [u8; ML_DSA_65_SEED_LEN],
    verifying_key: Vec<u8>,
}

impl Drop for EnvelopeKeypair {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.seed.zeroize();
    }
}

impl EnvelopeKeypair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::<MlDsa65>::generate();
        let exported = signing_key.to_seed();
        let mut seed = [0u8; ML_DSA_65_SEED_LEN];
        seed.copy_from_slice(exported.as_slice());
        Self {
            seed,
            verifying_key: signing_key.verifying_key().encode().to_vec(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed: [u8; ML_DSA_65_SEED_LEN] =
            seed.try_into().map_err(|_| CryptoError::SeedLength)?;
        let signing_key = SigningKey::<MlDsa65>::from_seed((&seed).into());
        Ok(Self {
            seed,
            verifying_key: signing_key.verifying_key().encode().to_vec(),
        })
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed)
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.verifying_key)
    }

    pub fn public_key(&self) -> &[u8] {
        &self.verifying_key
    }

    pub fn fingerprint_sha3(&self) -> String {
        super::keys::fingerprint(&self.verifying_key)
    }

    /// Sign one canonical request envelope.
    pub fn sign(&self, context: &EnvelopeContext<'_>) -> Result<Vec<u8>, CryptoError> {
        let signing_key = SigningKey::<MlDsa65>::from_seed((&self.seed).into());
        let message = envelope_message(context)?;
        Ok(signing_key.sign(&message).encode().to_vec())
    }

    pub fn verify(
        &self,
        context: &EnvelopeContext<'_>,
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_signature(&self.verifying_key, context, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_nonce, EnvelopeContext, ML_DSA_65_SIGNATURE_LEN};

    fn keypair() -> EnvelopeKeypair {
        EnvelopeKeypair::generate()
    }

    fn ctx<'a>(body: &'a [u8], nonce: &'a str) -> EnvelopeContext<'a> {
        EnvelopeContext {
            method: "POST",
            path: "/mcp",
            query: "",
            content_type: "application/json",
            timestamp: 1_700_000_000,
            nonce,
            body,
        }
    }

    // T: A1 — sign/verify roundtrip confirms the keypair is internally consistent.
    #[test]
    fn sign_and_verify_roundtrip() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let context = ctx(br#"{"jsonrpc":"2.0"}"#, &nonce);
        let signature = keypair.sign(&context).unwrap();
        assert_eq!(signature.len(), ML_DSA_65_SIGNATURE_LEN);
        keypair.verify(&context, &signature).unwrap();
    }

    // T: A1 — every field in the canonical message is authenticated; mutating
    // any single field invalidates the signature.
    #[test]
    fn every_bound_field_is_authenticated() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let body = br#"{"jsonrpc":"2.0","method":"tools/call"}"#;
        let signature = keypair.sign(&ctx(body, &nonce)).unwrap();

        let mutations: [EnvelopeContext<'_>; 6] = [
            EnvelopeContext {
                method: "PUT",
                ..ctx(body, &nonce)
            },
            EnvelopeContext {
                path: "/other",
                ..ctx(body, &nonce)
            },
            EnvelopeContext {
                query: "x=1",
                ..ctx(body, &nonce)
            },
            EnvelopeContext {
                content_type: "text/plain",
                ..ctx(body, &nonce)
            },
            EnvelopeContext {
                timestamp: 1_700_000_001,
                ..ctx(body, &nonce)
            },
            EnvelopeContext {
                nonce: "00",
                ..ctx(body, &nonce)
            },
        ];
        for mutation in mutations {
            assert!(
                keypair.verify(&mutation, &signature).is_err(),
                "mutation was accepted: {mutation:?}"
            );
        }
        let tampered_body = br#"{"jsonrpc":"2.0","method":"tools/call","params":{}}"#;
        assert!(keypair
            .verify(&ctx(tampered_body, &nonce), &signature)
            .is_err());
    }

    // T: A1 — an uppercase nonce in the signed request is canonicalized to
    // lowercase before signing, so a verifier that normalizes matches.
    #[test]
    fn uppercase_nonce_canonicalizes_in_the_signed_message() {
        use crate::crypto::envelope_message;
        let upper = "AABBCCDDEEFF00112233445566778899";
        let lower = upper.to_ascii_lowercase();
        assert_eq!(
            envelope_message(&ctx(b"x", upper)).unwrap(),
            envelope_message(&ctx(b"x", &lower)).unwrap()
        );

        let keypair = keypair();
        let signature = keypair.sign(&ctx(b"x", upper)).unwrap();
        keypair.verify(&ctx(b"x", &lower), &signature).unwrap();
    }

    #[test]
    fn wrong_key_and_bad_lengths_are_rejected() {
        let signer = keypair();
        let other = keypair();
        let nonce = hex::encode(generate_nonce());
        let context = ctx(b"x", &nonce);
        let signature = signer.sign(&context).unwrap();
        assert_eq!(
            other.verify(&context, &signature),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            verify_signature(&[0u8; 10], &context, &signature),
            Err(CryptoError::PublicKeyLength)
        );
        assert_eq!(
            signer.verify(&context, &[0u8; 5]),
            Err(CryptoError::SignatureLength)
        );
    }

    #[test]
    fn seed_roundtrip_is_stable() {
        let original = keypair();
        let restored =
            EnvelopeKeypair::from_seed(&hex::decode(original.seed_hex()).unwrap()).unwrap();
        assert_eq!(original.public_key_hex(), restored.public_key_hex());
        assert_eq!(original.fingerprint_sha3(), restored.fingerprint_sha3());
        assert_eq!(original.fingerprint_sha3().len(), 64);
        use crate::crypto::ML_DSA_65_VERIFYING_KEY_LEN;
        assert_eq!(original.public_key().len(), ML_DSA_65_VERIFYING_KEY_LEN);
        assert!(EnvelopeKeypair::from_seed(&[1u8; 31]).is_err());
    }

    #[test]
    fn verify_cost_is_measured_not_guessed() {
        let keypair = keypair();
        let nonce = hex::encode(generate_nonce());
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let context = ctx(body, &nonce);
        let signature = keypair.sign(&context).unwrap();
        assert_eq!(signature.len(), ML_DSA_65_SIGNATURE_LEN);

        let iterations = 200;
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            keypair.verify(&context, &signature).unwrap();
        }
        let per_verify_us = started.elapsed().as_micros() as f64 / iterations as f64;
        println!("ML-DSA-65 verify: {per_verify_us:.1} us/op over {iterations} ops");
        assert!(per_verify_us < 100_000.0);
    }
}
