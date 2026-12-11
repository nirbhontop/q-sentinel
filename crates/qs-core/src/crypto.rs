//! Thin, explicit bindings to audited-by-design, maintained PQC primitives.
//!
//! Algorithms are never implemented here. This module only marshals bytes to and
//! from the RustCrypto `ml-kem` and `ml-dsa` crates, normalises identifiers, and
//! records the exact parameter sizes so reports can distinguish key
//! establishment from authentication.
//!
//! Upstream status (recorded in SECURITY.md): both crates are maintained and
//! specification-conformant, but have not received an independent public audit.
//! Production users should evaluate an audited backend such as libcrux or
//! OpenSSL 3.5 before deployment.

use std::fmt;
use std::str::FromStr;

use hybrid_array::Array;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa65, MlDsa87,
    Signature as DsaSignature, Signer, SigningKey, Verifier, VerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem},
    Ciphertext as KemCiphertext, DecapsulationKey, EncapsulationKey, MlKem1024, MlKem768,
    Seed as KemSeed,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1568;
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

pub const ML_KEM_SEED_LEN: usize = 64;
pub const ML_DSA_SEED_LEN: usize = 32;

/// Key-establishment algorithm identifiers understood by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KemId {
    MlKem768,
    MlKem1024,
}

impl KemId {
    /// Every KEM parameter set this engine can execute.
    pub const fn all() -> [Self; 2] {
        [Self::MlKem768, Self::MlKem1024]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem768 => "ml-kem-768",
            Self::MlKem1024 => "ml-kem-1024",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_PUBLIC_KEY_LEN,
            Self::MlKem1024 => ML_KEM_1024_PUBLIC_KEY_LEN,
        }
    }

    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_CIPHERTEXT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CIPHERTEXT_LEN,
        }
    }

    pub const fn nist_level(self) -> u8 {
        match self {
            Self::MlKem768 => 3,
            Self::MlKem1024 => 5,
        }
    }
}

impl fmt::Display for KemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KemId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-kem-768" => Ok(Self::MlKem768),
            "ml-kem-1024" => Ok(Self::MlKem1024),
            other => Err(Error::invalid(format!(
                "unsupported key-establishment algorithm `{other}`; supported: ml-kem-768, ml-kem-1024"
            ))),
        }
    }
}

/// Digital-signature algorithm identifiers understood by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigId {
    MlDsa65,
    MlDsa87,
}

impl SigId {
    /// Every signature parameter set this engine can execute.
    pub const fn all() -> [Self; 2] {
        [Self::MlDsa65, Self::MlDsa87]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_LEN,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_LEN,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    pub const fn nist_level(self) -> u8 {
        match self {
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 5,
        }
    }
}

impl fmt::Display for SigId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "ml-dsa-87" => Ok(Self::MlDsa87),
            other => Err(Error::invalid(format!(
                "unsupported signature algorithm `{other}`; supported: ml-dsa-65, ml-dsa-87"
            ))),
        }
    }
}

/// A negotiated suite: one KEM algorithm plus one signature algorithm.
///
/// Identifiers are kept as strings because policy and test fixtures must be able
/// to describe classical or unsupported suites and reject them explicitly, not
/// silently ignore them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Suite {
    pub kem: String,
    pub sig: String,
}

impl Suite {
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim().to_ascii_lowercase();
        let mut parts = value.split('+');
        let kem = parts.next().unwrap_or_default().trim();
        let sig = parts.next().unwrap_or_default().trim();
        if kem.is_empty() || sig.is_empty() || parts.next().is_some() {
            return Err(Error::invalid(format!(
                "suite `{value}` must use the form `<kem>+<signature>`"
            )));
        }
        for part in [kem, sig] {
            if !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(Error::invalid(format!("invalid suite component `{part}`")));
            }
        }
        Ok(Self {
            kem: kem.to_string(),
            sig: sig.to_string(),
        })
    }

    pub fn new(kem: KemId, sig: SigId) -> Self {
        Self {
            kem: kem.to_string(),
            sig: sig.to_string(),
        }
    }

    pub fn ml_kem_768_ml_dsa_65() -> Self {
        Self::new(KemId::MlKem768, SigId::MlDsa65)
    }

    pub fn ml_kem_1024_ml_dsa_87() -> Self {
        Self::new(KemId::MlKem1024, SigId::MlDsa87)
    }

    pub fn executing_kem(&self) -> Option<KemId> {
        KemId::from_str(&self.kem).ok()
    }

    pub fn executing_sig(&self) -> Option<SigId> {
        SigId::from_str(&self.sig).ok()
    }

    pub fn is_executable(&self) -> bool {
        self.executing_kem().is_some() && self.executing_sig().is_some()
    }

    pub fn pq_kem(&self) -> bool {
        matches!(self.kem.as_str(), "ml-kem-768" | "ml-kem-1024")
    }

    pub fn pq_signature(&self) -> bool {
        matches!(self.sig.as_str(), "ml-dsa-65" | "ml-dsa-87")
    }

    pub fn classical_only(&self) -> bool {
        !self.pq_kem() && !self.pq_signature()
    }

    pub fn has_classical_component(&self) -> bool {
        !self.pq_kem() || !self.pq_signature()
    }

    pub fn nist_level(&self) -> Option<u8> {
        Some(
            self.executing_kem()?
                .nist_level()
                .min(self.executing_sig()?.nist_level()),
        )
    }

    pub fn wire_len(&self) -> Option<usize> {
        Some(self.executing_kem()?.public_key_len() + self.executing_sig()?.public_key_len())
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}+{}", self.kem, self.sig)
    }
}

impl Serialize for Suite {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Suite {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// ML-KEM key material. The 64-byte seed is the preferred private serialization.
#[derive(Clone)]
pub struct KemKeyPair {
    pub algorithm: KemId,
    pub decapsulation_seed: Zeroizing<Vec<u8>>,
    pub encapsulation_key: Vec<u8>,
}

/// Result of an encapsulation operation.
pub struct KemEncapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Zeroizing<Vec<u8>>,
}

/// ML-DSA key material. The 32-byte seed is the preferred private serialization.
#[derive(Clone)]
pub struct DsaKeyPair {
    pub algorithm: SigId,
    pub signing_seed: Zeroizing<Vec<u8>>,
    pub verifying_key: Vec<u8>,
}

impl DsaKeyPair {
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.verifying_key)
    }
}

pub fn fingerprint(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..16])
}

fn kem_seed(bytes: &[u8]) -> Result<KemSeed> {
    if bytes.len() != ML_KEM_SEED_LEN {
        return Err(Error::crypto(format!(
            "ML-KEM seed must be {ML_KEM_SEED_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    Array::try_from(bytes).map_err(|_| Error::crypto("invalid ML-KEM seed length"))
}

fn dsa_seed(bytes: &[u8]) -> Result<ml_dsa::Seed> {
    if bytes.len() != ML_DSA_SEED_LEN {
        return Err(Error::crypto(format!(
            "ML-DSA seed must be {ML_DSA_SEED_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    Array::try_from(bytes).map_err(|_| Error::crypto("invalid ML-DSA seed length"))
}

macro_rules! kem_from_seed {
    ($variant:ty, $id:expr, $seed:expr) => {{
        let seed = kem_seed($seed)?;
        let dk = DecapsulationKey::<$variant>::from_seed(seed);
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        Ok(KemKeyPair {
            algorithm: $id,
            decapsulation_seed: Zeroizing::new($seed.to_vec()),
            encapsulation_key: ek,
        })
    }};
}

pub fn kem_from_seed(algorithm: KemId, seed: &[u8]) -> Result<KemKeyPair> {
    match algorithm {
        KemId::MlKem768 => kem_from_seed!(MlKem768, KemId::MlKem768, seed),
        KemId::MlKem1024 => kem_from_seed!(MlKem1024, KemId::MlKem1024, seed),
    }
}

pub fn kem_generate(algorithm: KemId) -> Result<KemKeyPair> {
    // Generate through the library, then retain the compact seed. This ensures
    // key material comes from the implementation's own CSPRNG path.
    match algorithm {
        KemId::MlKem768 => {
            let (dk, _ek) = MlKem768::generate_keypair();
            let seed = dk
                .to_seed()
                .ok_or_else(|| Error::crypto("could not export ML-KEM-768 seed"))?;
            kem_from_seed(algorithm, seed.as_slice())
        }
        KemId::MlKem1024 => {
            let (dk, _ek) = MlKem1024::generate_keypair();
            let seed = dk
                .to_seed()
                .ok_or_else(|| Error::crypto("could not export ML-KEM-1024 seed"))?;
            kem_from_seed(algorithm, seed.as_slice())
        }
    }
}

pub fn kem_generate_with_rng(algorithm: KemId, rng: &mut impl RngCore) -> Result<KemKeyPair> {
    let mut seed = [0u8; ML_KEM_SEED_LEN];
    rng.fill_bytes(&mut seed);
    kem_from_seed(algorithm, &seed)
}

macro_rules! encapsulate {
    ($variant:ty, $ek:expr) => {{
        let encoded = Array::try_from($ek)
            .map_err(|_| Error::crypto("invalid ML-KEM encapsulation-key length"))?;
        let key = EncapsulationKey::<$variant>::new(&encoded)
            .map_err(|e| Error::crypto(format!("invalid encapsulation key: {e:?}")))?;
        let (ct, ss) = key.encapsulate();
        Ok(KemEncapsulation {
            ciphertext: ct.as_slice().to_vec(),
            shared_secret: Zeroizing::new(ss.as_slice().to_vec()),
        })
    }};
}

pub fn kem_encapsulate(algorithm: KemId, encapsulation_key: &[u8]) -> Result<KemEncapsulation> {
    match algorithm {
        KemId::MlKem768 => encapsulate!(MlKem768, encapsulation_key),
        KemId::MlKem1024 => encapsulate!(MlKem1024, encapsulation_key),
    }
}

macro_rules! decapsulate {
    ($variant:ty, $seed:expr, $ct:expr) => {{
        let seed = kem_seed($seed)?;
        let dk = DecapsulationKey::<$variant>::from_seed(seed);
        let ct = KemCiphertext::<$variant>::try_from($ct)
            .map_err(|_| Error::crypto("invalid ML-KEM ciphertext length"))?;
        let ss = dk.decapsulate(&ct);
        Ok(Zeroizing::new(ss.as_slice().to_vec()))
    }};
}

pub fn kem_decapsulate(
    algorithm: KemId,
    decapsulation_seed: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match algorithm {
        KemId::MlKem768 => decapsulate!(MlKem768, decapsulation_seed, ciphertext),
        KemId::MlKem1024 => decapsulate!(MlKem1024, decapsulation_seed, ciphertext),
    }
}

macro_rules! dsa_from_seed {
    ($variant:ty, $id:expr, $seed:expr) => {{
        let seed = dsa_seed($seed)?;
        let sk = SigningKey::<$variant>::from_seed(&seed);
        let vk = sk.verifying_key().encode().to_vec();
        Ok(DsaKeyPair {
            algorithm: $id,
            signing_seed: Zeroizing::new($seed.to_vec()),
            verifying_key: vk,
        })
    }};
}

pub fn dsa_from_seed(algorithm: SigId, seed: &[u8]) -> Result<DsaKeyPair> {
    match algorithm {
        SigId::MlDsa65 => dsa_from_seed!(MlDsa65, SigId::MlDsa65, seed),
        SigId::MlDsa87 => dsa_from_seed!(MlDsa87, SigId::MlDsa87, seed),
    }
}

pub fn dsa_generate(algorithm: SigId) -> Result<DsaKeyPair> {
    match algorithm {
        SigId::MlDsa65 => {
            let sk = SigningKey::<MlDsa65>::generate();
            let seed = sk.to_seed();
            dsa_from_seed(algorithm, seed.as_slice())
        }
        SigId::MlDsa87 => {
            let sk = SigningKey::<MlDsa87>::generate();
            let seed = sk.to_seed();
            dsa_from_seed(algorithm, seed.as_slice())
        }
    }
}

pub fn dsa_generate_with_rng(algorithm: SigId, rng: &mut impl RngCore) -> Result<DsaKeyPair> {
    let mut seed = [0u8; ML_DSA_SEED_LEN];
    rng.fill_bytes(&mut seed);
    dsa_from_seed(algorithm, &seed)
}

macro_rules! sign {
    ($variant:ty, $seed:expr, $msg:expr) => {{
        let seed = dsa_seed($seed)?;
        let sk = SigningKey::<$variant>::from_seed(&seed);
        let sig = sk.sign($msg);
        Ok(sig.encode().to_vec())
    }};
}

pub fn dsa_sign(algorithm: SigId, signing_seed: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    match algorithm {
        SigId::MlDsa65 => sign!(MlDsa65, signing_seed, message),
        SigId::MlDsa87 => sign!(MlDsa87, signing_seed, message),
    }
}

macro_rules! verify {
    ($variant:ty, $vk:expr, $msg:expr, $sig:expr) => {{
        let vk_enc = EncodedVerifyingKey::<$variant>::try_from($vk)
            .map_err(|_| Error::crypto("invalid verifying-key length"))?;
        let vk = VerifyingKey::<$variant>::decode(&vk_enc);
        let sig_enc = EncodedSignature::<$variant>::try_from($sig)
            .map_err(|_| Error::crypto("invalid signature length"))?;
        let sig = DsaSignature::<$variant>::decode(&sig_enc)
            .ok_or_else(|| Error::crypto("malformed ML-DSA signature encoding"))?;
        vk.verify($msg, &sig)
            .map_err(|_| Error::identity("ML-DSA signature verification failed"))
    }};
}

pub fn dsa_verify(
    algorithm: SigId,
    verifying_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    match algorithm {
        SigId::MlDsa65 => verify!(MlDsa65, verifying_key, message, signature),
        SigId::MlDsa87 => verify!(MlDsa87, verifying_key, message, signature),
    }
}

/// Decode a hex-encoded ML-DSA verifying key for registry use.
pub fn decode_public_key(hex_key: &str) -> Result<Vec<u8>> {
    let bytes = hex::decode(hex_key.trim())?;
    if bytes.is_empty() {
        return Err(Error::identity("empty public key"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_parsing_is_strict() {
        let suite = Suite::parse("ML-KEM-768 + ML-DSA-65").unwrap();
        assert_eq!(suite.to_string(), "ml-kem-768+ml-dsa-65");
        assert!(Suite::parse("ml-kem-768").is_err());
        assert!(Suite::parse("ml-kem-768+ml-dsa-65+extra").is_err());
        assert!(Suite::parse("ml-kem-768+").is_err());
        assert!(Suite::parse("not a suite").is_err());
        let weak = Suite::parse("x25519+ed25519").unwrap();
        assert!(weak.classical_only());
        assert!(!weak.is_executable());
    }

    #[test]
    fn ml_kem_round_trip() {
        for algorithm in [KemId::MlKem768, KemId::MlKem1024] {
            let keypair = kem_generate(algorithm).unwrap();
            assert_eq!(keypair.encapsulation_key.len(), algorithm.public_key_len());
            let encapsulated = kem_encapsulate(algorithm, &keypair.encapsulation_key).unwrap();
            assert_eq!(encapsulated.ciphertext.len(), algorithm.ciphertext_len());
            let recovered = kem_decapsulate(
                algorithm,
                &keypair.decapsulation_seed,
                &encapsulated.ciphertext,
            )
            .unwrap();
            assert_eq!(encapsulated.shared_secret.as_slice(), recovered.as_slice());
        }
    }

    #[test]
    fn kem_rejects_corrupt_ciphertext_material() {
        let keypair = kem_from_seed(KemId::MlKem768, &[7u8; 64]).unwrap();
        assert!(kem_decapsulate(KemId::MlKem768, &keypair.decapsulation_seed, &[0u8; 3]).is_err());
    }

    #[test]
    fn ml_dsa_sign_verify_and_tamper() {
        for algorithm in [SigId::MlDsa65, SigId::MlDsa87] {
            let keypair = dsa_generate(algorithm).unwrap();
            assert_eq!(keypair.verifying_key.len(), algorithm.public_key_len());
            let message = b"q-sentinel transcript";
            let mut signature = dsa_sign(algorithm, &keypair.signing_seed, message).unwrap();
            assert_eq!(signature.len(), algorithm.signature_len());
            dsa_verify(algorithm, &keypair.verifying_key, message, &signature).unwrap();
            signature[0] ^= 0x01;
            assert!(dsa_verify(algorithm, &keypair.verifying_key, message, &signature).is_err());
        }
    }

    #[test]
    fn seeded_keys_are_stable() {
        let first = dsa_from_seed(SigId::MlDsa65, &[9u8; 32]).unwrap();
        let second = dsa_from_seed(SigId::MlDsa65, &[9u8; 32]).unwrap();
        assert_eq!(first.verifying_key, second.verifying_key);
        let kem_a = kem_from_seed(KemId::MlKem768, &[4u8; 64]).unwrap();
        let kem_b = kem_from_seed(KemId::MlKem768, &[4u8; 64]).unwrap();
        assert_eq!(kem_a.encapsulation_key, kem_b.encapsulation_key);
    }
}
