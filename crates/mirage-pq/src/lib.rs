//! Post-quantum-ready dual checkpoint signatures and offline SLH-DSA root
//! certificates for MirageRS witnessed event-log checkpoints.
//!
//! Trust chain:
//! 1. An offline SLH-DSA (FIPS 205, SHA2-128s) root key signs a `RootCert`
//!    binding an online Ed25519 + ML-DSA-65 verification-key bundle.
//! 2. Online checkpoint envelopes are valid only if BOTH the Ed25519 and
//!    ML-DSA-65 signatures verify (strict AND, never either/or).
//!
//! Root verification always requires the caller's externally pinned root
//! public key; a root public key supplied inside an untrusted payload is
//! never trusted. Private keys and seeds never implement revealing Debug.

use mirage_core::checkpoint::{
    checkpoint_signing_bytes, validate_checkpoint_fields, CheckpointHead,
    ALG_SUITE_ED25519_ML_DSA_65,
};
use ml_dsa::Keypair as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use slh_dsa::signature::{Signer as SlhSigner, Verifier as SlhVerifier};
use std::fmt;
use zeroize::Zeroize;

pub mod epoch;

pub const ROOT_CERT_VERSION: u32 = 1;
pub const ROOT_CERT_DOMAIN: &[u8] = b"MirageRS-RootCert-v1\0";
pub const SLH_DSA_PARAM: &str = "slh-dsa-sha2-128s";
const ML_DSA_DOMAIN: &[u8] = b"MirageRS-MlDsa65-Sig-v1\0";
const ED25519_DOMAIN: &[u8] = b"MirageRS-Ed25519-Sig-v1\0";
const ML_DSA_ED25519_PK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
const ML_DSA_65_PK_LEN: usize = 1952;
const ML_DSA_65_SIG_LEN: usize = 3309;
const LARGE_STACK_BYTES: usize = 16 * 1024 * 1024;

type SlhParam = slh_dsa::Sha2_128s;
type MlParam = ml_dsa::MlDsa65;

#[derive(Debug)]
pub enum PqError {
    Randomness(String),
    InvalidHex(&'static str),
    InvalidKey(&'static str),
    InvalidSignatureEncoding(&'static str),
    InvalidCertificate(&'static str),
    CertificateWindow { not_before: i64, not_after: i64 },
    SignatureFailed(&'static str),
    Worker(String),
    Encoding(String),
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqError::Randomness(e) => write!(f, "OS randomness unavailable: {e}"),
            PqError::InvalidHex(field) => {
                write!(f, "{field} must be valid lowercase hex of expected length")
            }
            PqError::InvalidKey(kind) => write!(f, "invalid {kind} public or secret key bytes"),
            PqError::InvalidSignatureEncoding(kind) => {
                write!(f, "invalid {kind} signature encoding")
            }
            PqError::InvalidCertificate(reason) => write!(f, "invalid root certificate: {reason}"),
            PqError::CertificateWindow {
                not_before,
                not_after,
            } => {
                write!(f, "evaluation time outside certificate validity window [{not_before}, {not_after}]")
            }
            PqError::SignatureFailed(scheme) => write!(f, "{scheme} signature verification failed"),
            PqError::Worker(reason) => write!(f, "crypto worker thread failed: {reason}"),
            PqError::Encoding(reason) => write!(f, "canonical encoding failed: {reason}"),
        }
    }
}

impl std::error::Error for PqError {}

impl From<serde_json::Error> for PqError {
    fn from(error: serde_json::Error) -> Self {
        PqError::Encoding(error.to_string())
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_lower(field: &'static str, input: &str) -> Result<Vec<u8>, PqError> {
    if !input.len().is_multiple_of(2) {
        return Err(PqError::InvalidHex(field));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return Err(PqError::InvalidHex(field)),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return Err(PqError::InvalidHex(field)),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_fixed(field: &'static str, input: &str, len: usize) -> Result<Vec<u8>, PqError> {
    let bytes = hex_decode_lower(field, input)?;
    if bytes.len() != len {
        return Err(PqError::InvalidHex(field));
    }
    Ok(bytes)
}

fn canonical_value_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, PqError> {
    let v = serde_json::to_value(value)?;
    Ok(serde_json::to_vec(&v)?)
}

/// Run SLH-DSA operations on a thread with a large stack. RustCrypto's
/// slh-dsa crate documents stack allocation of intermediate hypertree/WOTS
/// values that can exceed default Windows thread stacks (1-2 MiB).
/// Root certificate operations are rare and offline, so one thread per
/// root sign/verify call is negligible.
fn with_large_stack<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, PqError> + Send + 'static,
) -> Result<T, PqError> {
    std::thread::Builder::new()
        .name("mirage-slh-dsa".to_string())
        .stack_size(LARGE_STACK_BYTES)
        .spawn(f)
        .map_err(|e| PqError::Worker(format!("spawn failed: {e}")))?
        .join()
        .map_err(|_| PqError::Worker("worker thread panicked".to_string()))?
}

/// Online dual signing keys held ONLY by the external witness process.
/// Private seeds never leave this struct by value and Debug is redacted.
pub struct OnlineSigningKeys {
    ed: ed25519_dalek::SigningKey,
    ml_seed: [u8; 32],
}

impl fmt::Debug for OnlineSigningKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnlineSigningKeys(<redacted>)")
    }
}

impl Drop for OnlineSigningKeys {
    fn drop(&mut self) {
        self.ml_seed.zeroize();
    }
}

impl OnlineSigningKeys {
    /// Generate fresh online signing keys from the OS CSPRNG (never SeedRng).
    pub fn generate() -> Result<Self, PqError> {
        let mut ed_bytes = [0u8; 32];
        let mut ml_seed = [0u8; 32];
        getrandom::fill(&mut ed_bytes).map_err(|e| PqError::Randomness(e.to_string()))?;
        getrandom::fill(&mut ml_seed).map_err(|e| PqError::Randomness(e.to_string()))?;
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_bytes);
        ed_bytes.zeroize();
        Ok(Self { ed, ml_seed })
    }

    /// Reconstruct from 32-byte Ed25519 secret seed and 32-byte ML-DSA-65 seed.
    pub fn from_seeds(ed_seed: &[u8], ml_seed: &[u8]) -> Result<Self, PqError> {
        let ed_arr: [u8; 32] = ed_seed
            .try_into()
            .map_err(|_| PqError::InvalidKey("ed25519 seed"))?;
        let ml_arr: [u8; 32] = ml_seed
            .try_into()
            .map_err(|_| PqError::InvalidKey("ml-dsa seed"))?;
        Ok(Self {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_arr),
            ml_seed: ml_arr,
        })
    }

    /// Export seeds for a witness host's 0600 secret file (caller writes and
    /// protects them; seeds are zeroized in the returned wrapper's Drop? No,
    /// caller receives raw Vec so must handle with care; provided for keygen).
    pub fn export_seeds(&self) -> ([u8; 32], [u8; 32]) {
        (self.ed.to_bytes(), self.ml_seed)
    }

    pub fn verifying_keys(&self) -> OnlineVerifyingKeys {
        let ed_pub = self.ed.verifying_key().to_bytes();
        let ml_sk = ml_dsa::SigningKey::<MlParam>::from_seed(&ml_dsa::Seed::from(self.ml_seed));
        let ml_vk = ml_sk.verifying_key();
        OnlineVerifyingKeys {
            ed25519_pub: ed_pub,
            ml_dsa_65_pub: ml_vk.encode().to_vec(),
        }
    }

    /// Dual-sign a domain-separated message (`checkpoint_signing_bytes` for
    /// checkpoints). Ed25519 and ML-DSA-65 both sign domain-separated input.
    pub fn dual_sign(&self, message: &[u8]) -> Result<DualSignature, PqError> {
        let mut ed_input = Vec::with_capacity(ED25519_DOMAIN.len() + message.len());
        ed_input.extend_from_slice(ED25519_DOMAIN);
        ed_input.extend_from_slice(message);
        let ed_sig = ed25519_dalek::Signer::sign(&self.ed, &ed_input);

        let ml_sk = ml_dsa::SigningKey::<MlParam>::from_seed(&ml_dsa::Seed::from(self.ml_seed));
        let mut ml_input = Vec::with_capacity(ML_DSA_DOMAIN.len() + message.len());
        ml_input.extend_from_slice(ML_DSA_DOMAIN);
        ml_input.extend_from_slice(message);
        let ml_sig = ml_dsa::Signer::try_sign(&ml_sk, &ml_input)
            .map_err(|_| PqError::SignatureFailed("ml-dsa-65 signing"))?;

        Ok(DualSignature {
            ed25519_sig: hex_encode(&ed_sig.to_bytes()),
            ml_dsa_65_sig: hex_encode(&ml_sig.encode()),
        })
    }

    /// Sign a validated checkpoint head with this witness's online keys and
    /// attach the root certificate binding these online keys.
    pub fn sign_checkpoint(
        &self,
        checkpoint: CheckpointHead,
        root_cert: SignedRootCert,
    ) -> Result<SignedCheckpoint, PqError> {
        validate_checkpoint_fields(&checkpoint)
            .map_err(|_| PqError::InvalidCertificate("invalid checkpoint fields"))?;
        let msg = checkpoint_signing_bytes(&checkpoint)?;
        let signature = self.dual_sign(&msg)?;
        Ok(SignedCheckpoint {
            checkpoint,
            root_cert,
            signature,
        })
    }
}

/// Public online verification keys parsed from validated bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineVerifyingKeys {
    ed25519_pub: [u8; ML_DSA_ED25519_PK_LEN],
    ml_dsa_65_pub: Vec<u8>,
}

impl OnlineVerifyingKeys {
    /// Parse validated lowercase-hex Ed25519 and ML-DSA-65 public keys.
    pub fn from_hex(ed_hex: &str, ml_hex: &str) -> Result<Self, PqError> {
        let ed_vec = decode_fixed("ed25519_pub", ed_hex, ML_DSA_ED25519_PK_LEN)?;
        let ed_arr: [u8; 32] = ed_vec
            .try_into()
            .map_err(|_| PqError::InvalidKey("ed25519 public key"))?;
        ed25519_dalek::VerifyingKey::from_bytes(&ed_arr)
            .map_err(|_| PqError::InvalidKey("ed25519 verifying key"))?;
        let ml_vec = decode_fixed("ml_dsa_65_pub", ml_hex, ML_DSA_65_PK_LEN)?;
        let ml_enc = ml_dsa::EncodedVerifyingKey::<MlParam>::try_from(ml_vec.as_slice())
            .map_err(|_| PqError::InvalidKey("ml-dsa-65 encoded verifying key"))?;
        let _ = ml_dsa::VerifyingKey::<MlParam>::decode(&ml_enc);
        Ok(Self {
            ed25519_pub: ed_arr,
            ml_dsa_65_pub: ml_vec,
        })
    }

    /// Verify with strict AND semantics: BOTH signatures must verify over
    /// the exact domain-separated message. Missing or corrupting either
    /// signature fails the whole check.
    pub fn dual_verify(&self, message: &[u8], sig: &DualSignature) -> Result<(), PqError> {
        let ed_sig_bytes = decode_fixed("ed25519_sig", &sig.ed25519_sig, ED25519_SIG_LEN)?;
        let ed_sig = ed25519_dalek::Signature::from_slice(&ed_sig_bytes)
            .map_err(|_| PqError::InvalidSignatureEncoding("ed25519"))?;
        let mut ed_input = Vec::with_capacity(ED25519_DOMAIN.len() + message.len());
        ed_input.extend_from_slice(ED25519_DOMAIN);
        ed_input.extend_from_slice(message);
        let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|_| PqError::InvalidKey("ed25519 verifying key"))?;
        ed_vk
            .verify_strict(&ed_input, &ed_sig)
            .map_err(|_| PqError::SignatureFailed("ed25519"))?;

        let ml_sig_bytes = decode_fixed("ml_dsa_65_sig", &sig.ml_dsa_65_sig, ML_DSA_65_SIG_LEN)?;
        let ml_sig = ml_dsa::Signature::<MlParam>::try_from(ml_sig_bytes.as_slice())
            .map_err(|_| PqError::InvalidSignatureEncoding("ml-dsa-65"))?;
        let ml_enc =
            ml_dsa::EncodedVerifyingKey::<MlParam>::try_from(self.ml_dsa_65_pub.as_slice())
                .map_err(|_| PqError::InvalidKey("ml-dsa-65 encoded verifying key"))?;
        let ml_vk = ml_dsa::VerifyingKey::<MlParam>::decode(&ml_enc);
        let mut ml_input = Vec::with_capacity(ML_DSA_DOMAIN.len() + message.len());
        ml_input.extend_from_slice(ML_DSA_DOMAIN);
        ml_input.extend_from_slice(message);
        ml_dsa::Verifier::verify(&ml_vk, &ml_input, &ml_sig)
            .map_err(|_| PqError::SignatureFailed("ml-dsa-65"))?;
        Ok(())
    }
}

impl OnlineVerifyingKeys {
    /// Hex-encoded (ed25519, ml_dsa_65) public key pair for certificate checks.
    pub fn public_hex(&self) -> (String, String) {
        (
            hex_encode(&self.ed25519_pub),
            hex_encode(&self.ml_dsa_65_pub),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualSignature {
    pub ed25519_sig: String,
    pub ml_dsa_65_sig: String,
}

/// Self-contained witnessed checkpoint envelope. Verification never trusts
/// root keys or parameters supplied inside the envelope itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub checkpoint: CheckpointHead,
    pub root_cert: SignedRootCert,
    pub signature: DualSignature,
}

impl SignedCheckpoint {
    /// Verify root certificate against the caller's pinned SLH-DSA root public
    /// key and verify BOTH dual signatures over canonical checkpoint bytes.
    pub fn verify(&self, pinned_root_pub_hex: &str) -> Result<(), PqError> {
        validate_checkpoint_fields(&self.checkpoint)
            .map_err(|_| PqError::InvalidCertificate("invalid checkpoint fields"))?;
        let online_vk = verify_root_cert(pinned_root_pub_hex, &self.root_cert, None)?;
        let msg = checkpoint_signing_bytes(&self.checkpoint)?;
        online_vk.dual_verify(&msg, &self.signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCert {
    pub cert_version: u32,
    pub slh_dsa_param: String,
    pub alg_suite: String,
    pub key_epoch: u64,
    pub ed25519_pub: String,
    pub ml_dsa_65_pub: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub operator_label: String,
    /// SHA-256 of the offline SLH-DSA root verifying key bytes. Informational
    /// key identifier only; verification always checks against the caller's
    /// pinned root public key.
    pub root_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRootCert {
    pub cert: RootCert,
    pub root_sig: String,
}

/// Offline root keypair held only on the operator's offline machine.
pub struct OfflineRootKeypair {
    sk_bytes: Vec<u8>,
    vk_bytes: Vec<u8>,
}

impl fmt::Debug for OfflineRootKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OfflineRootKeypair(<redacted>)")
    }
}

impl Drop for OfflineRootKeypair {
    fn drop(&mut self) {
        self.sk_bytes.zeroize();
    }
}

impl OfflineRootKeypair {
    /// Generate SLH-DSA-SHA2-128s root key from 48 CSPRNG bytes
    /// (`sk_seed`, `sk_prf`, `pk_seed` each 16 bytes per FIPS 205).
    pub fn generate() -> Result<Self, PqError> {
        let mut raw = [0u8; 48];
        getrandom::fill(&mut raw).map_err(|e| PqError::Randomness(e.to_string()))?;
        let raw_vec = raw.to_vec();
        raw.zeroize();
        with_large_stack(move || {
            let sk = slh_dsa::SigningKey::<SlhParam>::slh_keygen_internal(
                &raw_vec[0..16],
                &raw_vec[16..32],
                &raw_vec[32..48],
            );
            Ok(Self {
                sk_bytes: sk.to_vec(),
                vk_bytes: sk.verifying_key().to_vec(),
            })
        })
    }

    /// Load root keypair from its serialized secret bytes (`sk.to_vec()`).
    pub fn from_secret_bytes(sk_bytes: Vec<u8>) -> Result<Self, PqError> {
        let mut sk_bytes = sk_bytes;
        let parsed = slh_dsa::SigningKey::<SlhParam>::try_from(sk_bytes.as_slice())
            .map_err(|_| PqError::InvalidKey("slh-dsa root secret key"))?;
        let vk_bytes = parsed.verifying_key().to_vec();
        sk_bytes.zeroize();
        let normalized = parsed.to_vec();
        Ok(Self {
            sk_bytes: normalized,
            vk_bytes,
        })
    }

    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.vk_bytes.clone()
    }

    pub fn verifying_key_hex(&self) -> String {
        hex_encode(&self.vk_bytes)
    }

    pub fn root_key_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.vk_bytes.as_slice());
        hex_encode(&h.finalize())
    }

    pub fn export_secret_bytes(&self) -> Vec<u8> {
        self.sk_bytes.clone()
    }

    /// Sign a `RootCert` for online verification keys with the offline SLH-DSA
    /// key, domain-separated over canonical JSON of the unsigned fields.
    pub fn issue_root_cert(
        &self,
        online: &OnlineVerifyingKeys,
        key_epoch: u64,
        not_before_unix: i64,
        not_after_unix: i64,
        operator_label: &str,
    ) -> Result<SignedRootCert, PqError> {
        if not_after_unix <= not_before_unix {
            return Err(PqError::InvalidCertificate(
                "not_after must exceed not_before",
            ));
        }
        if operator_label.is_empty()
            || operator_label.chars().count() > 64
            || operator_label.chars().any(char::is_control)
        {
            return Err(PqError::InvalidCertificate(
                "operator_label must be 1..=64 non-control characters",
            ));
        }
        let cert = RootCert {
            cert_version: ROOT_CERT_VERSION,
            slh_dsa_param: SLH_DSA_PARAM.to_string(),
            alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
            key_epoch,
            ed25519_pub: hex_encode(&online.ed25519_pub),
            ml_dsa_65_pub: hex_encode(&online.ml_dsa_65_pub),
            not_before_unix,
            not_after_unix,
            operator_label: operator_label.to_string(),
            root_key_id: self.root_key_id(),
        };
        let canonical = canonical_value_bytes(&cert)?;
        let mut msg = Vec::with_capacity(ROOT_CERT_DOMAIN.len() + canonical.len());
        msg.extend_from_slice(ROOT_CERT_DOMAIN);
        msg.extend_from_slice(&canonical);
        let sk_vec = self.sk_bytes.clone();
        let sig_bytes = with_large_stack(move || {
            let sk = slh_dsa::SigningKey::<SlhParam>::try_from(sk_vec.as_slice())
                .map_err(|_| PqError::InvalidKey("slh-dsa root secret key"))?;
            Ok(SlhSigner::sign(&sk, &msg).to_bytes().to_vec())
        })?;
        Ok(SignedRootCert {
            cert,
            root_sig: hex_encode(&sig_bytes),
        })
    }
}

/// Verify a `RootCert` against an externally pinned SLH-DSA root public key
/// and return the validated online dual verification keys. `at_unix = Some(t)`
/// additionally enforces `not_before_unix <= t <= not_after_unix`.
pub fn verify_root_cert(
    pinned_root_pub_hex: &str,
    signed: &SignedRootCert,
    at_unix: Option<i64>,
) -> Result<OnlineVerifyingKeys, PqError> {
    let cert = &signed.cert;
    if cert.cert_version != ROOT_CERT_VERSION {
        return Err(PqError::InvalidCertificate("unsupported cert_version"));
    }
    if cert.slh_dsa_param != SLH_DSA_PARAM {
        return Err(PqError::InvalidCertificate("unexpected slh_dsa_param"));
    }
    if cert.alg_suite != ALG_SUITE_ED25519_ML_DSA_65 {
        return Err(PqError::InvalidCertificate("unexpected alg_suite"));
    }
    let canonical = canonical_value_bytes(cert)?;
    let mut msg = Vec::with_capacity(ROOT_CERT_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(ROOT_CERT_DOMAIN);
    msg.extend_from_slice(&canonical);

    let root_vk_bytes = decode_fixed("root_pub", pinned_root_pub_hex, 32)?;
    let sig_bytes = hex_decode_lower("root_sig", &signed.root_sig)?;
    let _parsed_sig = slh_dsa::Signature::<SlhParam>::try_from(sig_bytes.as_slice())
        .map_err(|_| PqError::InvalidSignatureEncoding("slh-dsa-sha2-128s"))?;
    let vk_check = slh_dsa::VerifyingKey::<SlhParam>::try_from(root_vk_bytes.as_slice())
        .map_err(|_| PqError::InvalidKey("slh-dsa root public key"))?;
    let computed_id = {
        let mut h = Sha256::new();
        h.update(vk_check.to_vec());
        hex_encode(&h.finalize())
    };
    if computed_id != cert.root_key_id {
        return Err(PqError::SignatureFailed("slh-dsa root key_id mismatch"));
    }
    if let Some(t) = at_unix {
        if t < cert.not_before_unix || t > cert.not_after_unix {
            return Err(PqError::CertificateWindow {
                not_before: cert.not_before_unix,
                not_after: cert.not_after_unix,
            });
        }
    }
    with_large_stack(move || {
        let vk = slh_dsa::VerifyingKey::<SlhParam>::try_from(root_vk_bytes.as_slice())
            .map_err(|_| PqError::InvalidKey("slh-dsa root public key"))?;
        let sig = slh_dsa::Signature::<SlhParam>::try_from(sig_bytes.as_slice())
            .map_err(|_| PqError::InvalidSignatureEncoding("slh-dsa-sha2-128s"))?;
        SlhVerifier::verify(&vk, &msg, &sig)
            .map_err(|_| PqError::SignatureFailed("slh-dsa-sha2-128s root certificate"))?;
        Ok(())
    })?;
    OnlineVerifyingKeys::from_hex(&cert.ed25519_pub, &cert.ml_dsa_65_pub)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_core::checkpoint::{
        canonical_checkpoint_bytes, checkpoint_digest_hex, genesis_checkpoint_digest,
        CheckpointHead, CHECKPOINT_VERSION,
    };
    use std::sync::OnceLock;

    fn sample_message() -> Vec<u8> {
        let sid = "0123456789abcdef0123456789abcdef".to_string();
        let head = CheckpointHead {
            checkpoint_version: CHECKPOINT_VERSION,
            alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
            store_id: sid.clone(),
            checkpoint_seq: 1,
            head_rowid: 42,
            chain_head: "a".repeat(64),
            prev_checkpoint_digest: genesis_checkpoint_digest(&sid),
            interval_secs: 60,
            created_at_unix: 1_800_000_000,
        };
        assert_eq!(checkpoint_digest_hex(&head).expect("digest").len(), 64);
        let bytes = canonical_checkpoint_bytes(&head).expect("canonical");
        let signing =
            mirage_core::checkpoint::checkpoint_signing_bytes(&head).expect("signing bytes");
        assert!(signing.starts_with(b"MirageRS-Checkpoint-v1\0"));
        assert!(signing.len() == b"MirageRS-Checkpoint-v1\0".len() + bytes.len());
        signing
    }

    fn shared_fixture() -> &'static (OfflineRootKeypair, OnlineSigningKeys, SignedRootCert) {
        static CELL: OnceLock<(OfflineRootKeypair, OnlineSigningKeys, SignedRootCert)> =
            OnceLock::new();
        CELL.get_or_init(|| {
            let root = OfflineRootKeypair::generate().expect("root keygen");
            let online = OnlineSigningKeys::generate().expect("online keygen");
            let cert = root
                .issue_root_cert(
                    &online.verifying_keys(),
                    1,
                    1_700_000_000,
                    1_900_000_000,
                    "operator-root-a",
                )
                .expect("issue root cert");
            (root, online, cert)
        })
    }

    #[test]
    fn dual_sign_verify_and_strict_and_policy() {
        let (.., online, cert) = shared_fixture();
        let msg = sample_message();
        let sig = online.dual_sign(&msg).expect("dual sign");
        online
            .verifying_keys()
            .dual_verify(&msg, &sig)
            .expect("verify ok");

        let mut bad_ml = sig.clone();
        bad_ml.ml_dsa_65_sig = "0".repeat(ML_DSA_65_SIG_LEN * 2);
        assert!(online.verifying_keys().dual_verify(&msg, &bad_ml).is_err());

        let mut strip_ed = sig.clone();
        strip_ed.ed25519_sig = "ab".repeat(64);
        assert!(online
            .verifying_keys()
            .dual_verify(&msg, &strip_ed)
            .is_err());

        let mut other_msg = msg.clone();
        other_msg.push(0);
        assert!(online
            .verifying_keys()
            .dual_verify(&other_msg, &sig)
            .is_err());

        let root = &shared_fixture().0;
        let recovered_vk = verify_root_cert(&root.verifying_key_hex(), cert, Some(1_800_000_000))
            .expect("root cert verifies");
        assert_eq!(&recovered_vk, &online.verifying_keys());
        recovered_vk
            .dual_verify(&msg, &sig)
            .expect("cert keys verify dual sig");

        let debug = format!("{online:?}");
        assert!(debug.contains("<redacted>"));
        let (_, seed) = online.export_seeds();
        assert!(!debug.contains(&hex_encode(&seed)));
    }

    #[test]
    fn root_cert_rejects_wrong_root_stripped_sig_and_window() {
        let (root, _online, cert) = shared_fixture();
        let root_pub = root.verifying_key_hex();
        assert!(verify_root_cert(&root_pub, cert, None).is_ok());

        let wrong_root = OfflineRootKeypair::generate().expect("other root");
        assert!(verify_root_cert(&wrong_root.verifying_key_hex(), cert, None).is_err());

        let mut bad_sig = cert.clone();
        bad_sig.root_sig = "00".repeat(4);
        assert!(verify_root_cert(&root_pub, &bad_sig, None).is_err());

        assert!(matches!(
            verify_root_cert(&root_pub, cert, Some(1_950_000_000)),
            Err(PqError::CertificateWindow { .. })
        ));

        let mut bad_suite = cert.clone();
        bad_suite.cert.alg_suite = "ed25519-only".to_string();
        assert!(verify_root_cert(&root_pub, &bad_suite, None).is_err());
    }
}
