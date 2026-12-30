//! Canonical checkpoint commitments over the append-only event store.
//!
//! A checkpoint commits to a rolling SHA-256 chain head over row contents
//! (not positional sequence maxima alone), so rewriting an earlier row and
//! recomputing its per-row checksum still changes the chain head committed
//! to by later checkpoints. Private keys and signature envelopes belong to
//! `mirage-pq` and the external witness; this module is pure data and rules.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

pub const CHECKPOINT_VERSION: u32 = 1;
pub const ALG_SUITE_ED25519_ML_DSA_65: &str = "ed25519+ml-dsa-65/v1";

const ROW_CHECKSUM_DOMAIN: &[u8] = b"MirageRS-Row-v1\0";
const CHAIN_DOMAIN: &[u8] = b"MirageRS-Chain-v1\0";
const CHAIN_GENESIS_DOMAIN: &[u8] = b"MirageRS-Chain-v1-Genesis\0";
const CHECKPOINT_DOMAIN: &[u8] = b"MirageRS-Checkpoint-v1\0";
const CHECKPOINT_GENESIS_DOMAIN: &[u8] = b"MirageRS-Checkpoint-Genesis\0";

pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(&sha256_digest(bytes))
}

/// SHA-256 row checksum for newly written rows (domain separated). This is
/// still an unkeyed hash: write-access forgery resistance comes from the
/// rolling chain head plus an external witness, never from the row hash alone.
pub fn sha256_row_checksum(canonical: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ROW_CHECKSUM_DOMAIN);
    hasher.update(canonical);
    to_hex(&hasher.finalize())
}

pub fn genesis_chain_head(store_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_GENESIS_DOMAIN);
    hasher.update(store_id.as_bytes());
    hasher.finalize().into()
}

/// Extend the rolling chain by one stored row in `ORDER BY rowid` order.
/// `rowid` is folded explicitly so reordering physical rowids also changes
/// the chain head.
pub fn next_chain_head(prev: &[u8; 32], rowid: u64, canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_DOMAIN);
    hasher.update(prev);
    hasher.update(rowid.to_be_bytes());
    hasher.update(canonical);
    hasher.finalize().into()
}

/// Link digest of a checkpoint. Computed over the domain-tagged canonical
/// checkpoint head (never over a serialized signature envelope) so chain
/// links cannot drift with JSON formatting or signature encoding choices.
pub fn checkpoint_digest_hex(head: &CheckpointHead) -> Result<String, serde_json::Error> {
    let bytes = checkpoint_signing_bytes(head)?;
    Ok(sha256_hex(&bytes))
}

pub fn genesis_checkpoint_digest(store_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CHECKPOINT_GENESIS_DOMAIN);
    hasher.update(store_id.as_bytes());
    to_hex(&hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointHead {
    pub checkpoint_version: u32,
    pub alg_suite: String,
    pub store_id: String,
    pub checkpoint_seq: u64,
    pub head_rowid: u64,
    pub chain_head: String,
    pub prev_checkpoint_digest: String,
    pub interval_secs: u64,
    pub created_at_unix: i64,
}

/// Canonical bytes for a checkpoint head: sorted JSON object keys (default
/// serde_json BTreeMap-backed Value map) and compact separators.
pub fn canonical_checkpoint_bytes(head: &CheckpointHead) -> Result<Vec<u8>, serde_json::Error> {
    let value = serde_json::to_value(head)?;
    serde_json::to_vec(&value)
}

pub fn checkpoint_signing_bytes(head: &CheckpointHead) -> Result<Vec<u8>, serde_json::Error> {
    let canonical = canonical_checkpoint_bytes(head)?;
    let mut out = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + canonical.len());
    out.extend_from_slice(CHECKPOINT_DOMAIN);
    out.extend_from_slice(&canonical);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    UnsupportedVersion(u32),
    UnsupportedSuite(String),
    MalformedStoreId,
    MalformedDigest(&'static str),
    StoreMismatch,
    SequenceMismatch { expected: u64, actual: u64 },
    PrevDigestMismatch,
    RowidRegression { previous: u64, actual: u64 },
    Encoding(String),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckpointError::UnsupportedVersion(v) => {
                write!(f, "unsupported checkpoint version {v}")
            }
            CheckpointError::UnsupportedSuite(s) => {
                write!(f, "unsupported checkpoint algorithm suite '{s}'")
            }
            CheckpointError::MalformedStoreId => {
                write!(f, "store_id must be 32 hexadecimal characters")
            }
            CheckpointError::MalformedDigest(field) => {
                write!(f, "{field} must be 64 lowercase hexadecimal characters")
            }
            CheckpointError::StoreMismatch => {
                write!(f, "checkpoint store_id differs from prior checkpoint")
            }
            CheckpointError::SequenceMismatch { expected, actual } => {
                write!(
                    f,
                    "checkpoint_seq mismatch: expected {expected}, got {actual}"
                )
            }
            CheckpointError::PrevDigestMismatch => {
                write!(
                    f,
                    "prev_checkpoint_digest does not match the prior checkpoint digest"
                )
            }
            CheckpointError::RowidRegression { previous, actual } => {
                write!(f, "head_rowid regressed from {previous} to {actual}")
            }
            CheckpointError::Encoding(reason) => write!(f, "checkpoint encoding failed: {reason}"),
        }
    }
}

impl std::error::Error for CheckpointError {}

impl From<serde_json::Error> for CheckpointError {
    fn from(error: serde_json::Error) -> Self {
        CheckpointError::Encoding(error.to_string())
    }
}

fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate one checkpoint's version, suite, and field encodings independent
/// of chain position. Chain linkage is checked by `validate_checkpoint_transition`.
pub fn validate_checkpoint_fields(head: &CheckpointHead) -> Result<(), CheckpointError> {
    if head.checkpoint_version != CHECKPOINT_VERSION {
        return Err(CheckpointError::UnsupportedVersion(head.checkpoint_version));
    }
    if head.alg_suite != ALG_SUITE_ED25519_ML_DSA_65 {
        return Err(CheckpointError::UnsupportedSuite(head.alg_suite.clone()));
    }
    if !is_lower_hex(&head.store_id, 32) {
        return Err(CheckpointError::MalformedStoreId);
    }
    if !is_lower_hex(&head.chain_head, 64) {
        return Err(CheckpointError::MalformedDigest("chain_head"));
    }
    if !is_lower_hex(&head.prev_checkpoint_digest, 64) {
        return Err(CheckpointError::MalformedDigest("prev_checkpoint_digest"));
    }
    Ok(())
}

/// Validate a candidate checkpoint against the last accepted checkpoint.
/// With `prev = None` this enforces the genesis rules for a new store chain;
/// the external witness enforces this against its own persisted ledger, not
/// against state supplied by the decoy.
pub fn validate_checkpoint_transition(
    prev: Option<&CheckpointHead>,
    next: &CheckpointHead,
) -> Result<(), CheckpointError> {
    validate_checkpoint_fields(next)?;
    match prev {
        None => {
            if next.checkpoint_seq != 1 {
                return Err(CheckpointError::SequenceMismatch {
                    expected: 1,
                    actual: next.checkpoint_seq,
                });
            }
            let expected_prev = genesis_checkpoint_digest(&next.store_id);
            if next.prev_checkpoint_digest != expected_prev {
                return Err(CheckpointError::PrevDigestMismatch);
            }
            Ok(())
        }
        Some(previous) => {
            validate_checkpoint_fields(previous)?;
            if next.store_id != previous.store_id {
                return Err(CheckpointError::StoreMismatch);
            }
            let expected_seq = previous.checkpoint_seq.saturating_add(1);
            if next.checkpoint_seq != expected_seq {
                return Err(CheckpointError::SequenceMismatch {
                    expected: expected_seq,
                    actual: next.checkpoint_seq,
                });
            }
            if next.prev_checkpoint_digest != checkpoint_digest_hex(previous)? {
                return Err(CheckpointError::PrevDigestMismatch);
            }
            if next.head_rowid < previous.head_rowid {
                return Err(CheckpointError::RowidRegression {
                    previous: previous.head_rowid,
                    actual: next.head_rowid,
                });
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(seq: u64, rowid: u64, chain_hex_char: char, prev_digest: String) -> CheckpointHead {
        CheckpointHead {
            checkpoint_version: CHECKPOINT_VERSION,
            alg_suite: ALG_SUITE_ED25519_ML_DSA_65.to_string(),
            store_id: "0123456789abcdef0123456789abcdef".to_string(),
            checkpoint_seq: seq,
            head_rowid: rowid,
            chain_head: chain_hex_char.to_string().repeat(64),
            prev_checkpoint_digest: prev_digest,
            interval_secs: 60,
            created_at_unix: 1_800_000_000,
        }
    }

    #[test]
    fn canonical_bytes_and_digest_are_key_order_stable() {
        let a = head(
            1,
            4,
            'a',
            genesis_checkpoint_digest("0123456789abcdef0123456789abcdef"),
        );
        let mut b = a.clone();
        // Struct field serialization order differs from Value key order;
        // canonical bytes must serialize via sorted Value keys.
        let json_with_reordered_keys: serde_json::Value = serde_json::json!({
            "interval_secs": b.interval_secs,
            "created_at_unix": b.created_at_unix,
            "prev_checkpoint_digest": b.prev_checkpoint_digest,
            "chain_head": b.chain_head,
            "head_rowid": b.head_rowid,
            "checkpoint_seq": b.checkpoint_seq,
            "store_id": b.store_id,
            "alg_suite": b.alg_suite,
            "checkpoint_version": b.checkpoint_version,
        });
        b.checkpoint_seq = a.checkpoint_seq;
        assert_eq!(serde_json::to_value(&a).unwrap(), json_with_reordered_keys);
        assert_eq!(
            canonical_checkpoint_bytes(&a).unwrap(),
            serde_json::to_vec(&json_with_reordered_keys).unwrap()
        );
        assert_ne!(checkpoint_digest_hex(&a).unwrap(), "0".repeat(64));
    }

    #[test]
    fn transition_rules_reject_forks_rollback_and_wrong_links() {
        let sid = "0123456789abcdef0123456789abcdef";
        let c1 = head(1, 10, 'a', genesis_checkpoint_digest(sid));
        assert!(validate_checkpoint_transition(None, &c1).is_ok());
        let mut c2 = head(2, 12, 'b', checkpoint_digest_hex(&c1).unwrap());
        assert!(validate_checkpoint_transition(Some(&c1), &c2).is_ok());

        let mut wrong_seq = c2.clone();
        wrong_seq.checkpoint_seq = 3;
        assert_eq!(
            validate_checkpoint_transition(Some(&c1), &wrong_seq),
            Err(CheckpointError::SequenceMismatch {
                expected: 2,
                actual: 3
            })
        );
        c2.prev_checkpoint_digest = "f".repeat(64);
        assert_eq!(
            validate_checkpoint_transition(Some(&c1), &c2),
            Err(CheckpointError::PrevDigestMismatch)
        );
        let rollback = head(2, 9, 'b', checkpoint_digest_hex(&c1).unwrap());
        assert_eq!(
            validate_checkpoint_transition(Some(&c1), &rollback),
            Err(CheckpointError::RowidRegression {
                previous: 10,
                actual: 9
            })
        );
    }
}
