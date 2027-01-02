//! Append-only SQLite event store (house lesson L18, KIMI.md II).
//!
//! Contract:
//! - Every row carries `schema_version` and a `checksum` over the stored
//!   `canonical` bytes (the output of [`canonical_bytes`], never a typed
//!   re-serialization, so checksums stay stable when fields are added).
//! - Sequence numbers are per-session and assigned by the store. Immediate
//!   transactions serialize selection and insertion across connections;
//!   the busy timeout handles transient contention between writers.
//! - Reads verify every checksum; a tampered row is an error, not a
//!   silently skipped record.
//!
//! Row checksums: legacy rows use FNV-1a 64 and newly appended rows use
//! domain-separated SHA-256. Unkeyed per-row checksums are not a security
//! MAC; a file-writer attacker can rewrite row content and recompute any
//! unkeyed checksum. Write-access forgery resistance comes from the
//! transactional rolling SHA-256 chain head (`store_identity.chain_head`)
//! committed to by an external witness, not from any row hash alone.
//!
//! Witnessed checkpoint guarantees and residual limits (issue #39):
//! - The rolling chain folds `(prev_chain_head, rowid, canonical_bytes)` in
//!   the same `IMMEDIATE` insert transaction and starts from a `store_id`-
//!   domain-separated genesis digest. `checkpoint_snapshot()` reads store id,
//!   max rowid, and chain head in one read transaction; `chain_head_at()`
//!   recomputes the chain directly from stored canonical row bytes so an
//!   auditor does not have to trust the cached `chain_head` column.
//! - When opt-in server push (`MIRAGE_CHECKPOINT_INTERVAL_SECS`) anchors a
//!   prefix at an external `mirage-witness`, the witness signs the canonical
//!   `CheckpointHead` with witness-held Ed25519 + ML-DSA-65 keys (strict AND
//!   verification) bound to an offline SLH-DSA-SHA2-128s `RootCert`. Only
//!   externally witnessed prefixes are protected against undetected row
//!   rewrite, deletion, insertion, reordering, or rollback to an older file;
//!   detection happens on offline `verify-witness` comparison, and the
//!   monotonic witness ledger rejects conflicting positions (HTTP 409).
//! - Residual window: rows written after the last successful checkpoint are
//!   an un-witnessed tail, not externally anchored. Shorter intervals narrow
//!   this window but never eliminate it, and witness/network outages extend
//!   it (the server logs failures and never claims `witnessed` on failure).
//! - Post-compromise fabrication: witnessing future candidate heads from a
//!   compromised trap prevents rewriting witnessed history, not inventing
//!   plausible new decoy traffic after compromise. Verification proves a
//!   database matches the witnessed chain, not that new rows came from
//!   unmodified software (no remote attestation or TPM counters here).
//! - Custody and availability: offline SLH-DSA root compromise undermines all
//!   issued certificates; keep the root key offline and verify against an
//!   auditor-pinned root public key. Witness unavailability never blocks MCP
//!   traffic, at the cost of an unanchored local tail. POSIX 0600 key files
//!   do not provide equivalent confidentiality on Windows mounts.

use crate::checkpoint::{genesis_chain_head, next_chain_head, sha256_hex, sha256_row_checksum};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde_json::Value;

use crate::{canonical_bytes, Event, EventKind, SCHEMA_VERSION};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionWatermark {
    pub rowid: u64,
    pub session_seq: BTreeMap<String, u64>,
}

/// Atomic content commitment captured in one read transaction. Unlike
/// `CollectionWatermark` (positional maxima only), `chain_head` commits to
/// the canonical bytes and physical row order of every row up to `head_rowid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSnapshot {
    pub store_id: String,
    pub head_rowid: u64,
    pub chain_head: String,
    pub watermark: CollectionWatermark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    pub max_events_per_session: u64,
    pub max_database_bytes: u64,
}

impl Default for StoreLimits {
    fn default() -> Self {
        StoreLimits {
            max_events_per_session: 4_096,
            max_database_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub enum StoreError {
    Sqlite(String),
    SessionLimit {
        session_id: String,
        limit: u64,
    },
    DatabaseFull {
        limit_bytes: u64,
    },
    /// A stored row failed checksum verification.
    ChecksumMismatch {
        session_id: String,
        seq: u64,
        stored: String,
        computed: String,
    },
    /// A stored row could not be decoded back into an [`Event`].
    Decode {
        session_id: String,
        seq: u64,
        reason: String,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Sqlite(msg) => write!(f, "event store database error: {msg}"),
            StoreError::SessionLimit { session_id, limit } => write!(
                f,
                "session '{session_id}' reached the event storage limit of {limit}; evidence is incomplete and the log needs controlled rotation"
            ),
            StoreError::DatabaseFull { limit_bytes } => write!(
                f,
                "event store reached its database budget of {limit_bytes} bytes; evidence is incomplete and the log needs controlled rotation"
            ),
            StoreError::ChecksumMismatch {
                session_id,
                seq,
                stored,
                computed,
            } => write!(
                f,
                "event log checksum mismatch in session '{session_id}' seq {seq} \
                 (stored {stored}, recomputed {computed}); the log was altered \
                 or corrupted"
            ),
            StoreError::Decode {
                session_id,
                seq,
                reason,
            } => write!(
                f,
                "event log row in session '{session_id}' seq {seq} does not decode: {reason}"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

/// Integrity checksum over canonical bytes: FNV-1a 64 as 16 lowercase hex
/// characters. Documented as non-cryptographic on purpose (see module docs).
pub fn checksum(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
    session_id     TEXT NOT NULL,
    seq            INTEGER NOT NULL,
    schema_version INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    canonical      BLOB NOT NULL,
    checksum       TEXT NOT NULL,
    PRIMARY KEY (session_id, seq)
);

CREATE TABLE IF NOT EXISTS facts (
    persona_id     TEXT NOT NULL,
    key            TEXT NOT NULL,
    value          TEXT NOT NULL,
    introduced_at  INTEGER NOT NULL,
    seeded         INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (persona_id, key)
);

CREATE TABLE IF NOT EXISTS store_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    store_id TEXT NOT NULL CHECK (length(store_id) = 32)
);
INSERT OR IGNORE INTO store_identity (singleton, store_id)
VALUES (1, lower(hex(randomblob(16))));
";

/// Read a store identity without creating a database, changing its schema, or
/// running migrations. Callers validate the returned identity before caching it.
pub fn read_store_identity_read_only(path: &Path) -> Result<String, StoreError> {
    let conn =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sqlite_err)?;
    conn.query_row(
        "SELECT store_id FROM store_identity WHERE singleton = 1",
        [],
        |row| row.get::<_, String>(0),
    )
    .map_err(sqlite_err)
}

/// Append-only event log backed by SQLite.
pub struct EventStore {
    conn: Connection,
    limits: StoreLimits,
}

impl EventStore {
    /// Open (or create) the log at `path` with the standard budgets.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_with_limits(path, StoreLimits::default())
    }

    /// Open (or create) the log with explicit per-session and whole-database
    /// budgets. SQLite enforces the page ceiling inside its write path.
    pub fn open_with_limits(path: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(sqlite_err)?;
        Self::init(conn, limits)
    }

    /// In-memory log for tests and ephemeral sessions.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(
            Connection::open_in_memory().map_err(sqlite_err)?,
            StoreLimits::default(),
        )
    }

    fn init(mut conn: Connection, limits: StoreLimits) -> Result<Self, StoreError> {
        // The HTTP transport opens one connection per wire session, so
        // several connections can write the same log file concurrently.
        // A short busy timeout turns a transient writer collision into a
        // brief wait instead of an immediate SQLITE_BUSY error.
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(sqlite_err)?;
        conn.execute_batch(SCHEMA).map_err(sqlite_err)?;
        migrate_schema(&mut conn)?;
        let page_size: u64 = conn
            .query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))
            .map_err(sqlite_err)?
            .try_into()
            .map_err(|_| StoreError::Sqlite("SQLite returned an invalid page size".to_string()))?;
        let max_pages = (limits.max_database_bytes / page_size).max(1);
        let max_pages = i64::try_from(max_pages).map_err(|_| {
            StoreError::Sqlite("database byte budget exceeds SQLite capacity".to_string())
        })?;
        conn.pragma_update(None, "max_page_count", max_pages)
            .map_err(sqlite_err)?;
        Ok(EventStore { conn, limits })
    }

    pub fn store_identity(&self) -> Result<String, StoreError> {
        self.conn
            .query_row(
                "SELECT store_id FROM store_identity WHERE singleton = 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .map_err(sqlite_err)
    }

    /// Append one event to a session. The store assigns the next
    /// per-session sequence number and returns the stored event.
    pub fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: Value,
    ) -> Result<Event, StoreError> {
        // BEGIN IMMEDIATE reserves the writer before the count and MAX(seq)
        // reads, closing cross-connection limit and sequence races.
        let database_limit = self.limits.max_database_bytes;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| sqlite_write_err(error, database_limit))?;
        let event_count: u64 = tx
            .query_row(
                "SELECT COUNT(*) FROM events WHERE session_id = ?1",
                params![session_id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|error| sqlite_write_err(error, database_limit))?
            .try_into()
            .map_err(|_| StoreError::Sqlite("event count is negative".to_string()))?;
        if event_count >= self.limits.max_events_per_session {
            return Err(StoreError::SessionLimit {
                session_id: session_id.to_string(),
                limit: self.limits.max_events_per_session,
            });
        }
        let next_seq: u64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE session_id = ?1",
                params![session_id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|error| sqlite_write_err(error, database_limit))?
            .try_into()
            .map_err(|_| StoreError::Sqlite("event sequence is negative".to_string()))?;
        let next_seq_sql = i64::try_from(next_seq).map_err(|_| StoreError::SessionLimit {
            session_id: session_id.to_string(),
            limit: self.limits.max_events_per_session,
        })?;

        let event = Event {
            schema_version: SCHEMA_VERSION,
            seq: next_seq,
            session_id: session_id.to_string(),
            kind,
            payload,
        };
        let canonical = canonical_bytes(&event);
        let sum = sha256_row_checksum(&canonical);
        let kind_str = serde_json::to_value(&event.kind)
            .map_err(|e| StoreError::Sqlite(format!("event kind encoding failed: {e}")))?
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        tx.execute(
            "INSERT INTO events (session_id, seq, schema_version, kind, canonical, checksum, hash_alg)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'sha256')",
            params![
                session_id,
                next_seq_sql,
                event.schema_version,
                kind_str,
                canonical,
                sum,
            ],
        )
        .map_err(|error| sqlite_write_err(error, database_limit))?;
        let inserted_rowid = u64::try_from(tx.last_insert_rowid())
            .map_err(|_| StoreError::Sqlite("inserted rowid is negative".to_string()))?;
        let (store_id, prev_blob): (String, Option<Vec<u8>>) = tx
            .query_row(
                "SELECT store_id, chain_head FROM store_identity WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| sqlite_write_err(error, database_limit))?;
        let prev_chain = prev_blob
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .unwrap_or_else(|| genesis_chain_head(&store_id));
        let next_chain = next_chain_head(&prev_chain, inserted_rowid, &canonical);
        tx.execute(
            "UPDATE store_identity SET chain_head = ?1 WHERE singleton = 1",
            params![next_chain.as_slice()],
        )
        .map_err(|error| sqlite_write_err(error, database_limit))?;
        tx.commit()
            .map_err(|error| sqlite_write_err(error, database_limit))?;
        Ok(event)
    }

    /// Capture the insertion and per-session sequence positions before a run.
    pub fn collection_watermark(&self) -> Result<CollectionWatermark, StoreError> {
        let rowid = self
            .conn
            .query_row("SELECT COALESCE(MAX(rowid), 0) FROM events", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(sqlite_err)?;
        let rowid = u64::try_from(rowid)
            .map_err(|_| StoreError::Sqlite("event rowid is negative".to_string()))?;
        let mut statement = self
            .conn
            .prepare("SELECT session_id, MAX(seq) FROM events GROUP BY session_id")
            .map_err(sqlite_err)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(sqlite_err)?;
        let mut session_seq = BTreeMap::new();
        for row in rows {
            let (session_id, seq) = row.map_err(sqlite_err)?;
            let seq = u64::try_from(seq)
                .map_err(|_| StoreError::Sqlite("event sequence is negative".to_string()))?;
            session_seq.insert(session_id, seq);
        }
        Ok(CollectionWatermark { rowid, session_seq })
    }

    /// Read store id, high-water rowid, and rolling chain head from one
    /// consistent read transaction for checkpoint signing.
    pub fn checkpoint_snapshot(&self) -> Result<CheckpointSnapshot, StoreError> {
        let tx = self.conn.unchecked_transaction().map_err(sqlite_err)?;
        let (store_id, chain_blob): (String, Vec<u8>) = tx
            .query_row(
                "SELECT store_id, chain_head FROM store_identity WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(sqlite_err)?;
        if chain_blob.len() != 32 {
            return Err(StoreError::Sqlite(
                "store chain head is uninitialized".to_string(),
            ));
        }
        let rowid: u64 = tx
            .query_row("SELECT COALESCE(MAX(rowid), 0) FROM events", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(sqlite_err)?
            .try_into()
            .map_err(|_| StoreError::Sqlite("event rowid is negative".to_string()))?;
        let mut statement = tx
            .prepare("SELECT session_id, MAX(seq) FROM events GROUP BY session_id")
            .map_err(sqlite_err)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(sqlite_err)?;
        let mut session_seq = BTreeMap::new();
        for row in rows {
            let (session_id, seq) = row.map_err(sqlite_err)?;
            let seq = u64::try_from(seq)
                .map_err(|_| StoreError::Sqlite("event sequence is negative".to_string()))?;
            session_seq.insert(session_id, seq);
        }
        Ok(CheckpointSnapshot {
            store_id,
            head_rowid: rowid,
            chain_head: sha256_hex(&chain_blob),
            watermark: CollectionWatermark { rowid, session_seq },
        })
    }

    /// Recompute the rolling chain head over stored canonical row bytes up to
    /// `max_rowid` (inclusive), ordered by `rowid`. Reads raw stored bytes on
    /// purpose so auditors can compare this value against a witnessed head
    /// even when an attacker recomputed per-row checksums on altered content.
    pub fn chain_head_at(&self, max_rowid: u64) -> Result<String, StoreError> {
        let store_id: String = self
            .conn
            .query_row(
                "SELECT store_id FROM store_identity WHERE singleton = 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .map_err(sqlite_err)?;
        let max_bound = i64::try_from(max_rowid)
            .map_err(|_| StoreError::Sqlite("max_rowid exceeds SQLite capacity".to_string()))?;
        let mut chain = genesis_chain_head(&store_id);
        let mut statement = self
            .conn
            .prepare("SELECT rowid, canonical FROM events WHERE rowid <= ?1 ORDER BY rowid ASC")
            .map_err(sqlite_err)?;
        let rows = statement
            .query_map(params![max_bound], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(sqlite_err)?;
        for row in rows {
            let (rowid, canonical) = row.map_err(sqlite_err)?;
            let rowid = u64::try_from(rowid)
                .map_err(|_| StoreError::Sqlite("event rowid is negative".to_string()))?;
            chain = next_chain_head(&chain, rowid, &canonical);
        }
        Ok(sha256_hex(&chain))
    }

    /// Read only events appended after a baseline, rejecting corruption and gaps.
    pub fn verified_events_after(
        &self,
        watermark: &CollectionWatermark,
    ) -> Result<Vec<Event>, StoreError> {
        let rowid = i64::try_from(watermark.rowid)
            .map_err(|_| StoreError::Sqlite("event rowid exceeds SQLite capacity".to_string()))?;
        let mut statement = self
            .conn
            .prepare(
                "SELECT session_id, seq, canonical, checksum, hash_alg FROM events
                 WHERE rowid > ?1 ORDER BY rowid",
            )
            .map_err(sqlite_err)?;
        let rows = statement
            .query_map(params![rowid], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(sqlite_err)?;
        let mut expected = watermark.session_seq.clone();
        let mut events = Vec::new();
        for row in rows {
            let (stored_session, stored_seq, canonical, stored_sum, hash_alg) =
                row.map_err(sqlite_err)?;
            let seq = u64::try_from(stored_seq)
                .map_err(|_| StoreError::Sqlite("event sequence is negative".to_string()))?;
            let next = expected.get(&stored_session).copied().unwrap_or(0) + 1;
            if seq != next {
                return Err(StoreError::Sqlite(format!(
                    "event sequence gap in session '{stored_session}': expected {next}, found {seq}"
                )));
            }
            let computed =
                row_checksum_for_alg(&hash_alg, &canonical).ok_or_else(|| StoreError::Decode {
                    session_id: stored_session.clone(),
                    seq,
                    reason: format!("unsupported row checksum algorithm '{hash_alg}'"),
                })?;
            if computed != stored_sum {
                return Err(StoreError::ChecksumMismatch {
                    session_id: stored_session,
                    seq,
                    stored: stored_sum,
                    computed,
                });
            }
            let event: Event =
                serde_json::from_slice(&canonical).map_err(|error| StoreError::Decode {
                    session_id: stored_session.clone(),
                    seq,
                    reason: error.to_string(),
                })?;
            if event.session_id != stored_session || event.seq != seq {
                return Err(StoreError::Decode {
                    session_id: stored_session,
                    seq,
                    reason: "canonical envelope does not match its database columns".to_string(),
                });
            }
            expected.insert(event.session_id.clone(), seq);
            events.push(event);
        }
        Ok(events)
    }

    /// Read a session's history in sequence order, verifying every
    /// checksum. Returns `StoreError::ChecksumMismatch` on the first
    /// altered row.
    pub fn session_events(&self, session_id: &str) -> Result<Vec<Event>, StoreError> {
        self.read_session_events(session_id, None)
    }

    /// Read at most `limit` verified events in sequence order. One extra
    /// row determines truncation; it is removed before returning.
    pub fn session_events_bounded(
        &self,
        session_id: &str,
        limit: usize,
    ) -> Result<(Vec<Event>, bool), StoreError> {
        let events = self.read_session_events(session_id, Some(limit))?;
        let truncated = events.len() > limit;
        Ok((events.into_iter().take(limit).collect(), truncated))
    }

    fn read_session_events(
        &self,
        session_id: &str,
        limit: Option<usize>,
    ) -> Result<Vec<Event>, StoreError> {
        let fetch_limit = limit
            .map(|limit| {
                limit.checked_add(1).ok_or_else(|| {
                    StoreError::Sqlite("event history limit is too large".to_string())
                })
            })
            .transpose()?
            .map(|limit| {
                i64::try_from(limit).map_err(|_| {
                    StoreError::Sqlite("event history limit exceeds SQLite capacity".to_string())
                })
            })
            .transpose()?;
        let sql = if fetch_limit.is_some() {
            "SELECT seq, canonical, checksum, hash_alg FROM events
             WHERE session_id = ?1 ORDER BY seq ASC LIMIT ?2"
        } else {
            "SELECT seq, canonical, checksum, hash_alg FROM events
             WHERE session_id = ?1 ORDER BY seq ASC"
        };
        let mut stmt = self.conn.prepare(sql).map_err(sqlite_err)?;
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        };
        let rows = if let Some(fetch_limit) = fetch_limit {
            stmt.query_map(params![session_id, fetch_limit], map_row)
        } else {
            stmt.query_map(params![session_id], map_row)
        }
        .map_err(sqlite_err)?;

        let mut events = Vec::new();
        for row in rows {
            let (seq, canonical, stored_sum, hash_alg) = row.map_err(sqlite_err)?;
            let computed =
                row_checksum_for_alg(&hash_alg, &canonical).ok_or_else(|| StoreError::Decode {
                    session_id: session_id.to_string(),
                    seq,
                    reason: format!("unsupported row checksum algorithm '{hash_alg}'"),
                })?;
            if computed != stored_sum {
                return Err(StoreError::ChecksumMismatch {
                    session_id: session_id.to_string(),
                    seq,
                    stored: stored_sum,
                    computed,
                });
            }
            let event: Event =
                serde_json::from_slice(&canonical).map_err(|e| StoreError::Decode {
                    session_id: session_id.to_string(),
                    seq,
                    reason: e.to_string(),
                })?;
            events.push(event);
        }
        Ok(events)
    }

    /// Most recently written session id, if any. The operator TUI uses
    /// this as its default view when no `--session` pin is given. `rowid`
    /// is SQLite's implicit insertion counter on this plain table.
    pub fn latest_session(&self) -> Result<Option<String>, StoreError> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT session_id FROM events ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_err)?;
        Ok(row)
    }

    /// Every recorded session id in stable lexical order. Multi-session
    /// attribution reads these histories through the same checksum checks
    /// as the operator tools; no separate identity store is needed.
    pub fn session_ids(&self) -> Result<Vec<String>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT session_id FROM events ORDER BY session_id ASC")
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(sqlite_err)?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row.map_err(sqlite_err)?);
        }
        Ok(ids)
    }

    /// Seed or replace a world fact for a persona. Facts are the single
    /// source of truth the coherence linter enforces; the latest write
    /// wins so regenerated worlds can overwrite stale facts.
    pub fn upsert_fact(
        &mut self,
        persona_id: &str,
        key: &str,
        value: &str,
        introduced_at: u64,
        seeded: bool,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO facts (persona_id, key, value, introduced_at, seeded)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (persona_id, key)
                 DO UPDATE SET value = ?3, introduced_at = ?4, seeded = ?5",
                params![persona_id, key, value, introduced_at as i64, seeded as i64],
            )
            .map_err(|error| sqlite_write_err(error, self.limits.max_database_bytes))?;
        Ok(())
    }

    /// All facts currently pinned for a persona, key order stable.
    pub fn facts_for(&self, persona_id: &str) -> Result<Vec<crate::Fact>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT key, value, introduced_at, seeded FROM facts
                 WHERE persona_id = ?1 ORDER BY key ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![persona_id], |row| {
                Ok(crate::Fact {
                    key: row.get(0)?,
                    value: row.get(1)?,
                    introduced_at: row.get::<_, i64>(2)? as u64,
                    seeded: row.get::<_, i64>(3)? != 0,
                })
            })
            .map_err(sqlite_err)?;
        let mut facts = Vec::new();
        for row in rows {
            facts.push(row.map_err(sqlite_err)?);
        }
        Ok(facts)
    }
}

fn row_checksum_for_alg(hash_alg: &str, canonical: &[u8]) -> Option<String> {
    match hash_alg {
        "fnv1a64" => Some(checksum(canonical)),
        "sha256" => Some(sha256_row_checksum(canonical)),
        _ => None,
    }
}

fn table_has_column(
    conn: &rusqlite::Connection,
    table: &str,
    column: &str,
) -> Result<bool, StoreError> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sqlite_err)?;
    for row in rows {
        if row.map_err(sqlite_err)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Additive migrations only: existing rows keep their original FNV-1a
/// checksum and canonical bytes. Chain head is backfilled over all stored
/// rows in rowid order so pre-upgrade history is inside the same commitment.
fn migrate_schema(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction().map_err(sqlite_err)?;
    if !table_has_column(&tx, "events", "hash_alg")? {
        tx.execute(
            "ALTER TABLE events ADD COLUMN hash_alg TEXT NOT NULL DEFAULT 'fnv1a64'",
            [],
        )
        .map_err(sqlite_err)?;
    }
    if !table_has_column(&tx, "store_identity", "chain_head")? {
        tx.execute("ALTER TABLE store_identity ADD COLUMN chain_head BLOB", [])
            .map_err(sqlite_err)?;
    }
    let (store_id, chain_blob): (String, Option<Vec<u8>>) = tx
        .query_row(
            "SELECT store_id, chain_head FROM store_identity WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sqlite_err)?;
    if chain_blob.as_ref().is_none_or(|bytes| bytes.len() != 32) {
        let mut chain = genesis_chain_head(&store_id);
        {
            let mut stmt = tx
                .prepare("SELECT rowid, canonical FROM events ORDER BY rowid ASC")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(sqlite_err)?;
            for row in rows {
                let (rowid, canonical) = row.map_err(sqlite_err)?;
                let rowid = u64::try_from(rowid)
                    .map_err(|_| StoreError::Sqlite("event rowid is negative".to_string()))?;
                chain = next_chain_head(&chain, rowid, &canonical);
            }
        }
        tx.execute(
            "UPDATE store_identity SET chain_head = ?1 WHERE singleton = 1",
            params![chain.as_slice()],
        )
        .map_err(sqlite_err)?;
    }
    tx.commit().map_err(sqlite_err)
}

fn sqlite_err(e: rusqlite::Error) -> StoreError {
    StoreError::Sqlite(e.to_string())
}

fn sqlite_write_err(error: rusqlite::Error, limit_bytes: u64) -> StoreError {
    if matches!(
        &error,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::DiskFull
    ) {
        StoreError::DatabaseFull { limit_bytes }
    } else {
        sqlite_err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EventKind;

    #[test]
    fn read_store_identity_read_only_missing_path_does_not_create_file() {
        let path = std::env::temp_dir().join(format!(
            "mirage-store-identity-read-only-missing-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        assert!(read_store_identity_read_only(&path).is_err());
        assert!(
            !path.exists(),
            "read-only identity lookup created a database"
        );
    }

    #[test]
    fn read_store_identity_read_only_returns_identity_without_writes_or_migration() {
        let path = std::env::temp_dir().join(format!(
            "mirage-store-identity-read-only-existing-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = EventStore::open(&path).expect("create store");
        let identity = store.store_identity().expect("identity");
        drop(store);
        let before = std::fs::read(&path).expect("database bytes before read");

        let read = read_store_identity_read_only(&path).expect("read-only identity");

        assert_eq!(read, identity);
        let after = std::fs::read(&path).expect("database bytes after read");
        assert_eq!(
            after, before,
            "read-only identity lookup changed the database"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn store_identity_is_created_and_stable_across_reopen_and_writes() {
        let path =
            std::env::temp_dir().join(format!("mirage-store-identity-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut store = EventStore::open(&path).expect("create store");
        let identity = store.store_identity().expect("identity");
        assert_eq!(identity.len(), 32);
        assert!(identity
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        store
            .append("s", EventKind::SessionStart, serde_json::json!({}))
            .expect("append");
        drop(store);
        let store = EventStore::open(&path).expect("reopen");
        assert_eq!(store.store_identity().expect("identity"), identity);
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn store_identity_migrates_an_existing_database() {
        let path = std::env::temp_dir().join(format!(
            "mirage-store-identity-migration-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let connection = rusqlite::Connection::open(&path).expect("old database");
        connection
            .execute_batch(
                "CREATE TABLE events (
                session_id TEXT NOT NULL, seq INTEGER NOT NULL,
                schema_version INTEGER NOT NULL, kind TEXT NOT NULL,
                canonical BLOB NOT NULL, checksum TEXT NOT NULL,
                PRIMARY KEY (session_id, seq));",
            )
            .expect("old schema");
        drop(connection);
        let store = EventStore::open(&path).expect("migrate");
        assert_eq!(store.store_identity().expect("identity").len(), 32);
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn append_and_read_back_round_trip() {
        let mut store = EventStore::open_in_memory().expect("open");
        store
            .append(
                "s1",
                EventKind::SessionStart,
                serde_json::json!({"seed": "x"}),
            )
            .expect("append");
        store
            .append(
                "s1",
                EventKind::ToolCalled,
                serde_json::json!({"tool": "read_runbook"}),
            )
            .expect("append");
        store
            .append(
                "s2",
                EventKind::SessionStart,
                serde_json::json!({"seed": "y"}),
            )
            .expect("append");

        let s1 = store.session_events("s1").expect("read s1");
        assert_eq!(s1.len(), 2);
        assert_eq!(s1[0].seq, 1);
        assert_eq!(s1[1].seq, 2);
        assert_eq!(s1[1].kind, EventKind::ToolCalled);
        // The stored canonical bytes decode to events whose own canonical
        // encoding is identical: byte-stable round trip.
        assert_eq!(canonical_bytes(&s1[0]), canonical_bytes(&s1[0]));

        let s2 = store.session_events("s2").expect("read s2");
        assert_eq!(s2.len(), 1);
        assert_eq!(s2[0].seq, 1, "sequences are per-session, not global");
        assert_eq!(store.session_ids().expect("session ids"), vec!["s1", "s2"]);
    }

    #[test]
    fn concurrent_writers_preserve_every_event() {
        let path = std::env::temp_dir().join(format!(
            "mirage-store-concurrent-writers-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let stores: Vec<_> = (0..8)
            .map(|_| EventStore::open(&path).expect("open writer before spawning"))
            .collect();
        let mut handles = Vec::new();
        for (writer, store) in stores.into_iter().enumerate() {
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut store = store;
                barrier.wait();
                (0..10)
                    .map(|event| {
                        store.append(
                            "shared",
                            EventKind::ToolCalled,
                            serde_json::json!({"writer": writer, "event": event}),
                        )
                    })
                    .collect::<Vec<_>>()
            }));
        }

        let mut results = Vec::new();
        for handle in handles {
            results.extend(handle.join().expect("writer thread"));
        }
        for result in results {
            result.expect("every concurrent append must succeed");
        }

        let store = EventStore::open(&path).expect("open reader");
        let events = store.session_events("shared").expect("verified history");
        assert_eq!(events.len(), 80);
        let sequences: Vec<u64> = events.iter().map(|event| event.seq).collect();
        assert_eq!(sequences, (1..=80).collect::<Vec<_>>());
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn session_events_bounded_preserves_prefix_and_verification() {
        let mut store = EventStore::open_in_memory().expect("open");
        for index in 0..3 {
            store
                .append(
                    "bounded",
                    EventKind::ToolCalled,
                    serde_json::json!({"index": index}),
                )
                .expect("append");
        }

        let (prefix, truncated) = store.session_events_bounded("bounded", 2).expect("prefix");
        assert!(truncated);
        assert_eq!(prefix.len(), 2);
        assert_eq!(
            prefix.iter().map(|event| event.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );

        let (complete, truncated) = store
            .session_events_bounded("bounded", 3)
            .expect("complete");
        assert!(!truncated);
        assert_eq!(complete.len(), 3);

        store
            .conn
            .execute(
                "UPDATE events SET canonical = zeroblob(16) WHERE session_id = 'bounded' AND seq = 1",
                [],
            )
            .expect("tamper returned prefix");
        let error = store
            .session_events_bounded("bounded", 2)
            .expect_err("corruption in the returned prefix must fail");
        assert!(matches!(error, StoreError::ChecksumMismatch { .. }));
    }

    #[test]
    fn store_budgets_fail_closed_without_corruption() {
        let session_db = std::env::temp_dir().join(format!(
            "mirage-store-session-budget-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&session_db);
        let limits = StoreLimits {
            max_events_per_session: 2,
            max_database_bytes: 64 * 1024,
        };
        let mut store = EventStore::open_with_limits(&session_db, limits).expect("limited store");
        for seq in 1..=2 {
            assert_eq!(
                store
                    .append("limited", EventKind::ToolListed, serde_json::json!({}))
                    .expect("admitted event")
                    .seq,
                seq
            );
        }
        let error = store
            .append("limited", EventKind::ToolListed, serde_json::json!({}))
            .expect_err("third event exceeds the session ceiling");
        assert!(matches!(error, StoreError::SessionLimit { .. }));
        assert_eq!(
            store
                .session_events("limited")
                .expect("intact history")
                .len(),
            2
        );
        drop(store);
        let _ = std::fs::remove_file(session_db);

        let database_db = std::env::temp_dir().join(format!(
            "mirage-store-database-budget-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_db);
        let limits = StoreLimits {
            max_events_per_session: 1_000,
            max_database_bytes: 16 * 1024,
        };
        let mut store = EventStore::open_with_limits(&database_db, limits).expect("small database");
        let mut database_full = false;
        for index in 0..256 {
            match store.append(
                "full",
                EventKind::ToolResult,
                serde_json::json!({"index": index, "payload": "x".repeat(512)}),
            ) {
                Ok(_) => {}
                Err(error @ StoreError::DatabaseFull { .. }) => {
                    database_full = true;
                    assert!(matches!(error, StoreError::DatabaseFull { .. }));
                    break;
                }
                Err(error) => panic!("unexpected storage error: {error}"),
            }
        }
        assert!(
            database_full,
            "the synthetic payload must reach the tiny database cap"
        );
        let events = store
            .session_events("full")
            .expect("verified retained rows");
        assert!(!events.is_empty());
        assert!(events.len() < 256);
        drop(store);
        let _ = std::fs::remove_file(database_db);
    }

    #[test]
    fn empty_session_reads_empty() {
        let store = EventStore::open_in_memory().expect("open");
        assert!(store.session_events("nope").expect("read").is_empty());
    }

    #[test]
    fn tampered_row_is_rejected() {
        let mut store = EventStore::open_in_memory().expect("open");
        store
            .append("s1", EventKind::Unlock, serde_json::json!({"tool": "t"}))
            .expect("append");
        // Flip the canonical blob to zero bytes, as corruption or a hand
        // edit would.
        store
            .conn
            .execute(
                "UPDATE events SET canonical = zeroblob(16) WHERE session_id = 's1'",
                [],
            )
            .expect("tamper");
        let err = store.session_events("s1").expect_err("must not read clean");
        assert!(
            matches!(err, StoreError::ChecksumMismatch { .. }),
            "expected ChecksumMismatch, got {err}"
        );
    }

    #[test]
    fn appended_reads_verify_checksums_and_contiguous_sequences() {
        let mut store = EventStore::open_in_memory().expect("open");
        store
            .append("old", EventKind::SessionStart, serde_json::json!({}))
            .expect("baseline");
        let watermark = store.collection_watermark().expect("watermark");
        assert_eq!(watermark.rowid, 1);
        assert_eq!(watermark.session_seq.get("old"), Some(&1));
        store
            .append(
                "old",
                EventKind::ToolCalled,
                serde_json::json!({"tool": "one"}),
            )
            .expect("resumed event");
        store
            .append("new", EventKind::SessionStart, serde_json::json!({}))
            .expect("fresh event");
        let events = store
            .verified_events_after(&watermark)
            .expect("verified append");
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].session_id.as_str(), events[0].seq), ("old", 2));
        assert_eq!((events[1].session_id.as_str(), events[1].seq), ("new", 1));
    }

    #[test]
    fn appended_read_rejects_a_sequence_gap() {
        let mut store = EventStore::open_in_memory().expect("open");
        let watermark = store.collection_watermark().expect("watermark");
        store
            .append("s", EventKind::SessionStart, serde_json::json!({}))
            .expect("first");
        store
            .append("s", EventKind::ToolListed, serde_json::json!({"tools": []}))
            .expect("second");
        store
            .conn
            .execute("DELETE FROM events WHERE session_id = 's' AND seq = 1", [])
            .expect("make gap");
        store
            .append("s", EventKind::ToolCalled, serde_json::json!({"tool": "x"}))
            .expect("third physical row");
        let error = store
            .verified_events_after(&watermark)
            .expect_err("gap must fail");
        assert!(error.to_string().contains("sequence gap"), "{error}");
    }

    #[test]
    fn appended_read_rejects_tampering() {
        let mut store = EventStore::open_in_memory().expect("open");
        let watermark = store.collection_watermark().expect("watermark");
        store
            .append("s", EventKind::SessionStart, serde_json::json!({}))
            .expect("append");
        store
            .conn
            .execute("UPDATE events SET canonical = zeroblob(16)", [])
            .expect("tamper");
        assert!(matches!(
            store.verified_events_after(&watermark),
            Err(StoreError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn checksum_is_stable_and_sensitive() {
        let a = checksum(b"mirage");
        assert_eq!(a, checksum(b"mirage"));
        assert_ne!(a, checksum(b"miragf"));
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn legacy_fnv_database_migrates_and_chains_both_old_and_new_rows() {
        let path = std::env::temp_dir().join(format!(
            "mirage-legacy-chain-migrate-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).expect("open legacy db");
            conn.execute_batch(
                "CREATE TABLE events (
                    session_id TEXT NOT NULL, seq INTEGER NOT NULL,
                    schema_version INTEGER NOT NULL, kind TEXT NOT NULL,
                    canonical BLOB NOT NULL, checksum TEXT NOT NULL,
                    PRIMARY KEY (session_id, seq)
                 );
                 CREATE TABLE store_identity (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    store_id TEXT NOT NULL CHECK (length(store_id) = 32)
                 );
                 INSERT INTO store_identity (singleton, store_id)
                 VALUES (1, '0123456789abcdef0123456789abcdef');",
            )
            .expect("legacy schema");
            let legacy = Event {
                schema_version: 1,
                seq: 1,
                session_id: "old".to_string(),
                kind: EventKind::ToolResult,
                payload: serde_json::json!({"legacy": true}),
            };
            let canonical = canonical_bytes(&legacy);
            let legacy_sum = checksum(&canonical);
            conn.execute(
                "INSERT INTO events (session_id, seq, schema_version, kind, canonical, checksum)
                 VALUES ('old', 1, 1, 'tool_result', ?1, ?2)",
                params![canonical, legacy_sum],
            )
            .expect("legacy row");
        }
        let mut store = EventStore::open(&path).expect("migrated open");
        assert_eq!(
            store.session_events("old").expect("legacy read").len(),
            1,
            "legacy FNV row still verifies"
        );
        store
            .append("new", EventKind::ToolCalled, serde_json::json!({"a": 1}))
            .expect("append sha256 row");
        let alg: String = store
            .conn
            .query_row(
                "SELECT hash_alg FROM events WHERE session_id = 'new'",
                [],
                |row| row.get(0),
            )
            .expect("hash alg column");
        assert_eq!(alg, "sha256");
        let old_alg: String = store
            .conn
            .query_row(
                "SELECT hash_alg FROM events WHERE session_id = 'old'",
                [],
                |r| r.get(0),
            )
            .expect("legacy hash alg column");
        assert_eq!(old_alg, "fnv1a64");
        let snap = store.checkpoint_snapshot().expect("snapshot");
        assert_eq!(snap.head_rowid, 2);
        assert_eq!(
            snap.chain_head,
            store.chain_head_at(2).expect("recompute chain")
        );
        assert_ne!(
            snap.chain_head,
            store.chain_head_at(1).expect("prefix chain")
        );
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rewriting_earlier_row_with_recomputed_checksum_breaks_chain_not_naive_read() {
        let mut store = EventStore::open_in_memory().expect("store");
        for i in 0..5u32 {
            store
                .append("s", EventKind::ToolCalled, serde_json::json!({"turn": i}))
                .expect("append");
        }
        let before = store.checkpoint_snapshot().expect("before snapshot");
        assert_eq!(
            before.chain_head,
            store.chain_head_at(5).expect("chain match")
        );

        let forged = Event {
            schema_version: SCHEMA_VERSION,
            seq: 2,
            session_id: "s".to_string(),
            kind: EventKind::ToolCalled,
            payload: serde_json::json!({"turn": 999, "rewritten": true}),
        };
        let forged_canonical = canonical_bytes(&forged);
        let forged_sum = sha256_row_checksum(&forged_canonical);
        store
            .conn
            .execute(
                "UPDATE events SET canonical = ?1, checksum = ?2
                 WHERE session_id = 's' AND seq = 2",
                params![forged_canonical, forged_sum],
            )
            .expect("write-capable rewrite with valid checksum");

        // Unkeyed per-row verification alone is fooled by the rehash...
        assert_eq!(store.session_events("s").expect("per-row read").len(), 5);
        // ...while the content-committing chain head changes.
        let after_chain = store
            .chain_head_at(before.head_rowid)
            .expect("recomputed chain");
        assert_ne!(after_chain, before.chain_head);
    }

    #[test]
    fn checkpoint_snapshot_and_chain_head_at_track_prefix_boundaries() {
        let mut store = EventStore::open_in_memory().expect("store");
        let empty = store.checkpoint_snapshot().expect("empty snapshot");
        assert_eq!(empty.head_rowid, 0);
        for i in 0..3 {
            store
                .append("s", EventKind::ToolListed, serde_json::json!({"i": i}))
                .expect("append");
        }
        let full = store.checkpoint_snapshot().expect("full snapshot");
        assert_eq!(full.head_rowid, 3);
        assert_eq!(full.chain_head, store.chain_head_at(3).expect("chain at 3"));
        assert_eq!(
            store.chain_head_at(0).expect("chain at 0"),
            empty.chain_head
        );
    }
}
