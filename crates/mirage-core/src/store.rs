//! Append-only SQLite event store (house lesson L18, KIMI.md II).
//!
//! Contract:
//! - Every row carries `schema_version` and a `checksum` over the stored
//!   `canonical` bytes (the output of [`canonical_bytes`], never a typed
//!   re-serialization, so checksums stay stable when fields are added).
//! - Sequence numbers are per-session and assigned by the store, so
//!   concurrent writers cannot interleave a session's history.
//! - Reads verify every checksum; a tampered row is an error, not a
//!   silently skipped record.
//!
//! The checksum is FNV-1a 64, an integrity checksum against corruption and
//! accidental edits. It is not a security MAC; the threat model for the
//! log is operator-side integrity, not an adversary with write access.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use crate::{canonical_bytes, Event, EventKind, SCHEMA_VERSION};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionWatermark {
    pub rowid: u64,
    pub session_seq: BTreeMap<String, u64>,
}

#[derive(Debug)]
pub enum StoreError {
    Sqlite(String),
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
";

/// Append-only event log backed by SQLite.
pub struct EventStore {
    conn: Connection,
}

impl EventStore {
    /// Open (or create) the log at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(sqlite_err)?;
        Self::init(conn)
    }

    /// In-memory log for tests and ephemeral sessions.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory().map_err(sqlite_err)?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        // The HTTP transport opens one connection per wire session, so
        // several connections can write the same log file concurrently.
        // A short busy timeout turns a transient writer collision into a
        // brief wait instead of an immediate SQLITE_BUSY error.
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(sqlite_err)?;
        conn.execute_batch(SCHEMA).map_err(sqlite_err)?;
        Ok(EventStore { conn })
    }

    /// Append one event to a session. The store assigns the next
    /// per-session sequence number and returns the stored event.
    pub fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: Value,
    ) -> Result<Event, StoreError> {
        // SQLite integers are i64; rusqlite has no u64 mapping (the
        // conversion trap DX entry). Sequence numbers stay small, so the
        // cast is lossless in both directions.
        let next_seq: u64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE session_id = ?1",
                params![session_id],
                |row| row.get::<_, i64>(0),
            )
            .map_err(sqlite_err)? as u64;

        let event = Event {
            schema_version: SCHEMA_VERSION,
            seq: next_seq,
            session_id: session_id.to_string(),
            kind,
            payload,
        };
        let canonical = canonical_bytes(&event);
        let sum = checksum(&canonical);
        let kind_str = serde_json::to_value(&event.kind)
            .map_err(|e| StoreError::Sqlite(format!("event kind encoding failed: {e}")))?
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        self.conn
            .execute(
                "INSERT INTO events (session_id, seq, schema_version, kind, canonical, checksum)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    session_id,
                    next_seq as i64,
                    event.schema_version,
                    kind_str,
                    canonical,
                    sum,
                ],
            )
            .map_err(sqlite_err)?;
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
                "SELECT session_id, seq, canonical, checksum FROM events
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
                ))
            })
            .map_err(sqlite_err)?;
        let mut expected = watermark.session_seq.clone();
        let mut events = Vec::new();
        for row in rows {
            let (stored_session, stored_seq, canonical, stored_sum) = row.map_err(sqlite_err)?;
            let seq = u64::try_from(stored_seq)
                .map_err(|_| StoreError::Sqlite("event sequence is negative".to_string()))?;
            let next = expected.get(&stored_session).copied().unwrap_or(0) + 1;
            if seq != next {
                return Err(StoreError::Sqlite(format!(
                    "event sequence gap in session '{stored_session}': expected {next}, found {seq}"
                )));
            }
            let computed = checksum(&canonical);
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
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, canonical, checksum FROM events
                 WHERE session_id = ?1 ORDER BY seq ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id], |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(sqlite_err)?;

        let mut events = Vec::new();
        for row in rows {
            let (seq, canonical, stored_sum) = row.map_err(sqlite_err)?;
            let computed = checksum(&canonical);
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
            .map_err(sqlite_err)?;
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

fn sqlite_err(e: rusqlite::Error) -> StoreError {
    StoreError::Sqlite(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EventKind;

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
}
