//! Persistent liveness evidence, isolated from the witness checkpoint ledger.

use crate::liveness::config::{Allowlist, StorePolicy};
use mirage_core::liveness::{
    CheckpointLivenessStatus, CommunicationState, IntegrityState, LivenessStoreStatus,
    CLOCK_DIVERGENCE_LIMIT_SECS, MAX_TRANSITIONS_PER_STORE,
};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub wall_unix: i64,
    pub monotonic: Duration,
}

pub trait Clock: Send + Sync + 'static {
    fn observe(&self) -> Result<Observation, String>;
}

pub struct SystemClock {
    started: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn observe(&self) -> Result<Observation, String> {
        let wall_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system wall clock is before the Unix epoch".to_string())?;
        let wall_unix = i64::try_from(wall_unix.as_secs())
            .map_err(|_| "system wall clock exceeds the supported range".to_string())?;
        Ok(Observation {
            wall_unix,
            monotonic: self.started.elapsed(),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RuntimeDeadlineAnchors {
    pub last_committed_receipt: Option<Duration>,
    pub awaiting_first_deadline: Option<Duration>,
    pub unverified_deadline: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrivalClass {
    Current,
    StaleHaltOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredRow {
    communication: CommunicationState,
    integrity: IntegrityState,
    awaiting_first_since_unix: Option<i64>,
    unverified_since_unix: Option<i64>,
    last_receipt_unix: Option<i64>,
    last_transition_unix: i64,
    episode_count: u64,
    episode_started_unix: Option<i64>,
    episode_ended_unix: Option<i64>,
    halt_latched: bool,
}

pub struct LivenessStore {
    pub(crate) conn: Connection,
}

fn communication_name(value: CommunicationState) -> &'static str {
    match value {
        CommunicationState::AwaitingFirst => "awaiting_first",
        CommunicationState::NeverSeen => "never_seen",
        CommunicationState::Healthy => "healthy",
        CommunicationState::Late => "late",
        CommunicationState::Unverified => "unverified",
    }
}

fn integrity_name(value: IntegrityState) -> &'static str {
    match value {
        IntegrityState::Ok => "ok",
        IntegrityState::Failing => "failing",
        IntegrityState::HaltedLatched => "halted_latched",
    }
}

fn parse_communication(value: &str) -> Result<CommunicationState, String> {
    match value {
        "awaiting_first" => Ok(CommunicationState::AwaitingFirst),
        "never_seen" => Ok(CommunicationState::NeverSeen),
        "healthy" => Ok(CommunicationState::Healthy),
        "late" => Ok(CommunicationState::Late),
        "unverified" => Ok(CommunicationState::Unverified),
        _ => Err("liveness database contains an invalid communication state".to_string()),
    }
}

fn parse_integrity(value: &str) -> Result<IntegrityState, String> {
    match value {
        "ok" => Ok(IntegrityState::Ok),
        "failing" => Ok(IntegrityState::Failing),
        "halted_latched" => Ok(IntegrityState::HaltedLatched),
        _ => Err("liveness database contains an invalid integrity state".to_string()),
    }
}

fn read_row(transaction: &Transaction<'_>, store_id: &str) -> Result<Option<StoredRow>, String> {
    transaction
        .query_row(
            "SELECT communication, integrity, awaiting_first_since_unix,
                    unverified_since_unix, last_receipt_unix, last_transition_unix,
                    episode_count, episode_started_unix, episode_ended_unix, halt_latched
             FROM liveness_current WHERE store_id = ?1",
            [store_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, i64>(9)?,
                ))
            },
        )
        .optional()
        .map_err(|error| format!("read liveness row: {error}"))?
        .map(
            |(
                communication,
                integrity,
                awaiting,
                unverified,
                receipt,
                transition,
                episodes,
                episode_started,
                episode_ended,
                halted,
            )| {
                Ok(StoredRow {
                    communication: parse_communication(&communication)?,
                    integrity: parse_integrity(&integrity)?,
                    awaiting_first_since_unix: awaiting,
                    unverified_since_unix: unverified,
                    last_receipt_unix: receipt,
                    last_transition_unix: transition,
                    episode_count: u64::try_from(episodes)
                        .map_err(|_| "negative liveness episode count".to_string())?,
                    episode_started_unix: episode_started,
                    episode_ended_unix: episode_ended,
                    halt_latched: halted != 0,
                })
            },
        )
        .transpose()
}

fn write_row(transaction: &Transaction<'_>, store_id: &str, row: &StoredRow) -> Result<(), String> {
    let episode_count = i64::try_from(row.episode_count)
        .map_err(|_| "liveness episode count exceeds the supported range".to_string())?;
    transaction
        .execute(
            "UPDATE liveness_current SET communication = ?2, integrity = ?3,
                awaiting_first_since_unix = ?4, unverified_since_unix = ?5,
                last_receipt_unix = ?6, last_transition_unix = ?7, episode_count = ?8,
                episode_started_unix = ?9, episode_ended_unix = ?10, halt_latched = ?11
             WHERE store_id = ?1",
            params![
                store_id,
                communication_name(row.communication),
                integrity_name(row.integrity),
                row.awaiting_first_since_unix,
                row.unverified_since_unix,
                row.last_receipt_unix,
                row.last_transition_unix,
                episode_count,
                row.episode_started_unix,
                row.episode_ended_unix,
                i64::from(row.halt_latched),
            ],
        )
        .map_err(|error| format!("write liveness row: {error}"))?;
    Ok(())
}

fn commit_transition(
    transaction: &Transaction<'_>,
    store_id: &str,
    previous: &StoredRow,
    next: &StoredRow,
    now_unix: i64,
    reason: &str,
) -> Result<(), String> {
    write_row(transaction, store_id, next)?;
    if previous.communication != next.communication || previous.integrity != next.integrity {
        transaction
            .execute(
                "INSERT INTO liveness_transitions (
                    store_id, occurred_at_unix, communication, integrity, reason
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    store_id,
                    now_unix,
                    communication_name(next.communication),
                    integrity_name(next.integrity),
                    reason,
                ],
            )
            .map_err(|error| format!("insert liveness transition: {error}"))?;
        transaction
            .execute(
                "DELETE FROM liveness_transitions
                 WHERE store_id = ?1 AND id NOT IN (
                     SELECT id FROM liveness_transitions
                     WHERE store_id = ?1 ORDER BY id DESC LIMIT ?2
                 )",
                params![store_id, MAX_TRANSITIONS_PER_STORE as i64],
            )
            .map_err(|error| format!("prune liveness transitions: {error}"))?;
    }
    Ok(())
}

fn enter_unhealthy(row: &mut StoredRow, now_unix: i64) {
    row.episode_count = row.episode_count.saturating_add(1);
    row.episode_started_unix = Some(now_unix);
    row.episode_ended_unix = None;
}

fn enter_healthy(row: &mut StoredRow, now_unix: i64) {
    if row.episode_started_unix.is_some() && row.episode_ended_unix.is_none() {
        row.episode_ended_unix = Some(now_unix);
    }
}

impl LivenessStore {
    /// Open an existing liveness database for a reviewed local halt clear.
    /// This never creates a database, runs migrations/reconciliation, or adds stores.
    pub fn open_for_local_clear(path: &Path) -> Result<Self, String> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| "could not open an existing liveness database read/write".to_string())?;
        let table_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('liveness_current', 'liveness_transitions')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| "could not verify the liveness database schema".to_string())?;
        if table_count != 2 {
            return Err("database does not contain the liveness schema".to_string());
        }
        conn.prepare(
            "SELECT store_id, communication, integrity, awaiting_first_since_unix,
                    unverified_since_unix, last_receipt_unix, last_transition_unix,
                    episode_count, episode_started_unix, episode_ended_unix, halt_latched
             FROM liveness_current LIMIT 0",
        )
        .map_err(|_| "liveness current-row schema is invalid".to_string())?;
        conn.prepare(
            "SELECT id, store_id, occurred_at_unix, communication, integrity, reason
             FROM liveness_transitions LIMIT 0",
        )
        .map_err(|_| "liveness transition schema is invalid".to_string())?;
        Ok(Self { conn })
    }

    pub fn open(path: &Path, allowlist: &Allowlist, now: Observation) -> Result<Self, String> {
        let conn =
            Connection::open(path).map_err(|error| format!("open liveness database: {error}"))?;
        let mut store = Self { conn };
        let transaction = store
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| format!("start liveness schema transaction: {error}"))?;
        transaction
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS liveness_current (
                    store_id TEXT PRIMARY KEY,
                    communication TEXT NOT NULL,
                    integrity TEXT NOT NULL,
                    awaiting_first_since_unix INTEGER,
                    unverified_since_unix INTEGER,
                    last_receipt_unix INTEGER,
                    last_transition_unix INTEGER NOT NULL,
                    episode_count INTEGER NOT NULL,
                    episode_started_unix INTEGER,
                    episode_ended_unix INTEGER,
                    halt_latched INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS liveness_transitions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    store_id TEXT NOT NULL,
                    occurred_at_unix INTEGER NOT NULL,
                    communication TEXT NOT NULL,
                    integrity TEXT NOT NULL,
                    reason TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS liveness_transitions_store_id
                    ON liveness_transitions(store_id, id DESC);",
            )
            .map_err(|error| format!("initialize liveness schema: {error}"))?;
        for store_id in allowlist.stores.keys() {
            transaction
                .execute(
                    "INSERT OR IGNORE INTO liveness_current (
                        store_id, communication, integrity, awaiting_first_since_unix,
                        last_transition_unix, episode_count, halt_latched
                     ) VALUES (?1, 'awaiting_first', 'ok', ?2, ?2, 0, 0)",
                    params![store_id, now.wall_unix],
                )
                .map_err(|error| format!("initialize configured liveness row: {error}"))?;
        }
        transaction
            .commit()
            .map_err(|error| format!("commit liveness initialization: {error}"))?;
        Ok(store)
    }

    pub fn reconcile_restart(
        &mut self,
        allowlist: &Allowlist,
        now: Observation,
    ) -> Result<Vec<LivenessStoreStatus>, String> {
        for policy in allowlist.stores.values().filter(|policy| !policy.retired) {
            let transaction = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| format!("start restart reconciliation: {error}"))?;
            let previous = read_row(&transaction, &policy.store_id)?
                .ok_or_else(|| "configured liveness row is missing".to_string())?;
            let mut next = previous.clone();
            match previous.communication {
                CommunicationState::Healthy => {
                    next.communication = CommunicationState::Unverified;
                    next.unverified_since_unix = Some(now.wall_unix);
                    next.last_transition_unix = now.wall_unix;
                    enter_unhealthy(&mut next, now.wall_unix);
                    commit_transition(
                        &transaction,
                        &policy.store_id,
                        &previous,
                        &next,
                        now.wall_unix,
                        "witness_restart",
                    )?;
                    transaction
                        .commit()
                        .map_err(|error| format!("commit restart reconciliation: {error}"))?;
                }
                CommunicationState::Unverified
                    if previous.unverified_since_unix.is_some_and(|since| {
                        now.wall_unix >= since.saturating_add(policy.late_after_secs as i64)
                    }) =>
                {
                    next.communication = CommunicationState::Late;
                    next.last_transition_unix = now.wall_unix;
                    commit_transition(
                        &transaction,
                        &policy.store_id,
                        &previous,
                        &next,
                        now.wall_unix,
                        "unverified_deadline",
                    )?;
                    transaction
                        .commit()
                        .map_err(|error| format!("commit expired restart state: {error}"))?;
                }
                _ => {}
            }
        }
        self.snapshot(allowlist)
    }

    pub fn accept(
        &mut self,
        policy: &StorePolicy,
        checkpoint_status: CheckpointLivenessStatus,
        received: Observation,
        arrival_class: ArrivalClass,
    ) -> Result<(), String> {
        if arrival_class == ArrivalClass::StaleHaltOnly
            && checkpoint_status != CheckpointLivenessStatus::Halted
        {
            return Err("a stale non-halt report cannot mutate liveness state".to_string());
        }
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| format!("start heartbeat transaction: {error}"))?;
        let previous = read_row(&transaction, &policy.store_id)?
            .ok_or_else(|| "configured liveness row is missing".to_string())?;
        let mut next = previous.clone();
        if arrival_class == ArrivalClass::StaleHaltOnly {
            next.halt_latched = true;
            next.integrity = IntegrityState::HaltedLatched;
            if previous.integrity != next.integrity || !previous.halt_latched {
                next.last_transition_unix = received.wall_unix;
            }
        } else {
            next.last_receipt_unix = Some(received.wall_unix);
            next.awaiting_first_since_unix = None;
            next.unverified_since_unix = None;
            next.communication = CommunicationState::Healthy;
            next.halt_latched |= checkpoint_status == CheckpointLivenessStatus::Halted;
            next.integrity = match checkpoint_status {
                CheckpointLivenessStatus::Ok if previous.halt_latched => {
                    IntegrityState::HaltedLatched
                }
                CheckpointLivenessStatus::Ok => IntegrityState::Ok,
                CheckpointLivenessStatus::Failing => IntegrityState::Failing,
                CheckpointLivenessStatus::Halted => IntegrityState::HaltedLatched,
            };
            if previous.communication != next.communication || previous.integrity != next.integrity
            {
                next.last_transition_unix = received.wall_unix;
            }
            if previous.communication != CommunicationState::Healthy {
                enter_healthy(&mut next, received.wall_unix);
            }
        }
        commit_transition(
            &transaction,
            &policy.store_id,
            &previous,
            &next,
            received.wall_unix,
            "heartbeat",
        )?;
        transaction
            .commit()
            .map_err(|error| format!("commit heartbeat: {error}"))?;
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        allowlist: &Allowlist,
        now: Observation,
        previous: Observation,
        anchors: &BTreeMap<String, RuntimeDeadlineAnchors>,
    ) -> Result<Vec<String>, String> {
        let wall_elapsed = now.wall_unix.abs_diff(previous.wall_unix);
        let monotonic_elapsed = now.monotonic.abs_diff(previous.monotonic).as_secs();
        let clock_diverged = wall_elapsed.abs_diff(monotonic_elapsed) > CLOCK_DIVERGENCE_LIMIT_SECS;
        let mut newly_unverified = Vec::new();

        for policy in allowlist.stores.values().filter(|policy| !policy.retired) {
            let transaction = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| format!("start liveness evaluation: {error}"))?;
            let previous_row = read_row(&transaction, &policy.store_id)?
                .ok_or_else(|| "configured liveness row is missing".to_string())?;
            let runtime = anchors.get(&policy.store_id).copied().unwrap_or_default();
            let future_timestamp = previous_row
                .last_receipt_unix
                .is_some_and(|time| time > now.wall_unix)
                || previous_row.last_transition_unix > now.wall_unix;
            let (next_communication, reason) = match previous_row.communication {
                CommunicationState::Healthy if future_timestamp || clock_diverged => {
                    (Some(CommunicationState::Unverified), "clock_anomaly")
                }
                CommunicationState::Healthy
                    if runtime.last_committed_receipt.is_some_and(|receipt| {
                        now.monotonic >= receipt + Duration::from_secs(policy.late_after_secs)
                    }) =>
                {
                    (Some(CommunicationState::Late), "silence_deadline")
                }
                CommunicationState::AwaitingFirst
                    if runtime
                        .awaiting_first_deadline
                        .is_some_and(|deadline| now.monotonic >= deadline) =>
                {
                    (
                        Some(CommunicationState::NeverSeen),
                        "awaiting_first_deadline",
                    )
                }
                CommunicationState::Unverified
                    if runtime
                        .unverified_deadline
                        .is_some_and(|deadline| now.monotonic >= deadline) =>
                {
                    (Some(CommunicationState::Late), "unverified_deadline")
                }
                _ => (None, ""),
            };
            if let Some(communication) = next_communication {
                let mut next = previous_row.clone();
                next.communication = communication;
                next.last_transition_unix = now.wall_unix;
                if communication == CommunicationState::Unverified {
                    next.unverified_since_unix = Some(now.wall_unix);
                    newly_unverified.push(policy.store_id.clone());
                }
                enter_unhealthy(&mut next, now.wall_unix);
                commit_transition(
                    &transaction,
                    &policy.store_id,
                    &previous_row,
                    &next,
                    now.wall_unix,
                    reason,
                )?;
            }
            transaction
                .commit()
                .map_err(|error| format!("commit liveness evaluation: {error}"))?;
        }
        Ok(newly_unverified)
    }

    pub fn clear_halt(&mut self, store_id: &str, now_unix: i64) -> Result<bool, String> {
        let transaction = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| format!("start halt-clear transaction: {error}"))?;
        let Some(previous) = read_row(&transaction, store_id)? else {
            return Ok(false);
        };
        if !previous.halt_latched {
            return Ok(false);
        }
        let mut next = previous.clone();
        next.halt_latched = false;
        next.integrity = IntegrityState::Ok;
        next.last_transition_unix = now_unix;
        commit_transition(
            &transaction,
            store_id,
            &previous,
            &next,
            now_unix,
            "reviewed_local_halt_clear",
        )?;
        transaction
            .commit()
            .map_err(|error| format!("commit halt clear: {error}"))?;
        Ok(true)
    }

    pub(crate) fn persisted_wall_anchors(
        &self,
        store_id: &str,
    ) -> Result<(Option<i64>, Option<i64>), String> {
        self.conn
            .query_row(
                "SELECT awaiting_first_since_unix, unverified_since_unix
                 FROM liveness_current WHERE store_id = ?1",
                [store_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| format!("read persisted liveness deadlines: {error}"))
    }

    pub fn snapshot(&self, allowlist: &Allowlist) -> Result<Vec<LivenessStoreStatus>, String> {
        let mut statuses = Vec::with_capacity(allowlist.stores.len());
        for policy in allowlist.stores.values() {
            let row = self
                .conn
                .query_row(
                    "SELECT communication, integrity, awaiting_first_since_unix,
                            unverified_since_unix, last_receipt_unix, last_transition_unix,
                            episode_count, episode_started_unix, episode_ended_unix, halt_latched
                     FROM liveness_current WHERE store_id = ?1",
                    [&policy.store_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, Option<i64>>(4)?,
                            row.get::<_, Option<i64>>(7)?,
                            row.get::<_, Option<i64>>(8)?,
                        ))
                    },
                )
                .map_err(|error| format!("read liveness snapshot: {error}"))?;
            statuses.push(LivenessStoreStatus {
                store_id: policy.store_id.clone(),
                communication: parse_communication(&row.0)?,
                integrity: parse_integrity(&row.1)?,
                retired: policy.retired,
                persistence_fault: false,
                halt_latch_pending: false,
                failing_report_pending: false,
                last_receipt_unix: row.4,
                last_transition_unix: row.2,
                episode_count: u64::try_from(row.3)
                    .map_err(|_| "negative liveness episode count".to_string())?,
                episode_started_unix: row.5,
                episode_ended_unix: row.6,
            });
        }
        Ok(statuses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::liveness::config::{Allowlist, StorePolicy};
    use mirage_core::liveness::{
        CheckpointLivenessStatus, CommunicationState, IntegrityState, MAX_TRANSITIONS_PER_STORE,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_ID: &str = "11111111111111111111111111111111";
    const RETIRED_ID: &str = "22222222222222222222222222222222";

    fn policy(id: &str, retired: bool) -> StorePolicy {
        StorePolicy {
            store_id: id.to_string(),
            heartbeat_digest: [0xaa; 32],
            expected_send_interval_secs: 30,
            late_after_secs: 90,
            retired,
        }
    }

    fn allowlist() -> Allowlist {
        let stores = [
            policy(ID, false),
            policy(OTHER_ID, false),
            policy(RETIRED_ID, true),
        ]
        .into_iter()
        .map(|policy| (policy.store_id.clone(), policy))
        .collect();
        Allowlist { stores }
    }

    fn observation(wall_unix: i64, monotonic_secs: u64) -> Observation {
        Observation {
            wall_unix,
            monotonic: Duration::from_secs(monotonic_secs),
        }
    }

    fn anchors(receipt: Duration) -> BTreeMap<String, RuntimeDeadlineAnchors> {
        BTreeMap::from([(
            ID.to_string(),
            RuntimeDeadlineAnchors {
                last_committed_receipt: Some(receipt),
                awaiting_first_deadline: None,
                unverified_deadline: None,
            },
        )])
    }

    #[derive(Clone)]
    struct ManualClock {
        observation: Arc<Mutex<Observation>>,
    }

    impl ManualClock {
        fn new(observation: Observation) -> Self {
            Self {
                observation: Arc::new(Mutex::new(observation)),
            }
        }

        fn set(&self, observation: Observation) {
            *self.observation.lock().expect("manual clock") = observation;
        }
    }

    impl Clock for ManualClock {
        fn observe(&self) -> Result<Observation, String> {
            Ok(*self.observation.lock().map_err(|_| "clock poisoned")?)
        }
    }

    fn path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mirage-liveness-store-{name}-{}.db",
            std::process::id()
        ))
    }

    fn open_store(name: &str) -> (PathBuf, LivenessStore) {
        let path = path(name);
        let _ = std::fs::remove_file(&path);
        let store = LivenessStore::open(&path, &allowlist(), observation(1_800_000_000, 0))
            .expect("open liveness store");
        (path, store)
    }

    #[test]
    fn startup_initializes_only_configured_stores_and_preserves_retired_semantics() {
        let clock = ManualClock::new(observation(1_800_000_000, 0));
        assert_eq!(clock.observe().expect("clock").wall_unix, 1_800_000_000);
        clock.set(observation(1_800_000_001, 1));
        assert_eq!(
            clock.observe().expect("advanced clock").monotonic,
            Duration::from_secs(1)
        );

        let (path, store) = open_store("startup");
        let status = store.snapshot(&allowlist()).expect("snapshot");
        assert_eq!(status.len(), 3);
        for row in &status {
            assert_eq!(row.communication, CommunicationState::AwaitingFirst);
            assert_eq!(row.integrity, IntegrityState::Ok);
            assert_eq!(row.last_receipt_unix, None);
            assert_eq!(row.episode_count, 0);
        }
        assert!(
            !status
                .iter()
                .find(|row| row.store_id == ID)
                .expect("active")
                .retired
        );
        assert!(
            status
                .iter()
                .find(|row| row.store_id == RETIRED_ID)
                .expect("retired")
                .retired
        );

        store
            .conn
            .execute(
                "INSERT INTO liveness_current (
                    store_id, communication, integrity, last_transition_unix, episode_count, halt_latched
                ) VALUES ('33333333333333333333333333333333', 'healthy', 'ok', 1, 0, 0)",
                [],
            )
            .expect("insert unconfigured history");
        assert_eq!(
            store
                .snapshot(&allowlist())
                .expect("bounded snapshot")
                .len(),
            3
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn restart_preserves_deadlines_and_never_upgrades_state() {
        let (path, mut store) = open_store("restart");
        let initial = observation(1_800_000_000, 0);
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                initial,
                ArrivalClass::Current,
            )
            .expect("healthy heartbeat");
        drop(store);

        let mut store = LivenessStore::open(&path, &allowlist(), observation(1_800_000_010, 10))
            .expect("reopen");
        let restarted = store
            .reconcile_restart(&allowlist(), observation(1_800_000_010, 10))
            .expect("restart reconciliation");
        let row = restarted
            .iter()
            .find(|row| row.store_id == ID)
            .expect("active row");
        assert_eq!(row.communication, CommunicationState::Unverified);
        let original_unverified_since: i64 = store
            .conn
            .query_row(
                "SELECT unverified_since_unix FROM liveness_current WHERE store_id = ?1",
                [ID],
                |row| row.get(0),
            )
            .expect("unverified anchor");
        assert_eq!(original_unverified_since, 1_800_000_010);
        drop(store);

        let mut store = LivenessStore::open(&path, &allowlist(), observation(1_800_000_020, 20))
            .expect("second reopen");
        store
            .reconcile_restart(&allowlist(), observation(1_800_000_020, 20))
            .expect("second reconciliation");
        let preserved: i64 = store
            .conn
            .query_row(
                "SELECT unverified_since_unix FROM liveness_current WHERE store_id = ?1",
                [ID],
                |row| row.get(0),
            )
            .expect("preserved anchor");
        assert_eq!(preserved, original_unverified_since);
        drop(store);

        let mut store = LivenessStore::open(&path, &allowlist(), observation(1_800_000_101, 101))
            .expect("late reopen");
        let expired = store
            .reconcile_restart(&allowlist(), observation(1_800_000_101, 101))
            .expect("expired reconciliation");
        assert_eq!(
            expired
                .iter()
                .find(|row| row.store_id == ID)
                .expect("active")
                .communication,
            CommunicationState::Late
        );

        let late_anchors = BTreeMap::from([(
            ID.to_string(),
            RuntimeDeadlineAnchors {
                last_committed_receipt: None,
                awaiting_first_deadline: None,
                unverified_deadline: Some(Duration::from_secs(90)),
            },
        )]);
        store
            .evaluate(
                &allowlist(),
                observation(1_800_000_102, 102),
                observation(1_800_000_101, 101),
                &late_anchors,
            )
            .expect("late remains late");
        assert_eq!(
            store
                .snapshot(&allowlist())
                .expect("late snapshot")
                .iter()
                .find(|row| row.store_id == ID)
                .expect("active")
                .communication,
            CommunicationState::Late
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn awaiting_first_restart_does_not_reset_original_start() {
        let (path, store) = open_store("awaiting-restart");
        let original: i64 = store
            .conn
            .query_row(
                "SELECT awaiting_first_since_unix FROM liveness_current WHERE store_id = ?1",
                [ID],
                |row| row.get(0),
            )
            .expect("initial start");
        drop(store);

        let mut store = LivenessStore::open(&path, &allowlist(), observation(1_800_000_040, 40))
            .expect("reopen");
        store
            .reconcile_restart(&allowlist(), observation(1_800_000_040, 40))
            .expect("restart");
        let preserved: i64 = store
            .conn
            .query_row(
                "SELECT awaiting_first_since_unix FROM liveness_current WHERE store_id = ?1",
                [ID],
                |row| row.get(0),
            )
            .expect("preserved start");
        assert_eq!(preserved, original);

        let awaiting = BTreeMap::from([(
            ID.to_string(),
            RuntimeDeadlineAnchors {
                last_committed_receipt: None,
                awaiting_first_deadline: Some(Duration::from_secs(90)),
                unverified_deadline: None,
            },
        )]);
        store
            .evaluate(
                &allowlist(),
                observation(1_800_000_090, 90),
                observation(1_800_000_040, 40),
                &awaiting,
            )
            .expect("initial deadline");
        assert_eq!(
            store
                .snapshot(&allowlist())
                .expect("snapshot")
                .iter()
                .find(|row| row.store_id == ID)
                .expect("active")
                .communication,
            CommunicationState::NeverSeen
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn acceptance_recovery_reverse_order_halt_and_local_clear_are_transactional() {
        let (path, mut store) = open_store("acceptance");
        let first = observation(1_800_000_000, 0);
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                first,
                ArrivalClass::Current,
            )
            .expect("first heartbeat");
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                first,
                ArrivalClass::Current,
            )
            .expect("equal duplicate");
        assert_eq!(transition_count(&store, ID), 1);

        let late_anchors = anchors(Duration::ZERO);
        store
            .evaluate(
                &allowlist(),
                observation(1_800_000_090, 90),
                observation(1_800_000_001, 1),
                &late_anchors,
            )
            .expect("silence deadline");
        let late = store.snapshot(&allowlist()).expect("late snapshot");
        let late_row = late.iter().find(|row| row.store_id == ID).expect("active");
        assert_eq!(late_row.communication, CommunicationState::Late);
        assert_eq!(late_row.episode_count, 1);
        assert_eq!(late_row.episode_ended_unix, None);

        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_091, 91),
                ArrivalClass::Current,
            )
            .expect("recovery");
        let recovered = store.snapshot(&allowlist()).expect("recovered snapshot");
        let recovered_row = recovered
            .iter()
            .find(|row| row.store_id == ID)
            .expect("active");
        assert_eq!(recovered_row.communication, CommunicationState::Healthy);
        assert_eq!(recovered_row.episode_ended_unix, Some(1_800_000_091));

        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Halted,
                observation(1_800_000_092, 92),
                ArrivalClass::Current,
            )
            .expect("halt");
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Halted,
                observation(1_800_000_080, 80),
                ArrivalClass::StaleHaltOnly,
            )
            .expect("stale halt retains latch");
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_093, 93),
                ArrivalClass::Current,
            )
            .expect("ok cannot clear halt");
        let halted = store.snapshot(&allowlist()).expect("halted snapshot");
        let halted_row = halted
            .iter()
            .find(|row| row.store_id == ID)
            .expect("active");
        assert_eq!(halted_row.integrity, IntegrityState::HaltedLatched);
        assert_eq!(halted_row.last_receipt_unix, Some(1_800_000_093));
        assert!(store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_070, 70),
                ArrivalClass::StaleHaltOnly,
            )
            .is_err());

        assert!(!store
            .clear_halt(OTHER_ID, 1_800_000_100)
            .expect("other store not latched"));
        assert!(store
            .clear_halt(ID, 1_800_000_100)
            .expect("clear reviewed halt"));
        assert!(!store.clear_halt(ID, 1_800_000_101).expect("already clear"));
        assert!(!store
            .clear_halt("ffffffffffffffffffffffffffffffff", 1_800_000_100)
            .expect("unknown"));
        let cleared = store.snapshot(&allowlist()).expect("cleared snapshot");
        let cleared_row = cleared
            .iter()
            .find(|row| row.store_id == ID)
            .expect("active");
        assert_eq!(cleared_row.integrity, IntegrityState::Ok);
        assert_eq!(cleared_row.communication, CommunicationState::Healthy);
        let _ = std::fs::remove_file(path);
    }

    fn transition_count(store: &LivenessStore, store_id: &str) -> i64 {
        store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM liveness_transitions WHERE store_id = ?1",
                [store_id],
                |row| row.get(0),
            )
            .expect("transition count")
    }

    #[test]
    fn history_is_capped_and_failed_transition_rolls_back_current_state() {
        let (path, mut store) = open_store("history");
        for cycle in 0..60u64 {
            let start = cycle * 180;
            store
                .accept(
                    &policy(ID, false),
                    CheckpointLivenessStatus::Ok,
                    observation(1_800_000_000 + start as i64, start),
                    ArrivalClass::Current,
                )
                .expect("healthy cycle");
            store
                .evaluate(
                    &allowlist(),
                    observation(1_800_000_090 + start as i64, start + 90),
                    observation(1_800_000_000 + start as i64, start),
                    &anchors(Duration::from_secs(start)),
                )
                .expect("late cycle");
        }
        assert_eq!(
            transition_count(&store, ID),
            MAX_TRANSITIONS_PER_STORE as i64
        );
        let oldest_retained: i64 = store
            .conn
            .query_row(
                "SELECT occurred_at_unix FROM liveness_transitions WHERE store_id = ?1 ORDER BY id ASC LIMIT 1",
                [ID],
                |row| row.get(0),
            )
            .expect("oldest retained");
        assert!(oldest_retained > 1_800_000_000);

        store
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_liveness_transition BEFORE INSERT ON liveness_transitions
                 BEGIN SELECT RAISE(ABORT, 'forced transition failure'); END;",
            )
            .expect("failure trigger");
        let before = store
            .snapshot(&allowlist())
            .expect("before failed transition");
        let before_row = before
            .iter()
            .find(|row| row.store_id == ID)
            .expect("active")
            .clone();
        assert!(store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Failing,
                observation(1_800_010_800, 10_800),
                ArrivalClass::Current,
            )
            .is_err());
        let after = store
            .snapshot(&allowlist())
            .expect("after failed transition");
        assert_eq!(
            after.iter().find(|row| row.store_id == ID).expect("active"),
            &before_row
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn evaluator_consumes_copied_anchors_and_returns_only_newly_unverified_ids() {
        let (path, mut store) = open_store("evaluator-interface");
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_000, 0),
                ArrivalClass::Current,
            )
            .expect("healthy");
        let newly_unverified = store
            .evaluate(
                &allowlist(),
                observation(1_800_000_010, 20),
                observation(1_800_000_000, 0),
                &anchors(Duration::ZERO),
            )
            .expect("clock anomaly");
        assert_eq!(newly_unverified, vec![ID.to_string()]);
        let repeated = store
            .evaluate(
                &allowlist(),
                observation(1_800_000_010, 21),
                observation(1_800_000_010, 20),
                &BTreeMap::from([(
                    ID.to_string(),
                    RuntimeDeadlineAnchors {
                        last_committed_receipt: Some(Duration::ZERO),
                        awaiting_first_deadline: None,
                        unverified_deadline: Some(Duration::from_secs(110)),
                    },
                )]),
            )
            .expect("already unverified");
        assert!(repeated.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn durable_halt_survives_ok_and_witness_restart_until_local_clear() {
        let (path, mut store) = open_store("durable-halt-restart");
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Halted,
                observation(1_800_000_001, 1),
                ArrivalClass::Current,
            )
            .expect("halt");
        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_002, 2),
                ArrivalClass::Current,
            )
            .expect("decoy restart ok cannot clear halt");
        drop(store);

        let mut store = LivenessStore::open(&path, &allowlist(), observation(1_800_000_003, 3))
            .expect("witness restart");
        store
            .reconcile_restart(&allowlist(), observation(1_800_000_003, 3))
            .expect("restart reconciliation");
        let halted = store.snapshot(&allowlist()).expect("halted snapshot");
        let halted = halted
            .iter()
            .find(|row| row.store_id == ID)
            .expect("active");
        assert_eq!(halted.integrity, IntegrityState::HaltedLatched);
        assert!(store
            .clear_halt(ID, 1_800_000_004)
            .expect("local reviewed clear"));
        assert_eq!(
            store
                .snapshot(&allowlist())
                .expect("cleared snapshot")
                .iter()
                .find(|row| row.store_id == ID)
                .expect("active")
                .integrity,
            IntegrityState::Ok
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn future_timestamps_and_backward_wall_steps_unverify_healthy_stores() {
        let (path, mut store) = open_store("future-and-backward");
        for id in [ID, OTHER_ID] {
            store
                .accept(
                    &policy(id, false),
                    CheckpointLivenessStatus::Ok,
                    observation(1_800_000_100, 100),
                    ArrivalClass::Current,
                )
                .expect("healthy heartbeat");
        }
        store
            .conn
            .execute(
                "UPDATE liveness_current SET last_receipt_unix = 1800000101 WHERE store_id = ?1",
                [ID],
            )
            .expect("future persisted receipt");
        let anchors = [ID, OTHER_ID]
            .into_iter()
            .map(|id| {
                (
                    id.to_string(),
                    RuntimeDeadlineAnchors {
                        last_committed_receipt: Some(Duration::from_secs(100)),
                        awaiting_first_deadline: None,
                        unverified_deadline: None,
                    },
                )
            })
            .collect();
        let newly_unverified = store
            .evaluate(
                &allowlist(),
                observation(1_800_000_100, 101),
                observation(1_800_000_100, 100),
                &anchors,
            )
            .expect("future timestamp evaluation");
        assert_eq!(newly_unverified, vec![ID.to_string()]);
        let after_future = store.snapshot(&allowlist()).expect("future snapshot");
        assert_eq!(
            after_future
                .iter()
                .find(|row| row.store_id == ID)
                .expect("future store")
                .communication,
            CommunicationState::Unverified
        );
        assert_eq!(
            after_future
                .iter()
                .find(|row| row.store_id == OTHER_ID)
                .expect("independent store")
                .communication,
            CommunicationState::Healthy
        );
        assert_eq!(transition_count(&store, ID), 2);
        assert_eq!(transition_count(&store, OTHER_ID), 1);

        store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_100, 102),
                ArrivalClass::Current,
            )
            .expect("recover future-timestamp store");
        let mut backward_anchors = anchors;
        backward_anchors.insert(
            ID.to_string(),
            RuntimeDeadlineAnchors {
                last_committed_receipt: Some(Duration::from_secs(102)),
                awaiting_first_deadline: None,
                unverified_deadline: None,
            },
        );
        let newly_unverified = store
            .evaluate(
                &allowlist(),
                observation(1_800_000_000, 102),
                observation(1_800_000_100, 101),
                &backward_anchors,
            )
            .expect("backward wall-step evaluation");
        assert_eq!(newly_unverified, vec![ID.to_string(), OTHER_ID.to_string()]);
        assert!(store
            .snapshot(&allowlist())
            .expect("backward snapshot")
            .iter()
            .filter(|row| !row.retired)
            .all(|row| row.communication == CommunicationState::Unverified));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn storage_failures_fail_closed_and_databases_stay_separate() {
        let (db_path, mut store) = open_store("failures");
        store
            .conn
            .execute("DROP TABLE liveness_current", [])
            .expect("force storage failure");
        assert!(store
            .accept(
                &policy(ID, false),
                CheckpointLivenessStatus::Ok,
                observation(1_800_000_000, 0),
                ArrivalClass::Current,
            )
            .is_err());
        assert!(store.snapshot(&allowlist()).is_err());
        drop(store);
        let _ = std::fs::remove_file(&db_path);

        let corrupt = path("corrupt");
        let _ = std::fs::remove_file(&corrupt);
        std::fs::write(&corrupt, b"not a sqlite database").expect("corrupt fixture");
        assert!(
            LivenessStore::open(&corrupt, &allowlist(), observation(1_800_000_000, 0)).is_err()
        );
        let _ = std::fs::remove_file(corrupt);

        let isolated = path("isolated");
        let ledger = path("ledger");
        let _ = std::fs::remove_file(&isolated);
        let _ = std::fs::remove_file(&ledger);
        let store = LivenessStore::open(&isolated, &allowlist(), observation(1_800_000_000, 0))
            .expect("liveness database");
        let liveness_checkpoint_tables: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'witnessed_checkpoints'",
                [],
                |row| row.get(0),
            )
            .expect("liveness schema inspection");
        assert_eq!(liveness_checkpoint_tables, 0);
        drop(store);

        let ledger_conn = rusqlite::Connection::open(&ledger).expect("ledger");
        ledger_conn
            .execute_batch("CREATE TABLE witnessed_checkpoints (store_id TEXT);")
            .expect("ledger schema");
        let ledger_liveness_tables: i64 = ledger_conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'liveness_%'",
                [],
                |row| row.get(0),
            )
            .expect("ledger schema inspection");
        assert_eq!(ledger_liveness_tables, 0);
        drop(ledger_conn);
        let _ = std::fs::remove_file(isolated);
        let _ = std::fs::remove_file(ledger);
    }
}
