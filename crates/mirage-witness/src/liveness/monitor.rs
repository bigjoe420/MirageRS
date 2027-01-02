//! Authenticated liveness admission, committed-arrival ordering, and evaluation.

use crate::liveness::config::{digest_token, valid_read_token, Allowlist, StorePolicy};
use crate::liveness::store::{
    ArrivalClass, Clock, LivenessStore, Observation, RuntimeDeadlineAnchors,
};
use crate::HttpReply;
use mirage_core::liveness::{
    parse_heartbeat, CheckpointLivenessStatus, LivenessStatus, LIVENESS_VERSION,
    MAX_HEARTBEAT_BODY_BYTES,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, Default)]
pub struct RuntimeStore {
    pub last_committed_receipt: Option<Duration>,
    pub awaiting_first_deadline: Option<Duration>,
    pub unverified_deadline: Option<Duration>,
    pub pending_halt: bool,
    pub pending_failure_arrival: Option<Duration>,
    pub last_persistence_fault_arrival: Option<Duration>,
}

#[derive(Debug)]
pub struct AuthenticatedHeartbeat {
    policy: StorePolicy,
    checkpoint_status: CheckpointLivenessStatus,
    received: Observation,
}

#[derive(Debug, Clone, Copy)]
struct EvaluatorSnapshot {
    last_success: Observation,
}

pub struct LivenessMonitor {
    allowlist: Arc<Allowlist>,
    inner: Mutex<LivenessStore>,
    read_digest: [u8; 32],
    clock: Arc<dyn Clock>,
    evaluator: Mutex<EvaluatorSnapshot>,
    runtime: Mutex<BTreeMap<String, RuntimeStore>>,
    evaluator_persistence_fault: AtomicBool,
}

fn reply(status: u16, body: &str) -> HttpReply {
    HttpReply {
        status,
        body: body.to_string(),
    }
}

fn unauthorized() -> HttpReply {
    reply(401, "{\"error\":\"unauthorized\"}")
}

fn generic_success() -> HttpReply {
    reply(200, "{\"status\":\"ok\"}")
}

fn bearer_digest(headers: &[(String, String)]) -> Option<[u8; 32]> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.as_str())
        .collect();
    if values.len() != 1 {
        return None;
    }
    let (scheme, credential) = values[0].split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || credential.is_empty()
        || credential.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return None;
    }
    Some(Sha256::digest(credential.as_bytes()).into())
}

fn valid_content_type(headers: &[(String, String)]) -> bool {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
        .collect();
    values.len() == 1 && values[0].trim().eq_ignore_ascii_case("application/json")
}

fn remaining_deadline(
    persisted_since: Option<i64>,
    late_after_secs: u64,
    now: Observation,
) -> Option<Duration> {
    let since = persisted_since?;
    let late_after = i64::try_from(late_after_secs).ok()?;
    let deadline = since.saturating_add(late_after);
    let remaining = deadline.saturating_sub(now.wall_unix).clamp(0, late_after);
    let remaining = u64::try_from(remaining).ok()?;
    Some(now.monotonic + Duration::from_secs(remaining))
}

fn max_arrival(current: &mut Option<Duration>, arrival: Duration) {
    *current = Some(current.map_or(arrival, |previous| previous.max(arrival)));
}

impl LivenessMonitor {
    pub fn open(
        mut store: LivenessStore,
        allowlist: Allowlist,
        read_token: &str,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        if !valid_read_token(read_token) {
            return Err("liveness read token is invalid".to_string());
        }
        let now = clock.observe()?;
        store.reconcile_restart(&allowlist, now)?;
        let mut runtime = BTreeMap::new();
        for policy in allowlist.stores.values().filter(|policy| !policy.retired) {
            let (awaiting_since, unverified_since) =
                store.persisted_wall_anchors(&policy.store_id)?;
            runtime.insert(
                policy.store_id.clone(),
                RuntimeStore {
                    awaiting_first_deadline: remaining_deadline(
                        awaiting_since,
                        policy.late_after_secs,
                        now,
                    ),
                    unverified_deadline: remaining_deadline(
                        unverified_since,
                        policy.late_after_secs,
                        now,
                    ),
                    ..RuntimeStore::default()
                },
            );
        }
        Ok(Self {
            allowlist: Arc::new(allowlist),
            inner: Mutex::new(store),
            read_digest: digest_token(read_token),
            clock,
            evaluator: Mutex::new(EvaluatorSnapshot { last_success: now }),
            runtime: Mutex::new(runtime),
            evaluator_persistence_fault: AtomicBool::new(false),
        })
    }

    pub fn observe(&self) -> Result<Observation, String> {
        self.clock.observe()
    }

    pub fn authenticate_heartbeat(
        &self,
        headers: &[(String, String)],
        body: &[u8],
        received: Observation,
    ) -> Result<AuthenticatedHeartbeat, HttpReply> {
        let presented = bearer_digest(headers).ok_or_else(unauthorized)?;
        let policy = self
            .allowlist
            .stores
            .values()
            .filter(|policy| !policy.retired)
            .find(|policy| bool::from(policy.heartbeat_digest.ct_eq(&presented)))
            .cloned()
            .ok_or_else(unauthorized)?;
        if body.len() > MAX_HEARTBEAT_BODY_BYTES {
            return Err(reply(413, "{\"error\":\"body_too_large\"}"));
        }
        #[derive(Deserialize)]
        struct Identity {
            store_id: String,
        }
        let identity: Identity = serde_json::from_slice(body).map_err(|_| unauthorized())?;
        if identity.store_id != policy.store_id {
            return Err(unauthorized());
        }
        if !valid_content_type(headers) {
            return Err(reply(400, "{\"error\":\"invalid_content_type\"}"));
        }
        let heartbeat =
            parse_heartbeat(body).map_err(|_| reply(400, "{\"error\":\"invalid_heartbeat\"}"))?;
        if heartbeat.store_id != policy.store_id {
            return Err(unauthorized());
        }
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| reply(500, "{\"error\":\"runtime_unavailable\"}"))?;
        let state = runtime.entry(policy.store_id.clone()).or_default();
        match heartbeat.checkpoint_status {
            CheckpointLivenessStatus::Halted => state.pending_halt = true,
            CheckpointLivenessStatus::Failing => {
                max_arrival(&mut state.pending_failure_arrival, received.monotonic);
            }
            CheckpointLivenessStatus::Ok => {}
        }
        Ok(AuthenticatedHeartbeat {
            policy,
            checkpoint_status: heartbeat.checkpoint_status,
            received,
        })
    }

    pub fn persist_heartbeat(&self, heartbeat: AuthenticatedHeartbeat) -> HttpReply {
        let store_id = heartbeat.policy.store_id.clone();
        let received = heartbeat.received;
        let mut store = match self.inner.lock() {
            Ok(store) => store,
            Err(_) => return reply(500, "{\"error\":\"liveness_store_unavailable\"}"),
        };
        let runtime_snapshot = match self.runtime.lock() {
            Ok(runtime) => runtime.get(&store_id).copied().unwrap_or_default(),
            Err(_) => return reply(500, "{\"error\":\"runtime_unavailable\"}"),
        };
        let carries_halt = heartbeat.checkpoint_status == CheckpointLivenessStatus::Halted
            || runtime_snapshot.pending_halt;
        let stale = runtime_snapshot
            .last_committed_receipt
            .is_some_and(|committed| received.monotonic < committed);
        if stale && !carries_halt {
            return generic_success();
        }
        let effective_status = if carries_halt {
            CheckpointLivenessStatus::Halted
        } else {
            heartbeat.checkpoint_status
        };
        let arrival_class = if stale {
            ArrivalClass::StaleHaltOnly
        } else {
            ArrivalClass::Current
        };
        if store
            .accept(&heartbeat.policy, effective_status, received, arrival_class)
            .is_err()
        {
            drop(store);
            if let Ok(mut runtime) = self.runtime.lock() {
                let state = runtime.entry(store_id).or_default();
                max_arrival(
                    &mut state.last_persistence_fault_arrival,
                    received.monotonic,
                );
            }
            return reply(503, "{\"error\":\"liveness_persistence_unavailable\"}");
        }

        let mut runtime = match self.runtime.lock() {
            Ok(runtime) => runtime,
            Err(_) => return reply(500, "{\"error\":\"runtime_unavailable\"}"),
        };
        let state = runtime.entry(store_id).or_default();
        if arrival_class == ArrivalClass::Current {
            state.last_committed_receipt = Some(received.monotonic);
            state.awaiting_first_deadline = None;
            state.unverified_deadline = None;
            if effective_status == CheckpointLivenessStatus::Halted {
                state.pending_halt = false;
            }
            if effective_status == CheckpointLivenessStatus::Failing
                || state
                    .pending_failure_arrival
                    .is_some_and(|failure| received.monotonic >= failure)
            {
                state.pending_failure_arrival = None;
            }
            if state
                .last_persistence_fault_arrival
                .is_some_and(|fault| received.monotonic >= fault)
                && !state.pending_halt
            {
                state.last_persistence_fault_arrival = None;
            }
        } else {
            state.pending_halt = false;
        }
        generic_success()
    }

    pub fn authenticate_status(&self, headers: &[(String, String)]) -> Result<(), HttpReply> {
        let presented = bearer_digest(headers).ok_or_else(unauthorized)?;
        if bool::from(self.read_digest.ct_eq(&presented)) {
            Ok(())
        } else {
            Err(unauthorized())
        }
    }

    pub fn status(&self) -> HttpReply {
        let now = match self.observe() {
            Ok(now) => now,
            Err(_) => return reply(500, "{\"error\":\"clock_unavailable\"}"),
        };
        let store = match self.inner.lock() {
            Ok(store) => store,
            Err(_) => return reply(500, "{\"error\":\"liveness_store_unavailable\"}"),
        };
        let mut status = match store.snapshot(&self.allowlist) {
            Ok(stores) => LivenessStatus {
                version: LIVENESS_VERSION,
                evaluator_last_run_unix: None,
                evaluator_age_secs: Some(0),
                persistence_fault: false,
                stores,
            },
            Err(_) => return reply(503, "{\"error\":\"liveness_status_unavailable\"}"),
        };
        let runtime = match self.runtime.lock() {
            Ok(runtime) => runtime,
            Err(_) => return reply(500, "{\"error\":\"runtime_unavailable\"}"),
        };
        let evaluator = match self.evaluator.lock() {
            Ok(evaluator) => *evaluator,
            Err(_) => return reply(500, "{\"error\":\"evaluator_unavailable\"}"),
        };
        status.evaluator_last_run_unix = Some(evaluator.last_success.wall_unix);
        status.evaluator_age_secs = Some(
            now.monotonic
                .saturating_sub(evaluator.last_success.monotonic)
                .as_secs(),
        );
        for store in &mut status.stores {
            if store.retired {
                continue;
            }
            let state = runtime.get(&store.store_id).copied().unwrap_or_default();
            store.persistence_fault = state.last_persistence_fault_arrival.is_some();
            store.halt_latch_pending = state.pending_halt;
            store.failing_report_pending = state.pending_failure_arrival.is_some();
            status.persistence_fault |= store.persistence_fault;
        }
        status.persistence_fault |= self.evaluator_persistence_fault.load(Ordering::Acquire);
        match serde_json::to_string(&status) {
            Ok(body) => HttpReply { status: 200, body },
            Err(_) => reply(500, "{\"error\":\"liveness_encoding_failed\"}"),
        }
    }

    pub fn evaluate_once(&self) -> Result<(), String> {
        let result = self.evaluate_once_inner();
        self.evaluator_persistence_fault
            .store(result.is_err(), Ordering::Release);
        result
    }

    fn evaluate_once_inner(&self) -> Result<(), String> {
        let now = self.observe()?;
        let previous = self
            .evaluator
            .lock()
            .map_err(|_| "evaluator lock poisoned".to_string())?
            .last_success;
        let anchors = {
            let runtime = self
                .runtime
                .lock()
                .map_err(|_| "runtime lock poisoned".to_string())?;
            runtime
                .iter()
                .map(|(store_id, state)| {
                    (
                        store_id.clone(),
                        RuntimeDeadlineAnchors {
                            last_committed_receipt: state.last_committed_receipt,
                            awaiting_first_deadline: state.awaiting_first_deadline,
                            unverified_deadline: state.unverified_deadline,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let result = {
            let mut store = self
                .inner
                .lock()
                .map_err(|_| "liveness store lock poisoned".to_string())?;
            let newly_unverified = store.evaluate(&self.allowlist, now, previous, &anchors);
            match newly_unverified {
                Ok(newly_unverified) => {
                    let mut runtime = self
                        .runtime
                        .lock()
                        .map_err(|_| "runtime lock poisoned".to_string())?;
                    for store_id in newly_unverified {
                        if let (Some(policy), Some(state)) = (
                            self.allowlist.stores.get(&store_id),
                            runtime.get_mut(&store_id),
                        ) {
                            state.unverified_deadline =
                                Some(now.monotonic + Duration::from_secs(policy.late_after_secs));
                        }
                    }
                    Ok(())
                }
                Err(error) => Err(error),
            }
        };
        match result {
            Ok(()) => {
                self.evaluator_persistence_fault
                    .store(false, Ordering::Release);
                self.evaluator
                    .lock()
                    .map_err(|_| "evaluator lock poisoned".to_string())?
                    .last_success = now;
                Ok(())
            }
            Err(error) => {
                self.evaluator_persistence_fault
                    .store(true, Ordering::Release);
                Err(error)
            }
        }
    }

    pub async fn run_evaluator(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let monitor = Arc::clone(&self);
            let _ = tokio::task::spawn_blocking(move || monitor.evaluate_once()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::liveness::config::{Allowlist, StorePolicy};
    use crate::liveness::store::{Clock, LivenessStore, Observation};
    use mirage_core::liveness::{CommunicationState, IntegrityState, LivenessStatus};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_ID: &str = "11111111111111111111111111111111";
    const RETIRED_ID: &str = "22222222222222222222222222222222";
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_TOKEN: &str = "11111111111111111111111111111111";
    const RETIRED_TOKEN: &str = "22222222222222222222222222222222";
    const READ_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[derive(Clone)]
    struct ManualClock {
        observation: Arc<Mutex<Observation>>,
    }

    impl ManualClock {
        fn new(wall_unix: i64, monotonic: u64) -> Self {
            Self {
                observation: Arc::new(Mutex::new(Observation {
                    wall_unix,
                    monotonic: Duration::from_secs(monotonic),
                })),
            }
        }

        fn set(&self, wall_unix: i64, monotonic: u64) {
            *self.observation.lock().expect("clock") = Observation {
                wall_unix,
                monotonic: Duration::from_secs(monotonic),
            };
        }
    }

    impl Clock for ManualClock {
        fn observe(&self) -> Result<Observation, String> {
            Ok(*self.observation.lock().map_err(|_| "clock poisoned")?)
        }
    }

    fn policy(id: &str, token: &str, retired: bool) -> StorePolicy {
        StorePolicy {
            store_id: id.to_string(),
            heartbeat_digest: crate::liveness::config::digest_token(token),
            expected_send_interval_secs: 30,
            late_after_secs: 90,
            retired,
        }
    }

    fn allowlist() -> Allowlist {
        Allowlist {
            stores: [
                policy(ID, TOKEN, false),
                policy(OTHER_ID, OTHER_TOKEN, false),
                policy(RETIRED_ID, RETIRED_TOKEN, true),
            ]
            .into_iter()
            .map(|policy| (policy.store_id.clone(), policy))
            .collect(),
        }
    }

    fn path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mirage-liveness-monitor-{name}-{}.db",
            std::process::id()
        ))
    }

    fn new_monitor(name: &str) -> (PathBuf, Arc<LivenessMonitor>, ManualClock) {
        let path = path(name);
        let _ = std::fs::remove_file(&path);
        let allowlist = allowlist();
        let clock = ManualClock::new(1_800_000_000, 0);
        let store =
            LivenessStore::open(&path, &allowlist, clock.observe().expect("clock")).expect("store");
        let monitor = LivenessMonitor::open(store, allowlist, READ_TOKEN, Arc::new(clock.clone()))
            .expect("monitor");
        (path, Arc::new(monitor), clock)
    }

    fn headers(token: &str) -> Vec<(String, String)> {
        vec![
            ("authorization".to_string(), format!("Bearer {token}")),
            ("content-type".to_string(), "application/json".to_string()),
        ]
    }

    fn body(id: &str, status: &str) -> Vec<u8> {
        format!("{{\"version\":1,\"store_id\":\"{id}\",\"checkpoint_status\":\"{status}\"}}")
            .into_bytes()
    }

    fn auth(
        monitor: &LivenessMonitor,
        token: &str,
        id: &str,
        status: &str,
        at: u64,
    ) -> Result<AuthenticatedHeartbeat, HttpReply> {
        monitor.authenticate_heartbeat(
            &headers(token),
            &body(id, status),
            Observation {
                wall_unix: 1_800_000_000 + at as i64,
                monotonic: Duration::from_secs(at),
            },
        )
    }

    fn decoded_status(monitor: &LivenessMonitor) -> LivenessStatus {
        let reply = monitor.status();
        assert_eq!(reply.status, 200, "{}", reply.body);
        serde_json::from_str(&reply.body).expect("strict liveness status")
    }

    fn store_status(
        monitor: &LivenessMonitor,
        id: &str,
    ) -> mirage_core::liveness::LivenessStoreStatus {
        decoded_status(monitor)
            .stores
            .into_iter()
            .find(|store| store.store_id == id)
            .expect("configured store")
    }

    #[test]
    fn authentication_is_uniform_bounded_and_identity_bound() {
        let (_path, monitor, _clock) = new_monitor("authentication");
        for (request_headers, request_body) in [
            (headers("wrong"), body(ID, "ok")),
            (headers(OTHER_TOKEN), body(ID, "ok")),
            (headers(RETIRED_TOKEN), body(RETIRED_ID, "ok")),
            (headers(TOKEN), body(OTHER_ID, "ok")),
            (headers(TOKEN), b"not-json".to_vec()),
            (headers(TOKEN), b"{}".to_vec()),
            (headers(READ_TOKEN), body(ID, "ok")),
            (vec![], body(ID, "ok")),
            (
                vec![
                    ("authorization".to_string(), format!("Bearer {TOKEN}")),
                    ("authorization".to_string(), format!("Bearer {TOKEN}")),
                    ("content-type".to_string(), "application/json".to_string()),
                ],
                body(ID, "ok"),
            ),
        ] {
            let error = monitor
                .authenticate_heartbeat(
                    &request_headers,
                    &request_body,
                    Observation {
                        wall_unix: 1_800_000_000,
                        monotonic: Duration::ZERO,
                    },
                )
                .expect_err("request must be unauthorized");
            assert_eq!(error.status, 401);
            assert_eq!(error.body, "{\"error\":\"unauthorized\"}");
        }

        let oversized = vec![b' '; 257];
        assert_eq!(
            monitor
                .authenticate_heartbeat(
                    &headers("wrong"),
                    &oversized,
                    Observation {
                        wall_unix: 1_800_000_000,
                        monotonic: Duration::ZERO
                    },
                )
                .expect_err("wrong token")
                .status,
            401
        );
        assert_eq!(
            monitor
                .authenticate_heartbeat(
                    &headers(TOKEN),
                    &oversized,
                    Observation {
                        wall_unix: 1_800_000_000,
                        monotonic: Duration::ZERO
                    },
                )
                .expect_err("valid token oversized")
                .status,
            413
        );
        assert!(decoded_status(&monitor).stores.iter().all(|store| {
            store.last_receipt_unix.is_none()
                && !store.halt_latch_pending
                && store.integrity == IntegrityState::Ok
        }));
    }

    #[test]
    fn strict_validation_and_status_authentication_have_no_side_effects() {
        let (_path, monitor, _clock) = new_monitor("strict-validation");
        for (content_type, request_body) in [
            ("text/plain", body(ID, "ok")),
            (
                "application/json",
                format!("{{\"version\":2,\"store_id\":\"{ID}\",\"checkpoint_status\":\"ok\"}}")
                    .into_bytes(),
            ),
            (
                "application/json",
                body(ID, "ok")
                    .iter()
                    .take(body(ID, "ok").len() - 1)
                    .chain(b",\"extra\":true}")
                    .copied()
                    .collect(),
            ),
            (
                "application/json",
                format!(
                    "{{\"version\":1,\"store_id\":\"{ID}\",\"checkpoint_status\":\"unknown\"}}"
                )
                .into_bytes(),
            ),
        ] {
            let mut request_headers = headers(TOKEN);
            request_headers[1].1 = content_type.to_string();
            let result = monitor.authenticate_heartbeat(
                &request_headers,
                &request_body,
                Observation {
                    wall_unix: 1_800_000_000,
                    monotonic: Duration::ZERO,
                },
            );
            assert!(result.is_err());
            if content_type != "application/json" || !request_body.is_empty() {
                assert_ne!(result.expect_err("invalid request").status, 200);
            }
        }
        assert_eq!(
            monitor
                .authenticate_status(&headers(READ_TOKEN))
                .expect("read token"),
            ()
        );
        assert_eq!(
            monitor
                .authenticate_status(&headers(TOKEN))
                .expect_err("heartbeat token")
                .status,
            401
        );
    }

    #[test]
    fn admission_registers_pending_halt_and_failure_without_moving_anchors() {
        let (_path, monitor, _clock) = new_monitor("pending");
        auth(&monitor, TOKEN, ID, "halted", 1).expect("halt authenticated");
        let halted = store_status(&monitor, ID);
        assert!(halted.halt_latch_pending);
        assert_eq!(halted.communication, CommunicationState::AwaitingFirst);
        assert!(!halted.healthy());
        auth(&monitor, TOKEN, ID, "failing", 2).expect("failure authenticated");
        let failing = store_status(&monitor, ID);
        assert!(failing.failing_report_pending);
        assert!(failing.halt_latch_pending);
    }

    #[test]
    fn persistence_orders_arrivals_and_preserves_newer_pending_failure() {
        let (_path, monitor, _clock) = new_monitor("ordering");
        let older = auth(&monitor, TOKEN, ID, "ok", 1).expect("older");
        let newer_failure = auth(&monitor, TOKEN, ID, "failing", 2).expect("newer failure");
        assert_eq!(monitor.persist_heartbeat(older).status, 200);
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::Healthy
        );
        assert!(store_status(&monitor, ID).failing_report_pending);
        assert_eq!(monitor.persist_heartbeat(newer_failure).status, 200);
        assert_eq!(
            store_status(&monitor, ID).integrity,
            IntegrityState::Failing
        );
        assert!(!store_status(&monitor, ID).failing_report_pending);

        let recovery = auth(&monitor, TOKEN, ID, "ok", 3).expect("recovery");
        monitor.persist_heartbeat(recovery);
        let older_halt = auth(&monitor, TOKEN, ID, "halted", 2).expect("older halt");
        assert_eq!(monitor.persist_heartbeat(older_halt).status, 200);
        let halted = store_status(&monitor, ID);
        assert_eq!(halted.integrity, IntegrityState::HaltedLatched);
        assert_eq!(halted.last_receipt_unix, Some(1_800_000_003));
    }

    #[test]
    fn duplicate_and_stale_ok_are_idempotent_noops() {
        let (_path, monitor, _clock) = new_monitor("duplicates");
        let current = auth(&monitor, TOKEN, ID, "ok", 5).expect("current");
        let duplicate = auth(&monitor, TOKEN, ID, "ok", 5).expect("equal duplicate");
        let stale = auth(&monitor, TOKEN, ID, "ok", 4).expect("stale");
        assert_eq!(monitor.persist_heartbeat(current).status, 200);
        assert_eq!(monitor.persist_heartbeat(duplicate).status, 200);
        assert_eq!(monitor.persist_heartbeat(stale).status, 200);
        assert_eq!(
            store_status(&monitor, ID).last_receipt_unix,
            Some(1_800_000_005)
        );
    }

    #[test]
    fn startup_deadline_remainders_expire_overdue_rows_and_cap_backward_steps() {
        let before_deadline = Observation {
            wall_unix: 189,
            monotonic: Duration::from_secs(7),
        };
        assert_eq!(
            remaining_deadline(Some(100), 90, before_deadline),
            Some(Duration::from_secs(8))
        );
        let exact = Observation {
            wall_unix: 190,
            ..before_deadline
        };
        assert_eq!(
            remaining_deadline(Some(100), 90, exact),
            Some(Duration::from_secs(7))
        );
        let overdue = Observation {
            wall_unix: 191,
            ..exact
        };
        assert_eq!(
            remaining_deadline(Some(100), 90, overdue),
            Some(Duration::from_secs(7))
        );
        let backward_step = Observation {
            wall_unix: 0,
            ..exact
        };
        assert_eq!(
            remaining_deadline(Some(100), 90, backward_step),
            Some(Duration::from_secs(97))
        );
    }

    #[test]
    fn rejected_newer_failure_does_not_suppress_an_older_in_flight_commit() {
        let (_path, monitor, _clock) = new_monitor("rejected-newer");
        let older = auth(&monitor, TOKEN, ID, "ok", 1).expect("older in-flight heartbeat");
        let newer = auth(&monitor, TOKEN, ID, "failing", 2).expect("newer failure");
        monitor
            .inner
            .lock()
            .expect("inner")
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_newer_heartbeat BEFORE UPDATE ON liveness_current
                 WHEN OLD.store_id = '0123456789abcdef0123456789abcdef'
                 BEGIN SELECT RAISE(ABORT, 'forced'); END;",
            )
            .expect("failure trigger");
        assert_eq!(monitor.persist_heartbeat(newer).status, 503);
        assert!(store_status(&monitor, ID).failing_report_pending);
        assert!(store_status(&monitor, ID).persistence_fault);
        monitor
            .inner
            .lock()
            .expect("inner")
            .conn
            .execute_batch("DROP TRIGGER reject_newer_heartbeat")
            .expect("drop failure trigger");

        assert_eq!(monitor.persist_heartbeat(older).status, 200);
        let after_older = store_status(&monitor, ID);
        assert_eq!(after_older.communication, CommunicationState::Healthy);
        assert_eq!(after_older.last_receipt_unix, Some(1_800_000_001));
        assert!(after_older.failing_report_pending);
        assert!(after_older.persistence_fault);
        assert!(!after_older.healthy());

        let retried = auth(&monitor, TOKEN, ID, "failing", 2).expect("retried failure");
        assert_eq!(monitor.persist_heartbeat(retried).status, 200);
        let resolved = store_status(&monitor, ID);
        assert_eq!(resolved.integrity, IntegrityState::Failing);
        assert_eq!(resolved.last_receipt_unix, Some(1_800_000_002));
        assert!(!resolved.failing_report_pending);
        assert!(!resolved.persistence_fault);
    }

    #[test]
    fn exact_monotonic_deadlines_do_not_depend_on_wall_time() {
        let (_path, monitor, clock) = new_monitor("deadlines");
        for (elapsed, expected) in [
            (89, CommunicationState::AwaitingFirst),
            (90, CommunicationState::NeverSeen),
        ] {
            clock.set(1_800_000_000, elapsed);
            monitor.evaluate_once().expect("evaluation");
            assert_eq!(store_status(&monitor, ID).communication, expected);
        }
        clock.set(1_800_000_000, 91);
        monitor.evaluate_once().expect("evaluation");
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::NeverSeen
        );

        clock.set(1_800_000_100, 100);
        let heartbeat = auth(&monitor, TOKEN, ID, "ok", 100).expect("heartbeat");
        monitor.persist_heartbeat(heartbeat);
        for elapsed in [189, 190] {
            clock.set(1_800_000_100, elapsed);
            monitor.evaluate_once().expect("healthy evaluation");
        }
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::Late
        );
    }

    #[test]
    fn clock_anomaly_boundary_and_non_upgrade_rules_hold() {
        let (_path, monitor, clock) = new_monitor("anomalies");
        let heartbeat = auth(&monitor, TOKEN, ID, "ok", 1).expect("heartbeat");
        monitor.persist_heartbeat(heartbeat);
        clock.set(1_800_000_006, 1);
        monitor.evaluate_once().expect("five second divergence");
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::Healthy
        );
        let (_second_path, second_monitor, second_clock) = new_monitor("anomaly-six");
        let heartbeat = auth(&second_monitor, TOKEN, ID, "ok", 1).expect("heartbeat");
        second_monitor.persist_heartbeat(heartbeat);
        second_clock.set(1_800_000_007, 1);
        second_monitor
            .evaluate_once()
            .expect("six second divergence");
        assert_eq!(
            store_status(&second_monitor, ID).communication,
            CommunicationState::Unverified
        );
        second_clock.set(1_800_000_007, 91);
        let clock = second_clock;
        let monitor = second_monitor;
        monitor.evaluate_once().expect("unverified deadline");
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::Late
        );
        clock.set(1_800_000_100, 90);
        monitor.evaluate_once().expect("late anomaly");
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::Late
        );
    }

    #[test]
    fn retired_rows_do_not_expire_or_affect_aggregate_fault() {
        let (_path, monitor, clock) = new_monitor("retired");
        clock.set(1_800_000_000, 1_000);
        monitor.evaluate_once().expect("evaluation");
        let retired = store_status(&monitor, RETIRED_ID);
        assert!(retired.retired);
        assert_eq!(retired.communication, CommunicationState::AwaitingFirst);
        assert!(!retired.persistence_fault);
    }

    #[test]
    fn authentication_does_not_wait_for_a_blocked_store_or_runtime_lock() {
        let (_path, monitor, _clock) = new_monitor("lock-order");
        let store_guard = monitor.inner.lock().expect("store lock");
        let blocked_monitor = Arc::clone(&monitor);
        let heartbeat = auth(&monitor, TOKEN, ID, "ok", 1).expect("heartbeat");
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).expect("started");
            blocked_monitor.persist_heartbeat(heartbeat)
        });
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker started");
        std::thread::sleep(Duration::from_millis(50));
        let third = Arc::clone(&monitor);
        let (auth_tx, auth_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = third.authenticate_heartbeat(
                &headers(TOKEN),
                &body(ID, "halted"),
                Observation {
                    wall_unix: 1_800_000_002,
                    monotonic: Duration::from_secs(2),
                },
            );
            auth_tx.send(result.map(|_| ())).expect("auth result");
        });
        auth_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("authentication must not block")
            .expect("authenticated");
        drop(store_guard);
        assert_eq!(worker.join().expect("worker").status, 200);
        assert_eq!(
            store_status(&monitor, ID).integrity,
            IntegrityState::HaltedLatched
        );
        assert!(!store_status(&monitor, ID).halt_latch_pending);
    }

    #[test]
    fn evaluator_fault_is_visible_and_only_complete_success_clears_it() {
        let (_path, monitor, clock) = new_monitor("evaluator-fault");
        monitor
            .inner
            .lock()
            .expect("inner")
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_task4_evaluation BEFORE INSERT ON liveness_transitions
                 BEGIN SELECT RAISE(ABORT, 'forced'); END;",
            )
            .expect("trigger");
        clock.set(1_800_000_000, 90);
        assert!(monitor.evaluate_once().is_err());
        let failed = decoded_status(&monitor);
        assert!(failed.persistence_fault);
        assert_eq!(failed.evaluator_last_run_unix, Some(1_800_000_000));
        assert_eq!(failed.evaluator_age_secs, Some(90));

        monitor
            .inner
            .lock()
            .expect("inner")
            .conn
            .execute_batch("DROP TRIGGER reject_task4_evaluation")
            .expect("drop trigger");
        clock.set(1_800_000_000, 91);
        monitor.evaluate_once().expect("complete successful pass");
        let recovered = decoded_status(&monitor);
        assert!(!recovered.persistence_fault);
        assert_eq!(recovered.evaluator_last_run_unix, Some(1_800_000_000));
        assert_eq!(recovered.evaluator_age_secs, Some(0));
        assert_eq!(
            store_status(&monitor, ID).communication,
            CommunicationState::NeverSeen
        );
    }

    #[test]
    fn persistence_fault_is_per_store_and_only_current_success_clears_it() {
        let (_path, monitor, _clock) = new_monitor("faults");
        let first = auth(&monitor, TOKEN, ID, "ok", 1).expect("first");
        monitor.persist_heartbeat(first);
        let halt = auth(&monitor, TOKEN, ID, "halted", 2).expect("halt");
        monitor
            .inner
            .lock()
            .expect("inner")
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_task4_heartbeat BEFORE UPDATE ON liveness_current
             WHEN OLD.store_id = '0123456789abcdef0123456789abcdef'
             BEGIN SELECT RAISE(ABORT, 'forced'); END;",
            )
            .expect("trigger");
        assert_eq!(monitor.persist_heartbeat(halt).status, 503);
        assert!(store_status(&monitor, ID).persistence_fault);
        assert!(decoded_status(&monitor).persistence_fault);
        assert!(!store_status(&monitor, OTHER_ID).persistence_fault);
        let other = auth(&monitor, OTHER_TOKEN, OTHER_ID, "ok", 3).expect("other store");
        assert_eq!(monitor.persist_heartbeat(other).status, 200);
        assert_eq!(
            store_status(&monitor, OTHER_ID).communication,
            CommunicationState::Healthy
        );
        assert!(!store_status(&monitor, OTHER_ID).persistence_fault);
        assert!(store_status(&monitor, ID).persistence_fault);
        assert!(store_status(&monitor, ID).halt_latch_pending);
        assert!(decoded_status(&monitor).persistence_fault);
        monitor
            .inner
            .lock()
            .expect("inner")
            .conn
            .execute_batch("DROP TRIGGER reject_task4_heartbeat")
            .expect("drop trigger");
        let stale = auth(&monitor, TOKEN, ID, "ok", 1).expect("stale");
        monitor.persist_heartbeat(stale);
        assert!(store_status(&monitor, ID).persistence_fault);
        let current = auth(&monitor, TOKEN, ID, "ok", 2).expect("current");
        monitor.persist_heartbeat(current);
        let recovered = store_status(&monitor, ID);
        assert!(!recovered.persistence_fault);
        assert!(!recovered.halt_latch_pending);
        assert_eq!(recovered.integrity, IntegrityState::HaltedLatched);
    }
}
