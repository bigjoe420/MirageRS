//! Process-local checkpoint health shared with the independent heartbeat task.

use crate::checkpoint::{CheckpointStep, LivenessConfig};
use mirage_core::liveness::{
    valid_store_id, CheckpointLivenessStatus, HeartbeatRequest, LIVENESS_VERSION,
    MAX_HEARTBEAT_BODY_BYTES,
};
use reqwest::Client;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub trait MonotonicClock: Send + Sync + 'static {
    fn elapsed(&self) -> Duration;
}

struct SystemMonotonicClock {
    started: Instant,
}

impl MonotonicClock for SystemMonotonicClock {
    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

#[derive(Debug, Clone, Copy)]
struct CheckpointHealthInner {
    last_completed_cycle: Option<Duration>,
    last_cycle_succeeded: bool,
    checkpoint_exited: bool,
    halted: bool,
    revision: u64,
}

pub struct CheckpointHealth {
    inner: Mutex<CheckpointHealthInner>,
    clock: Arc<dyn MonotonicClock>,
    checkpoint_interval: Duration,
    urgent_tx: tokio::sync::watch::Sender<u64>,
}

impl CheckpointHealth {
    pub fn new(interval_secs: u64) -> Self {
        let clock: Arc<dyn MonotonicClock> = Arc::new(SystemMonotonicClock {
            started: Instant::now(),
        });
        Self::new_with_clock(interval_secs, clock)
    }

    pub fn new_with_clock(interval_secs: u64, clock: Arc<dyn MonotonicClock>) -> Self {
        let (urgent_tx, _) = tokio::sync::watch::channel(0);
        Self {
            inner: Mutex::new(CheckpointHealthInner {
                last_completed_cycle: None,
                last_cycle_succeeded: false,
                checkpoint_exited: false,
                halted: false,
                revision: 0,
            }),
            clock,
            checkpoint_interval: Duration::from_secs(interval_secs),
            urgent_tx,
        }
    }

    fn status_at(
        inner: &CheckpointHealthInner,
        elapsed: Duration,
        checkpoint_interval: Duration,
    ) -> CheckpointLivenessStatus {
        if inner.halted {
            return CheckpointLivenessStatus::Halted;
        }
        if inner.checkpoint_exited || !inner.last_cycle_succeeded {
            return CheckpointLivenessStatus::Failing;
        }
        let Some(last_completed) = inner.last_completed_cycle else {
            return CheckpointLivenessStatus::Failing;
        };
        if elapsed.saturating_sub(last_completed) >= checkpoint_interval + Duration::from_secs(30) {
            CheckpointLivenessStatus::Failing
        } else {
            CheckpointLivenessStatus::Ok
        }
    }

    fn notify(inner: &CheckpointHealthInner, sender: &tokio::sync::watch::Sender<u64>) {
        sender.send_replace(inner.revision);
    }

    pub fn note_cycle(&self, step: CheckpointStep) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = self.clock.elapsed();
        let was_ok =
            Self::status_at(&inner, now, self.checkpoint_interval) == CheckpointLivenessStatus::Ok;
        let entering_halt = matches!(step, CheckpointStep::Halted { .. }) && !inner.halted;
        if entering_halt {
            inner.halted = true;
            inner.revision = inner.revision.saturating_add(1);
        }
        inner.last_completed_cycle = Some(now);
        inner.last_cycle_succeeded = matches!(
            step,
            CheckpointStep::Unchanged { .. } | CheckpointStep::Witnessed { .. }
        );
        let now_ok =
            Self::status_at(&inner, now, self.checkpoint_interval) == CheckpointLivenessStatus::Ok;
        if now_ok && !was_ok {
            inner.revision = inner.revision.saturating_add(1);
        }
        if entering_halt || (now_ok && !was_ok) {
            Self::notify(&inner, &self.urgent_tx);
        }
    }

    pub fn note_snapshot_failure(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.last_cycle_succeeded = false;
        }
    }

    pub fn note_checkpoint_exit(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.checkpoint_exited = true;
            inner.revision = inner.revision.saturating_add(1);
            Self::notify(&inner, &self.urgent_tx);
        }
    }

    pub fn status(&self) -> CheckpointLivenessStatus {
        let Ok(inner) = self.inner.lock() else {
            return CheckpointLivenessStatus::Failing;
        };
        Self::status_at(&inner, self.clock.elapsed(), self.checkpoint_interval)
    }

    pub fn subscribe_urgent(&self) -> tokio::sync::watch::Receiver<u64> {
        self.urgent_tx.subscribe()
    }
}

pub(crate) struct CheckpointExitGuard {
    health: Arc<CheckpointHealth>,
}

impl CheckpointExitGuard {
    pub(crate) fn new(health: Arc<CheckpointHealth>) -> Self {
        Self { health }
    }
}

impl Drop for CheckpointExitGuard {
    fn drop(&mut self) {
        self.health.note_checkpoint_exit();
    }
}

struct HeartbeatFailureLog {
    note: Option<String>,
    at: Option<Instant>,
}

impl HeartbeatFailureLog {
    fn should_log(&self, note: &str, now: Instant) -> bool {
        self.note.as_deref() != Some(note)
            || self.at.is_none_or(|logged_at| {
                now.saturating_duration_since(logged_at) >= Duration::from_secs(60)
            })
    }
}

static HEARTBEAT_FAILURE_LOG: Mutex<HeartbeatFailureLog> = Mutex::new(HeartbeatFailureLog {
    note: None,
    at: None,
});

fn log_heartbeat_failure_throttled(note: &str) {
    let now = Instant::now();
    let Ok(mut state) = HEARTBEAT_FAILURE_LOG.lock() else {
        return;
    };
    if !state.should_log(note, now) {
        return;
    }
    eprintln!("mirage-server: {note}");
    state.note = Some(note.to_string());
    state.at = Some(now);
}

async fn read_store_identity(path: &Path) -> Result<String, String> {
    let path = path.to_path_buf();
    let store_id = tokio::task::spawn_blocking(move || {
        mirage_core::store::read_store_identity_read_only(&path)
    })
    .await
    .map_err(|_| "store identity read task failed".to_string())?
    .map_err(|_| {
        "could not read store identity without creating or migrating the database".to_string()
    })?;
    if !valid_store_id(&store_id) {
        return Err("database contained an invalid store identity".to_string());
    }
    Ok(store_id)
}

async fn consume_capped_empty_response(mut response: reqwest::Response) -> Result<(), String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_HEARTBEAT_BODY_BYTES as u64)
    {
        return Err("heartbeat witness response exceeded the size cap".to_string());
    }
    let mut received = 0_usize;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "heartbeat witness response could not be read".to_string())?
    {
        received = received.saturating_add(chunk.len());
        if received > MAX_HEARTBEAT_BODY_BYTES {
            return Err("heartbeat witness response exceeded the size cap".to_string());
        }
    }
    Ok(())
}

/// Send monitor-only heartbeats independently of MCP and checkpoint network I/O.
pub async fn run_heartbeat_sender(
    config: LivenessConfig,
    db_path: PathBuf,
    health: Arc<CheckpointHealth>,
) {
    let client = match Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(client) => client,
        Err(_) => {
            eprintln!("mirage-server: heartbeat client initialization failed");
            return;
        }
    };
    let mut ticker = tokio::time::interval(Duration::from_secs(config.interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut urgent = health.subscribe_urgent();
    let mut cached_store_id: Option<String> = None;
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            changed = urgent.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let store_id = match &cached_store_id {
            Some(store_id) => store_id.clone(),
            None => match read_store_identity(&db_path).await {
                Ok(store_id) => {
                    cached_store_id = Some(store_id.clone());
                    store_id
                }
                Err(error) => {
                    log_heartbeat_failure_throttled(&error);
                    continue;
                }
            },
        };
        let request = HeartbeatRequest {
            version: LIVENESS_VERSION,
            store_id,
            checkpoint_status: health.status(),
        };
        let response = client
            .post(config.heartbeat_url.clone())
            .bearer_auth(&config.heartbeat_token)
            .json(&request)
            .send()
            .await;
        match response {
            Ok(response) if response.status() == reqwest::StatusCode::OK => {
                if let Err(error) = consume_capped_empty_response(response).await {
                    log_heartbeat_failure_throttled(&error);
                }
            }
            Ok(response) => {
                log_heartbeat_failure_throttled(&format!(
                    "heartbeat witness returned HTTP {}",
                    response.status()
                ));
            }
            Err(_) => log_heartbeat_failure_throttled("heartbeat witness transport failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::CheckpointStep;
    use mirage_core::liveness::CheckpointLivenessStatus;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct ManualMonotonicClock {
        elapsed: Arc<Mutex<Duration>>,
    }

    impl ManualMonotonicClock {
        fn new() -> Self {
            Self {
                elapsed: Arc::new(Mutex::new(Duration::ZERO)),
            }
        }

        fn advance(&self, duration: Duration) {
            let mut elapsed = self.elapsed.lock().expect("clock");
            *elapsed += duration;
        }
    }

    impl MonotonicClock for ManualMonotonicClock {
        fn elapsed(&self) -> Duration {
            *self.elapsed.lock().expect("clock")
        }
    }

    #[test]
    fn heartbeat_failure_logging_throttles_only_unchanged_notes() {
        let now = Instant::now();
        let state = HeartbeatFailureLog {
            note: Some("same failure".to_string()),
            at: Some(now),
        };
        assert!(!state.should_log("same failure", now + Duration::from_secs(59)));
        assert!(state.should_log("different failure", now + Duration::from_secs(1)));
        assert!(state.should_log("same failure", now + Duration::from_secs(60)));
    }

    #[test]
    fn checkpoint_health_maps_steps_and_exact_staleness() {
        let clock = ManualMonotonicClock::new();
        let health = CheckpointHealth::new_with_clock(86_400, Arc::new(clock.clone()));
        clock.advance(Duration::from_secs(86_429));
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
        health.note_cycle(CheckpointStep::Unchanged { head_rowid: 7 });
        assert_eq!(health.status(), CheckpointLivenessStatus::Ok);
        clock.advance(Duration::from_secs(86_429));
        assert_eq!(health.status(), CheckpointLivenessStatus::Ok);
        clock.advance(Duration::from_secs(1));
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
    }

    #[test]
    fn checkpoint_health_failures_recover_only_after_success() {
        let clock = ManualMonotonicClock::new();
        let health = CheckpointHealth::new_with_clock(30, Arc::new(clock));
        health.note_snapshot_failure();
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
        health.note_cycle(CheckpointStep::Unwitnessed {
            reason: "witness unavailable".to_string(),
        });
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
        health.note_cycle(CheckpointStep::Witnessed {
            checkpoint_seq: 1,
            head_rowid: 10,
        });
        assert_eq!(health.status(), CheckpointLivenessStatus::Ok);
        health.note_checkpoint_exit();
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
        health.note_cycle(CheckpointStep::Unchanged { head_rowid: 10 });
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);
    }

    #[test]
    fn checkpoint_health_halt_is_sticky_over_every_later_event() {
        let clock = ManualMonotonicClock::new();
        let health = CheckpointHealth::new_with_clock(5, Arc::new(clock.clone()));
        health.note_cycle(CheckpointStep::Halted {
            reason: "divergence".to_string(),
        });
        assert_eq!(health.status(), CheckpointLivenessStatus::Halted);
        health.note_snapshot_failure();
        assert_eq!(health.status(), CheckpointLivenessStatus::Halted);
        health.note_cycle(CheckpointStep::Unwitnessed {
            reason: "later failure".to_string(),
        });
        assert_eq!(health.status(), CheckpointLivenessStatus::Halted);
        health.note_cycle(CheckpointStep::Witnessed {
            checkpoint_seq: 1,
            head_rowid: 1,
        });
        clock.advance(Duration::from_secs(1_000));
        health.note_checkpoint_exit();
        assert_eq!(health.status(), CheckpointLivenessStatus::Halted);
    }

    #[test]
    fn checkpoint_health_exit_guard_handles_panic_and_preserves_halt() {
        let health = Arc::new(CheckpointHealth::new_with_clock(
            30,
            Arc::new(ManualMonotonicClock::new()),
        ));
        health.note_cycle(CheckpointStep::Unchanged { head_rowid: 1 });
        let panic_health = Arc::clone(&health);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = CheckpointExitGuard::new(panic_health);
            panic!("intentional exit-guard test panic");
        }));
        assert!(result.is_err());
        assert_eq!(health.status(), CheckpointLivenessStatus::Failing);

        let halted = Arc::new(CheckpointHealth::new_with_clock(
            30,
            Arc::new(ManualMonotonicClock::new()),
        ));
        halted.note_cycle(CheckpointStep::Halted {
            reason: "divergence".to_string(),
        });
        drop(CheckpointExitGuard::new(Arc::clone(&halted)));
        assert_eq!(halted.status(), CheckpointLivenessStatus::Halted);
    }

    #[test]
    fn checkpoint_health_watch_coalesces_urgent_revisions() {
        let health = CheckpointHealth::new_with_clock(30, Arc::new(ManualMonotonicClock::new()));
        let receiver = health.subscribe_urgent();
        assert_eq!(*receiver.borrow(), 0);
        health.note_cycle(CheckpointStep::Halted {
            reason: "divergence".to_string(),
        });
        health.note_snapshot_failure();
        health.note_checkpoint_exit();
        assert_eq!(*receiver.borrow(), 2);
    }
}
