//! Process-local checkpoint health shared with the independent heartbeat task.

use crate::checkpoint::CheckpointStep;
use mirage_core::liveness::CheckpointLivenessStatus;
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
