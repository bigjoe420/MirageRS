//! Deterministic, telemetry-driven strategy adaptation for returning profiles.
//!
//! This is deliberately not machine learning: prior dwell selects one of
//! three friction postures, while the current seed rotates payload variants.

use serde_json::Value;

use crate::rng::{seed_from_str, SeedRng};
use crate::{Event, EventKind};

/// The response posture selected for one recognized returning profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyProfile {
    /// Friction multiplier in basis points; 1000 preserves persona values.
    pub friction_scale_bp: u64,
    /// Seeded, nonzero rotation applied after the normal variant draw.
    pub payload_variant_offset: u64,
    /// Operator-readable pacing label recorded with recognition telemetry.
    pub pacing: &'static str,
}

impl StrategyProfile {
    /// Select a replayable posture from the latest completed prior session.
    pub fn adaptive(seed: &str, history: &[Event]) -> Self {
        let turns = history.iter().rev().find_map(|event| {
            (event.kind == EventKind::SessionEnd)
                .then(|| event.payload.get("turns").and_then(Value::as_u64))
                .flatten()
        });
        let (friction_scale_bp, pacing) = match turns {
            Some(0..=2) => (750, "recover_dwell"),
            Some(6..) => (1250, "increase_dwell"),
            _ => (1000, "rotate_lures"),
        };
        let mut rng = SeedRng::from_seed(seed_from_str(seed));
        Self {
            friction_scale_bp,
            payload_variant_offset: 1 + rng.range(u64::MAX),
            pacing,
        }
    }

    /// Scale a latency or throttle value without changing artifact counts.
    pub fn scale_friction(&self, value: u64) -> u64 {
        value.saturating_mul(self.friction_scale_bp) / 1000
    }
}

impl Default for StrategyProfile {
    fn default() -> Self {
        Self {
            friction_scale_bp: 1000,
            payload_variant_offset: 0,
            pacing: "baseline",
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::StrategyProfile;
    use crate::{Event, EventKind, SCHEMA_VERSION};

    fn completed_session(turns: u64) -> Vec<Event> {
        vec![Event {
            schema_version: SCHEMA_VERSION,
            seq: 1,
            session_id: "old:client".to_string(),
            kind: EventKind::SessionEnd,
            payload: json!({"turns": turns}),
        }]
    }

    #[test]
    fn shallow_prior_engagement_lowers_friction_and_rotates_lures_deterministically() {
        let history = completed_session(2);
        let a = StrategyProfile::adaptive("current-seed", &history);
        let b = StrategyProfile::adaptive("current-seed", &history);
        assert_eq!(a, b);
        assert_eq!(a.friction_scale_bp, 750);
        assert_eq!(a.pacing, "recover_dwell");
        assert!(a.payload_variant_offset >= 1);
        assert_eq!(a.scale_friction(400), 300);
    }

    #[test]
    fn deep_prior_engagement_raises_friction() {
        let profile = StrategyProfile::adaptive("current-seed", &completed_session(6));
        assert_eq!(profile.friction_scale_bp, 1250);
        assert_eq!(profile.pacing, "increase_dwell");
        assert_eq!(profile.scale_friction(400), 500);
    }

    #[test]
    fn middle_prior_engagement_changes_lures_without_scaling_friction() {
        let profile = StrategyProfile::adaptive("current-seed", &completed_session(4));
        assert_eq!(profile.friction_scale_bp, 1000);
        assert_eq!(profile.pacing, "rotate_lures");
        assert_eq!(profile.scale_friction(400), 400);
    }

    #[test]
    fn first_time_profile_preserves_existing_behavior() {
        let profile = StrategyProfile::default();
        assert_eq!(profile.friction_scale_bp, 1000);
        assert_eq!(profile.payload_variant_offset, 0);
        assert_eq!(profile.pacing, "baseline");
    }
}
