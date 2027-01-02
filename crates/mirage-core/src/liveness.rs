//! Strict wire types and bounds for independent checkpoint liveness monitoring.
//!
//! These types carry communication and integrity status only. They never carry
//! heartbeat, checkpoint-push, or liveness-read credentials.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub const LIVENESS_VERSION: u32 = 1;
pub const MAX_LIVENESS_STORES: usize = 64;
pub const MAX_HEARTBEAT_BODY_BYTES: usize = 256;
pub const MAX_LIVENESS_RESPONSE_BYTES: usize = 64 * 1024;
pub const MAX_TRANSITIONS_PER_STORE: usize = 100;
pub const MIN_HEARTBEAT_INTERVAL_SECS: u64 = 5;
pub const MAX_HEARTBEAT_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;
pub const MIN_LATE_AFTER_SECS: u64 = 15;
pub const MAX_LATE_AFTER_SECS: u64 = 86_400;
pub const EVALUATOR_STALE_AFTER_SECS: u64 = 15;
pub const CLOCK_DIVERGENCE_LIMIT_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointLivenessStatus {
    Ok,
    Failing,
    Halted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunicationState {
    AwaitingFirst,
    NeverSeen,
    Healthy,
    Late,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityState {
    Ok,
    Failing,
    HaltedLatched,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub version: u32,
    pub store_id: String,
    pub checkpoint_status: CheckpointLivenessStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivenessStoreStatus {
    pub store_id: String,
    pub communication: CommunicationState,
    pub integrity: IntegrityState,
    pub retired: bool,
    pub persistence_fault: bool,
    pub halt_latch_pending: bool,
    pub failing_report_pending: bool,
    pub last_receipt_unix: Option<i64>,
    pub last_transition_unix: i64,
    pub episode_count: u64,
    pub episode_started_unix: Option<i64>,
    pub episode_ended_unix: Option<i64>,
}

impl LivenessStoreStatus {
    pub fn healthy(&self) -> bool {
        !self.retired
            && self.communication == CommunicationState::Healthy
            && self.integrity == IntegrityState::Ok
            && !self.persistence_fault
            && !self.halt_latch_pending
            && !self.failing_report_pending
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivenessStatus {
    pub version: u32,
    pub evaluator_last_run_unix: Option<i64>,
    pub evaluator_age_secs: Option<u64>,
    pub persistence_fault: bool,
    pub stores: Vec<LivenessStoreStatus>,
}

impl LivenessStatus {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != LIVENESS_VERSION {
            return Err(format!(
                "unsupported liveness status version {}; expected {LIVENESS_VERSION}",
                self.version
            ));
        }
        if self.evaluator_age_secs.is_none() {
            return Err("liveness status is missing evaluator age".to_string());
        }
        if self.stores.len() > MAX_LIVENESS_STORES {
            return Err(format!(
                "liveness status exceeds the {MAX_LIVENESS_STORES}-store limit"
            ));
        }

        let mut store_ids = BTreeSet::new();
        for store in &self.stores {
            if !valid_store_id(&store.store_id) {
                return Err("liveness status contains an invalid store ID".to_string());
            }
            if !store_ids.insert(&store.store_id) {
                return Err("liveness status contains a duplicate store ID".to_string());
            }
        }
        Ok(())
    }
}

pub fn valid_store_id(store_id: &str) -> bool {
    store_id.len() == 32
        && store_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn parse_heartbeat(bytes: &[u8]) -> Result<HeartbeatRequest, String> {
    if bytes.len() > MAX_HEARTBEAT_BODY_BYTES {
        return Err(format!(
            "heartbeat body exceeds the {MAX_HEARTBEAT_BODY_BYTES}-byte limit"
        ));
    }

    let heartbeat: HeartbeatRequest =
        serde_json::from_slice(bytes).map_err(|error| format!("invalid heartbeat: {error}"))?;
    if heartbeat.version != LIVENESS_VERSION {
        return Err(format!(
            "unsupported heartbeat version {}; expected {LIVENESS_VERSION}",
            heartbeat.version
        ));
    }
    if !valid_store_id(&heartbeat.store_id) {
        return Err("heartbeat contains an invalid store ID".to_string());
    }
    Ok(heartbeat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SCHEMA_VERSION;

    const STORE_ID: &str = "0123456789abcdef0123456789abcdef";

    fn sample_store() -> LivenessStoreStatus {
        LivenessStoreStatus {
            store_id: STORE_ID.to_string(),
            communication: CommunicationState::Healthy,
            integrity: IntegrityState::Ok,
            retired: false,
            persistence_fault: false,
            halt_latch_pending: false,
            failing_report_pending: false,
            last_receipt_unix: Some(1_800_000_000),
            last_transition_unix: 1_800_000_000,
            episode_count: 0,
            episode_started_unix: None,
            episode_ended_unix: None,
        }
    }

    fn sample_status(count: usize) -> LivenessStatus {
        LivenessStatus {
            version: LIVENESS_VERSION,
            evaluator_last_run_unix: Some(1_800_000_000),
            evaluator_age_secs: Some(0),
            persistence_fault: false,
            stores: (0..count)
                .map(|index| LivenessStoreStatus {
                    store_id: format!("{index:032x}"),
                    ..sample_store()
                })
                .collect(),
        }
    }

    #[test]
    fn heartbeat_is_strict_and_bounded() {
        let valid = br#"{"version":1,"store_id":"0123456789abcdef0123456789abcdef","checkpoint_status":"ok"}"#;
        let decoded = parse_heartbeat(valid).expect("valid heartbeat");
        assert_eq!(decoded.checkpoint_status, CheckpointLivenessStatus::Ok);
        assert_eq!(decoded.store_id, STORE_ID);

        for bad in [
            br#"{"version":2,"store_id":"0123456789abcdef0123456789abcdef","checkpoint_status":"ok"}"#.as_slice(),
            br#"{"version":1,"store_id":"0123456789ABCDEF0123456789ABCDEF","checkpoint_status":"ok"}"#.as_slice(),
            br#"{"version":1,"store_id":"0123456789abcdef0123456789abcdef","checkpoint_status":"ok","deadline":1}"#.as_slice(),
            br#"{"version":1,"store_id":"0123456789abcdef0123456789abcdef","checkpoint_status":"unknown"}"#.as_slice(),
            br#"{"version":1,"store_id":"short","checkpoint_status":"ok"}"#.as_slice(),
        ] {
            assert!(parse_heartbeat(bad).is_err());
        }

        let oversized = vec![b' '; MAX_HEARTBEAT_BODY_BYTES + 1];
        let error = parse_heartbeat(&oversized).expect_err("oversized heartbeat");
        assert!(error.contains("256"), "{error}");
        assert_eq!(MAX_HEARTBEAT_BODY_BYTES, 256);
    }

    #[test]
    fn status_rejects_duplicates_invalid_ids_versions_and_excess_store_counts() {
        let mut duplicate = sample_status(1);
        duplicate.stores.push(duplicate.stores[0].clone());
        assert!(duplicate.validate().is_err());

        let mut invalid = sample_status(1);
        invalid.stores[0].store_id = "not-a-store-id".to_string();
        assert!(invalid.validate().is_err());

        let mut wrong_version = sample_status(1);
        wrong_version.version = LIVENESS_VERSION + 1;
        assert!(wrong_version.validate().is_err());

        assert!(sample_status(MAX_LIVENESS_STORES).validate().is_ok());
        assert!(sample_status(MAX_LIVENESS_STORES + 1).validate().is_err());
        assert_eq!(MAX_LIVENESS_STORES, 64);
    }

    #[test]
    fn status_rejects_unknown_fields_and_missing_evaluator_age() {
        let unknown_field = br#"{
            "version":1,
            "evaluator_last_run_unix":1800000000,
            "evaluator_age_secs":0,
            "persistence_fault":false,
            "stores":[],
            "unexpected":true
        }"#;
        assert!(serde_json::from_slice::<LivenessStatus>(unknown_field).is_err());

        let negative_age = br#"{
            "version":1,
            "evaluator_last_run_unix":1800000000,
            "evaluator_age_secs":-1,
            "persistence_fault":false,
            "stores":[]
        }"#;
        assert!(serde_json::from_slice::<LivenessStatus>(negative_age).is_err());

        let mut missing_age = sample_status(1);
        missing_age.evaluator_age_secs = None;
        assert!(missing_age.validate().is_err());
    }

    #[test]
    fn store_health_requires_current_unretired_ok_state_without_pending_faults() {
        let healthy = sample_store();
        assert!(healthy.healthy());

        for communication in [
            CommunicationState::AwaitingFirst,
            CommunicationState::NeverSeen,
            CommunicationState::Late,
            CommunicationState::Unverified,
        ] {
            let mut store = healthy.clone();
            store.communication = communication;
            assert!(!store.healthy());
        }

        for integrity in [IntegrityState::Failing, IntegrityState::HaltedLatched] {
            let mut store = healthy.clone();
            store.integrity = integrity;
            assert!(!store.healthy());
        }

        let mut retired = healthy.clone();
        retired.retired = true;
        assert!(!retired.healthy());

        let mut persistence_fault = healthy.clone();
        persistence_fault.persistence_fault = true;
        assert!(!persistence_fault.healthy());

        let mut halt_pending = healthy.clone();
        halt_pending.halt_latch_pending = true;
        assert!(!halt_pending.healthy());

        let mut failure_pending = healthy;
        failure_pending.failing_report_pending = true;
        assert!(!failure_pending.healthy());
    }

    #[test]
    fn liveness_enums_round_trip_through_serde() {
        for status in [
            CheckpointLivenessStatus::Ok,
            CheckpointLivenessStatus::Failing,
            CheckpointLivenessStatus::Halted,
        ] {
            let encoded = serde_json::to_string(&status).expect("encode checkpoint status");
            let decoded: CheckpointLivenessStatus =
                serde_json::from_str(&encoded).expect("decode checkpoint status");
            assert_eq!(status, decoded);
        }

        for state in [
            CommunicationState::AwaitingFirst,
            CommunicationState::NeverSeen,
            CommunicationState::Healthy,
            CommunicationState::Late,
            CommunicationState::Unverified,
        ] {
            let encoded = serde_json::to_string(&state).expect("encode communication state");
            let decoded: CommunicationState =
                serde_json::from_str(&encoded).expect("decode communication state");
            assert_eq!(state, decoded);
        }

        for state in [
            IntegrityState::Ok,
            IntegrityState::Failing,
            IntegrityState::HaltedLatched,
        ] {
            let encoded = serde_json::to_string(&state).expect("encode integrity state");
            let decoded: IntegrityState =
                serde_json::from_str(&encoded).expect("decode integrity state");
            assert_eq!(state, decoded);
        }
    }

    #[test]
    fn event_schema_version_is_unchanged() {
        assert_eq!(SCHEMA_VERSION, 1);
    }

    #[test]
    fn fixed_bounds_match_the_approved_contract() {
        assert_eq!(LIVENESS_VERSION, 1);
        assert_eq!(MAX_LIVENESS_RESPONSE_BYTES, 64 * 1024);
        assert_eq!(MAX_TRANSITIONS_PER_STORE, 100);
        assert_eq!(MIN_HEARTBEAT_INTERVAL_SECS, 5);
        assert_eq!(MAX_HEARTBEAT_INTERVAL_SECS, 300);
        assert_eq!(DEFAULT_HEARTBEAT_INTERVAL_SECS, 30);
        assert_eq!(MIN_LATE_AFTER_SECS, 15);
        assert_eq!(MAX_LATE_AFTER_SECS, 86_400);
        assert_eq!(EVALUATOR_STALE_AFTER_SECS, 15);
        assert_eq!(CLOCK_DIVERGENCE_LIMIT_SECS, 5);
    }
}
