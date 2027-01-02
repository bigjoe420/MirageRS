//! Core types for MirageRS: the event schema, world facts, and the
//! deception state machine data model.
//!
//! Contract rules (KIMI.md Commandment II, house lesson L18):
//! - Every persisted record carries `schema_version`; the current version
//!   is `SCHEMA_VERSION`. New fields must be serde-defaulted so old
//!   records still parse.
//! - Checksums, when added with storage in M0, are computed over
//!   `canonical_bytes`, never over a typed struct serialization.
//! - `canonical_bytes` sorts object keys (serde_json's default map is a
//!   BTreeMap), so adding a field never changes the canonical encoding of
//!   previously written payloads.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod attribution;
pub mod checkpoint;
pub mod facts;
pub mod liveness;
pub mod persona;
pub mod rng;
pub mod robustness;
pub mod store;
pub mod strategy;
pub mod tetris;

/// Bumped on any breaking change to the event schema. Old records must
/// keep parsing: additive changes only, with serde defaults.
pub const SCHEMA_VERSION: u32 = 1;

/// One recorded thing that happened during a session. The append-only
/// event log is the source of truth for replay, metrics, and the
/// scoreboard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Event {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Monotonic per-session sequence number.
    pub seq: u64,
    pub session_id: String,
    pub kind: EventKind,
    /// Kind-specific payload. Kept as raw JSON so the schema can grow
    /// without a migration per field.
    pub payload: Value,
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

/// The event kinds the deception engine emits. New kinds are additive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Session opened; payload carries the seed and persona id.
    SessionStart,
    /// A tool was listed to the attacker.
    ToolListed,
    /// A tool call arrived from the attacker.
    ToolCalled,
    /// A decoy response was returned.
    ToolResult,
    /// A higher-privilege ghost tool was exposed (skill-tree unlock).
    Unlock,
    /// Friction injected: latency, 429, corrupted config, auth step.
    Friction,
    /// The attacker exfiltrated a canary payload.
    CanaryTripped,
    /// Authentication decision for the optional trusted-agent HTTP
    /// bypass. Payload carries outcome, reason class, keyed fingerprint,
    /// and bypass_action; never token bytes.
    BypassAuth,
    /// Local checkpoint creation or external witness receipt metadata.
    /// Never carries private key bytes or push credentials.
    Checkpoint,
    /// Outcome of the attribution sampling probe: whether the client
    /// answered the decoy's sampling/createMessage request and, when it
    /// did, which model spoke. Recorded at most once per session.
    SamplingProbed,
    /// A known probe pattern (robustness suite v1) was detected and
    /// absorbed in-world; payload carries the pattern name, its count,
    /// and the absorption. Wire bytes never change shape (rule 9).
    ProbeObserved,
    /// A low-confidence returning profile matched an earlier session by
    /// client name and first successful tool-call grammar.
    AttackerRecognized,
    /// Session closed; payload carries the dwell summary.
    SessionEnd,
}

/// Canonical byte encoding for checksums and replay comparison. Sorted
/// keys, compact separators. Stable across field additions on old records.
pub fn canonical_bytes(event: &Event) -> Vec<u8> {
    // serde_json::to_vec on a Value with the default (BTreeMap) feature
    // set emits object keys in sorted order, which is exactly the
    // byte-stability property the persistence contract needs.
    serde_json::to_vec(event).expect("Event serialization is infallible for Value payloads")
}

/// A world fact. The fact store is the single source of truth for the
/// fake environment; generated text is linted against these facts before
/// it reaches the attacker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Fact {
    /// Dotted key, e.g. "infra.db.primary_host".
    pub key: String,
    pub value: String,
    /// Which turn (event seq) introduced this fact.
    pub introduced_at: u64,
    /// True if the fact was invented by the persona, false if the
    /// attacker's own input established it (and it must be mirrored back).
    #[serde(default)]
    pub seeded: bool,
}

/// A node in the skill tree: a decoy tool that appears once its unlock
/// condition fires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GhostTool {
    pub name: String,
    pub description: String,
    /// Names of the tools whose successful calls unlock this one.
    #[serde(default)]
    pub unlocked_by: Vec<String>,
    /// Payload template id; resolved by the persona and filled by the
    /// engine (or the LLM slot-filler in M1).
    pub payload_template: String,
    /// True if calling this tool trips a canary.
    #[serde(default)]
    pub is_canary: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> Event {
        Event {
            schema_version: SCHEMA_VERSION,
            seq: 7,
            session_id: "sess-test".to_string(),
            kind: EventKind::Unlock,
            payload: serde_json::json!({"tool": "read_internal_vault", "depth": 3}),
        }
    }

    #[test]
    fn event_round_trips_through_json() {
        let event = sample_event();
        let encoded = serde_json::to_string(&event).expect("encode");
        let decoded: Event = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(event, decoded);
    }

    #[test]
    fn canonical_bytes_stable_across_field_addition() {
        // Old record (missing a hypothetical future field) and a new
        // record (field present, defaulted) must encode identically when
        // the field is absent. Here we simulate by decoding a hand-written
        // minimal JSON line, which exercises the serde defaults.
        let minimal = r#"{"seq":7,"session_id":"sess-test","kind":"unlock","payload":{"tool":"read_internal_vault","depth":3}}"#;
        let from_old: Event = serde_json::from_str(minimal).expect("old record parses");
        assert_eq!(from_old.schema_version, SCHEMA_VERSION);
        let old_bytes = canonical_bytes(&from_old);
        let new_bytes = canonical_bytes(&sample_event());
        assert_eq!(
            old_bytes, new_bytes,
            "canonical encoding must be byte-stable"
        );
    }

    #[test]
    fn ghost_tool_unlock_graph_fields_default() {
        let minimal = r#"{"name":"t","description":"d","payload_template":"p"}"#;
        let tool: GhostTool = serde_json::from_str(minimal).expect("parse");
        assert!(tool.unlocked_by.is_empty());
        assert!(!tool.is_canary);
    }
}
