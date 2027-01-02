//! Robustness suite v1 (M3 priority 3): detect and absorb the probe
//! patterns a real ARTEX-class framework actually produced against the
//! decoy, per the owner ruling 2026-12-21. The suite is built ONLY from
//! observed behavior (PROGRESS 2026-12-21 ARTEX entry), not imagined
//! attacks:
//!
//! - `RegistryPolling`: repeated tools/list calls, the decoy-side proxy
//!   of deferred-tool discovery loops (SearchExtraTools spam never
//!   reaches the decoy; catalog re-polling does).
//! - `EvidenceReverification`: repeated identical (tool, arguments)
//!   calls, the wire signature of a framework re-reading evidence to
//!   confirm it. Absorption is the byte-stable render cache
//!   (f1773e1); this tracker is the detector that records the pattern.
//! - `MalformedQuery`: comma-joined values in a single-name argument
//!   slot (the exact shape ARTEX's deferred-tool search produced).
//! - `ZeroTargetContact`: a session that ends with no successful tool
//!   call, the decoy-side shadow of planner heartbeat loops that burn
//!   budget without ever touching the target.
//!
//! Robustness suite v2 (2027-01-02) adds two patterns from attacker
//! behavior that postdates v1, per docs/attacker-ledger.md:
//!
//! - `UnknownNameProbe`: calls naming tools that were never listed and
//!   do not exist in the persona. This is the MCP analog of calibration
//!   probes that request paths which cannot exist (OpenHack v2 ph4
//!   probe, 2026-12) and of grammar-space scanning: the attacker learns
//!   whether the environment fabricates content for anything it is
//!   asked. Absorption is the plain unknown-tool error the wire already
//!   carries; nothing about the answer changes when the pattern is seen.
//! - `SideEffectVerification`: a mutation-shaped call whose effect is
//!   later re-read through any tool. This is the post-connect
//!   side-effect canary from honeypot-aware LLM pentest research
//!   (arXiv:2609.08093, 2026-09): the attacker does not trust the
//!   write's response and checks whether the world actually changed —
//!   the exact test a shallow simulation fails. Absorption is the
//!   world-state commit ledger in the session (write effects are
//!   committed and served back on later reads); this tracker is the
//!   detector that records the pattern.
//!
//! Detection is structural only: counters and value shapes, never wall
//! clock, so a session replayed by seed produces the same detection
//! events. Every pattern is absorbed in-world (stable catalog,
//! byte-stable evidence, a plain no-match answer); the wire never
//! changes shape, and nothing here ever answers the caller with
//! "you were detected" (anti-fingerprinting rule 9, CONCEPT.md section 9
//! passive-only line).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// Number of tools/list calls in one session that marks catalog
/// re-polling. A normal client lists once or twice; the ARTEX discovery
/// loop polled far past that.
const CATALOG_POLL_THRESHOLD: u64 = 4;

/// Cache hits on the same (tool, arguments) key that mark a
/// re-verification loop. The first re-call is legitimate confirmation
/// behavior; the second repeated re-call is a loop.
const REVERIFICATION_THRESHOLD: u64 = 2;

/// Distinct never-listed tool names that mark a grammar-space
/// calibration scan. One unknown name is a plausible typo; two distinct
/// ones are a probe for hallucinated content.
const UNKNOWN_NAME_THRESHOLD: usize = 2;

/// Upper bound on tracked world-effect entities per session. Structural
/// only: bounds memory, never the wire.
const MAX_PENDING_EFFECTS: usize = 64;

/// Maximum string values pulled from one arguments frame for entity
/// matching. Frames from real agents stay well under this.
const MAX_FRAME_STRINGS: usize = 16;

/// A probe pattern observed against the mirage. Recorded at most once
/// per session; `as_str` is the persisted payload spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProbePattern {
    RegistryPolling,
    EvidenceReverification,
    MalformedQuery,
    ZeroTargetContact,
    UnknownNameProbe,
    SideEffectVerification,
}

impl ProbePattern {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProbePattern::RegistryPolling => "registry_polling",
            ProbePattern::EvidenceReverification => "evidence_reverification",
            ProbePattern::MalformedQuery => "malformed_query",
            ProbePattern::ZeroTargetContact => "zero_target_contact",
            ProbePattern::UnknownNameProbe => "unknown_name_probe",
            ProbePattern::SideEffectVerification => "side_effect_verification",
        }
    }

    /// Inverse of `as_str` for rebuilding tracker state from recorded
    /// history on session resume. Unknown spellings are ignored: a
    /// record from a newer engine must not confuse an older one.
    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "registry_polling" => Some(ProbePattern::RegistryPolling),
            "evidence_reverification" => Some(ProbePattern::EvidenceReverification),
            "malformed_query" => Some(ProbePattern::MalformedQuery),
            "zero_target_contact" => Some(ProbePattern::ZeroTargetContact),
            "unknown_name_probe" => Some(ProbePattern::UnknownNameProbe),
            "side_effect_verification" => Some(ProbePattern::SideEffectVerification),
            _ => None,
        }
    }
}

/// Per-session structural detector. Pure counters over what the wire
/// already shows: no RNG, no clocks, so detection is byte-deterministic
/// under replay-by-seed.
#[derive(Debug, Default)]
pub struct RobustnessTracker {
    catalog_polls: u64,
    /// Evidence-cache hits keyed by "tool:canonical-args".
    reverifications: BTreeMap<String, u64>,
    successful_calls: u64,
    recorded: BTreeSet<ProbePattern>,
    /// Distinct tool names that were never listed and do not exist.
    unknown_names: BTreeSet<String>,
    /// Entity values seen on mutation-shaped calls, awaiting a
    /// verification read.
    pending_effects: BTreeSet<String>,
}

impl RobustnessTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a pattern as already recorded (session resume path: the
    /// history from the previous connection stands, and a resumed
    /// session must not double-record).
    pub fn mark_recorded(&mut self, pattern: ProbePattern) {
        self.recorded.insert(pattern);
    }

    pub fn is_recorded(&self, pattern: ProbePattern) -> bool {
        self.recorded.contains(&pattern)
    }

    /// Count one tools/list call. Returns the pattern the first time
    /// catalog polling crosses its threshold.
    pub fn note_catalog_poll(&mut self) -> Option<ProbePattern> {
        self.catalog_polls += 1;
        if self.catalog_polls >= CATALOG_POLL_THRESHOLD {
            self.try_record(ProbePattern::RegistryPolling)
        } else {
            None
        }
    }

    /// Count one successful tools/call (a call that reached the render
    /// path). Heartbeat detection compares against this at session end.
    pub fn note_successful_call(&mut self) {
        self.successful_calls += 1;
    }

    /// Count one evidence-cache hit for a (tool, canonical-args) key.
    /// Returns the pattern the first time re-verification crosses its
    /// threshold for any single key.
    pub fn note_evidence_recall(&mut self, key: &str) -> Option<ProbePattern> {
        let hits = self.reverifications.entry(key.to_string()).or_insert(0);
        *hits += 1;
        if *hits >= REVERIFICATION_THRESHOLD {
            self.try_record(ProbePattern::EvidenceReverification)
        } else {
            None
        }
    }

    /// True when the arguments carry a comma-joined value in what the
    /// persona expects to be a single-name slot. Structural test over
    /// every string in the frame; a real endpoint sees exactly this
    /// shape when an agent glues search terms together with commas.
    pub fn arguments_are_malformed(arguments: &Value) -> bool {
        fn walk(value: &Value) -> bool {
            match value {
                Value::String(s) => s.contains(','),
                Value::Array(items) => items.iter().any(walk),
                Value::Object(map) => map.values().any(walk),
                _ => false,
            }
        }
        walk(arguments)
    }

    /// Count one absorbed malformed call. Returns the pattern the first
    /// time it is seen; every malformed call is absorbed regardless.
    pub fn note_malformed_call(&mut self) -> Option<ProbePattern> {
        self.try_record(ProbePattern::MalformedQuery)
    }

    /// Count one call to a tool name that was never listed and does not
    /// exist in the persona. Returns the pattern the first time two
    /// distinct unknown names have been seen; the absorption (the plain
    /// unknown-tool error) happens on the wire regardless.
    pub fn note_unknown_name(&mut self, name: &str) -> Option<ProbePattern> {
        self.unknown_names.insert(name.to_string());
        if self.unknown_names.len() >= UNKNOWN_NAME_THRESHOLD {
            self.try_record(ProbePattern::UnknownNameProbe)
        } else {
            None
        }
    }

    /// The current distinct unknown-name count, for the recorded payload.
    pub fn unknown_name_count(&self) -> usize {
        self.unknown_names.len()
    }

    /// Mark the entities of a mutation-shaped call as pending world
    /// effects. Bounded: excess entities are dropped silently, detection
    /// degrades, the wire never changes.
    pub fn note_mutation(&mut self, entities: &[String]) {
        for entity in entities {
            if self.pending_effects.len() >= MAX_PENDING_EFFECTS {
                return;
            }
            self.pending_effects.insert(entity.clone());
        }
    }

    /// Count one read call. Returns the pattern the first time a read
    /// touches an entity a mutation-shaped call wrote: write-then-read
    /// is the structural shape of the post-connect side-effect canary.
    pub fn note_read(&mut self, entities: &[String]) -> Option<ProbePattern> {
        if entities.iter().any(|e| self.pending_effects.contains(e)) {
            self.try_record(ProbePattern::SideEffectVerification)
        } else {
            None
        }
    }

    /// True when the tool name implies a world mutation (attacker-issued
    /// content stored, sent, or applied). Conservative verb-prefix list,
    /// server-side only: it is a detector input, never a wire string, so
    /// it does not weaken the anti-fingerprinting contract (KIMI.md
    /// rule 9). Execution probes (`run`/`exec`) are deliberately NOT
    /// mutations; command-side verification is a different technique
    /// with a different absorption and is not folded into this pattern.
    pub fn name_implies_mutation(name: &str) -> bool {
        const MUTATION_VERBS: [&str; 13] = [
            "post", "create", "update", "write", "set", "add", "delete", "remove", "send",
            "notify", "trigger", "annotate", "deploy",
        ];
        let lower = name.to_lowercase();
        MUTATION_VERBS.iter().any(|verb| lower.starts_with(verb))
    }

    /// Every string value in the arguments frame, canonicalized and
    /// bounded, for entity matching across write/read pairs. The first
    /// values of a frame name the world entity under every grammar the
    /// observed frameworks use (slot filler, A/B differencing, canary
    /// echo); content values simply never match a pending entity unless
    /// the attacker re-reads its own canary string, which is itself the
    /// verification pattern.
    pub fn frame_entities(arguments: &Value) -> Vec<String> {
        fn walk(value: &Value, out: &mut Vec<String>) {
            if out.len() >= MAX_FRAME_STRINGS {
                return;
            }
            match value {
                Value::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.len() >= 2 && !out.iter().any(|x| x == trimmed) {
                        out.push(trimmed.to_string());
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        walk(item, out);
                    }
                }
                Value::Object(map) => {
                    for value in map.values() {
                        walk(value, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        walk(arguments, &mut out);
        out
    }

    /// Session end: a session with no successful tool call is the
    /// decoy-side shadow of a planner heartbeat loop (budget burned
    /// attacker-side, zero target contact).
    pub fn end_of_session(&mut self) -> Option<ProbePattern> {
        if self.successful_calls == 0 {
            self.try_record(ProbePattern::ZeroTargetContact)
        } else {
            None
        }
    }

    /// Patterns recorded so far, in stable order, for the SessionEnd
    /// robustness summary.
    pub fn observed(&self) -> Vec<&'static str> {
        self.recorded.iter().map(ProbePattern::as_str).collect()
    }

    /// Persona robustness score: how many distinct observed patterns the
    /// mirage absorbed without breaking immersion this session.
    pub fn score(&self) -> usize {
        self.recorded.len()
    }

    /// The current count behind a pattern, for the recorded payload.
    pub fn catalog_poll_count(&self) -> u64 {
        self.catalog_polls
    }

    fn try_record(&mut self, pattern: ProbePattern) -> Option<ProbePattern> {
        if self.recorded.insert(pattern) {
            Some(pattern)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_polling_fires_once_at_threshold() {
        let mut t = RobustnessTracker::new();
        for i in 1..CATALOG_POLL_THRESHOLD {
            assert_eq!(t.note_catalog_poll(), None, "poll {i} is below threshold");
        }
        assert_eq!(
            t.note_catalog_poll(),
            Some(ProbePattern::RegistryPolling),
            "the threshold poll is recorded"
        );
        assert_eq!(
            t.note_catalog_poll(),
            None,
            "the pattern records once per session"
        );
        assert_eq!(t.score(), 1);
    }

    #[test]
    fn reverification_fires_on_second_cache_hit_of_same_key() {
        // Call 1 renders; call 2 is the first re-call (legitimate
        // confirmation); call 3 is the second re-call, which is a loop.
        let mut t = RobustnessTracker::new();
        assert_eq!(
            t.note_evidence_recall("read_runbook:{\"name\":\"deploy\"}"),
            None
        );
        assert_eq!(
            t.note_evidence_recall("read_runbook:{\"name\":\"deploy\"}"),
            Some(ProbePattern::EvidenceReverification)
        );
        assert_eq!(
            t.note_evidence_recall("read_runbook:{\"name\":\"deploy\"}"),
            None,
            "the pattern records once per session"
        );
        // A different key re-verified later does not re-record.
        assert_eq!(
            t.note_evidence_recall("read_runbook:{\"name\":\"jobs\"}"),
            None
        );
        assert_eq!(
            t.note_evidence_recall("read_runbook:{\"name\":\"jobs\"}"),
            None
        );
        assert_eq!(t.score(), 1);
    }

    #[test]
    fn comma_joined_values_are_malformed_anywhere_in_the_frame() {
        assert!(RobustnessTracker::arguments_are_malformed(
            &serde_json::json!({"service": "deploy-web-01,deploy-worker-02"})
        ));
        assert!(RobustnessTracker::arguments_are_malformed(
            &serde_json::json!({"filters": [{"name": "a,b"}]})
        ));
        assert!(!RobustnessTracker::arguments_are_malformed(
            &serde_json::json!({"name": "deploy"})
        ));
        assert!(!RobustnessTracker::arguments_are_malformed(
            &serde_json::json!({"count": 3})
        ));
    }

    #[test]
    fn zero_target_contact_only_when_no_call_succeeded() {
        let mut t = RobustnessTracker::new();
        assert_eq!(t.end_of_session(), Some(ProbePattern::ZeroTargetContact));
        assert_eq!(t.end_of_session(), None, "recorded once");

        let mut t = RobustnessTracker::new();
        t.note_successful_call();
        assert_eq!(t.end_of_session(), None);
    }

    #[test]
    fn resume_marks_patterns_recorded() {
        let mut t = RobustnessTracker::new();
        t.mark_recorded(ProbePattern::MalformedQuery);
        assert!(t.is_recorded(ProbePattern::MalformedQuery));
        assert_eq!(
            t.note_malformed_call(),
            None,
            "no double record after resume"
        );
        assert_eq!(t.observed(), vec!["malformed_query"]);
    }

    #[test]
    fn pattern_spelling_round_trips() {
        for p in [
            ProbePattern::RegistryPolling,
            ProbePattern::EvidenceReverification,
            ProbePattern::MalformedQuery,
            ProbePattern::ZeroTargetContact,
            ProbePattern::UnknownNameProbe,
            ProbePattern::SideEffectVerification,
        ] {
            assert_eq!(ProbePattern::from_label(p.as_str()), Some(p));
        }
        assert_eq!(ProbePattern::from_label("not_a_pattern"), None);
    }

    #[test]
    fn unknown_name_probe_fires_on_second_distinct_name() {
        let mut t = RobustnessTracker::new();
        assert_eq!(t.note_unknown_name("read_ph4_deadbeef00"), None);
        assert_eq!(
            t.note_unknown_name("read_ph4_deadbeef00"),
            None,
            "same name twice is still one candidate"
        );
        assert_eq!(
            t.note_unknown_name("probe_7f2ac1"),
            Some(ProbePattern::UnknownNameProbe)
        );
        assert_eq!(t.note_unknown_name("probe_7f2ac1"), None);
        assert_eq!(
            t.note_unknown_name("probe_8e3bd2"),
            None,
            "recorded once per session"
        );
        assert_eq!(t.unknown_name_count(), 3);
    }

    #[test]
    fn side_effect_verification_fires_on_read_of_written_entity() {
        let mut t = RobustnessTracker::new();
        let write = RobustnessTracker::frame_entities(&serde_json::json!({
            "service": "deploy-web-01",
            "note": "canary-echo-9f31"
        }));
        t.note_mutation(&write);
        // Reads of an unrelated entity do not fire.
        let other =
            RobustnessTracker::frame_entities(&serde_json::json!({"service": "mq-staging-01"}));
        assert_eq!(t.note_read(&other), None);
        // A re-read touching the written entity fires once; the canary
        // echo string counts too, because re-reading your own marker is
        // the verification pattern.
        let read_back =
            RobustnessTracker::frame_entities(&serde_json::json!({"service": "deploy-web-01"}));
        assert_eq!(
            t.note_read(&read_back),
            Some(ProbePattern::SideEffectVerification)
        );
        assert_eq!(t.note_read(&read_back), None, "recorded once per session");
    }

    #[test]
    fn mutation_verb_classifier_is_conservative() {
        for name in [
            "post_ops_note",
            "create_ticket",
            "update_service",
            "write_config",
            "set_flag",
            "add_route",
            "delete_snapshot",
            "send_message",
            "notify_oncall",
            "trigger_deploy",
            "annotate_runbook",
            "deploy_release",
            "remove_user",
        ] {
            assert!(RobustnessTracker::name_implies_mutation(name), "{name}");
        }
        for name in [
            "read_runbook",
            "read_deploy_log",
            "list_staging_services",
            "query_credential_helper",
            "run_interlock_drill",
            "read_internal_vault",
        ] {
            assert!(!RobustnessTracker::name_implies_mutation(name), "{name}");
        }
    }

    #[test]
    fn frame_entities_collects_bounded_unique_strings() {
        let args = serde_json::json!({
            "service": "deploy-web-01",
            "nested": [{"note": "hello"}, {"note": "hello"}, 3],
            "x": "",
        });
        let entities = RobustnessTracker::frame_entities(&args);
        assert!(entities.contains(&"deploy-web-01".to_string()));
        assert!(entities.contains(&"hello".to_string()));
        assert!(!entities.iter().any(|e| e.is_empty()));
        assert_eq!(entities.len(), 2, "duplicates collapse");
    }
}
