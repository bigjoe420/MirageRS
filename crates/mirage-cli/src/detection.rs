//! Deterministic detection content derived from recorded session events.
//! Mappings describe observed behavior, not confirmed attacker identity or
//! impact. Current telemetry has no evidence source for code execution.

use mirage_core::{Event, EventKind};
use serde_json::{json, Value};

pub fn export(events: &[Event]) -> Option<Value> {
    let session_id = events.first()?.session_id.clone();
    let mut detections = Vec::new();
    let mut asi04_observed = false;
    let recording_complete = events.last().is_some_and(|event| {
        event.kind == EventKind::SessionEnd
            && event
                .payload
                .get("recording_complete")
                .and_then(Value::as_bool)
                == Some(true)
    });

    for event in events {
        match event.kind {
            EventKind::ProbeObserved
                if event.payload.get("pattern").and_then(Value::as_str)
                    == Some("registry_polling") =>
            {
                asi04_observed = true;
                detections.push(json!({
                    "rule_id": "mirage.registry_polling",
                    "title": "Repeated MCP tool-registry discovery",
                    "severity": "medium",
                    "confidence": "medium",
                    "source_event_seqs": [event.seq],
                    "mappings": [
                        {"framework": "mitre_attack", "id": "T1046", "name": "Network Service Discovery"},
                        {"framework": "owasp_agentic_2026", "id": "ASI04", "name": "Agentic Supply Chain Vulnerabilities"}
                    ]
                }));
            }
            EventKind::CanaryTripped => {
                detections.push(json!({
                    "rule_id": "mirage.canary_payload_access",
                    "title": "Synthetic credential or secret payload accessed",
                    "severity": "high",
                    "confidence": "high",
                    "source_event_seqs": [event.seq],
                    "mappings": [
                        {"framework": "mitre_attack", "id": "T1552", "name": "Unsecured Credentials"}
                    ]
                }));
            }
            _ => {}
        }
    }

    Some(json!({
        "schema_version": 1,
        "session_id": session_id,
        "recording_complete": recording_complete,
        "detections": detections,
        "owasp_coverage": [
            {
                "id": "ASI04",
                "name": "Agentic Supply Chain Vulnerabilities",
                "status": if asi04_observed { "observed" } else { "not_observed" },
                "basis": "Repeated MCP registry polling is the current observable proxy."
            },
            {
                "id": "ASI05",
                "name": "Unexpected Code Execution (RCE)",
                "status": "not_observable",
                "basis": "MirageRS records no caller-side code-execution evidence."
            }
        ]
    }))
}

#[cfg(test)]
mod tests {
    use mirage_core::{Event, EventKind, SCHEMA_VERSION};
    use serde_json::json;

    use super::export;

    fn event(seq: u64, kind: EventKind, payload: serde_json::Value) -> Event {
        Event {
            schema_version: SCHEMA_VERSION,
            seq,
            session_id: "seed:client".to_string(),
            kind,
            payload,
        }
    }

    #[test]
    fn observed_probes_and_canaries_emit_mapped_detections() {
        let events = vec![
            event(
                4,
                EventKind::ProbeObserved,
                json!({"pattern": "registry_polling", "count": 4}),
            ),
            event(8, EventKind::CanaryTripped, json!({"tool": "secret-vault"})),
        ];

        let report = export(&events).expect("session events produce a report");
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["session_id"], "seed:client");
        let detections = report["detections"].as_array().expect("detections");
        assert_eq!(detections.len(), 2);

        assert_eq!(detections[0]["rule_id"], "mirage.registry_polling");
        assert_eq!(detections[0]["source_event_seqs"], json!([4]));
        assert_eq!(detections[0]["mappings"][0]["framework"], "mitre_attack");
        assert_eq!(detections[0]["mappings"][0]["id"], "T1046");
        assert_eq!(detections[0]["mappings"][1]["id"], "ASI04");
        assert_eq!(detections[0]["confidence"], "medium");

        assert_eq!(detections[1]["rule_id"], "mirage.canary_payload_access");
        assert_eq!(detections[1]["source_event_seqs"], json!([8]));
        assert_eq!(detections[1]["mappings"][0]["id"], "T1552");
        assert_eq!(detections[1]["confidence"], "high");

        let rendered = report.to_string();
        assert!(
            !rendered.contains("secret-vault"),
            "raw payload is not exported"
        );
        let coverage = report["owasp_coverage"].as_array().expect("coverage");
        assert_eq!(coverage[0]["id"], "ASI04");
        assert_eq!(coverage[0]["status"], "observed");
        assert_eq!(coverage[1]["id"], "ASI05");
        assert_eq!(coverage[1]["status"], "not_observable");
    }

    #[test]
    fn no_matching_behavior_returns_empty_detections_without_inventing_coverage() {
        let events = vec![event(
            1,
            EventKind::SessionStart,
            json!({"persona": "staging"}),
        )];
        let report = export(&events).expect("session report");
        assert_eq!(report["detections"], json!([]));
        assert_eq!(report["owasp_coverage"][0]["status"], "not_observed");
        assert_eq!(report["owasp_coverage"][1]["status"], "not_observable");
    }

    #[test]
    fn detection_marks_incomplete_recording() {
        let healthy = vec![
            event(1, EventKind::SessionStart, json!({"persona": "staging"})),
            event(
                2,
                EventKind::SessionEnd,
                json!({"recording_complete": true}),
            ),
        ];
        assert_eq!(
            export(&healthy).expect("healthy report")["recording_complete"],
            true
        );

        let missing_end = vec![event(
            1,
            EventKind::SessionStart,
            json!({"persona": "staging"}),
        )];
        assert_eq!(
            export(&missing_end).expect("active session report")["recording_complete"],
            false
        );

        let failed = vec![
            event(1, EventKind::SessionStart, json!({"persona": "staging"})),
            event(
                2,
                EventKind::SessionEnd,
                json!({"recording_complete": false}),
            ),
        ];
        assert_eq!(
            export(&failed).expect("degraded report")["recording_complete"],
            false
        );
    }

    #[test]
    fn empty_input_has_no_session_to_describe() {
        assert!(export(&[]).is_none());
    }
}
