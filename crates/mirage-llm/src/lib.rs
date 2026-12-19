//! Local LLM integration. Scaffold stub: the Ollama client and the
//! constrained slot-filling pipeline land in M1. The design contract
//! (docs/CONCEPT.md section 5): the model is a slot-filler, never the
//! author of the world; generated text is linted against the fact store
//! before it reaches an attacker.

use serde_json::Value;

/// A generation request: persona voice instructions plus the concrete
/// slots the model may fill. Anything outside the slots is the linter's
/// job to reject once coherence checking lands in M1.
#[derive(Debug, Clone, PartialEq)]
pub struct GenerationRequest {
    /// Persona voice text, e.g. terse ops-log style.
    pub voice: String,
    /// Named slots the model must fill, e.g. {"hostname": ..., "error": ...}.
    pub slots: Vec<String>,
    /// World facts the model must not contradict.
    pub facts: Vec<mirage_core::Fact>,
}

/// Placeholder response shape for the constrained-generation pipeline.
/// M1 implements the Ollama call with JSON-mode output and parses the
/// result into this shape for the coherence linter.
#[derive(Debug, Clone, PartialEq)]
pub struct GenerationResult {
    pub filled: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_holds_slots_and_facts() {
        let req = GenerationRequest {
            voice: "terse ops log".to_string(),
            slots: vec!["hostname".to_string(), "error".to_string()],
            facts: vec![mirage_core::Fact {
                key: "infra.db.primary_host".to_string(),
                value: "db01.internal".to_string(),
                introduced_at: 3,
                seeded: true,
            }],
        };
        assert_eq!(req.slots.len(), 2);
        assert_eq!(req.facts[0].key, "infra.db.primary_host");
    }
}
