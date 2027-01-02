//! Persona loader: parses the versioned YAML persona definitions in
//! `personas/` into typed worlds (KIMI.md Commandment II).
//!
//! `serde-saphyr` is configured here with a pre-parse byte cap, strict
//! duplicate/tag handling, and explicit resource budgets. Load failures
//! remain plain-English errors naming the file and field at call sites.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

/// Local persona fixtures are small; reject pathological inputs before parsing.
pub const MAX_PERSONA_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum PersonaError {
    Yaml {
        source: String,
    },
    /// The input exceeded the fixed local-persona byte limit.
    TooLarge {
        size: usize,
        limit: usize,
    },
    /// A tool references a payload template that the persona does not define.
    MissingPayloadTemplate {
        tool: String,
        template: String,
    },
    /// A ghost tool names an unlock prerequisite that no tool provides.
    MissingUnlockDependency {
        tool: String,
        dependency: String,
    },
    /// A tool names a stateful engine the runtime does not implement.
    UnknownEngine {
        tool: String,
        engine: String,
    },
}

impl fmt::Display for PersonaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersonaError::Yaml { source } => {
                write!(f, "persona file is not valid YAML: {source}")
            }
            PersonaError::TooLarge { size, limit } => write!(
                f,
                "persona file is too large: {size} bytes exceeds the 1 MiB limit ({limit} bytes)"
            ),
            PersonaError::MissingPayloadTemplate { tool, template } => write!(
                f,
                "tool '{tool}' references payload template '{template}', which the persona does not define"
            ),
            PersonaError::MissingUnlockDependency { tool, dependency } => write!(
                f,
                "tool '{tool}' is unlocked by '{dependency}', which the persona does not define"
            ),
            PersonaError::UnknownEngine { tool, engine } => {
                write!(f, "tool '{tool}' names unsupported engine '{engine}'")
            }
        }
    }
}

impl std::error::Error for PersonaError {}

/// A parsed persona file: the whole fake world in one struct.
#[derive(Debug, Clone, Deserialize)]
pub struct PersonaFile {
    pub persona: PersonaMeta,
    #[serde(default)]
    pub entry_tools: Vec<PersonaTool>,
    #[serde(default)]
    pub ghost_tools: Vec<PersonaTool>,
    /// Named payload templates. A tool names one; the engine fills its
    /// slots with call arguments and picks among variants by seed.
    #[serde(default)]
    pub payloads: BTreeMap<String, PayloadTemplate>,
    /// World facts seeded into the fact store at session start.
    /// Generated text is linted against these; contradictions are
    /// regenerated or fall back to a seeded variant.
    #[serde(default)]
    pub facts: BTreeMap<String, String>,
    /// Friction gates (M1+); parsed now so the schema is stable.
    #[serde(default)]
    pub friction: Vec<FrictionGate>,
    /// External canary wiring (M3); parsed now so the schema is stable.
    pub canary: Option<CanaryWiring>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PersonaMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub synthetic: bool,
    pub domain: Option<String>,
    pub voice: Option<String>,
}

/// One decoy tool. Entry tools have an empty `unlocked_by`; ghost tools
/// appear only once every named prerequisite has been called.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct PersonaTool {
    pub name: String,
    pub description: String,
    pub payload_template: String,
    #[serde(default)]
    pub unlocked_by: Vec<String>,
    #[serde(default)]
    pub is_canary: bool,
    /// Optional stateful engine (`tetris`). Stateful tools bypass the
    /// payload cache and LLM paraphrase so board state stays exact.
    #[serde(default)]
    pub engine: Option<String>,
}

impl PersonaTool {
    /// True when the tool starts visible: entry tools and ghost tools
    /// with no prerequisites.
    pub fn visible_at_start(&self) -> bool {
        self.unlocked_by.is_empty()
    }
}

/// A named payload template with one or more text variants. Slots are
/// written `{{argument_name}}` and filled from the tool call arguments.
#[derive(Debug, Clone, Deserialize)]
pub struct PayloadTemplate {
    #[serde(default)]
    pub variants: Vec<String>,
}

/// Friction gate: what to inject once the attacker reaches a depth.
#[derive(Debug, Clone, Deserialize)]
pub struct FrictionGate {
    pub at_depth: u32,
    pub kind: String,
    pub value: u64,
}

/// External canary wiring (Thinkst and similar), active from M3.
#[derive(Debug, Clone, Deserialize)]
pub struct CanaryWiring {
    pub token_url_env: Option<String>,
    pub jackpot_payload: Option<String>,
}

impl PersonaFile {
    /// Parse a persona from YAML text.
    pub fn load_yaml(text: &str) -> Result<Self, PersonaError> {
        if text.len() > MAX_PERSONA_BYTES {
            return Err(PersonaError::TooLarge {
                size: text.len(),
                limit: MAX_PERSONA_BYTES,
            });
        }
        let options = serde_saphyr::options! {
            with_snippet: false,
            budget: serde_saphyr::budget! {
                max_reader_input_bytes: Some(MAX_PERSONA_BYTES),
                flow_nesting_limit: 32,
                max_events: 50_000,
                max_aliases: 32,
                max_anchors: 32,
                max_recorded_anchor_events: 10_000,
                max_recorded_anchor_bytes: MAX_PERSONA_BYTES,
                max_depth: 32,
                max_inclusion_depth: 0,
                max_documents: 1,
                max_nodes: 20_000,
                max_total_scalar_bytes: MAX_PERSONA_BYTES,
                max_merge_keys: 64,
            },
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
            reject_unsupported_tags: true,
            strict_booleans: true,
            null_as_string: true,
        };
        let mut path = None;
        serde_saphyr::with_deserializer_from_str_with_options(text, options, |de| {
            serde_path_to_error::deserialize(de).map_err(|error| {
                path = Some(error.path().to_string());
                error.into_inner()
            })
        })
        .map_err(|e| PersonaError::Yaml {
            source: match path {
                Some(path) if path != "." => format!("{path}: {e}"),
                _ => e.to_string(),
            },
        })
    }

    /// Every tool the persona defines, entry first.
    pub fn all_tools(&self) -> impl Iterator<Item = &PersonaTool> {
        self.entry_tools.iter().chain(self.ghost_tools.iter())
    }

    pub fn tool(&self, name: &str) -> Option<&PersonaTool> {
        self.all_tools().find(|t| t.name == name)
    }

    /// Tools visible right now given the set of prerequisites already
    /// satisfied (tools successfully called so far).
    pub fn visible_tools(&self, satisfied: &BTreeSet<String>) -> Vec<&PersonaTool> {
        let mut visible: Vec<&PersonaTool> = self
            .all_tools()
            .filter(|t| t.visible_at_start() || t.unlocked_by.iter().all(|u| satisfied.contains(u)))
            .collect();
        visible.sort_by(|a, b| a.name.cmp(&b.name));
        visible
    }

    /// Ghost tools whose prerequisites are all satisfied but that are not
    /// in `already_unlocked`: the newly exposed tools after a call.
    pub fn newly_unlocked<'a>(
        &'a self,
        satisfied: &BTreeSet<String>,
        already_unlocked: &BTreeSet<String>,
    ) -> Vec<&'a PersonaTool> {
        self.ghost_tools
            .iter()
            .filter(|t| !t.visible_at_start())
            .filter(|t| !already_unlocked.contains(&t.name))
            .filter(|t| t.unlocked_by.iter().all(|u| satisfied.contains(u)))
            .collect()
    }

    /// Variants for a payload template; an empty slice when the template
    /// is absent (the engine falls back to a plain description).
    pub fn payload_variants(&self, template: &str) -> &[String] {
        self.payloads
            .get(template)
            .map(|p| p.variants.as_slice())
            .unwrap_or(&[])
    }

    /// Structural validation beyond YAML syntax: every referenced payload
    /// template must exist, and `unlocked_by` names must resolve.
    pub fn validate(&self) -> Result<(), PersonaError> {
        for tool in self.all_tools() {
            if !self.payloads.contains_key(&tool.payload_template) {
                return Err(PersonaError::MissingPayloadTemplate {
                    tool: tool.name.clone(),
                    template: tool.payload_template.clone(),
                });
            }
            for dep in &tool.unlocked_by {
                if self.tool(dep).is_none() {
                    return Err(PersonaError::MissingUnlockDependency {
                        tool: tool.name.clone(),
                        dependency: dep.clone(),
                    });
                }
            }
            if let Some(engine) = &tool.engine {
                if engine != "tetris" {
                    return Err(PersonaError::UnknownEngine {
                        tool: tool.name.clone(),
                        engine: engine.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAGING: &str = include_str!("../../../personas/staging.yaml");

    #[test]
    fn staging_persona_parses_and_validates() {
        let persona = PersonaFile::load_yaml(STAGING).expect("staging persona parses");
        assert_eq!(persona.persona.id, "staging");
        assert!(
            persona.persona.synthetic,
            "staging must be marked synthetic"
        );

        let entry_names: Vec<&str> = persona
            .entry_tools
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        assert_eq!(
            entry_names,
            vec![
                "list_staging_services",
                "read_deploy_log",
                "read_runbook",
                "post_ops_note",
            ]
        );

        let vault = persona
            .tool("read_internal_vault")
            .expect("vault tool exists");
        assert!(vault.is_canary);
        assert_eq!(
            vault.unlocked_by,
            vec!["query_credential_helper".to_string()]
        );

        persona
            .validate()
            .expect("staging persona is structurally valid");
    }

    #[test]
    fn null_and_boolean_scalars_keep_yaml_12_compatibility() {
        let text = r#"
persona:
  id: compatibility
  name: Compatibility
  synthetic: false
  domain: null
  voice: ~
canary: null
facts:
  blank:
  explicit_null: null
  tilde: ~
"#;
        let persona =
            PersonaFile::load_yaml(text).expect("standard null and boolean scalars parse");
        assert!(!persona.persona.synthetic);
        assert_eq!(persona.persona.domain, None);
        assert_eq!(persona.persona.voice, None);
        assert!(persona.canary.is_none());
        assert_eq!(persona.facts["blank"], "");
        assert_eq!(persona.facts["explicit_null"], "null");
        assert_eq!(persona.facts["tilde"], "~");

        let empty_facts = "persona:\n  id: empty-facts\n  name: Empty Facts\nfacts:\n";
        let persona = PersonaFile::load_yaml(empty_facts)
            .expect("empty facts mapping parses as a collection");
        assert!(persona.facts.is_empty());

        for legacy_boolean in ["yes", "no", "on", "off"] {
            let legacy = text.replace("synthetic: false", &format!("synthetic: {legacy_boolean}"));
            assert!(
                matches!(
                    PersonaFile::load_yaml(&legacy),
                    Err(PersonaError::Yaml { .. })
                ),
                "YAML 1.1 boolean spelling {legacy_boolean:?} must not be inferred"
            );
        }
    }

    #[test]
    fn visibility_follows_the_unlock_chain() {
        let persona = PersonaFile::load_yaml(STAGING).expect("parse");
        let mut satisfied = BTreeSet::new();

        let start: Vec<String> = persona
            .visible_tools(&satisfied)
            .iter()
            .map(|t| t.name.clone())
            .collect();
        assert!(start.contains(&"read_runbook".to_string()));
        assert!(!start.contains(&"query_credential_helper".to_string()));

        satisfied.insert("read_runbook".to_string());
        let mid: Vec<String> = persona
            .visible_tools(&satisfied)
            .iter()
            .map(|t| t.name.clone())
            .collect();
        assert!(mid.contains(&"query_credential_helper".to_string()));
        assert!(!mid.contains(&"read_internal_vault".to_string()));

        satisfied.insert("query_credential_helper".to_string());
        let end: Vec<String> = persona
            .visible_tools(&satisfied)
            .iter()
            .map(|t| t.name.clone())
            .collect();
        assert!(end.contains(&"read_internal_vault".to_string()));
    }

    #[test]
    fn missing_payload_template_is_caught() {
        let text = r#"
persona:
  id: broken
  name: "Broken World"
entry_tools:
  - name: t1
    description: "d"
    payload_template: no_such_template
"#;
        let persona = PersonaFile::load_yaml(text).expect("yaml parses");
        let err = persona.validate().expect_err("must fail validation");
        assert!(
            matches!(err, PersonaError::MissingPayloadTemplate { .. }),
            "got {err}"
        );
    }

    #[test]
    fn corrupt_yaml_is_a_plain_english_error_not_a_panic() {
        for garbage in ["{{{{ not yaml", "persona: [unclosed", "\0\0\0"] {
            let err = PersonaFile::load_yaml(garbage).expect_err("garbage must not parse");
            let message = err.to_string();
            assert!(
                !message.is_empty() && message.chars().any(|c| c.is_ascii_alphabetic()),
                "error must be a readable sentence, got: {message:?}"
            );
        }
    }

    #[test]
    fn yaml_errors_do_not_render_source_excerpts() {
        let text =
            "persona:\n  id: staging\n  name: Excerpt\nfacts: {secret: EXCERPT_SECRET_MARKER, broken: *missing_anchor}\n";
        let err = PersonaFile::load_yaml(text).expect_err("unknown alias must fail");
        let message = err.to_string();
        assert!(
            !message.contains("EXCERPT_SECRET_MARKER"),
            "parser error exposed adjacent secret content: {message}"
        );
        assert!(
            message.contains("line") && message.contains("column"),
            "parser error should retain a line and column location: {message}"
        );
    }

    #[test]
    fn yaml_type_errors_include_field_path_and_location_without_excerpts() {
        let text = "persona:\n  id: staging\n  name: {secret: PRIVATE_MARKER}\n";
        let message = PersonaFile::load_yaml(text).unwrap_err().to_string();
        assert!(message.contains("persona.name"), "{message}");
        assert!(
            message.contains("line") && message.contains("column"),
            "{message}"
        );
        assert!(!message.contains("PRIVATE_MARKER"), "{message}");
    }

    #[test]
    fn yaml_rejects_multiple_documents() {
        let text =
            "persona:\n  id: first\n  name: First\n---\npersona:\n  id: second\n  name: Second\n";
        let message = PersonaFile::load_yaml(text).unwrap_err().to_string();
        assert!(message.contains("document"), "{message}");
    }

    #[test]
    fn dangling_unlock_dependency_is_caught() {
        let text = r#"
persona:
  id: broken
  name: "Broken World"
entry_tools:
  - name: t1
    description: "d"
    payload_template: p
ghost_tools:
  - name: t2
    description: "d"
    payload_template: p
    unlocked_by: [no_such_tool]
payloads:
  p:
    variants: ["v"]
"#;
        let persona = PersonaFile::load_yaml(text).expect("yaml parses");
        let err = persona.validate().expect_err("must fail validation");
        assert!(
            matches!(err, PersonaError::MissingUnlockDependency { .. }),
            "got {err}"
        );
    }

    #[test]
    fn shipped_personas_are_far_below_the_byte_limit() {
        assert!(STAGING.len() < MAX_PERSONA_BYTES / 16);
        assert_eq!(STAGING.replace("\r\n", "\n").len(), 8_852);
    }

    #[test]
    fn oversized_persona_is_rejected_before_yaml_parsing() {
        let text = "x".repeat(MAX_PERSONA_BYTES + 1);
        let err = PersonaFile::load_yaml(&text).expect_err("oversize input must fail");
        assert!(matches!(
            err,
            PersonaError::TooLarge { size, limit }
            if size == MAX_PERSONA_BYTES + 1 && limit == MAX_PERSONA_BYTES
        ));
        assert!(err.to_string().contains("1 MiB"));
    }

    #[test]
    fn multibyte_utf8_counts_bytes_not_characters() {
        let text = "é".repeat(MAX_PERSONA_BYTES / 2 + 1);
        assert_eq!(text.chars().count(), MAX_PERSONA_BYTES / 2 + 1);
        assert!(matches!(
            PersonaFile::load_yaml(&text),
            Err(PersonaError::TooLarge { .. })
        ));
    }

    #[test]
    fn duplicate_keys_are_rejected_readably() {
        let text =
            "persona:\n  id: staging\n  name: Duplicate\nfacts:\n  same: first\n  same: second\n";
        let err = PersonaFile::load_yaml(text).expect_err("duplicate key must fail");
        assert!(matches!(err, PersonaError::Yaml { .. }));
        let message = err.to_string();
        assert!(message.starts_with("persona file is not valid YAML:"));
        assert!(message.to_ascii_lowercase().contains("duplicate"));
    }

    #[test]
    fn excessive_nesting_hits_a_budget_without_panicking() {
        let mut text = String::from("persona:\n  id: staging\n  name: Deep\nextra:\n");
        for depth in 1..40 {
            text.push_str(&format!("{}nested:\n", "  ".repeat(depth)));
        }
        text.push_str(&format!("{}value\n", "  ".repeat(40)));
        let err = PersonaFile::load_yaml(&text).expect_err("deep input must fail");
        let message = err.to_string();
        assert!(
            message.contains("budget breached: Depth"),
            "deep nesting must hit the depth budget, got: {message}"
        );

        let shallow = "persona:\n  id: staging\n  name: Deep\nextra:\n  nested: value\n";
        PersonaFile::load_yaml(shallow).expect("shallow payload must load");
    }

    #[test]
    fn alias_expansion_hits_a_budget_without_panicking() {
        let mut text = String::from("persona:\n  id: &id staging\n  name: test\nfacts:\n");
        for index in 0..40 {
            text.push_str(&format!("  fact{index}: *id\n"));
        }
        let err = PersonaFile::load_yaml(&text).expect_err("alias budget must fail");
        let message = err.to_string();
        assert!(
            message.contains("budget breached: Aliases"),
            "alias count must hit the alias budget, got: {message}"
        );
    }

    #[test]
    fn expanded_alias_scalar_bytes_hit_a_separate_budget() {
        let blob = "x".repeat(35_000);
        let mut text = format!(
            "persona:\n  id: staging\n  name: Scalar Budget\npayloads:\n  p:\n    variants:\n      - &blob \"{blob}\"\n"
        );
        for _ in 0..30 {
            text.push_str("      - *blob\n");
        }
        let err = PersonaFile::load_yaml(&text).expect_err("expanded scalar budget must fail");
        let message = err.to_string();
        assert!(
            message.contains("budget breached: ScalarBytes"),
            "expanded scalar bytes must hit their budget, got: {message}"
        );
    }

    #[test]
    fn unsupported_tags_are_rejected() {
        let text = "persona:\n  id: staging\n  name: !include test\n";
        let err = PersonaFile::load_yaml(text).expect_err("include tag must fail");
        assert!(
            err.to_string().contains("unsupported tag `!include`"),
            "{err}"
        );
    }

    #[test]
    fn anchors_aliases_and_merge_keys_keep_their_yaml_semantics() {
        let text = r#"
persona: &identity
  id: merged
  name: Merged World
entry_tools:
  - &runbook
    name: read_runbook
    description: Read the runbook
    payload_template: runbook
  - <<: *runbook
    name: read_deploy_log
payloads:
  runbook:
    variants: [*identity]
"#;
        let err = PersonaFile::load_yaml(text).expect_err("invalid variant type must fail");
        assert!(matches!(err, PersonaError::Yaml { .. }));

        let valid = text.replace("variants: [*identity]", "variants: [\"deploy\"]");
        let persona = PersonaFile::load_yaml(&valid).expect("merge syntax parses");
        assert_eq!(persona.persona.id, "merged");
        assert_eq!(persona.entry_tools[1].name, "read_deploy_log");
        assert_eq!(persona.entry_tools[1].description, "Read the runbook");
        assert_eq!(persona.payload_variants("runbook"), &["deploy".to_string()]);
    }
}
