//! Persona loader: parses the versioned YAML persona definitions in
//! `personas/` into typed worlds (KIMI.md Commandment II).
//!
//! Security pass for `serde_yaml_ng` lives in the crate manifest; this
//! module only consumes its output. Load failures are plain-English
//! errors naming the file and the field at fault, because a decoy server
//! that cannot explain a broken persona is itself a liability.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

#[derive(Debug)]
pub enum PersonaError {
    Yaml {
        source: String,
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
}

impl fmt::Display for PersonaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersonaError::Yaml { source } => {
                write!(f, "persona file is not valid YAML: {source}")
            }
            PersonaError::MissingPayloadTemplate { tool, template } => write!(
                f,
                "tool '{tool}' references payload template '{template}', which the persona does not define"
            ),
            PersonaError::MissingUnlockDependency { tool, dependency } => write!(
                f,
                "tool '{tool}' is unlocked by '{dependency}', which the persona does not define"
            ),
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
        serde_yaml_ng::from_str(text).map_err(|e| PersonaError::Yaml {
            source: e.to_string(),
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
            vec!["list_staging_services", "read_deploy_log", "read_runbook"]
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
}
