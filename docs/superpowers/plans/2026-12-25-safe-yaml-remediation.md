# Safe YAML Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project the owner forbids subagents, so use only `superpowers:executing-plans` inline.

**Goal:** Replace the unmaintained `serde_yaml_ng`/`unsafe-libyaml` dependency chain with bounded, deserialization-only `serde-saphyr` while preserving persona behavior and readable errors.

**Architecture:** Keep `PersonaFile::load_yaml(&str)` as the sole parsing boundary. Add a pre-parse UTF-8 byte limit, then pass explicit parser budgets and strict duplicate/tag policies to `serde-saphyr`; regenerate the lockfile through Cargo rather than editing it.

**Tech Stack:** Rust 1.100, Serde, `serde-saphyr =3.0.0` with only `deserialize`, `serde_path_to_error =0.1.20`, Cargo, Docker-gated Linux test execution.

## Global Constraints

- Work on a new branch from merged `main`; this PR contains only safe-YAML migration, tests, and directly related documentation.
- Do not suppress or ignore `RUSTSEC-2024-0449`; both `serde_yaml_ng` and `unsafe-libyaml` must leave the resolved graph.
- Preserve `PersonaFile::load_yaml` and `PersonaError::Yaml`; add only the specific oversize-input variant.
- The persona cap is exactly 1 MiB measured by `str::len()` before parser invocation.
- Do not enable serialization, includes, filesystem includes, properties, robotics, validation-framework, or diagnostics features.
- Stop and choose another safe parser if focused tests show incompatible shipped-persona semantics or ineffective resource budgets; do not weaken validation.
- Host Cargo is unavailable. Every Docker `run` below is a write operation: create the shown `cli-plan`, present its fresh plan ID, complete argv, context, risk, and workspace-target blast radius, and obtain confirmation of that exact ID before `cli-run`. Never reuse a consumed ID or invoke bare Docker.
- Do not commit `target/`, downloaded crates, local journals, or scan artifacts.

## File Map

- Modify `Cargo.toml`: exchange the workspace YAML dependency for an exact, minimal-feature dependency.
- Modify `crates/mirage-core/Cargo.toml`: consume the new workspace dependency and record the scoped security review.
- Modify `crates/mirage-core/src/persona.rs`: enforce limits and prove compatibility/adversarial behavior.
- Regenerate `Cargo.lock`: allow Cargo alone to update the resolved graph.

---

### Task 1: Specify the New Persona Parsing Contract with Failing Tests

**Files:**
- Modify: `crates/mirage-core/src/persona.rs:15-50,130-136,205-332`
- Test: `crates/mirage-core/src/persona.rs`

**Interfaces:**
- Consumes: existing `PersonaFile::load_yaml(text: &str) -> Result<PersonaFile, PersonaError>`.
- Produces: tests requiring `PersonaError::TooLarge { size: usize, limit: usize }` and the constant `MAX_PERSONA_BYTES: usize`.

- [ ] **Step 1: Add the failing compatibility and adversarial tests**

Add these tests inside the existing `mod tests`; retain every existing test unchanged.

```rust
    #[test]
    fn shipped_personas_are_far_below_the_byte_limit() {
        assert!(STAGING.len() < MAX_PERSONA_BYTES / 16);
        assert_eq!(STAGING.len(), 7_890);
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
```

- [ ] **Step 2: Run the focused test and confirm the red reason**

From the repository root, plan this exact container argv:

```bash
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py cli-plan --args-json '["run","--rm","--volume","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation:/src","--workdir","/src","rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d","cargo","test","-p","mirage-core","persona::tests"]'
```

Run the same argv through `cli-run` with the newly confirmed plan ID as both tokens.

Expected: compilation FAILS because `MAX_PERSONA_BYTES` and `PersonaError::TooLarge` do not exist. A dependency-download or daemon failure is not a valid red test.

- [ ] **Step 3: Commit the failing contract only if the team wants a red-test record; otherwise leave it uncommitted**

Do not push a red branch. Proceed directly to Task 2 and commit the test and implementation together after green verification.

---

### Task 2: Install the Minimal Parser and Implement Bounded Loading

**Files:**
- Modify: `Cargo.toml:13-17`
- Modify: `crates/mirage-core/Cargo.toml:8-15`
- Modify: `crates/mirage-core/src/persona.rs:1-50,130-136`
- Regenerate: `Cargo.lock`
- Test: `crates/mirage-core/src/persona.rs`

**Interfaces:**
- Consumes: `serde_saphyr::from_str_with_options`, `options!`, `budget!`, and `DuplicateKeyPolicy::Error` from `serde-saphyr 3.0.0`.
- Produces: `pub const MAX_PERSONA_BYTES: usize = 1024 * 1024`; unchanged successful return type and YAML error boundary.

- [ ] **Step 1: Replace the workspace dependency exactly**

In `Cargo.toml`, replace `serde_yaml_ng = "0.10"` with:

```toml
# Deserialization only: no serializer, includes, properties, or robotics.
serde-saphyr = { version = "=3.0.0", default-features = false, features = ["deserialize"] }
```

- [ ] **Step 2: Replace the core dependency and security comment**

In `crates/mirage-core/Cargo.toml`, replace the YAML comment and dependency with:

```toml
# YAML persona parsing. Security pass, 2026-12-25: serde-saphyr 3.0.0,
# deserialization only. The crate forbids unsafe code in its own source;
# that claim does not extend to transitive dependencies. No network access.
serde-saphyr.workspace = true
# Serde error paths for readable persona diagnostics; no network access.
serde_path_to_error = "=0.1.20"
```

- [ ] **Step 3: Implement the byte cap, budgets, and error variant**

At module scope after the `serde::Deserialize` import, add:

```rust
/// Local persona fixtures are small; reject pathological inputs before parsing.
pub const MAX_PERSONA_BYTES: usize = 1024 * 1024;
```

Add this variant immediately after `Yaml`:

```rust
    /// The input exceeded the fixed local-persona byte limit.
    TooLarge { size: usize, limit: usize },
```

Add this display arm immediately after the `Yaml` arm:

```rust
            PersonaError::TooLarge { size, limit } => write!(
                f,
                "persona file is too large: {size} bytes exceeds the 1 MiB limit ({limit} bytes)"
            ),
```

Replace the module-doc security paragraph with:

```rust
//! `serde-saphyr` is configured here with a pre-parse byte cap, strict
//! duplicate/tag handling, and explicit resource budgets. Load failures
//! remain plain-English errors naming the file and field at call sites.
```

Replace `load_yaml` with:

```rust
    pub fn load_yaml(text: &str) -> Result<Self, PersonaError> {
        if text.len() > MAX_PERSONA_BYTES {
            return Err(PersonaError::TooLarge {
                size: text.len(),
                limit: MAX_PERSONA_BYTES,
            });
        }
        let options = serde_saphyr::options! {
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
            with_snippet: false,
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
```

The chosen limits allow at least 16 times the shipped fixture's bytes while bounding depth, replay, node/event counts, merges, and scalar storage. The whole-input cap also bounds comments; the separate comment budget requires the disabled `comments` feature. Includes remain unavailable both by feature and by `max_inclusion_depth: 0`.

- [ ] **Step 4: Regenerate the lockfile using Cargo, not a text editor**

Plan and confirm a new container run with the same mount/image, but this exact final argv:

```json
["cargo","generate-lockfile"]
```

Expected: Cargo resolves `serde-saphyr 3.0.0`; `Cargo.lock` changes. Do not hand-edit resolution failures. Record the resolved direct/transitive packages and build scripts from `Cargo.lock`; inspect the crate license/repository from the downloaded package metadata and crates.io before acceptance.

- [ ] **Step 5: Run focused tests and confirm green**

Plan and confirm a fresh run with final argv:

```json
["cargo","test","-p","mirage-core","persona::tests"]
```

Expected: all persona tests PASS, including all existing validation tests and the new adversarial cases. If alias/merge semantics fail, stop rather than raising budgets or deleting the test.

- [ ] **Step 6: Verify feature and dependency removal**

Plan and confirm a fresh run with final argv:

```json
["cargo","tree","--workspace","--edges","normal,build"]
```

Expected: `serde-saphyr v3.0.0` appears; neither `serde_yaml_ng` nor `unsafe-libyaml` appears. Confirm no serializer/include/property/robotics optional dependency is activated. Inspect the resolved graph for unexpected native build scripts and record that inspection without claiming all transitives are unsafe-free.

- [ ] **Step 7: Commit the tested migration**

```bash
git add Cargo.toml Cargo.lock crates/mirage-core/Cargo.toml crates/mirage-core/src/persona.rs
git commit -m "refactor: replace unsafe YAML dependency chain"
```

---

### Task 3: Run the Complete Rust Gate and Publish for Review

**Files:**
- Verify only: all workspace crates and CI workflow; no planned edits.

**Interfaces:**
- Consumes: committed `PersonaFile::load_yaml` behavior and regenerated lockfile.
- Produces: reviewable PR with complete test evidence.

- [ ] **Step 1: Run formatting check**

Plan and confirm a fresh run using final argv:

```json
["cargo","fmt","--all","--","--check"]
```

Expected: PASS with no diff. If formatting is needed, run `cargo fmt --all` through a separately confirmed plan, inspect the diff, then repeat the check.

- [ ] **Step 2: Run all workspace tests**

Plan and confirm a fresh run using final argv:

```json
["cargo","test","--workspace"]
```

Expected: every workspace test PASSes with zero failures.

- [ ] **Step 3: Run Clippy at the repository's zero-warning bar**

The pinned test image does not necessarily include Clippy. Use a fresh confirmed run with final argv:

```json
["rustup","component","add","clippy"]
```

Then a separate fresh confirmed run with final argv:

```json
["cargo","clippy","--workspace","--all-targets","--","-D","warnings"]
```

Expected: component installation succeeds and Clippy exits 0 with no warnings. Container changes are ephemeral; source changes are limited to the mounted workspace.

- [ ] **Step 4: Run Python policy regressions on the host**

```bash
python3 tools/test_supply_chain.py
python3 tools/test_lab_hardening.py
```

Expected: both suites PASS; this PR did not change their targets.

- [ ] **Step 5: Review the final diff and graph evidence**

```bash
git diff origin/main...HEAD --check
git status --short
git show --stat --oneline HEAD
```

Expected: no whitespace errors, no untracked generated artifacts, and only the five declared files changed. Confirm from the recorded `cargo tree` output that both removed crates are absent.

- [ ] **Step 6: Push, open the PR, obtain independent approval, and merge only when protected checks are green**

```bash
git push -u origin HEAD
```

Open a focused PR describing RUSTSEC-2024-0449, exact `serde-saphyr` version/features, budget values, compatibility/adversarial evidence, and dependency/license review. Request Copilot review, address every actionable finding with tests, and require its approval plus green protected-branch checks. Squash merge only after verifying the head SHA has not moved unexpectedly. Do not begin the ARTEX or base-image changes in this PR.
