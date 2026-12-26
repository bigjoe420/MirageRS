# Dependency Advisory Remediation Design

Date: 2026-12-25
Status: Approved for implementation planning
Baseline: `60189c4ac5b6bf7143bae98bae6c3a24a621c858`

## Purpose

Remediate actionable dependency advisories in the supported MirageRS deployment without weakening reproducible builds or implying that the third-party ARTEX integration is production-safe. Preserve existing application behavior and public error boundaries.

## Evidence and scope

OSV-Scanner v2.8.1, pinned to Linux amd64 image digest `sha256:1084f5dbd0581d266834c9aa2dcb0c02b7908f12e2c2d7c5e0fde52308c2aa82`, scanned the exact merged Rust/Python locks, ARTEX v0.3.42 source at commit `02257190ec95f7f9a33bf27810c1f37eb0100033`, and five runtime images.

Source scans found:

- MirageRS Rust: one `RUSTSEC-2024-0449` unmaintained-package notice for `unsafe-libyaml 0.2.11`, transitive through `serde_yaml_ng 0.10.0`. This is not a memory-corruption CVE, but upstream provides no patched release.
- MirageRS Python: zero advisories in 28 hash-locked packages.
- ARTEX: 158 advisory groups across Go, web npm, and api-recon npm locks.

Layer-aware runtime scans found:

- Mirage: 202 Debian advisory groups across 42 packages.
- Attacker: 222 Debian advisory groups across 41 packages; zero Python advisories.
- ARTEX: 443 Debian advisory groups across 55 packages plus the same eight Go groups found in source.
- PostgreSQL: 607 Debian groups and 66 Go groups in `gosu`.
- Ollama: 85 OS groups and 16 Go stdlib groups.

These counts describe separate targets and overlap between source and image results; they must not be summed into a unique-vulnerability total. ARTEX v0.3.43 at commit `04ecb98f26568f4cff6b07476188f8bbfdcc17cf` has byte-identical dependency manifests and the same 158 source advisory groups, so a routine upstream tag bump is not remediation.

This design covers the supported MirageRS core, the research-only ARTEX boundary, runtime-base refreshes, verification, and reporting. It does not create a public release pipeline, deploy services, change the replication design, or plan the later project pivot.

## Supported-core YAML remediation

Replace `serde_yaml_ng` with `serde-saphyr` using only its deserialization feature. Remove `unsafe-libyaml` from `Cargo.lock`; do not suppress or ignore RUSTSEC-2024-0449.

Keep `PersonaFile::load_yaml` and `PersonaError::Yaml` as the module's public parsing boundary. Convert parser failures into the existing readable error variant. Correct comments that currently describe `serde_yaml_ng` as pure safe Rust.

Add an explicit maximum persona input size before parsing. One MiB, measured as UTF-8 bytes, is the initial limit because shipped personas are small local configuration files; tests must establish that all shipped personas remain far below it. Use duplicate-key rejection and configure explicit conservative parser budgets for nesting depth, alias expansion, and total parsed nodes/events using the controls exposed by the selected crate. Record those budgets with the implementation rationale. Input-size limits alone are insufficient against deeply nested documents and alias-expansion bombs. Do not enable filesystem includes, property interpolation, robotics extensions, serialization, or other unrelated features.

Review the exact new crate version, license, source repository, resolved transitive dependencies, and build scripts before accepting it. A crate-level `unsafe_code` prohibition does not prove that every transitive dependency is safe Rust, so claims must remain scoped to inspected evidence.

Compatibility and adversarial tests must cover:

- Every shipped persona and the existing persona validation suite.
- Existing scalar forms, enums, optional values, anchors, aliases, and merge keys used by shipped files.
- Duplicate keys and malformed YAML, which must fail without panic.
- Inputs over the byte limit, which must fail before parser invocation.
- Excessive nesting and alias expansion, which must hit deterministic budget errors rather than panic or exhaust resources.
- Readable error messages that retain field/file context at the existing call sites.

If `serde-saphyr` cannot preserve required persona semantics or enforce effective resource budgets through focused tests, stop the migration and evaluate another safe-Rust parser rather than weakening validation or reintroducing `unsafe-libyaml`.

## Runtime-base remediation

Refresh official base images to their current upstream releases and pin the new immutable Linux amd64 digests in Dockerfiles and Compose definitions. This includes Rust, Python, Debian, Node, Go, PostgreSQL, and Ollama inputs used by the project. Verify registry provenance and record old/new digests.

Continue building from digest-pinned inputs. Do not add a mutable `apt-get upgrade` step: it makes identical source builds vary by execution time. Do not substitute locally cached stale images for registry-verified targets. If official base refreshes omit available security fixes, evaluate a date-versioned package snapshot with explicitly pinned package versions in a separate design; do not silently switch to mutable system updates.

Rebuild the exact changed images and repeat layer-aware scans. Compare findings by ecosystem, package, installed version, fixed version, severity, runtime/build-only status, and scanner-supplied importance analysis. Debian `unimportant` or no-DSA classifications require evidence and cannot be used as blanket suppressions. Cross-check remaining Critical/High CVE identifiers against the CISA Known Exploited Vulnerabilities catalog and assess actual runtime exposure.

A core finding with an available compatible fix must be remediated; documentation alone is not acceptance. Any remaining Critical/High core finding without a compatible fix requires explicit owner risk acceptance, a documented exposure analysis, and compensating isolation. Lower-severity and informational residuals also require triage, but may be accepted with a concise rationale. Never claim that an image refresh proves zero vulnerabilities.

A distroless or alternative-base migration is out of scope unless refreshed official bases leave a clearly demonstrated, unacceptable core runtime risk. That would require a separate compatibility design.

## ARTEX research-only boundary

ARTEX is not part of the supported distribution. The default Compose deployment will contain only Mirage, the Python attacker, Ollama, and the setup-only model-pull helper using the same pinned Ollama image. MirageRS uses SQLite; PostgreSQL is required only by ARTEX.

Move ARTEX, `artex-db`, and `artex-seed` service definitions into a separate research-only Compose override under a clearly named research integration directory. Colocate its Dockerfile, advisory notice, and usage instructions. The explicit override file is the boundary: running ARTEX must include `-f research/artex/docker-compose.yml`. A Compose profile does not enforce or replace that boundary, and it filters only untargeted starts; an explicitly targeted research service can bypass profile filtering. Assign `profiles: ["artex"]` to every research service, while ensuring the default Compose file contains no unprofiled ARTEX or PostgreSQL service. Default Compose configuration, startup, and documentation must not silently include the research integration. Adjust build contexts, bind-mount paths, artifact paths, and service dependencies deliberately so the override cannot accidentally resolve host paths relative to the wrong directory.

The notice must state that ARTEX remains vulnerable to documented upstream Go/npm advisories and is only for isolated local interoperability research. It must not describe static-export npm findings as equivalent to a running Next.js server, but must still cover build-time and static-browser exposure. ARTEX's Go findings remain runtime findings in the compiled binary.

Shared base-image updates may reduce ARTEX and PostgreSQL OS findings, but they do not remediate ARTEX's application dependencies. Do not claim ARTEX is production-safe after those updates.

No release packaging exists at this baseline. The later curated-distribution design must use an explicit allowlist that excludes the research integration directory, and exclusion must be a release-blocking check. GitHub's automatic source archives include every tracked file and cannot enforce that allowlist: the top-level repository documentation must therefore carry the research warning. If an automatic source archive itself will be presented as the supported product, the research integration must first move to a separate repository; directory naming alone is not an adequate release boundary.

## Implementation separation and review

Use small, reviewable changes:

1. Safe-YAML migration and focused compatibility/adversarial tests.
2. ARTEX research-boundary reorganization and default/override configuration tests.
3. Immutable base-digest refreshes and image verification.

Each change must pass relevant host tests before Docker verification. Dependency-lock changes must be generated from the updated manifests, not hand-edited. Every pull request must receive the required independent review and green branch-protection checks before squash merge. Do not commit local journals, scan archives, downloaded images, secrets, or raw generated scan output. Commit a concise final report and advisory-level triage with raw-evidence SHA-256 hashes so conclusions remain auditable without adding gigabytes of artifacts to Git.

## Verification and completion criteria

Core remediation is complete only when:

- `unsafe-libyaml` and `serde_yaml_ng` are absent from the resolved Rust graph, with all Rust tests and Clippy passing.
- Default Compose configuration contains no ARTEX or PostgreSQL services, and explicit research configuration retains its intended isolated network and non-root/read-only controls.
- Refreshed images are built from their recorded immutable digests and their runtime identities are verified.
- Source and layer-aware rescans are complete for every supported-core target.
- No unresolved source advisory remains in MirageRS's direct or transitive Rust/Python lockfiles.
- Every remaining core finding is represented in advisory-level triage with severity, fix availability, exact target digest, runtime exposure, and disposition. Fix-available findings are remediated; unfixable Critical/High findings have explicit owner acceptance and compensating controls.
- ARTEX is excluded from the supported-core security claim and its unresolved application findings remain prominently documented in both research and top-level documentation.
- The final report distinguishes resolved findings, accepted residuals, research-only findings, and coverage limitations, and records scanner version/digest, timestamps, target identities, and raw-evidence hashes.

## Coverage limitations

OSV scanning is advisory matching, not proof of exploitability or proof of absence. Rust binary dependencies are assessed through `Cargo.lock`; Go binary and OS packages are assessed in final images. npm dependencies used only to produce ARTEX's static UI do not appear as Node runtime packages, so source results remain necessary. Model weights, runtime-generated state, host OS components, and unscanned external services are outside this dependency review. KEV status and exposure analysis add prioritization evidence but do not replace remediation. New advisories published after the scan timestamp require later scans.
