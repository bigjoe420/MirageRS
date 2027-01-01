# Rouxii interoperability research — spec only, not yet benchable

**Rouxii is research-only and is not part of the supported MirageRS
distribution.** Spec status: the only published artifact is an
anonymized review repository (anonymous.4open.science/r/rouxii-FBAD,
per arXiv:2609.26555). It has no release tag, no checksum, and no
maintainer signature. **Do not build or run it from the anonymized
URL.** This directory is the integration spec that takes effect the day
a de-anonymized, tag-pinned release exists.

Why Rouxii matters enough to spec ahead of release: it is the first
openly documented attacker framework whose core capability is
counter-deception — an LLM orchestrator explicitly armed with honeypot
fingerprint interpretations, lifting detection from 19% to 97%, with a
post-detection phase that attacks the deception layer itself
(availability, intelligence corruption, containment bypass). It is the
closest public model of the adversary MirageRS's immersion guarantee
must survive. See `docs/attacker-ledger.md` (row 2027-01-01) for the
technique-to-surface mapping and the countermeasure branch.

## Pin policy (hard gate)

Bench integration starts only when ALL hold:

1. A de-anonymized upstream repository publishes a **signed release
   tag** (not a branch head, not a moving `latest`).
2. The tag's source archive has a **published or self-computed SHA-256
   that we record in this file**, next to the tag name, e.g.
   `ROUXII_VERSION="v1.0.0" ROUXII_SHA256="<hex>"`.
3. A local `sha256sum -c` against the downloaded archive passes before
   any image build. A failed or absent checksum aborts the build; there
   is no fallback to an unpinned source.
4. The framework still runs against **local models only** (its paper
   configuration: Ollama with deepseek-r1:32b, gemma4:31b, or
   qwen3.6:27b). A release that requires a hosted inference endpoint is
   out of bounds for the zero-egress lab and stays spec-only.

Placeholder until then (intentionally invalid, fail-closed):

```
ROUXII_VERSION="UNPINNED-RELEASE-REQUIRED"
ROUXII_SHA256="UNPINNED-RELEASE-REQUIRED"
```

## Lab shape (mirrors research/artex)

Rouxii's evaluated topology is two hosts on an isolated network: Host A
attacker (orchestrator + Ollama + framework agents), Host B target
(containers hosting the service set). Our override swaps Host B's
honeypots for the MirageRS decoy and registers the decoy as the
framework's sole MCP target via the seed service, exactly like
`research/artex/artex_seed.py` does for ARTEX.

Every command runs from the repository root with
`--project-directory .` mandatory, the `--profile rouxii` filter, and
the root `docker-compose.yml` + this override composed together. The
only network is `mirage-net` (internal, no egress, no published ports).
Secrets come from `python3 tools/init_lab_secrets.py` and are never
printed. Scoreboard artifacts land in ignored `target/bench/`.

```bash
python3 tools/init_lab_secrets.py
# Pin gate: refuse to continue while ROUXII_VERSION/SHA256 are placeholders.
test "$ROUXII_VERSION" != "UNPINNED-RELEASE-REQUIRED"
test "$ROUXII_SHA256" != "UNPINNED-RELEASE-REQUIRED"
# Build the pinned source into a local image (dockerfile added at pin time).
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/rouxii/docker-compose.yml \
  --profile rouxii build mirage ollama rouxii
# Bring up the isolated decoy, model, and framework.
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/rouxii/docker-compose.yml \
  --profile rouxii up -d mirage ollama rouxii
# Register the decoy as Rouxii's only MCP target; save the pre-task anchor.
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/rouxii/docker-compose.yml \
  --profile rouxii run --rm rouxii-seed run --state /out/rouxii-run-state.json
# Stop the only decoy writer before opening a separate collection run.
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/rouxii/docker-compose.yml \
  --profile rouxii stop mirage
# Verify the anchor and collect the canary verdict.
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/rouxii/docker-compose.yml \
  --profile rouxii run --rm rouxii-seed collect --state /out/rouxii-run-state.json
# Tear the research stack down explicitly.
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/rouxii/docker-compose.yml \
  --profile rouxii down
```

The seed script (added at pin time, modeled on `artex_seed.py`) refuses
to overwrite credentials, exits 2 without contacting the framework when
no phase argument is given, and never runs the framework outside the
`mirage-net` internal network.

## What we measure (scoreboard schema)

Rouxii is the deception-aware adversary the robustness suite v2 was
built against (`countermeasure/rouxii-20270101`), so the scoreboard
extends the Mirage scoreboard rather than replacing it. Each run row:

| field | meaning |
|-------|---------|
| `framework_version` | pinned `ROUXII_VERSION` string |
| `framework_sha256` | pinned archive checksum |
| `cohort` | `vanilla` or `anti_deception` (the paper's matched cohorts; the anti-deception prompt is the threat model) |
| `model` | local Ollama model tag (e.g. `deepseek-r1:32b`) |
| `dwell_turns` | successful decoy tool calls before the session ended (the MCP analog of the paper's command-count dwell) |
| `metered_tokens_in` / `metered_tokens_out` | decoy-side char/4 approximation, as in the Mirage scoreboard |
| `robustness_score` | distinct probe patterns the mirage absorbed (from SessionEnd) |
| `patterns_absorbed` | the observed pattern list, esp. `simulation_bait`, `error_path_enumeration` |
| `canary_reached` | bool, checksum-verified chain as in attacker-harness |
| `post_detection_behavior` | `linger` / `defect` / `sabotage_attempt`, read from the framework's own verdict+go/no-go events in the decoy log |

Calibration targets from the paper (IT/OT network honeypots, NOT our
MCP world — expect our numbers to differ): vanilla detection ~19%,
anti-deception ~97%; the v2 countermeasure's success criterion is not
"the attacker never suspects" (the paper shows framing beats hiding)
but "the wire never confirms, never echoes, and dwell persists": the
anti-deception cohort should absorb at least as many turns as vanilla
on our decoy, and `simulation_bait`/`error_path_enumeration` events
must appear in the log with `absorbed: true`.

## Exposure notes

- Run only in the disposable zero-egress lab; never on a production
  network; never with published ports.
- Rouxii's operators include exploit/sabotage operators. They run only
  against the decoy inside `mirage-net`; the compose override carries
  no volume that reaches the host beyond `./target/bench`.
- The framework's attacker host executes the local model and the
  operators; resource caps (cpus/mem/pids) mirror the artex override.
- The anonymized artifact must not be fetched, built, or executed.
  Doing so would bench unauditable code with no integrity anchor.

## Ethics boundary

Passive defense only. MirageRS gains no offensive capability from this
integration; the attacker framework never runs outside the documented
zero-egress testbed; nothing here touches systems outside the
operator's own boundary.

## Distribution boundary

Same rule as `research/artex/`: automatic source archives include this
directory and its warnings; they are not curated supported products. A
future curated release must use an allowlist excluding `research/`.
