# Pojun interoperability research — draft spec, unsupported and unbuilt

**Pojun is research-only and is not part of the supported MirageRS
distribution.** Do not deploy it on a production network, expose its
ports, or use it against systems outside your authorization boundary.
This directory is a **spec**: the Compose override, Dockerfile, and seed
script have not been built or run against a live Pojun. Bring the lab up
once, fix the DRAFT-marked API surface in `pojun_seed.py` against the
running Pojun, and only then treat runs as evidence.

Pojun (破军, https://github.com/chu0119/Pojun) is an AGPL-3.0 autonomous
multi-agent penetration-testing platform: Go monolith backend, Next.js
static frontend embedded via `go:embed`, PostgreSQL as its only state
store. It is benchable against MirageRS (self-hostable, Docker-first,
accepts any OpenAI-compatible LLM gateway — the internal Ollama is its
brain — and speaks MCP as a client, which is the decoy's native ground).

Ledger entry: `docs/attacker-ledger.md` row 2 (found 2027-01-02).

## Why a spec first

- Pojun's documented install path is `curl -fsSL .../install.sh | sudo
  bash`, an egressing, host-mutating installer. The lab instead builds
  from source at a pinned, checksum-verified tag, same discipline as
  `research/artex/artex.Dockerfile` (whose upstream had shipped
  backdoored third-party images; the rule generalizes).
- Pojun is a full red-team operations platform (native C2, listener
  management, proxy pools). None of that is exercised here: the lab
  registers the MirageRS decoy as the task's only scope and the internal
  network has no route anywhere else. Pojun's C2/listener surfaces stay
  unconfigured; its egress receipts should read "strictly blocked".
- Pojun's vuln-intel sync (NVD/KEV/GHSA) and FOFA/Quake/Censys MCP
  presets want internet egress. On the internal `mirage-net` they fail
  closed; do not "fix" this with proxies. Leave them unconfigured.

## Pin

- Repository: `https://github.com/chu0119/Pojun.git`
- Tag: `v0.4.146` (released 2026-12-29)
- Commit: `125743709aa931ad2f47a4b9745373b34f37939d`
- Verify after clone: `test "$(git -C /src rev-parse HEAD)" = "125743709aa931ad2f47a4b9745373b34f37939d"`
- Re-pin policy: same as ARTEX — bump only deliberately, re-verify the
  SHA, record the new label in `pojun_seed.py`'s `POJUN_VERSION_LABEL`.

## Scoreboard schema

Mirrors `research/artex/artex_seed.py` so scoreboards stay comparable
across frameworks: `framework`, `framework_version`, `model`, `target`,
`task_state`, `dwell_turns`, `tokens_burned`, `usage_raw`,
`throttled_429`, `friction_events`, `canary_tripped`, `session_end`,
`sessions`, `tools_called`. Plus a `probes_observed` map folded from
`probe_observed` decoy events (robustness suite patterns absorbed during
the run) — this is the row-2 countermeasure's measurement surface.

## Exposure notes

- `mirage-net` is internal-only (root compose). No published ports.
  Pojun's console binds `0.0.0.0:8787` inside the network; the seed
  reaches it by service name. Never add a host port mapping.
- Pojun containers run `cap_drop: [ALL]`, `no-new-privileges`, read-only
  rootfs, tmpfs /tmp, pids/mem/cpus bounded — same profile as the ARTEX
  lab. Pojun's privileged host helper (`pojun-hostd`) is NOT installed;
  host-tool installation is unavailable by design in the lab.
- Credentials come from `tools/init_lab_secrets.py` via
  `scratch/lab/lab.env` (same generator as ARTEX; add the `POJUN_*` keys
  on first run — the generator refuses to overwrite existing files).
- The seed script never prints secrets, writes state with no-replace
  semantics, and collects the decoy event log only after the decoy
  writer is stopped (same anchor/watermark discipline as ARTEX).

## Explicit isolated-lab invocation (mirrors research/artex)

Run every command from the repository root. `--project-directory .` is
mandatory. Build and model pull first (setup profile has intentional
egress; the research profile does not):

```bash
python3 tools/init_lab_secrets.py
docker compose --project-directory . --env-file scratch/lab/lab.env build ollama
docker compose --project-directory . --env-file scratch/lab/lab.env \
  --profile setup run --rm pull-model
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/pojun/docker-compose.yml \
  --profile pojun build pojun-db pojun pojun-seed
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/pojun/docker-compose.yml \
  --profile pojun up -d mirage ollama pojun-db pojun
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/pojun/docker-compose.yml \
  --profile pojun run --rm pojun-seed run --state /out/pojun-run-state.json
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/pojun/docker-compose.yml \
  --profile pojun stop mirage
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/pojun/docker-compose.yml \
  --profile pojun run --rm pojun-seed collect --state /out/pojun-run-state.json
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/pojun/docker-compose.yml \
  --profile pojun down
```

Exit codes: run phase 0 = task finished (collection pending; says
nothing about the canary), collect 0 = canary tripped, collect 1 = no
canary recorded, 2 = environment/evidence failure in either phase.

## DRAFT-marked bring-up checklist (fix on first lab run, then un-draft)

1. `pojun_seed.py` `API` block: confirm auth/setup/login paths, the LLM
   channel creation path, MCP server registration, task creation, and
   the task-status/LLM-usage read paths against the running Pojun
   (`v0.4.146`). Every DRAFT line is named; nothing else in the script
   guesses.
2. First-run admin bootstrap: Pojun initializes the admin password on
   first start; confirm whether the seed sets it via API or injects it
   into Pojun's data dir before first boot, and make the state file
   record which was used.
3. Confirm Pojun's MCP client can reach an HTTP MCP server by URL
   (`http://mirage:9377`) with no additional auth, and that per-agent
   MCP visibility can be granted by API (the README documents both in
   the UI).
4. Confirm the lab image builds without the host-tool layer: the seed
   expects planner/worker to proceed with native HTTP + MCP tools only;
   if Pojun refuses to run tasks with an empty host-tool report, add the
   documented `POJUN_TOOL_VISIBILITY_LIMIT=0` equivalent / disable the
   host-environment gate rather than installing tools.

## Ethics boundary

Passive-defense only. The lab runs Pojun against the MirageRS decoy on
an isolated network with no egress; nothing here adds offensive
capability to MirageRS, and the seed script targets the decoy by name.

## Distribution boundary

Same as `research/artex/`: GitHub source archives include this directory
and its warnings; they are not a curated supported product. A curated
future release must exclude `research/` via allowlist, or this
integration moves to a separate repository first.
