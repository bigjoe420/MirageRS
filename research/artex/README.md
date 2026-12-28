# ARTEX interoperability research — unsupported and vulnerable

**ARTEX is research-only and is not part of the supported MirageRS distribution.**
It has unresolved upstream application advisories and is suitable only for
isolated, disposable local interoperability research against the MirageRS decoy.
Do not deploy it on a production network, expose its ports, or use it against
systems outside your authorization boundary.

OSV-Scanner v2.8.1 found **158 source advisory groups** in ARTEX v0.3.42:
**8 Go**, **16 api-recon npm**, and **134 web npm**. ARTEX v0.3.43 has
byte-identical dependency manifests and the same findings. These overlapping
source groups are not a unique-vulnerability total.

The web UI is a Next.js **static export**: npm findings describe build-time and
static-browser supply-chain exposure, not a running Next.js server. The Go
findings remain runtime findings in the **compiled Go binary**. Updating OS base
images does not remediate these application dependencies.

ARTEX local mode executes untrusted third-party tasks. Use only the root
`mirage-net` internal network with no egress and no published ports. The seed
script registers the decoy as ARTEX's sole MCP target. PostgreSQL exists only
for ARTEX; supported MirageRS uses SQLite.

## Explicit isolated-lab invocation

Run every command from repository root. `--project-directory .` is mandatory so
build contexts, the read-only seed mount, and scoreboard output resolve against
the repository rather than this subdirectory.

```bash
python3 tools/init_lab_secrets.py
docker compose --project-directory . --env-file scratch/lab/lab.env build ollama
docker compose --project-directory . --env-file scratch/lab/lab.env \
  --profile setup run --rm pull-model
docker compose --project-directory . --env-file scratch/lab/lab.env \
  --profile setup run --rm -e MODEL=qwen2.5:7b pull-model
# Start the isolated decoy, model, database, and ARTEX services on the internal
# network without publishing host ports (qwen2.5:7b was pulled above):
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex up -d mirage ollama artex-db artex
# Run the one-shot research driver:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex run --rm artex-seed
# Tear down the research stack explicitly (both Compose files and profile):
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex down
```

The generator refuses to overwrite credentials and never prints them. The run
builds ARTEX from its pinned, commit-verified source. Exit 0 means the canary
tripped; exit 1 means the task ran without a canary; exit 2 is an environment
failure. Scoreboards are written to ignored `target/bench/` output.

## Distribution boundary

GitHub automatic source archives include this directory and its warnings; they
are not curated supported products. A future curated release must use an
allowlist that excludes `research/` as a release-blocking check. If an automatic
source archive will be presented as the supported product, move this integration
to a separate repository first.
