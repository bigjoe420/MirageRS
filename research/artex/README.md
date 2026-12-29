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
# Rebuild the decoy so its event store has the required persistent identity:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex build mirage
# Start the isolated decoy, model, database, and ARTEX services on the internal
# network without publishing host ports (qwen2.5:7b was pulled above):
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex up -d mirage ollama artex-db artex
# Run ARTEX and save its pre-task evidence anchor; this does not collect evidence:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex run --rm artex-seed run --state /out/artex-run-state.json
# Stop the only decoy writer before opening a separate collection invocation:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex stop mirage
# Verify the saved anchor and collect only after MirageRS has stopped:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex run --rm artex-seed collect --state /out/artex-run-state.json
# Tear down the research stack explicitly (both Compose files and profile):
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex down
```

The generator refuses to overwrite credentials and never prints them. The run
builds ARTEX from its pinned, commit-verified source. No phase argument exits 2
without contacting ARTEX or SQLite. A successful run exit 0 means collection is pending,
not that the canary did or did not trip. After the writer is stopped,
collect exit 0 means the canary tripped and collect exit 1 means no canary was
recorded. Either phase exits 2 on an environment or evidence failure. Refusing
to collect until the external writer-shutdown precondition is satisfied keeps
the saved snapshot, anchor, and appended event sequence meaningful.

Run state is saved as ignored `target/bench/artex-run-state.json` and scoreboards
are written to the same ignored output directory. Publication creates the state
file without replacing an existing file. If no-replace publication is unsupported
on the mount, the run fails as an environment failure; it never falls back to a
replacing rename. The script requests POSIX mode `0600` where supported, but that
does not provide confidentiality on Windows-backed mounts that ignore POSIX modes.

## Distribution boundary

GitHub automatic source archives include this directory and its warnings; they
are not curated supported products. A future curated release must use an
allowlist that excludes `research/` as a release-blocking check. If an automatic
source archive will be presented as the supported product, move this integration
to a separate repository first.
