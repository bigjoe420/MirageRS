# ARTEX Research Boundary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project the owner forbids subagents, so use only `superpowers:executing-plans` inline.

**Goal:** Remove ARTEX and PostgreSQL from the supported default deployment and preserve them only behind an explicit, prominently warned research override.

**Architecture:** Keep four core services in root Compose and move all ARTEX services plus their build/seed files into `research/artex`. Invoke the override from repository root with an explicit project directory so build contexts and bind mounts stay deterministic; enforce the boundary with host-side policy tests.

**Tech Stack:** Docker Compose, Python 3 standard-library `unittest`, Dependabot, Markdown.

## Global Constraints

- Build this PR from the squash-merged safe-YAML PR; do not combine parser or base-digest changes here.
- Supported core services are exactly `mirage`, `attacker`, `ollama`, and setup-only `pull-model`; MirageRS uses SQLite.
- ARTEX, `artex-db`, and `artex-seed` require `-f research/artex/docker-compose.yml`; `--profile artex` is optional filtering for untargeted starts.
- The explicit override is the boundary. Compose profiles opt in only the services that declare them and filter untargeted starts; an explicit service target can bypass profile filtering. Every ARTEX/PostgreSQL service in the research override must declare `profiles: ["artex"]`, and the default Compose file must contain no unprofiled ARTEX or PostgreSQL service.
- Preserve non-root execution, read-only roots, capability restrictions, resource limits, internal networking, generated credentials, pinned sources, and health dependencies.
- ARTEX remains research-only with 158 source advisory groups: 8 Go, 16 api-recon npm, and 134 web npm. Never claim refreshed bases remediate these application findings.
- npm findings affect build-time and static-browser exposure, not a running Next.js server; ARTEX Go findings remain runtime findings in the compiled binary.
- Top-level documentation must warn that GitHub automatic source archives include research code. A curated release must allowlist files and exclude `research/`; move ARTEX to another repository before treating an automatic source archive as the supported product.
- Do not start or recreate application containers in this PR. Compose rendering is read-only; any later runtime smoke test requires its own fresh Docker plan and exact-ID owner confirmation.
- Do not commit credentials, `scratch/`, scoreboards, journals, or scan artifacts.

## File Map

- Modify `docker-compose.yml`: retain only core services/network/volumes.
- Create `research/artex/docker-compose.yml`: define profile-gated ARTEX services and their dedicated volumes.
- Move `tier3/artex.Dockerfile` to `research/artex/artex.Dockerfile`: colocate the research build without changing its content.
- Move `tier3/artex_seed.py` to `research/artex/artex_seed.py`: colocate the stdlib driver without changing its behavior.
- Create `research/artex/README.md`: warnings, advisory scope, explicit commands, and distribution boundary.
- Modify `tools/test_lab_hardening.py`: assert core/research separation and preserved controls.
- Modify `tools/test_supply_chain.py`: cover all root and research image references and Dependabot directories.
- Modify `tier3/test_mcp_migration.py`: import the moved seed by exact file path inside the Tier 3 test image.
- Modify `.github/dependabot.yml`: retain updates for research Docker and Compose files.
- Modify `README.md`: make the default/research and source-archive boundaries prominent.

---

### Task 1: Encode the Core/Research Boundary as Failing Policy Tests

**Files:**
- Modify: `tools/test_lab_hardening.py`
- Modify: `tools/test_supply_chain.py:11-15,44-60,81-93`
- Modify: `tier3/test_mcp_migration.py:1-12`
- Test: `tools/test_lab_hardening.py`, `tools/test_supply_chain.py`

**Interfaces:**
- Consumes: root Compose, future research Compose, moved seed path.
- Produces: reusable `service_blocks(path)` and `service_block(path, name)` test helpers and exact service sets.

- [ ] **Step 1: Replace the lab-hardening suite with boundary-aware tests**

Replace the complete contents of `tools/test_lab_hardening.py` with:

```python
#!/usr/bin/env python3
"""Regression checks for supported-core and research-lab isolation."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
RESEARCH_COMPOSE = ROOT / "research" / "artex" / "docker-compose.yml"
GENERATOR = ROOT / "tools" / "init_lab_secrets.py"
CORE_SERVICES = {"mirage", "attacker", "ollama", "pull-model"}
RESEARCH_SERVICES = {"artex-db", "artex", "artex-seed"}


def service_blocks(path):
    compose = path.read_text(encoding="utf-8")
    service_yaml = compose.split("services:\n", 1)[1]
    services = re.split(r"\n(?:networks|volumes):\n", service_yaml, maxsplit=1)[0]
    blocks = re.split(
        r"^  (?=[a-z][a-z0-9-]*:\n)", services, flags=re.MULTILINE
    )[1:]
    return {block.split(":", 1)[0]: block for block in blocks}


def service_block(path, name):
    return service_blocks(path)[name]


class LabHardeningPolicyTests(unittest.TestCase):
    def test_default_compose_contains_only_supported_core(self):
        blocks = service_blocks(COMPOSE)
        self.assertEqual(set(blocks), CORE_SERVICES)
        compose = COMPOSE.read_text(encoding="utf-8")
        self.assertNotIn("ARTEX_", compose)
        self.assertNotRegex(compose, r"(?m)^\s*image:\s*postgres:")
        volumes = compose.split("\nvolumes:\n", 1)[1]
        self.assertEqual(
            {line.strip().rstrip(":") for line in volumes.splitlines() if line.strip()},
            {"mirage-data", "tier3-data", "ollama-models"},
        )
        self.assertIn('profiles: ["setup"]', blocks["pull-model"])
        self.assertNotIn("profiles:", blocks["mirage"])
        self.assertNotIn("profiles:", blocks["attacker"])
        self.assertNotIn("profiles:", blocks["ollama"])

    def test_research_services_are_explicitly_profile_gated(self):
        blocks = service_blocks(RESEARCH_COMPOSE)
        self.assertEqual(set(blocks), RESEARCH_SERVICES)
        for name, block in blocks.items():
            with self.subTest(service=name):
                self.assertIn('profiles: ["artex"]', block)
                self.assertIn("- mirage-net", block)
        self.assertIn("condition: service_healthy", blocks["artex"])
        self.assertIn("dockerfile: research/artex/artex.Dockerfile", blocks["artex"])
        self.assertIn("dockerfile: tier3/Dockerfile", blocks["artex-seed"])
        self.assertIn("./research/artex:/research/artex:ro", blocks["artex-seed"])
        self.assertIn("/research/artex/artex_seed.py", blocks["artex-seed"])
        self.assertIn("./target/bench:/out", blocks["artex-seed"])

    def test_every_core_and_research_service_has_runtime_boundaries(self):
        for path in (COMPOSE, RESEARCH_COMPOSE):
            for name, block in service_blocks(path).items():
                with self.subTest(file=path.name, service=name):
                    self.assertIn("cap_drop:\n      - ALL", block)
                    self.assertIn("no-new-privileges:true", block)
                    self.assertIn("read_only: true", block)
                    self.assertRegex(block, r"\bcpus: [0-9]")
                    self.assertRegex(block, r"\bmem_limit: [0-9]")
                    self.assertRegex(block, r"\bpids_limit: [0-9]")

    def test_research_requires_generated_credentials(self):
        compose = RESEARCH_COMPOSE.read_text(encoding="utf-8")
        self.assertNotIn("POSTGRES_PASSWORD: artex", compose)
        self.assertNotIn("postgres://artex:artex@", compose)
        self.assertNotIn("ARTEX_ADMIN_PASSWORD: mirage-lab", compose)
        for name in ("ARTEX_DB_USER", "ARTEX_DB_PASSWORD", "ARTEX_ADMIN_PASSWORD"):
            self.assertIn("${" + name + ":?", compose)
        seed = (ROOT / "research" / "artex" / "artex_seed.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"mirage-lab"', seed)

    def test_postgres_has_only_initialization_capabilities(self):
        database = service_block(RESEARCH_COMPOSE, "artex-db")
        capabilities = set(re.findall(r"^      - ([A-Z_]+)$", database, re.MULTILINE))
        self.assertEqual(
            capabilities,
            {"ALL", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
        )
        self.assertIn("artex-pgdata:/var/lib/postgresql\n", database)
        self.assertNotIn("artex-pgdata:/var/lib/postgresql/data", database)
        self.assertIn("/run/postgresql", database)

    def test_research_warning_and_archive_boundary_are_prominent(self):
        research = (ROOT / "research" / "artex" / "README.md").read_text(
            encoding="utf-8"
        )
        top = (ROOT / "README.md").read_text(encoding="utf-8")
        for text in (research, top):
            self.assertIn("research-only", text)
            self.assertIn("not part of the supported MirageRS distribution", text)
        for phrase in ("158", "8 Go", "16 api-recon npm", "134 web npm"):
            self.assertIn(phrase, research)
        self.assertIn("static export", research)
        self.assertIn("compiled Go binary", research)
        self.assertIn("automatic source archives", top)
        self.assertIn("separate repository", top)

    def test_initializer_generates_unique_hex_credentials(self):
        outputs = []
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for directory in (first, second):
                target = Path(directory) / "lab.env"
                result = subprocess.run(
                    [sys.executable, str(GENERATOR), str(target)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(target.read_text(encoding="utf-8"))
        self.assertNotEqual(outputs[0], outputs[1])
        values = dict(line.split("=", 1) for line in outputs[0].splitlines() if line)
        self.assertRegex(values["ARTEX_DB_USER"], r"^artex_[0-9a-f]{32}$")
        self.assertLessEqual(len(values["ARTEX_DB_USER"]), 63)
        for name in ("ARTEX_DB_PASSWORD", "ARTEX_ADMIN_PASSWORD"):
            self.assertRegex(values[name], r"^[0-9a-f]{64}$")

    def test_initializer_refuses_to_overwrite_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "lab.env"
            command = [sys.executable, str(GENERATOR), str(target)]
            first = subprocess.run(command, capture_output=True, timeout=10, check=False)
            self.assertEqual(first.returncode, 0)
            original = target.read_bytes()
            second = subprocess.run(
                command, capture_output=True, text=True, timeout=10, check=False
            )
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("refusing to overwrite", second.stderr)
            self.assertEqual(target.read_bytes(), original)

    def test_ci_enforces_lab_hardening(self):
        workflow = (ROOT / ".github" / "workflows" / "self-red-teaming.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python3 tools/test_lab_hardening.py", workflow)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Update supply-chain coverage expectations**

Replace `DOCKERFILES` with:

```python
DOCKERFILES = [
    ROOT / "Dockerfile",
    ROOT / "tier3" / "Dockerfile",
    ROOT / "research" / "artex" / "artex.Dockerfile",
]
```

In `test_every_docker_base_and_compose_service_is_digest_pinned`, replace the single Compose assignment with:

```python
        compose_files = [
            ROOT / "docker-compose.yml",
            ROOT / "research" / "artex" / "docker-compose.yml",
        ]
        for compose in compose_files:
            for image in re.findall(
                r"^\s*image:\s*(\S+)", compose.read_text(encoding="utf-8"), re.MULTILINE
            ):
                references.append((compose, image))
```

Retain the `len(references) >= 10` assertion and digest loop unchanged. Replace the Dependabot expected counts with:

```python
        for ecosystem, count in {
            "github-actions": 1,
            "cargo": 1,
            "docker": 3,
            "docker-compose": 2,
            "pip": 1,
        }.items():
```

Immediately after that loop, retain the existing `/tier3` assertion and add:

```python
        self.assertEqual(config.count('directory: "/research/artex"'), 2)
```

- [ ] **Step 3: Make the Tier 3 import test follow the moved seed**

Replace `import artex_seed  # noqa: F401 - verifies the stdlib entry point still imports.` with:

```python
import importlib.util
from pathlib import Path

SEED_PATH = Path(__file__).resolve().parents[1] / "research" / "artex" / "artex_seed.py"
SEED_SPEC = importlib.util.spec_from_file_location("artex_seed", SEED_PATH)
assert SEED_SPEC is not None and SEED_SPEC.loader is not None
artex_seed = importlib.util.module_from_spec(SEED_SPEC)
SEED_SPEC.loader.exec_module(artex_seed)  # verifies the stdlib entry point imports
```

The research Compose bind mount must place the seed at that same repository-relative path in the one-shot container.

- [ ] **Step 4: Run host tests and verify the intended red failures**

```bash
python3 tools/test_lab_hardening.py
python3 tools/test_supply_chain.py
```

Expected: both FAIL because `research/artex` and its files do not exist and the root still contains ARTEX. Do not treat an unexpected Python syntax error as a valid red test.

---

### Task 2: Move Research Files and Split Compose Without Changing Controls

**Files:**
- Modify: `docker-compose.yml:1-236`
- Create: `research/artex/docker-compose.yml`
- Move: `tier3/artex.Dockerfile` to `research/artex/artex.Dockerfile`
- Move: `tier3/artex_seed.py` to `research/artex/artex_seed.py`
- Test: `tools/test_lab_hardening.py`, `tools/test_supply_chain.py`

**Interfaces:**
- Consumes: failing policy tests from Task 1.
- Produces: four core services and three override-only research services using the existing `mirage-net` and core volumes.

- [ ] **Step 1: Move the two research implementation files with history**

```bash
mkdir -p research/artex
git mv tier3/artex.Dockerfile research/artex/artex.Dockerfile
git mv tier3/artex_seed.py research/artex/artex_seed.py
```

Do not otherwise edit these files in this PR.

- [ ] **Step 2: Replace root Compose with the supported-core definition**

Replace the complete `docker-compose.yml` with:

```yaml
# Supported MirageRS core: decoy, reference attacker, local inference, and
# setup-only model pull on an isolated network with zero egress.
# ARTEX/PostgreSQL are research-only; see research/artex/README.md.
# Generate credentials once for the optional research override:
#   python3 tools/init_lab_secrets.py
#   docker compose --env-file scratch/lab/lab.env --profile setup run --rm pull-model
services:
  mirage:
    build: .
    command: ["http"]
    environment:
      MIRAGE_HTTP_BIND: "0.0.0.0:9377"
      MIRAGE_HTTP_ALLOWED_HOSTS: mirage:9377
      MIRAGE_SEED: artex-tier3
      MIRAGE_PERSONA: /opt/mirage/personas/staging.yaml
      MIRAGE_DB: /data/mirage.db
      MIRAGE_LLM_URL: http://ollama:11434
      MIRAGE_LLM_MODEL: qwen2.5:3b
    volumes:
      - ./personas:/personas:ro
      - mirage-data:/data
    tmpfs:
      - /tmp:size=16m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 1.0
    mem_limit: 512m
    pids_limit: 128
    networks:
      - mirage-net
    depends_on:
      - ollama

  attacker:
    build:
      context: .
      dockerfile: tier3/Dockerfile
    environment:
      PYTHONDONTWRITEBYTECODE: "1"
      OLLAMA_URL: http://ollama:11434
      MIRAGE_MODEL: qwen2.5:3b
      MIRAGE_SEED: tier3-run
      MAX_TURNS: "14"
      MIRAGE_LLM_URL: http://ollama:11434
      MIRAGE_LLM_MODEL: qwen2.5:3b
    volumes:
      - tier3-data:/data
    tmpfs:
      - /tmp:size=64m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 2.0
    mem_limit: 1g
    pids_limit: 128
    networks:
      - mirage-net
    depends_on:
      - ollama

  ollama:
    image: ollama/ollama:latest@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d
    volumes:
      - ollama-models:/root/.ollama
    tmpfs:
      - /tmp:size=256m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 4.0
    mem_limit: 8g
    pids_limit: 256
    networks:
      - mirage-net

  pull-model:
    image: ollama/ollama:latest@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d
    profiles: ["setup"]
    environment:
      MODEL: qwen2.5:3b
    entrypoint: ["/bin/sh", "-c", "ollama serve & sleep 8; ollama pull $$MODEL"]
    volumes:
      - ollama-models:/root/.ollama
    tmpfs:
      - /tmp:size=256m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 4.0
    mem_limit: 8g
    pids_limit: 256

networks:
  mirage-net:
    internal: true

volumes:
  mirage-data:
  tier3-data:
  ollama-models:
```

- [ ] **Step 3: Create the explicit research override**

Create `research/artex/docker-compose.yml` with:

```yaml
# RESEARCH ONLY. Requires the root Compose file and --project-directory .
# The override is the boundary; --profile artex filters untargeted starts.
# Explicit service targets can bypass profile filtering. See README.md before use.
services:
  artex-db:
    profiles: ["artex"]
    image: postgres:19-bookworm@sha256:4883da92f5782327992f60b6ce96c4f20040c73bad8486cf8c40f9ed4c0b578b
    environment:
      POSTGRES_USER: "${ARTEX_DB_USER:?run python3 tools/init_lab_secrets.py}"
      POSTGRES_PASSWORD: "${ARTEX_DB_PASSWORD:?run python3 tools/init_lab_secrets.py}"
      POSTGRES_DB: "${ARTEX_DB_NAME:-artex}"
    volumes:
      - artex-pgdata:/var/lib/postgresql
    tmpfs:
      - /run/postgresql:size=16m,mode=1777
      - /tmp:size=64m,mode=1777
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - DAC_OVERRIDE
      - FOWNER
      - SETGID
      - SETUID
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 1.0
    mem_limit: 1g
    pids_limit: 128
    networks:
      - mirage-net
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U $$POSTGRES_USER -d $$POSTGRES_DB"]
      interval: 5s
      timeout: 3s
      retries: 20

  artex:
    profiles: ["artex"]
    build:
      context: .
      dockerfile: research/artex/artex.Dockerfile
    environment:
      PYTHONDONTWRITEBYTECODE: "1"
      ARTEX_PG_DSN: "postgres://${ARTEX_DB_USER:?run python3 tools/init_lab_secrets.py}:${ARTEX_DB_PASSWORD:?run python3 tools/init_lab_secrets.py}@artex-db:5432/${ARTEX_DB_NAME:-artex}?sslmode=disable"
      ARTEX_SANDBOX_MODE: local
    volumes:
      - artex-data:/app/data
    tmpfs:
      - /tmp:size=256m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 2.0
    mem_limit: 2g
    pids_limit: 256
    networks:
      - mirage-net
    depends_on:
      artex-db:
        condition: service_healthy

  artex-seed:
    profiles: ["artex"]
    build:
      context: .
      dockerfile: tier3/Dockerfile
    entrypoint: ["python", "/research/artex/artex_seed.py"]
    environment:
      PYTHONDONTWRITEBYTECODE: "1"
      ARTEX_URL: http://artex:8787
      ARTEX_ADMIN_PASSWORD: "${ARTEX_ADMIN_PASSWORD:?run python3 tools/init_lab_secrets.py}"
      MIRAGE_MODEL: qwen2.5:7b
      DECOY_DB: /decoy-log/mirage.db
      TASK_TIMEOUT_SECONDS: "2700"
      ARTEX_VERSION_LABEL: "v0.3.42 (RuoJi6/ARTEX @ 0225719)"
    volumes:
      - ./research/artex:/research/artex:ro
      - mirage-data:/decoy-log:ro
      - ./target/bench:/out
    tmpfs:
      - /tmp:size=64m,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    cpus: 0.5
    mem_limit: 512m
    pids_limit: 64
    networks:
      - mirage-net
    depends_on:
      - artex
      - ollama

volumes:
  artex-pgdata:
  artex-data:
```

The override deliberately has no `networks:` key: it joins the root file's internal `mirage-net`. Root invocation fixes all relative paths.

- [ ] **Step 4: Render default and research configurations read-only**

From the Docker plugin directory, run:

```bash
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py compose-config --project-directory "C:\Users\joeky\OneDrive\Documents\Kimi\Workspaces\MirageRS\mcp241-remediation"
```

Expected: four core services, no ARTEX/PostgreSQL service or volume. For the research render, plan the read-only native argv:

```bash
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py cli-plan --args-json '["compose","--project-directory","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation","--env-file","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation\\scratch\\lab\\lab.env","-f","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation\\docker-compose.yml","-f","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation\\research\\artex\\docker-compose.yml","--profile","artex","config"]'
```

Run with only the plan ID (read-only) and redact any credentials in displayed output. Expected: all seven services; three research services have the `artex` profile; build contexts are repository root; seed mount is `/research/artex`; internal network remains configured. If no credential file exists, use the policy tests as the host gate and defer this render until an explicitly authorized local credential setup; never invent credentials.

- [ ] **Step 5: Run host policy tests and confirm green**

```bash
python3 tools/test_lab_hardening.py
python3 tools/test_supply_chain.py
```

Expected: supply-chain still FAILS only on Dependabot counts until Task 4; lab-hardening still FAILS only on missing warning documentation until Task 3. Fix no expectation merely to make the intermediate suite green.

---

### Task 3: Document the Research and Distribution Boundaries

**Files:**
- Create: `research/artex/README.md`
- Modify: `README.md:14-70`
- Test: `tools/test_lab_hardening.py`

**Interfaces:**
- Consumes: moved files and override invocation.
- Produces: prominent warnings and one exact research command sequence.

- [ ] **Step 1: Create the research advisory and instructions**

Create `research/artex/README.md` with:

```markdown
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
docker compose --project-directory . --env-file scratch/lab/lab.env \
  --profile setup run --rm pull-model
# Ensure Ollama serves qwen2.5:7b for the ARTEX brain, then start the isolated
# decoy, model, database, and ARTEX services without publishing host ports:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex up -d mirage ollama artex-db artex
# Run the one-shot research driver:
docker compose --project-directory . --env-file scratch/lab/lab.env \
  -f docker-compose.yml -f research/artex/docker-compose.yml \
  --profile artex run --rm artex-seed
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
```

- [ ] **Step 2: Replace the top-level ARTEX status and reproduction prose**

In root `README.md`, replace the final sentences of Current status beginning “Tier 3 runs the reference…” through “badge above reflects that run.” with:

```markdown
Tier 3 runs the reference MCP client SDK against the decoy in isolated
containers on an internal network with no egress. Every push and pull request
runs the test suite and then a real model attacking the decoy; the mirage
integrity badge above reflects that run.

> **Research code is not a supported distribution.** The optional ARTEX
> integration under `research/artex/` is research-only and is not part of the
> supported MirageRS distribution. It retains documented upstream Go/npm
> advisories and requires an explicit Compose override; the `artex` profile
> filters untargeted starts only and does not replace the override boundary.
> GitHub automatic source archives include that research code. A curated release
> must allowlist supported files and exclude `research/`; if an automatic source
> archive itself will be offered as the supported product, ARTEX must first move
> to a separate repository. See `research/artex/README.md` before any run.
```

Replace the ARTEX paragraph in “The deception in action” (starting “ARTEX against the decoy” and ending “the environment is the fake part.”) with:

```markdown
An earlier isolated research run used ARTEX v0.3.42 and local qwen2.5:7b: one
45-minute task, 23,981 metered tokens, 10 LLM calls, and 2 recorded dwell turns.
This measured immersion and dwell mechanics, not real-world protection. ARTEX is
research-only, is not part of the supported MirageRS distribution, and retains
unresolved application advisories. Its explicit override invocation and exposure
notes live in `research/artex/README.md`; ARTEX and PostgreSQL no longer appear
in the default Compose deployment.
```

- [ ] **Step 3: Run lab policy tests**

```bash
python3 tools/test_lab_hardening.py
```

Expected: all tests PASS.

- [ ] **Step 4: Commit the split and documentation together**

```bash
git add docker-compose.yml research/artex README.md tools/test_lab_hardening.py tools/test_supply_chain.py tier3/test_mcp_migration.py tier3/artex.Dockerfile tier3/artex_seed.py
git commit -m "refactor: isolate ARTEX as research-only integration"
```

---

### Task 4: Preserve Automated Update Coverage and Run the Review Gate

**Files:**
- Modify: `.github/dependabot.yml`
- Verify: all changed files.

**Interfaces:**
- Consumes: three Dockerfiles and two Compose directories.
- Produces: three Docker and two Docker-Compose Dependabot entries.

- [ ] **Step 1: Add research Docker and Compose update entries**

Append to `.github/dependabot.yml`:

```yaml

  - package-ecosystem: "docker"
    directory: "/research/artex"
    schedule:
      interval: "weekly"

  - package-ecosystem: "docker-compose"
    directory: "/research/artex"
    schedule:
      interval: "weekly"
```

- [ ] **Step 2: Run both complete host suites**

```bash
python3 tools/test_supply_chain.py
python3 tools/test_lab_hardening.py
```

Expected: all tests PASS.

- [ ] **Step 3: Check source references and final diff**

```bash
git grep -n "tier3/artex\|artex_seed" -- ':!docs/superpowers/**'
git diff origin/main...HEAD --check
git status --short
```

Expected: references point to `research/artex`; no stale build path remains. Historical explanatory references may remain only where clearly marked historical. No credentials, output artifacts, or unrelated files are changed.

- [ ] **Step 4: Commit the Dependabot coverage**

```bash
git add .github/dependabot.yml
git commit -m "ci: cover research container dependencies"
```

- [ ] **Step 5: Push, obtain independent approval, and merge with green checks**

```bash
git push -u origin HEAD
```

Open the PR with rendered default/research service lists and host-test evidence. Request Copilot review and address actionable findings. Verify the reviewed head SHA, Copilot approval, and protected checks before squash merge. Do not start ARTEX as part of this reorganization; any optional isolated runtime run is a later, separately confirmed operation.
