# Runtime Base Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project the owner forbids subagents, so use only `superpowers:executing-plans` inline.

**Goal:** Refresh every official base input to an immutable current Linux amd64 digest, rebuild and rescan the exact targets, and remediate or explicitly disposition every residual advisory.

**Architecture:** Pin upstream multi-architecture index digests without mutable OS upgrade commands. Verify the refreshed images, repeat layer-aware OSV scans, compare advisory groups by exact target, and generate an auditable report with raw-evidence hashes while keeping large evidence outside Git.

**Tech Stack:** Docker BuildKit/Compose, official OCI images, OSV-Scanner v2.8.1, Python 3, CISA KEV JSON, Markdown.

## Global Constraints

- Build this PR from the squash-merged ARTEX-boundary PR; do not include YAML or file-layout changes.
- Re-resolve every digest immediately before editing if implementation is materially later than 2026-12-25; never assume the planning values remain current.
- Pin Linux amd64 targets and verify registry provenance. Do not substitute a stale local cache for the registry-verified image.
- Never add mutable `apt-get upgrade`; identical source must not vary with mirror execution time. A snapshot/alternative-base migration requires a separate design if official refreshes are insufficient.
- Every fix-available supported-core finding must be remediated before completion. Any remaining Critical/High core finding without a compatible fix requires explicit owner acceptance, target-specific exposure analysis, and compensating controls.
- Cross-check remaining Critical/High CVE IDs against CISA KEV. Debian `unimportant`, no-DSA, and scanner importance are evidence, not blanket suppressions.
- Research-only ARTEX/PostgreSQL findings remain excluded from the supported-core claim and prominently documented; shared base updates do not remediate ARTEX application dependencies.
- Counts from source and images overlap and must never be summed as unique vulnerabilities.
- Every build, run, save, export, and cleanup needs a fresh Docker plan with complete redacted argv, context, risk, blast radius, and owner confirmation of that exact plan ID. Never reuse a consumed plan ID or run bare Docker.
- Do not restart existing application containers. Do not commit raw scans, downloaded images, credentials, journals, or caches.

## File Map

- Modify `tools/test_supply_chain.py`: lock expected official base targets and all Compose/CI references to verified digests.
- Modify `Dockerfile`: refresh Rust build and Debian runtime bases.
- Modify `tier3/Dockerfile`: refresh Rust build and Python runtime bases.
- Modify `research/artex/artex.Dockerfile`: refresh Debian, Node, and Go bases only; preserve pinned ARTEX source.
- Modify `docker-compose.yml`: refresh both Ollama references.
- Modify `research/artex/docker-compose.yml`: refresh PostgreSQL.
- Modify `.github/workflows/self-red-teaming.yml`: refresh the CI Ollama reference.
- Create `docs/security/runtime-base-remediation-2026-12-25.md`: old/new identities, verification, residual triage, evidence hashes, and limitations.
- Use but never commit `advisory-scan/results-remediated/`: raw JSON evidence.

## Verified Planning Targets

Revalidate these read-only with `docker manifest inspect --verbose` through `cli-plan`/`cli-run` before use. The selected descriptor must be `linux/amd64`; record the multi-platform index digest below, not a child manifest digest.

| Reference | Linux amd64 index digest resolved 2026-12-25 |
|---|---|
| `rust:1-bookworm` | `sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6` |
| `debian:bookworm-slim` | `sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b` |
| `python:3.15-slim` | `sha256:82b100fe5a2c095d1a0fa420414f8a0aff2703543f886fa20938c1b75aceeb20` |
| `node:26-bookworm-slim` | `sha256:4efb752c7d33702f7c9411ee09342c53b41dacc97fa06620593b20c33521bc7c` |
| `golang:1.27-bookworm` | `sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65` |
| `postgres:19-bookworm` | `sha256:f421e087ff12ad46b3e93ae17172e618f48084308185c87d187140ed3c0bc4ed` |
| `ollama/ollama:latest` | `sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0` |

---

### Task 1: Fail Policy Tests on the Old Runtime Identities

**Files:**
- Modify: `tools/test_supply_chain.py`
- Test: `tools/test_supply_chain.py`

**Interfaces:**
- Consumes: verified digest table above.
- Produces: `EXPECTED_IMAGE_REFERENCES`, an exact allowlist of image references accepted in Dockerfiles, Compose, and CI.

- [ ] **Step 1: Add exact target assertions**

Add this constant below `DOCKERFILES`:

```python
EXPECTED_IMAGE_REFERENCES = {
    "rust:1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6",
    "debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b",
    "python:3.15-slim@sha256:82b100fe5a2c095d1a0fa420414f8a0aff2703543f886fa20938c1b75aceeb20",
    "node:26-bookworm-slim@sha256:4efb752c7d33702f7c9411ee09342c53b41dacc97fa06620593b20c33521bc7c",
    "golang:1.27-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65",
    "postgres:19-bookworm@sha256:f421e087ff12ad46b3e93ae17172e618f48084308185c87d187140ed3c0bc4ed",
    "ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0",
}
```

Add this test method to `SupplyChainPolicyTests`:

```python
    def test_official_bases_match_verified_security_refresh(self):
        references = set()
        for dockerfile in DOCKERFILES:
            for line in dockerfile.read_text(encoding="utf-8").splitlines():
                if line.startswith("FROM "):
                    references.add(line.split()[1])
        for compose in (
            ROOT / "docker-compose.yml",
            ROOT / "research" / "artex" / "docker-compose.yml",
        ):
            references.update(
                re.findall(
                    r"^\s*image:\s*(\S+)",
                    compose.read_text(encoding="utf-8"),
                    re.MULTILINE,
                )
            )
        workflow = WORKFLOW.read_text(encoding="utf-8")
        references.update(re.findall(r"ollama/ollama@sha256:[0-9a-f]{64}", workflow))
        references = {
            reference.replace("ollama/ollama@", "ollama/ollama:latest@")
            for reference in references
        }
        self.assertEqual(references, EXPECTED_IMAGE_REFERENCES)
```

- [ ] **Step 2: Run the focused test and verify red**

```bash
python3 -m unittest tools.test_supply_chain.SupplyChainPolicyTests.test_official_bases_match_verified_security_refresh -v
```

Expected: FAIL with an old/new digest set difference. A missing research file means the ARTEX-boundary PR was not merged first; stop and correct the base branch rather than changing this test.

---

### Task 2: Apply the Immutable Base Refresh

**Files:**
- Modify: `Dockerfile`
- Modify: `tier3/Dockerfile`
- Modify: `research/artex/artex.Dockerfile`
- Modify: `docker-compose.yml`
- Modify: `research/artex/docker-compose.yml`
- Modify: `.github/workflows/self-red-teaming.yml`
- Test: `tools/test_supply_chain.py`

**Interfaces:**
- Consumes: `EXPECTED_IMAGE_REFERENCES`.
- Produces: byte-exact new references at every old base input, with no tag or package-install changes.

- [ ] **Step 1: Re-resolve and compare all seven official references immediately before editing**

For each table reference, run a read-only native plan with argv of this exact form, substituting only the reference from the table:

```json
["manifest","inspect","--verbose","rust:1-bookworm"]
```

Execute with `cli-run --plan-id` only. Confirm descriptor OS `linux`, architecture `amd64`, and the returned index digest. If any value differs from the table, update both `EXPECTED_IMAGE_REFERENCES` and the table with the newly verified value before continuing; do not silently accept a different tag or architecture.

- [ ] **Step 2: Replace old digests exactly**

Apply these global replacements only in the declared files:

```text
rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
→ rust:1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6

debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
→ debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b

python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
→ python:3.15-slim@sha256:82b100fe5a2c095d1a0fa420414f8a0aff2703543f886fa20938c1b75aceeb20

node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214
→ node:26-bookworm-slim@sha256:4efb752c7d33702f7c9411ee09342c53b41dacc97fa06620593b20c33521bc7c

golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
→ golang:1.27-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65

postgres:19-bookworm@sha256:4883da92f5782327992f60b6ce96c4f20040c73bad8486cf8c40f9ed4c0b578b
→ postgres:19-bookworm@sha256:f421e087ff12ad46b3e93ae17172e618f48084308185c87d187140ed3c0bc4ed

ollama/ollama:latest@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d
→ ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0

ollama/ollama@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d
→ ollama/ollama@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0
```

Do not change `ARTEX_TAG`, `ARTEX_SHA`, package names, requirements locks, or install commands.

- [ ] **Step 3: Run all host policies**

```bash
python3 tools/test_supply_chain.py
python3 tools/test_lab_hardening.py
```

Expected: all tests PASS. The expected set contains seven unique bases even though they occur at more than ten sites.

- [ ] **Step 4: Inspect and commit the source-only refresh**

```bash
git diff -- Dockerfile tier3/Dockerfile research/artex/artex.Dockerfile docker-compose.yml research/artex/docker-compose.yml .github/workflows/self-red-teaming.yml tools/test_supply_chain.py
git diff --check
git add Dockerfile tier3/Dockerfile research/artex/artex.Dockerfile docker-compose.yml research/artex/docker-compose.yml .github/workflows/self-red-teaming.yml tools/test_supply_chain.py
git commit -m "chore: refresh immutable runtime base images"
```

Expected: only digest lines and the new policy test/constant change.

---

### Task 3: Build and Verify Every Changed Runtime Target

**Files:**
- Verify: built local images and OCI descriptors; no source edits expected.
- Write outside Git: `advisory-scan/inputs-remediated/*.tar`.

**Interfaces:**
- Consumes: committed base references.
- Produces: local tags `miragers-remediated-mirage:latest`, `miragers-remediated-attacker:latest`, `miragers-remediated-artex:latest`; pulled exact PostgreSQL/Ollama images; hash-verified archives for scanning.

- [ ] **Step 1: Build Mirage with a fresh confirmed plan**

From the Docker plugin directory:

```bash
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py build-plan --context "C:\Users\joeky\OneDrive\Documents\Kimi\Workspaces\MirageRS\mcp241-remediation" --tag miragers-remediated-mirage:latest
```

Present and confirm the exact returned ID, then run `build` with identical arguments and both tokens. Expected: build succeeds from the new Rust/Debian digests. Do not start the resulting container.

- [ ] **Step 2: Build the attacker with a separately confirmed plan**

Use `build-plan` with the same context/tag arguments except tag `miragers-remediated-attacker:latest` and additional exact CLI Dockerfile selection through native argv if the structured planner does not expose `--file`:

```json
["build","--file","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation\\tier3\\Dockerfile","--tag","miragers-remediated-attacker:latest","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation"]
```

Expected: hash-locked Python requirements install with `--require-hashes`; Rust compilation and non-root image creation succeed.

- [ ] **Step 3: Build research ARTEX only for comparative evidence, not supported deployment**

Plan and confirm native argv:

```json
["build","--file","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation\\research\\artex\\artex.Dockerfile","--tag","miragers-remediated-artex:latest","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\mcp241-remediation"]
```

Expected: source SHA verification, static export, Go build, and non-root runtime build succeed. This is not a claim that ARTEX is remediated or production-safe.

- [ ] **Step 4: Pull exact PostgreSQL and Ollama targets with separate confirmed plans**

Native argv values:

```json
["pull","postgres:19-bookworm@sha256:f421e087ff12ad46b3e93ae17172e618f48084308185c87d187140ed3c0bc4ed"]
```

```json
["pull","ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0"]
```

Expected: registry pulls resolve to those exact descriptors. Record `RepoDigests` through read-only `image inspect`; never use a cached image with a mismatched digest.

- [ ] **Step 5: Verify runtime identities without starting services**

Run read-only inspect plans for all five targets. Expected:

- Mirage final config user is `mirage`, entrypoint `mirage-server`.
- Attacker final config user is `attacker`, entrypoint `python /opt/mirage/client.py`.
- ARTEX final config user is `1000`, entrypoint `/app/start.sh`.
- PostgreSQL/Ollama `RepoDigests` match the pulled immutable references.

Run the MCP functional test in a new, disposable attacker container only under a separately confirmed `run` plan with no external network and a writable `/data` volume. Bind-mount the repository's `tier3/` directory read-only at `/tier3` and `research/artex/` read-only at `/research/artex`. In the Docker run plan pass `--entrypoint python` (mandatory: the image's default entrypoint is `python /opt/mirage/client.py`, which would otherwise treat the script path as a client argument) and script argument `/tier3/test_mcp_migration.py`, with working directory `/tier3` (and `PYTHONPATH=/tier3` so `client.py` resolves); `Path(__file__).resolve().parents[1]` is then `/`, resolving the seed to `/research/artex/artex_seed.py`. Expected: both `tier3/test_mcp_migration.py` tests pass, including the moved ARTEX seed import and real MCP notification/unlock flow. Do not reuse an application container or mount the Docker socket.

- [ ] **Step 6: Save scan archives with separately confirmed plans**

Create `advisory-scan/inputs-remediated/` in the workspace. Save each exact local image to a target-specific tar with native `image save --output` argv; pull archives for PostgreSQL/Ollama as well. Expected: five nonempty archives whose paths map unambiguously to the five targets. If direct Docker export exceeds the broker timeout, use the existing hash-verifying resumable OCI downloader pattern from `advisory-scan/fetch_ollama_oci.py`; do not treat a wrapper timeout as proof that no output eventually arrived. Verify every OCI blob SHA before scanning. Record `target-identities.json` with exactly the five target keys and, for each target, the exact immutable `image_digest`, archive SHA-256, and ordered OCI config/layer diff IDs. The immutable image digest must be `sha256:<64-hex>` and identify the exact image that was scanned. The triage gate must compare every report's ordered, non-empty `image_metadata.layer_metadata` identities against this manifest; entries marked `is_empty: true` are metadata-only history entries and must be skipped, not compared as filesystem layers.

---

### Task 4: Rescan and Close Every Fix-Available Core Finding

**Files:**
- Write outside Git: `advisory-scan/results-remediated/*.json`.
- Modify only if evidence requires another compatible source/base change: declared image/lock files plus tests.
- Test: all host policies and affected runtime smoke tests after each change.

**Interfaces:**
- Consumes: five exact image archives and current Rust/Python lockfiles.
- Produces: source/image OSV JSON, before/after group comparisons, and a list of unresolved core advisories requiring further action or disposition.

- [ ] **Step 1: Scan the remediated Rust and Python source locks**

Use OSV-Scanner exactly as pinned:

```text
ghcr.io/google/osv-scanner:v2.8.1@sha256:1084f5dbd0581d266834c9aa2dcb0c02b7908f12e2c2d7c5e0fde52308c2aa82
```

Plan and confirm a container run mounting the checkout read-only and `advisory-scan/results-remediated` writable. Run source scans for `Cargo.lock` and `tier3/requirements.txt`, JSON output to `source-rust.json` and `source-python.json`. Expected: valid completed JSON; zero Rust/Python advisory groups. If scanner exit 1 denotes findings, inspect the JSON rather than misreporting it as scanner failure.

- [ ] **Step 2: Run layer-aware scans on all five exact archives**

Use separate confirmed scanner runs with `scan image --archive`, JSON format, and these output names:

```text
mirage-image.json
attacker-image.json
artex-image.json
postgres-image.json
ollama-image.json
```

For each run, record the exact confirmed scanner argv, archive path and hash, image digest, and resulting report hash in the local journal and in that target's `target-identities.json` record (`archive_path` and `report_sha256`). Capture the archive hash before and after the scan and stop if it changes. Preserve this contemporaneous evidence rather than assigning a digest to an old report after the fact. The pinned scanner's image metadata does not itself contain an image digest; matching layer IDs alone cannot distinguish images with identical layers and different configurations. If the scan-to-archive binding cannot be verified from the recorded execution, stop rather than claim the digest was verified.

Expected: each JSON has `image_metadata`, package groups, and layer-origin details, with archive target provenance recorded separately. Retain scanner stderr and timestamps in the local journal, not Git. A timeout requires checking for eventual valid output before rerunning; never overwrite valid evidence with a partial file.

- [ ] **Step 3: Produce before/after comparisons without double counting**

Use this complete read-only Python command pattern from the workspace root for each old/new pair:

```bash
python3 - <<'PY'
import json
from pathlib import Path

pairs = [
    ("mirage", "mirage-image.json"),
    ("attacker", "attacker-image.json"),
    ("artex", "artex-image.json"),
    ("postgres", "postgres-image.json"),
    ("ollama", "ollama-image.json"),
]

def rows(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    found = set()
    for result in data.get("results", []):
        for package in result.get("packages", []):
            identity = package["package"]
            for group in package.get("groups", []):
                found.add((
                    identity.get("ecosystem", ""),
                    identity.get("name", ""),
                    identity.get("version", ""),
                    tuple(group.get("ids", [])),
                ))
    return found

for target, filename in pairs:
    before = rows(Path("advisory-scan/results") / filename)
    after = rows(Path("advisory-scan/results-remediated") / filename)
    print(target, "resolved groups:", len(before - after), "new groups:", len(after - before), "remaining:", len(after))
    for row in sorted(after - before):
        print("NEW", row)
PY
```

Expected: per-target resolved/new/remaining counts by ecosystem/package/version/advisory group. Do not sum targets into unique CVE totals. Investigate every `NEW` row rather than assuming refresh monotonically reduces findings.

- [ ] **Step 4: Remediate fix-available core findings and repeat the affected build/scan**

For each remaining Mirage, attacker, or Ollama group, record installed version, fixed versions from the matching OSV `affected` entry, severity, and runtime/build-only layer. If a compatible fix exists in a newer official base, repeat Task 1 digest verification, update the exact expected reference, rebuild, and rescan. If no official base contains the fix, do not add mutable upgrades: prepare a separate pinned-snapshot or alternative-base design. Continue until no fix-available core finding remains or stop for design/owner review of a demonstrated incompatible change.

- [ ] **Step 5: Gate unresolved Critical/High findings**

Download the current CISA KEV catalog read-only into `advisory-scan/inputs/known_exploited_vulnerabilities.json` and record retrieval timestamp and SHA-256. Match normalized `CVE-...` aliases for every remaining Critical/High core group. For each unfixable Critical/High group, stop completion and present the owner with exact target/package/advisory, KEV status, reachability, privileges, network exposure, and compensating isolation. Completion requires an explicit acceptance naming those advisories; general approval of this plan is not risk acceptance.

---

### Task 5: Generate Advisory-Level Triage and Publish the Evidence-Bounded Report

**Files:**
- Create: `docs/security/runtime-base-remediation-2026-12-25.md`
- Verify: all raw evidence outside Git.
- Test: final host and runtime gates.

**Interfaces:**
- Consumes: final JSON evidence and any explicit owner acceptance records.
- Produces: one report with one row per residual target/advisory group and auditable evidence hashes.

- [ ] **Step 1: Generate a complete residual-row draft from raw JSON**

Run the following complete script from workspace root; it intentionally fails if Critical/High groups lack a reviewed acceptance file, preventing accidental completion claims:

```bash
python3 - <<'PY'
import csv
import hashlib
import json
import os
import re
from pathlib import Path

def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def semver_key(version):
    match = re.fullmatch(
        r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?",
        version or "",
    )
    if not match:
        return None
    major, minor, patch = (int(match.group(index)) for index in (1, 2, 3))
    prerelease = match.group(4)
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in (prerelease.split(".") if prerelease else ())
    )
    return (major, minor, patch, 0 if prerelease else 1, identifiers)

def ecosystem_matches(affected, installed):
    return (affected or "").removesuffix(":LTS") == (installed or "").removesuffix(":LTS")

def package_name_matches(ecosystem, affected, installed):
    if affected in (None, ""):
        return True
    if ecosystem == "PyPI":
        normalize = lambda name: re.sub(r"[-_.]+", "-", name or "").casefold()
        return normalize(affected) == normalize(installed)
    return affected == installed

root = Path(os.environ.get("MIRAGE_TRIAGE_RESULTS_DIR", "advisory-scan/results-remediated"))
out = root / "residual-triage.csv"
targets = ("mirage", "attacker", "artex", "postgres", "ollama")
identity_path = Path(os.environ.get(
    "MIRAGE_TRIAGE_IDENTITIES",
    "advisory-scan/inputs-remediated/target-identities.json",
))
identities = json.loads(identity_path.read_text(encoding="utf-8"))
if set(identities) != set(targets):
    raise SystemExit("Target identity manifest must cover exactly all five images")
acceptance_path = Path(os.environ.get(
    "MIRAGE_OWNER_ACCEPTANCE_PATH",
    str(root / "owner-acceptance.json"),
))
accepted = set()
if acceptance_path.exists():
    records = json.loads(acceptance_path.read_text(encoding="utf-8"))["advisories"]
    for record in records:
        if set(record) != {"target", "image_digest", "package", "installed", "advisories"}:
            raise SystemExit("Invalid owner-acceptance record: exact fields required")
        target = record["target"]
        if target not in identities or record["image_digest"] != identities[target].get("image_digest"):
            raise SystemExit(f"Owner acceptance identity mismatch: {target}")
    accepted = {
        (
            record["target"],
            record["image_digest"],
            record["package"],
            record["installed"],
            tuple(sorted(record["advisories"])),
        )
        for record in records
    }
kev_path = Path("advisory-scan/inputs/known_exploited_vulnerabilities.json")
if not kev_path.is_file():
    raise SystemExit("Missing KEV catalog")
catalog = json.loads(kev_path.read_text(encoding="utf-8"))
kev = {item["cveID"] for item in catalog.get("vulnerabilities", [])}
if not kev:
    raise SystemExit("Empty or invalid KEV catalog")
rows = []
blocking = []
for target in targets:
    path = root / f"{target}-image.json"
    if not path.is_file():
        raise SystemExit(f"Missing required image report: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data.get("results"), list):
        raise SystemExit(f"Invalid or incomplete results array: {path}")
    layers = data.get("image_metadata", {}).get("layer_metadata")
    if not isinstance(layers, list) or not layers:
        raise SystemExit(f"Missing image layer metadata: {path}")
    expected = identities[target]
    image_digest = expected.get("image_digest", "")
    if not isinstance(image_digest, str) or len(image_digest) != 71 or not image_digest.startswith("sha256:") or any(c not in "0123456789abcdef" for c in image_digest[7:]):
        raise SystemExit(f"Invalid exact image digest for {target}")
    diff_ids = [
        layer.get("diff_id")
        for layer in layers
        if layer.get("is_empty") is not True
    ]
    if not diff_ids or any(not isinstance(diff_id, str) or not diff_id for diff_id in diff_ids):
        raise SystemExit(f"Missing filesystem layer identity for {target}")
    if diff_ids != expected.get("diff_ids"):
        raise SystemExit(f"Image identity does not match recorded archive: {path}")
    archive_sha256 = expected.get("archive_sha256", "")
    if len(archive_sha256) != 64 or any(c not in "0123456789abcdef" for c in archive_sha256):
        raise SystemExit(f"Invalid archive SHA-256 for {target}")
    archive_path = expected.get("archive_path")
    report_sha256 = expected.get("report_sha256")
    if not isinstance(archive_path, str) or not Path(archive_path).is_file():
        raise SystemExit(f"Missing recorded archive for {target}")
    if sha256_file(Path(archive_path)) != archive_sha256:
        raise SystemExit(f"Archive hash mismatch for {target}")
    if not isinstance(report_sha256, str) or sha256_file(path) != report_sha256:
        raise SystemExit(f"Report hash mismatch for {target}")
    for result in data["results"]:
        for package in result.get("packages", []):
            meta = package["package"]
            vulnerabilities = {v["id"]: v for v in package.get("vulnerabilities", [])}
            for group in package.get("groups", []):
                ids = group.get("ids", [])
                affected_entries = [
                    affected
                    for advisory_id in ids
                    for affected in vulnerabilities.get(advisory_id, {}).get("affected", [])
                    if ecosystem_matches(affected.get("package", {}).get("ecosystem"), meta.get("ecosystem"))
                    and package_name_matches(meta.get("ecosystem"), affected.get("package", {}).get("name"), meta.get("name"))
                ]
                fixed = sorted({
                    event["fixed"]
                    for affected in affected_entries
                    for version_range in affected.get("ranges", [])
                    for event in version_range.get("events", [])
                    if "fixed" in event
                })
                unverifiable_fix_version = False
                if fixed and meta.get("ecosystem") == "Go":
                    installed_key = semver_key(meta.get("version"))
                    if installed_key is not None:
                        fixed = [
                            version
                            for version in fixed
                            if semver_key(version) is None or semver_key(version) > installed_key
                        ]
                    else:
                        unverifiable_fix_version = True
                raw_severity = group.get("max_severity")
                severity = float(raw_severity) if raw_severity else None
                aliases = sorted({
                    alias
                    for advisory_id in ids
                    for key in ("upstream", "aliases")
                    for alias in vulnerabilities.get(advisory_id, {}).get(key, [])
                })
                cves = sorted({
                    alias
                    for alias in aliases + ids + group.get("aliases", [])
                    if alias.startswith("CVE-")
                })
                kev_hits = sorted(set(cves) & kev)
                analysis = group.get("experimental_analysis", {})
                unimportant = any(value.get("unimportant") for value in analysis.values())
                core = target in {"mirage", "attacker", "ollama"}
                acceptance_key = (target, image_digest, meta.get("name", ""), meta.get("version", ""), tuple(sorted(ids)))
                explicitly_accepted = acceptance_key in accepted
                needs_acceptance = severity is None or severity >= 7 or bool(kev_hits) or unverifiable_fix_version
                disposition = "research-only; unsupported"
                if core and fixed and not unverifiable_fix_version:
                    disposition = "BLOCK: compatible fix must be remediated"
                    blocking.extend(ids)
                elif core and needs_acceptance and not explicitly_accepted:
                    disposition = "BLOCK: explicit owner acceptance required"
                    blocking.extend(ids)
                elif core and needs_acceptance:
                    disposition = "accepted unscored/Critical/High/KEV residual with exact digest/target/package/version/advisory approval"
                elif core:
                    disposition = "accepted lower-severity residual after target-specific review"
                rows.append({
                    "target": target,
                    "image_digest": image_digest,
                    "ecosystem": meta.get("ecosystem", ""),
                    "package": meta.get("name", ""),
                    "installed": meta.get("version", ""),
                    "advisories": ";".join(ids),
                    "max_cvss": group.get("max_severity", ""),
                    "fixed_versions": ";".join(fixed),
                    "kev": ";".join(kev_hits),
                    "scanner_unimportant": str(unimportant).lower(),
                    "disposition": disposition,
                })
with out.open("w", newline="", encoding="utf-8") as handle:
    writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else ["target"])
    writer.writeheader()
    writer.writerows(rows)
for path in sorted(root.glob("*.json")):
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name)
print("residual rows:", len(rows), "blocking IDs:", len(set(blocking)))
if blocking:
    raise SystemExit("Remediation gate is not satisfied: " + ", ".join(sorted(set(blocking))))
PY
```

Expected: the gate fails closed on any missing report, missing/non-array `results`, absent layer metadata, identity mismatch, invalid archive hash, invalid exact image digest, or missing/empty KEV catalog. Metadata-only entries with `is_empty: true` are skipped before filesystem-layer identity comparison; entries that are not marked empty must retain an ID. KEV matching covers direct CVE IDs, group aliases, and vulnerability `upstream`/`aliases` fields. Unscored findings, KEV-listed findings, and findings with severity at least 7 require exact owner acceptance unless a compatible fix exists, in which case remediation remains mandatory. CSV contains every residual group, exact image digest, and SHA-256 lines for every evidence file. Zero rows is valid only if all five verified raw scans genuinely have no findings and a nonempty KEV catalog was present. Each owner-acceptance record must exactly match target, exact image digest, package name, installed version, and the complete advisory-ID group; an approval is not transferable to another digest or target. Accepted unscored/Critical/High/KEV rows receive a distinct disposition rather than a lower-severity label. Review each accepted row's actual exposure; replace the generic draft rationale in the committed Markdown with target-specific evidence. Do not use `scanner_unimportant` alone as acceptance. Run `python tools/test_runtime_triage_plan.py` to prove a clean-scan success case and specific diagnostics for synthetic unscored, direct-KEV, missing/empty-catalog, aliased-KEV, upstream-KEV, group-alias-KEV, and compatible-fix cases. CI runs the same suite in the required gate job.

- [ ] **Step 2: Write the final report structure and complete every field from observed evidence**

Create `docs/security/runtime-base-remediation-2026-12-25.md` with these sections and data, using exact observed values rather than estimates:

```markdown
# Runtime Base and Advisory Remediation — 2026-12-25

## Scope and target identities

State baseline/head commits, scanner v2.8.1 and digest
`sha256:1084f5dbd0581d266834c9aa2dcb0c02b7908f12e2c2d7c5e0fde52308c2aa82`,
scan timestamps, Linux amd64 architecture, each old/new base index digest,
each final built image ID and RepoDigest, and archive SHA-256.

## Verification performed

List host policy results, workspace Rust test/Clippy evidence inherited from the
safe-YAML PR, image identity checks, exact MCP functional test result, and the
five layer-aware scans. Distinguish build-only packages from final runtime
packages using layer-origin evidence.

## Resolved findings

Give before/after group counts per target and ecosystem, with the source-lock
result separate. State that overlapping target counts are not unique CVE totals.
Explicitly record removal of `serde_yaml_ng`, `unsafe-libyaml`, and
RUSTSEC-2024-0449 from the supported source graph.

## Residual supported-core triage

Render every row from `residual-triage.csv` for Mirage, attacker, and Ollama as
a table with target, ecosystem, package, installed version, advisory IDs, CVSS,
fixed versions, KEV matches, runtime exposure, and final disposition. A
fix-available row may not remain. Every unfixable Critical/High row quotes the
owner's explicit acceptance and names compensating controls. Lower-severity
acceptances contain target-specific reasons, not a blanket Debian classification.

## Research-only residuals

Retain ARTEX and PostgreSQL rows separately. Restate the 158 ARTEX source groups
(8 Go, 16 api-recon npm, 134 web npm), static-export nuance, compiled-Go runtime
exposure, and unsupported/isolated-lab boundary. Never include these in a core
zero-finding claim.

## Raw evidence integrity

List SHA-256 and filename for every final source/image JSON and the KEV catalog,
plus retrieval/scan timestamps. Raw artifacts remain outside Git.

## Coverage limitations

State that advisory matching is not exploitability proof or proof of absence;
model weights, generated state, host OS, unscanned services, and advisories
published after the timestamp are outside this review.
```

This is a required report schema, not permission to leave narrative fields empty: fill every statement from actual command output before commit. If evidence is absent, say “not verified” and keep the remediation gate open.

- [ ] **Step 3: Run final source and policy checks**

```bash
python3 tools/test_supply_chain.py
python3 tools/test_lab_hardening.py
git diff origin/main...HEAD --check
git status --short
```

Expected: all tests PASS, no whitespace errors, and only declared source/report files are tracked. Raw scans, archives, CSV, acceptance evidence, and credentials remain outside Git.

- [ ] **Step 4: Commit the final verified report**

```bash
git add docs/security/runtime-base-remediation-2026-12-25.md
git commit -m "docs: record runtime advisory remediation evidence"
```

If Task 4 required additional digest/source changes, stage those exact files and their updated policy expectations in the same evidence-backed commit or a preceding focused commit.

- [ ] **Step 5: Push, obtain independent approval, and merge only after all gates pass**

```bash
git push -u origin HEAD
```

Open the PR with old/new digest table, per-target scan comparisons, runtime evidence, and explicit residual risks. Request Copilot review, address actionable findings, verify the reviewed head SHA, obtain approval and green protected checks, then squash merge. Completion is not declared while any fix-available core finding or unaccepted Critical/High finding remains.

---

## 2026-12-27 addendum: evidence-driven fix-availability correction (owner-approved)

The owner approved this correction on 2026-12-27 after review of the completed five-target OSV evidence.

The original triage `fixed` computation matched only the OSV ecosystem and ignored installed versions, producing nine false `compatible fix must be remediated` blocks:

- Mirage `zlib 1:1.2.13.dfsg-1+deb12u1` (`DEBIAN-CVE-2023-45853`, CVSS 9.8): the listed fixed version `1.1-8+deb12u1` belongs to `minizip`; `zlib` has no fixed version in Debian:12. Mirage `gnutls28 3.7.9-2+deb12u7` (`DEBIAN-CVE-2011-3389`, unscored): listed fixes belong to `lighttpd`, `nss`, `curl`, `bouncycastle`, and `erlang`; `gnutls28` has no fixed version in Debian:12, 13, or 14.
- Ollama `github.com/ollama/ollama` `(devel)`: OSV cannot compare `(devel)` and matched seven historical Go advisories with fixed versions `0.1.29`–`0.17.1`. The exact scanned binary contains the strings `0.40.26`, `release`, and `go1.26.12`; upstream `v0.40.26` is the latest release (published 2026-12-24), so every listed fix predates the installed version.

Amended behavior: fixed versions count only when ecosystem and package name match (missing package names remain conservative); Go installed versions at or above every fixed version are not fix-available; unparseable Go installed versions require exact owner acceptance instead of a false fix block. Genuine same-package fixes newer than the installed version still hard-block and cannot be overridden by acceptance. Regression coverage: 16 tests in `tools/test_runtime_triage_plan.py`, including cross-package non-fix, same-package newer fix, Go already-fixed, prerelease ordering, unparseable-version acceptance, and acceptance-cannot-override-genuine-fix.
