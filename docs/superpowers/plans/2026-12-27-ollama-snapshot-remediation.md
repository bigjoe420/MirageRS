# Deterministic Ollama Ubuntu Snapshot Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project the owner forbids subagents, so use only `superpowers:executing-plans` inline.

**Goal:** Replace the vulnerable pinned Ollama runtime with a fail-closed derived image containing exactly seven fixed Ubuntu packages, regenerate evidence for that exact image, and close PR #18 only after fresh review, CI, and owner approval.

**Architecture:** Add one derived Dockerfile pinned to the existing Ollama linux/amd64 manifest and Ubuntu snapshot `20261227T230000Z`. APT simulates and constrains the transaction, downloads and independently hashes seven packages, then installs only the verified cache. Compose and CI consume one local tag; only Ollama is rebuilt and rescanned while the other four evidence sets remain byte-for-byte unchanged.

**Tech Stack:** Docker BuildKit/Compose, Ubuntu 24.04 deb822/APT/dpkg, GitHub Actions, Python 3 `unittest`, OSV-Scanner v2.8.1, Markdown, GitHub MCP.

## Global Constraints

- Approved spec: `docs/superpowers/specs/2026-12-27-ollama-snapshot-remediation-design.md`; every exact digest, version, hash, and limitation there is authoritative.
- Parent: `ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0`.
- Snapshot: `20261227T230000Z`; local tag: `miragers-ollama:snapshot-20261227T230000Z`.
- Install only `dpkg`, `libc-bin`, `libc6`, `libexpat1`, `login`, `passwd`, and `perl-base` at the exact versions in the spec.
- Never use `apt-get upgrade`, a moving archive, `--allow-downgrades`, `trusted=yes`, `--allow-unauthenticated`, or an insecure-repository option.
- Only linux/amd64 and CPU inference are verified. Do not claim GPU verification or bit-for-bit reproducibility.
- The original owner-acceptance file remains unchanged. No old Ollama acceptance transfers to the rebuilt image.
- Reuse the archives, reports, and identities for `mirage`, `attacker`, `artex`, and `postgres`; do not rebuild them.
- Every Docker build/run/save/scan/cleanup requires a fresh exact broker plan and explicit owner confirmation of that returned plan ID. Never use bare Docker locally or reuse a consumed plan.
- Do not restart existing application services. Do not commit raw scans, archives, acceptance files, credentials, journals, caches, or private notes.
- Preserve unrelated work. In particular, never discard the existing edits to `docs/superpowers/plans/2026-12-25-runtime-base-remediation.md` and `tools/test_runtime_triage_plan.py`.
- PR #18 remains unmerged until the exact new head has fresh green required jobs, a fresh written no-blocker Claude review, and explicit owner squash-merge confirmation.

## File Map

- Create `images/ollama/Dockerfile`: immutable parent, snapshot APT policy, transaction allowlist, independent artifact hashes, and installed-version checks.
- Modify `docker-compose.yml`: local tag, one build definition, exact pull policies, and fresh-clone command.
- Modify `.github/workflows/self-red-teaming.yml`: build and verify the derived image before the existing benchmark.
- Modify `.github/dependabot.yml`: monitor `/images/ollama`.
- Modify `research/artex/README.md`: build before either `pull-model` invocation.
- Modify `tools/test_supply_chain.py`: exact snapshot policy, narrow local-tag exception, CI/Dependabot/documentation checks, and mutation tests.
- Modify `tools/test_lab_hardening.py`: resolved Compose build/pull-policy assertions while retaining all hardening boundaries.
- Modify `docs/superpowers/plans/2026-12-25-runtime-base-remediation.md` and `tools/test_runtime_triage_plan.py`: preserve corrected gate logic and add an explicit, tested acceptance-file selector.
- Create local-only `advisory-scan/prepare_snapshot_acceptance.py`: byte-preserving migration of unchanged-target records and removal of all Ollama records.
- Modify local-only `advisory-scan/generate_runtime_report.py`: generate corrected counts, timestamp, exposure language, package lock, identities, and gate results from new evidence.
- Modify `docs/security/runtime-base-remediation-2026-12-25.md`: regenerated final evidence only; never reuse withdrawn zero-block claims.
- Use local-only `advisory-scan/results-snapshot/`, `advisory-scan/inputs-snapshot/`, and `advisory-scan/metadata/` for new evidence.

---

### Task 1: Preserve the Corrected Gate and Add Explicit Acceptance Selection

**Files:**
- Modify: `tools/test_runtime_triage_plan.py`
- Modify: `docs/superpowers/plans/2026-12-25-runtime-base-remediation.md`
- Modify: `docs/superpowers/specs/2026-12-27-ollama-snapshot-remediation-design.md`
- Add: `docs/superpowers/plans/2026-12-27-ollama-snapshot-remediation.md`

**Interfaces:**
- Consumes: the existing 21 corrected-gate tests and exact five-target gate.
- Produces: optional environment variables `MIRAGE_TRIAGE_RESULTS_DIR`, `MIRAGE_TRIAGE_IDENTITIES`, and `MIRAGE_OWNER_ACCEPTANCE_PATH`; defaults remain byte-compatible with current paths.

- [ ] **Step 1: Run the preserved regression suite before editing**

Run from `runtime-base`:

```bash
python tools/test_runtime_triage_plan.py
```

Expected: `Ran 21 tests` and `OK`. If this differs, stop and reconcile the preserved handoff state before proceeding.

- [ ] **Step 2: Add a failing alternate-acceptance-path test**

Add `import os` to the test imports. Replace `run_triage` with:

```python
    def run_triage(self, root, extra_env=None):
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-c", triage_script()],
            cwd=root,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
```

Add this complete test to `RuntimeTriagePlanTests`:

```python
    def test_explicit_acceptance_path_avoids_stale_default_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_workspace(root)
            results = root / "advisory-scan/results-remediated"
            stale = dict(self.acceptance_record())
            stale["target"] = "ollama"
            stale["image_digest"] = "sha256:" + "b" * 64
            (results / "owner-acceptance.json").write_text(
                json.dumps({"advisories": [stale]}), encoding="utf-8"
            )
            selected = root / "advisory-scan/results-snapshot/owner-acceptance.json"
            selected.parent.mkdir(parents=True)
            selected.write_text(json.dumps({"advisories": []}), encoding="utf-8")
            completed = self.run_triage(
                root,
                {"MIRAGE_OWNER_ACCEPTANCE_PATH": str(selected)},
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("residual rows: 0 blocking IDs: 0", completed.stdout)
```

Run:

```bash
python tools/test_runtime_triage_plan.py RuntimeTriagePlanTests.test_explicit_acceptance_path_avoids_stale_default_file
```

Expected: FAIL with `Owner acceptance identity mismatch: ollama`.

- [ ] **Step 3: Add the minimal path selectors to the embedded gate**

Add `import os` beside the other imports in the embedded Python. Replace the three path assignments exactly:

```python
root = Path(os.environ.get("MIRAGE_TRIAGE_RESULTS_DIR", "advisory-scan/results-remediated"))
out = root / "residual-triage.csv"
```

```python
identity_path = Path(os.environ.get(
    "MIRAGE_TRIAGE_IDENTITIES",
    "advisory-scan/inputs-remediated/target-identities.json",
))
```

```python
acceptance_path = Path(os.environ.get(
    "MIRAGE_OWNER_ACCEPTANCE_PATH",
    str(root / "owner-acceptance.json"),
))
```

Remove the old separate `out = Path(...)` assignment. Do not alter package matching, semver handling, identity validation, KEV handling, or disposition logic.

- [ ] **Step 4: Run the focused and complete suites**

```bash
python tools/test_runtime_triage_plan.py RuntimeTriagePlanTests.test_explicit_acceptance_path_avoids_stale_default_file
python tools/test_runtime_triage_plan.py
```

Expected: focused test PASS; complete suite `Ran 22 tests` and `OK`.

- [ ] **Step 5: Commit the reviewed design and corrected gate baseline**

```bash
git add docs/superpowers/plans/2026-12-25-runtime-base-remediation.md tools/test_runtime_triage_plan.py docs/superpowers/specs/2026-12-27-ollama-snapshot-remediation-design.md docs/superpowers/plans/2026-12-27-ollama-snapshot-remediation.md
git commit -m "fix: harden runtime triage and snapshot design"
```

Expected: one local commit containing only those four paths. Do not push yet.

---

### Task 2: Write Fail-Closed Snapshot and Consumer Policy Tests

**Files:**
- Modify: `tools/test_supply_chain.py`
- Modify: `tools/test_lab_hardening.py`

**Interfaces:**
- Consumes: approved exact parent, snapshot, package lock, local tag, and current file text.
- Produces: `assert_ollama_snapshot_policy(...)` and mutation coverage used by CI before the Dockerfile exists.

- [ ] **Step 1: Add the exact policy helper and constants**

In `tools/test_supply_chain.py`, add `images/ollama/Dockerfile` to `DOCKERFILES` and replace `EXPECTED_IMAGE_REFERENCES` with the same current set plus the local tag:

```python
OLLAMA_PARENT = "ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0"
OLLAMA_TAG = "miragers-ollama:snapshot-20261227T230000Z"
OLLAMA_SNAPSHOT_URL = "https://snapshot.ubuntu.com/ubuntu/20261227T230000Z"
OLLAMA_LOCK = {
    "dpkg": "1.22.6ubuntu6.7",
    "libc-bin": "2.39-0ubuntu8.14",
    "libc6": "2.39-0ubuntu8.14",
    "libexpat1": "2.6.1-2ubuntu0.10",
    "login": "1:4.13+dfsg1-4ubuntu3.4",
    "passwd": "1:4.13+dfsg1-4ubuntu3.4",
    "perl-base": "5.38.2-3.2ubuntu0.9",
}
```

Add the local tag to the expected reference set and retain every existing official reference. Replace the CI assertion requiring an upstream `ollama/ollama@sha256:` workflow reference with assertions that the workflow builds `OLLAMA_TAG` and contains no direct upstream `docker run`. In `test_every_docker_base_and_compose_service_is_digest_pinned`, replace the loop body with this narrow exception; the separate exact policy test binds the tag to its Dockerfile:

```python
        for source, image in references:
            if source == ROOT / "docker-compose.yml" and image == OLLAMA_TAG:
                continue
            self.assertRegex(
                image,
                r"@sha256:[0-9a-f]{64}$",
                f"{source}: mutable image reference {image}",
            )
```

Add this complete helper:

```python
def assert_ollama_snapshot_policy(case, dockerfile, compose, workflow, dependabot, research):
    executable = "\n".join(
        line.split("#", 1)[0] for line in dockerfile.splitlines()
    )
    required_dockerfile = [
        f"FROM {OLLAMA_PARENT}",
        f"URIs: {OLLAMA_SNAPSHOT_URL}",
        "Snapshot: no",
        f"-e 's|^URIs: .*|URIs: {OLLAMA_SNAPSHOT_URL}|'",
        "-e '/^Signed-By:/i Snapshot: no'",
        "apt-get -o Acquire::Retries=3 update --error-on=any",
        OLLAMA_SNAPSHOT_URL,
        "--download-only",
        "--no-download",
        "sha256sum -c -",
        "dpkg-query",
    ]
    for text in required_dockerfile:
        case.assertIn(text, dockerfile)
    assignments = dict(
        assignment.split("=", 1)
        for assignment in re.findall(r'"([a-z0-9][a-z0-9+.-]*=[^"]+)"', dockerfile)
    )
    case.assertEqual(assignments, OLLAMA_LOCK)
    for name, version in OLLAMA_LOCK.items():
        case.assertIn(f'"{name}={version}"', dockerfile)
    for forbidden in (
        "apt-get upgrade",
        "--allow-downgrades",
        "--allow-unauthenticated",
        "trusted=yes",
        "allow-insecure=yes",
        "Snapshot: 20261227T230000Z",
    ):
        case.assertNotIn(forbidden, executable)
    case.assertEqual(dockerfile.count("FROM "), 1)
    case.assertIn(f"image: {OLLAMA_TAG}", compose)
    case.assertEqual(compose.count(f"image: {OLLAMA_TAG}"), 2)
    case.assertIn("dockerfile: images/ollama/Dockerfile", compose)
    case.assertIn("pull_policy: build", compose)
    case.assertIn("pull_policy: never", compose)
    case.assertIn("docker compose build ollama", compose)
    case.assertNotIn("ollama/ollama:latest@sha256:", compose)
    case.assertIn(f"--tag {OLLAMA_TAG}", workflow)
    case.assertIn("Warning: client version is 0.40.26", workflow)
    case.assertIn("dpkg-query", workflow)
    case.assertNotIn("ollama/ollama@sha256:", workflow)
    case.assertIn('directory: "/images/ollama"', dependabot)
    case.assertEqual(dependabot.count('package-ecosystem: "docker"'), 4)
    case.assertGreaterEqual(research.count("docker compose"), 3)
    case.assertIn("docker compose --project-directory . --env-file scratch/lab/lab.env build ollama", research)
```

Add a source test:

```python
    def test_ollama_snapshot_and_consumers_are_exactly_locked(self):
        assert_ollama_snapshot_policy(
            self,
            (ROOT / "images/ollama/Dockerfile").read_text(encoding="utf-8"),
            (ROOT / "docker-compose.yml").read_text(encoding="utf-8"),
            WORKFLOW.read_text(encoding="utf-8"),
            (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"),
            (ROOT / "research/artex/README.md").read_text(encoding="utf-8"),
        )
```

- [ ] **Step 2: Add mutation tests for every bypass class**

```python
    def test_ollama_snapshot_policy_rejects_mutations(self):
        values = [
            (ROOT / "images/ollama/Dockerfile").read_text(encoding="utf-8"),
            (ROOT / "docker-compose.yml").read_text(encoding="utf-8"),
            WORKFLOW.read_text(encoding="utf-8"),
            (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"),
            (ROOT / "research/artex/README.md").read_text(encoding="utf-8"),
        ]
        mutations = {
            "snapshot URI rewrite removed": (0, f"-e 's|^URIs: .*|URIs: {OLLAMA_SNAPSHOT_URL}|'", ""),
            "snapshot transformation enabled": (0, "Snapshot: no", "Snapshot: 20261227T230000Z"),
            "required version changed": (0, "1.22.6ubuntu6.7", "1.22.6ubuntu6.6"),
            "package omitted": (0, '"perl-base=5.38.2-3.2ubuntu0.9"', ""),
            "unrelated package added": (0, '"dpkg=1.22.6ubuntu6.7"', '"dpkg=1.22.6ubuntu6.7" "curl=8.0.0"'),
            "source authentication weakened": (0, "--error-on=any", "--allow-unauthenticated"),
            "transaction download check removed": (0, "--no-download", ""),
            "Compose bypassed": (1, OLLAMA_TAG, "ollama/ollama:latest"),
            "CI bypassed": (2, f"--tag {OLLAMA_TAG}", "--tag ollama/ollama:latest"),
            "Dependabot removed": (3, 'directory: "/images/ollama"', ""),
            "quickstart build removed": (4, " build ollama", ""),
        }
        for label, (index, old, new) in mutations.items():
            with self.subTest(label=label):
                changed = list(values)
                changed[index] = changed[index].replace(old, new, 1)
                with self.assertRaises(AssertionError):
                    assert_ollama_snapshot_policy(self, *changed)
```

Run:

```bash
python tools/test_supply_chain.py
```

Expected: FAIL because `images/ollama/Dockerfile` does not exist. This is the intended red state.

- [ ] **Step 3: Add resolved Compose assertions**

In `tools/test_lab_hardening.py`, add `pull_policy` to the allowed service fields. Add `("ollama", "images/ollama/Dockerfile")` to the exact build-definition checks and add:

```python
        self.assertEqual(services["ollama"]["pull_policy"], "build")
        self.assertEqual(services["pull-model"]["pull_policy"], "never")
        self.assertNotIn("build", services["pull-model"])
        for name in ("ollama", "pull-model"):
            self.assertEqual(
                services[name]["image"],
                "miragers-ollama:snapshot-20261227T230000Z",
            )
```

Apply the same three pull-policy/build assertions in `test_default_compose_contains_only_supported_core`, using its local `services` value.

Run:

```bash
python tools/test_lab_hardening.py
```

Expected: FAIL on the old digest-pinned image and missing pull policies. Do not commit the red tests alone.

---

### Task 3: Implement the Derived Image and All Consumers

**Files:**
- Create: `images/ollama/Dockerfile`
- Modify: `docker-compose.yml`
- Modify: `.github/workflows/self-red-teaming.yml`
- Modify: `.github/dependabot.yml`
- Modify: `research/artex/README.md`
- Test: `tools/test_supply_chain.py`, `tools/test_lab_hardening.py`

**Interfaces:**
- Consumes: Task 2 policy tests and exact spec lock table.
- Produces: buildable local tag used identically by Compose and CI.

- [ ] **Step 1: Create the complete derived Dockerfile**

```dockerfile
FROM ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN set -euo pipefail; \
    rm -f /etc/apt/sources.list; \
    sources=/etc/apt/sources.list.d/ubuntu.sources; \
    sed -i \
      -e 's|^URIs: .*|URIs: https://snapshot.ubuntu.com/ubuntu/20261227T230000Z|' \
      -e '/^Signed-By:/i Snapshot: no' \
      "$sources"; \
    test "$(grep -c '^URIs: https://snapshot.ubuntu.com/ubuntu/20261227T230000Z$' "$sources")" -eq 2; \
    test "$(grep -c '^Snapshot: no$' "$sources")" -eq 2; \
    apt-get -o Acquire::Retries=3 update --error-on=any 2>&1 | tee /tmp/apt-update.log; \
    awk '/^(Get|Hit):/ { if ($2 != "https://snapshot.ubuntu.com/ubuntu/20261227T230000Z") exit 1; count++ } END { if (!count) exit 1 }' /tmp/apt-update.log; \
    packages=( \
      "dpkg=1.22.6ubuntu6.7" \
      "libc-bin=2.39-0ubuntu8.14" \
      "libc6=2.39-0ubuntu8.14" \
      "libexpat1=2.6.1-2ubuntu0.10" \
      "login=1:4.13+dfsg1-4ubuntu3.4" \
      "passwd=1:4.13+dfsg1-4ubuntu3.4" \
      "perl-base=5.38.2-3.2ubuntu0.9" \
    ); \
    for assignment in "${packages[@]}"; do \
      name=${assignment%%=*}; new=${assignment#*=}; \
      old=$(dpkg-query -W -f='${Version}' "$name"); \
      dpkg --compare-versions "$new" gt "$old"; \
    done; \
    apt-get -o Acquire::Retries=3 install --simulate --no-install-recommends "${packages[@]}" > /tmp/apt-simulation.log; \
    ! grep -q '^Remv ' /tmp/apt-simulation.log; \
    grep '^Inst ' /tmp/apt-simulation.log | awk '{print $2}' | sort > /tmp/apt-changed; \
    printf '%s\n' "${packages[@]%%=*}" | sort > /tmp/apt-expected; \
    diff -u /tmp/apt-expected /tmp/apt-changed; \
    rm -f /var/cache/apt/archives/*.deb; \
    apt-get -o Acquire::Retries=3 install --download-only --no-install-recommends -y "${packages[@]}"; \
    declare -A expected=( \
      ['dpkg@1.22.6ubuntu6.7']=50bac6c36952bc5cef45d6c1feb6d103569d823560e2668dab3d7594eb684c7b \
      ['libc-bin@2.39-0ubuntu8.14']=0e0338d2f768c6956f36de80d2687a78f383039aed87858460480026529e712b \
      ['libc6@2.39-0ubuntu8.14']=d8a19cfaa7f524f8027ba84763c984c2ca1667cc73f22c8bf9b9f8160e1019b6 \
      ['libexpat1@2.6.1-2ubuntu0.10']=e059cb8b504046e381a472dbe5ae781c940f9cd0f2f958dfd819490b5e6ca942 \
      ['login@1:4.13+dfsg1-4ubuntu3.4']=6b746d6b5a1181d3b966edcaa7c7fa7cdeda5049153ba6f41cfeedae973616b0 \
      ['passwd@1:4.13+dfsg1-4ubuntu3.4']=58a25490f051a4e0d40407d908d619c60c0dfecf23fa6bc1fb8af3c93227a892 \
      ['perl-base@5.38.2-3.2ubuntu0.9']=ce5c683479917ff4b70b0b2f772820a80cbe4ac6860a84091d05a4cf5921eba7 \
    ); \
    shopt -s nullglob; debs=(/var/cache/apt/archives/*.deb); \
    test "${#debs[@]}" -eq 7; declare -A seen=(); \
    for deb in "${debs[@]}"; do \
      name=$(dpkg-deb -f "$deb" Package); version=$(dpkg-deb -f "$deb" Version); key="$name@$version"; \
      test -n "${expected[$key]+present}"; \
      echo "${expected[$key]}  $deb" | sha256sum -c -; seen[$key]=1; \
    done; \
    test "${#seen[@]}" -eq 7; \
    apt-get -o Acquire::Retries=3 install --no-download --no-install-recommends -y "${packages[@]}"; \
    for assignment in "${packages[@]}"; do \
      name=${assignment%%=*}; expected_version=${assignment#*=}; \
      test "$(dpkg-query -W -f='${Version}' "$name")" = "$expected_version"; \
    done; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /tmp/apt-update.log /tmp/apt-simulation.log /tmp/apt-changed /tmp/apt-expected
```

Do not add `CMD`, `ENTRYPOINT`, `ENV`, `EXPOSE`, `VOLUME`, or `USER`; all are inherited unchanged.

- [ ] **Step 2: Replace the two Compose service definitions**

Replace the inaccurate top comment `setup-only model pull on an isolated network with zero egress.` with `main services on an internal zero-egress network; setup-only model pull has intentional egress.` Put `docker compose build ollama` immediately before the `pull-model` command. Use these complete service keys while preserving every existing volume, tmpfs, capability, security, resource, network, profile, environment, and entrypoint value:

```yaml
  ollama:
    build:
      context: .
      dockerfile: images/ollama/Dockerfile
    image: miragers-ollama:snapshot-20261227T230000Z
    pull_policy: build
```

```yaml
  pull-model:
    image: miragers-ollama:snapshot-20261227T230000Z
    pull_policy: never
```

Only `ollama` gets `build`. No other service changes are permitted.

- [ ] **Step 3: Build and verify the image in CI before startup**

Replace the workflow's Ollama startup step with:

```yaml
      - name: Build and verify the snapshot-locked Ollama image
        run: |
          set -euo pipefail
          image=miragers-ollama:snapshot-20261227T230000Z
          docker build --file images/ollama/Dockerfile --tag "$image" .
          docker run --rm "$image" --version | tee /tmp/ollama-version
          grep -Fx 'Warning: client version is 0.40.26' /tmp/ollama-version
          docker run --rm --entrypoint /bin/bash "$image" -euo pipefail -c '
            expected=(
              "dpkg=1.22.6ubuntu6.7"
              "libc-bin=2.39-0ubuntu8.14"
              "libc6=2.39-0ubuntu8.14"
              "libexpat1=2.6.1-2ubuntu0.10"
              "login=1:4.13+dfsg1-4ubuntu3.4"
              "passwd=1:4.13+dfsg1-4ubuntu3.4"
              "perl-base=5.38.2-3.2ubuntu0.9"
            )
            for assignment in "${expected[@]}"; do
              name=${assignment%%=*}; version=${assignment#*=}
              test "$(dpkg-query -W -f="\${Version}" "$name")" = "$version"
            done
          '
      - name: Start the verified Ollama container
        run: |
          docker run --detach --name ollama --network host \
            miragers-ollama:snapshot-20261227T230000Z
          for i in $(seq 1 60); do
            if curl --fail --silent http://127.0.0.1:11434/api/tags > /dev/null 2>&1; then
              echo "ollama is serving"
              exit 0
            fi
            sleep 2
          done
          echo "ollama did not start; last log lines:" >&2
          docker logs --tail 20 ollama >&2
          exit 1
```

Retain the existing model pull, workspace build, benchmark, and scoreboard steps unchanged.

- [ ] **Step 4: Add update monitoring and quickstart build commands**

Add this complete Dependabot entry:

```yaml
  - package-ecosystem: "docker"
    directory: "/images/ollama"
    schedule:
      interval: "weekly"
```

In `research/artex/README.md`, insert this exact line before the first `pull-model` command:

```bash
docker compose --project-directory . --env-file scratch/lab/lab.env build ollama
```

- [ ] **Step 5: Run all affected host checks**

```bash
python tools/test_supply_chain.py
python tools/test_lab_hardening.py
python tools/test_runtime_triage_plan.py
git diff --check
```

Expected: all tests PASS; no whitespace errors. If the Dockerfile parser in the test helper disagrees with actual shell syntax, fix the test or implementation based on executable behavior, never by deleting a security assertion.

- [ ] **Step 6: Commit source changes**

```bash
git add images/ollama/Dockerfile docker-compose.yml .github/workflows/self-red-teaming.yml .github/dependabot.yml research/artex/README.md tools/test_supply_chain.py tools/test_lab_hardening.py
git commit -m "fix: build Ollama from an immutable Ubuntu snapshot"
```

Expected: only the seven listed source/test paths in this commit.

---

### Task 4: Build, Smoke-Test, Save, and Scan Only Ollama

**Files:**
- No source edits expected.
- Create outside Git: `advisory-scan/inputs-snapshot/ollama.tar`
- Create outside Git: `advisory-scan/results-snapshot/ollama-image.json`
- Create outside Git: `advisory-scan/metadata/snapshot-ollama-identity.json`

**Interfaces:**
- Consumes: committed Dockerfile from Task 3 and separately confirmed broker plans.
- Produces: one exact image ID, archive SHA-256, scan report hash, ordered diff IDs, and smoke-test evidence bound to that image.

- [ ] **Step 1: Verify the Docker environment read-only**

From the managed Docker plugin directory:

```bash
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py doctor
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py context
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py container-list
```

Expected: reachable daemon and known current context. Record existing application containers; do not stop or restart them.

- [ ] **Step 2: Obtain confirmation for and execute the exact build plan**

Generate:

```bash
PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH" python3 scripts/docker_tool.py build-plan --context "C:\Users\joeky\OneDrive\Documents\Kimi\Workspaces\MirageRS\runtime-base" --tag miragers-ollama:snapshot-20261227T230000Z
```

Show the owner the returned plan ID, full redacted argv, context, risk, and blast radius. After explicit confirmation of that exact ID, invoke `build` with identical context/tag arguments and that ID as both `--plan-id` and `--confirm-token`. Expected: APT source, simulation, hash, and version checks all pass. Any extra package, download during `--no-download`, signature failure, or hash mismatch stops the task.

- [ ] **Step 3: Inspect the built image and plan an isolated smoke run**

Use `cli-plan` for `image inspect` and `cli-run --plan-id` for the read-only inspection. Record image ID, config, entrypoint, environment, exposed ports, volumes, user, and RootFS diff IDs. Confirm all runtime metadata other than layers is inherited from the parent.

Generate and confirm a separate version-smoke `cli-plan` using exactly:

```json
["run","--rm","--name","miragers-ollama-version-smoke-20261227","--network","none","--read-only","--tmpfs","/tmp:rw,noexec,nosuid,size=16m","miragers-ollama:snapshot-20261227T230000Z","--version"]
```

Expected: `Warning: client version is 0.40.26` and automatic container removal. Generate and confirm another isolated startup/API plan using exactly:

```json
["run","--rm","--name","miragers-ollama-api-smoke-20261227","--network","none","--read-only","--tmpfs","/tmp:rw,noexec,nosuid,size=64m","--tmpfs","/root/.ollama:rw,noexec,nosuid,size=64m","--entrypoint","/bin/bash","miragers-ollama:snapshot-20261227T230000Z","-ec","ollama serve >/tmp/ollama.log 2>&1 & pid=$!; trap 'kill $pid 2>/dev/null || true' EXIT; for i in {1..30}; do if ollama list >/tmp/models.txt 2>/dev/null; then cat /tmp/models.txt; exit 0; fi; sleep 1; done; cat /tmp/ollama.log; exit 1"]
```

Neither run publishes ports, uses host networking/devices, mounts host paths, or starts an application service. While the startup container is running, use a fresh read-only `cli-plan`/`cli-run --plan-id` inspection to record its image ID and require equality with the built image ID. Expected: version output matches and the loopback API responds within 30 seconds.

- [ ] **Step 4: Save the exact image under a separately confirmed plan**

Create `advisory-scan/inputs-snapshot/` without deleting existing partials. Use `cli-plan` with native argv equivalent to:

```json
["image","save","--output","C:\\Users\\joeky\\OneDrive\\Documents\\Kimi\\Workspaces\\MirageRS\\advisory-scan\\inputs-snapshot\\ollama.tar","miragers-ollama:snapshot-20261227T230000Z"]
```

Show full argv, context, risk, destination, and disk impact; obtain explicit confirmation before `cli-run`. Compute the archive SHA-256 with a local Python script and verify it is nonempty. Do not overwrite any old archive.

- [ ] **Step 5: Scan that archive under a separately confirmed plan**

Use the pinned scanner:

```text
ghcr.io/google/osv-scanner:v2.8.1@sha256:1084f5dbd0581d266834c9aa2dcb0c02b7908f12e2c2d7c5e0fde52308c2aa82
```

Create `advisory-scan/results-snapshot/`. Generate a fresh scanner `cli-plan` mounting the new archive read-only and only `results-snapshot` writable, with `scan image --archive`, JSON output to `ollama-image.json`, and no cache or evidence directory reused ambiguously. Show and confirm that exact plan before execution. Record start/finish timestamps, full redacted argv, archive path/hash, output hash, stderr, and exit meaning. Scanner exit 1 with valid findings JSON is not scanner failure.

Hash the archive again and require equality. Require a valid `results` array and nonempty image/layer metadata. Bind ordered non-history diff IDs and the exact image ID in `target-identities.json`; stop if the report layers do not match.

- [ ] **Step 6: Freeze the other four evidence sets**

Create `results-snapshot/` and `inputs-snapshot/` entries for `mirage`, `attacker`, `artex`, and `postgres` by copying their existing report/archive bytes and identity records without rebuilding or rescanning. Verify each source and destination SHA-256 matches. Merge those four unchanged records with the new Ollama record into `inputs-snapshot/target-identities.json`. Require exactly five target keys and stop if any unchanged target's image digest, archive hash, report hash, or diff IDs differs.

No Docker cleanup is implicit. Any container, image, or temporary artifact cleanup requires its own fresh plan and owner confirmation.

---

### Task 5: Migrate Acceptance Records Without Transferring Ollama Approval

**Files:**
- Create local-only: `advisory-scan/prepare_snapshot_acceptance.py`
- Create local-only: `advisory-scan/test_prepare_snapshot_acceptance.py`
- Create local-only: `advisory-scan/results-snapshot/owner-acceptance.json`
- Preserve unchanged: `advisory-scan/results-remediated/owner-acceptance.json`

**Interfaces:**
- Consumes: exact original acceptance bytes and `inputs-snapshot/target-identities.json`.
- Produces: derived acceptance JSON containing only unchanged-target records whose image digests still match.

- [ ] **Step 1: Write the complete deterministic migration script**

```python
#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path


def migrate(original_path, identity_path, out_path):
    original_path = Path(original_path)
    identity_path = Path(identity_path)
    out_path = Path(out_path)
    original_bytes = original_path.read_bytes()
    original_hash = hashlib.sha256(original_bytes).hexdigest()
    document = json.loads(original_bytes)
    if set(document) != {"advisories"} or not isinstance(document["advisories"], list):
        raise SystemExit("Unexpected original acceptance structure")
    identities = json.loads(identity_path.read_text(encoding="utf-8"))
    unchanged = {"mirage", "attacker", "artex", "postgres"}
    selected = []
    for record in document["advisories"]:
        if record["target"] == "ollama":
            continue
        if record["target"] not in unchanged:
            raise SystemExit(f"Unexpected acceptance target: {record['target']}")
        if record["image_digest"] != identities[record["target"]]["image_digest"]:
            raise SystemExit(f"Unchanged-target identity mismatch: {record['target']}")
        selected.append(record)
    if any(record["target"] == "ollama" for record in selected):
        raise SystemExit("Ollama acceptance transferred")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps({"advisories": selected}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    if hashlib.sha256(original_path.read_bytes()).hexdigest() != original_hash:
        raise SystemExit("Original acceptance file changed")
    return {
        "original_sha256": original_hash,
        "retained": len(selected),
        "dropped_ollama": len(document["advisories"]) - len(selected),
        "output_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
    }


if __name__ == "__main__":
    workspace = Path(__file__).resolve().parents[1]
    summary = migrate(
        workspace / "advisory-scan/results-remediated/owner-acceptance.json",
        workspace / "advisory-scan/inputs-snapshot/target-identities.json",
        workspace / "advisory-scan/results-snapshot/owner-acceptance.json",
    )
    for key, value in summary.items():
        print(f"{key}: {value}")
```

- [ ] **Step 2: Write and run complete synthetic migration tests**

Create local-only `advisory-scan/test_prepare_snapshot_acceptance.py`:

```python
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

MODULE_PATH = Path(__file__).with_name("prepare_snapshot_acceptance.py")
SPEC = importlib.util.spec_from_file_location("prepare_snapshot_acceptance", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AcceptanceMigrationTests(unittest.TestCase):
    def setUp(self):
        self.identities = {
            name: {"image_digest": "sha256:" + str(index) * 64}
            for index, name in enumerate(("mirage", "attacker", "artex", "postgres", "ollama"))
        }
        self.records = [
            {"target": "mirage", "image_digest": self.identities["mirage"]["image_digest"], "package": "zlib", "installed": "1", "advisories": ["A"]},
            {"target": "ollama", "image_digest": self.identities["ollama"]["image_digest"], "package": "dpkg", "installed": "1", "advisories": ["B"]},
        ]

    def invoke(self, records, identities):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        original = root / "original.json"
        identity = root / "identities.json"
        output = root / "output.json"
        original.write_text(json.dumps({"advisories": records}), encoding="utf-8")
        identity.write_text(json.dumps(identities), encoding="utf-8")
        before = original.read_bytes()
        return temporary, original, output, before, lambda: MODULE.migrate(original, identity, output)

    def test_copies_unchanged_and_drops_ollama_without_mutating_original(self):
        temporary, original, output, before, invoke = self.invoke(self.records, self.identities)
        with temporary:
            summary = invoke()
            self.assertEqual(json.loads(output.read_text())["advisories"], [self.records[0]])
            self.assertEqual(original.read_bytes(), before)
            self.assertEqual(summary["retained"], 1)
            self.assertEqual(summary["dropped_ollama"], 1)

    def test_changed_unchanged_target_identity_fails_closed(self):
        changed = dict(self.identities)
        changed["mirage"] = {"image_digest": "sha256:" + "f" * 64}
        temporary, original, output, before, invoke = self.invoke(self.records, changed)
        with temporary:
            with self.assertRaisesRegex(SystemExit, "identity mismatch"):
                invoke()
            self.assertFalse(output.exists())
            self.assertEqual(original.read_bytes(), before)

    def test_unexpected_target_fails_closed(self):
        records = self.records + [{"target": "unexpected", "image_digest": "sha256:" + "e" * 64}]
        temporary, original, output, before, invoke = self.invoke(records, self.identities)
        with temporary:
            with self.assertRaisesRegex(SystemExit, "Unexpected acceptance target"):
                invoke()
            self.assertFalse(output.exists())
            self.assertEqual(original.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
```

Run:

```bash
python advisory-scan/test_prepare_snapshot_acceptance.py
```

Expected: `Ran 3 tests` and `OK`.

- [ ] **Step 3: Generate and obtain owner approval of the exact derived file**

Run:

```bash
python advisory-scan/prepare_snapshot_acceptance.py
```

Present original/output hashes, retained count, dropped Ollama count, and the exact output path. Obtain the owner's explicit approval of this exact derived acceptance file. General design/plan approval is not approval of the derived acceptance file.

- [ ] **Step 4: Run the real five-report gate with explicit snapshot paths**

Set:

```bash
export MIRAGE_TRIAGE_RESULTS_DIR="advisory-scan/results-snapshot"
export MIRAGE_TRIAGE_IDENTITIES="advisory-scan/inputs-snapshot/target-identities.json"
export MIRAGE_OWNER_ACCEPTANCE_PATH="advisory-scan/results-snapshot/owner-acceptance.json"
python run_pr18_triage.py
```

Expected: exit 0 with `blocking IDs: 0`. If compatible fixes remain, stop; they cannot be accepted. If any other Ollama residual requires acceptance, stop and issue a new exact owner-acceptance request. Do not edit the derived file silently.

---

### Task 6: Regenerate Corrected Evidence and Finish Verification

**Files:**
- Modify local-only: `advisory-scan/generate_runtime_report.py`
- Modify: `docs/security/runtime-base-remediation-2026-12-25.md`
- Modify: PR #18 body through GitHub MCP after push

**Interfaces:**
- Consumes: new CSV, raw Ollama scan, four unchanged evidence sets, exact acceptance file, package lock, and current Git head.
- Produces: report and PR body whose claims are reproducible from current evidence.

- [ ] **Step 1: Update the report generator before running it**

Change all evidence roots to `results-snapshot` and `inputs-snapshot`; use the actual current full head from `git rev-parse HEAD`, not a hard-coded old head. Replace the old Ollama provenance sentence with the parent/tag-index/config identities plus the derived image ID and snapshot ID. Add a package lock table generated from this complete structure:

```python
snapshot_lock = [
    ("dpkg", "1.22.6ubuntu6.7", "50bac6c36952bc5cef45d6c1feb6d103569d823560e2668dab3d7594eb684c7b"),
    ("libc-bin", "2.39-0ubuntu8.14", "0e0338d2f768c6956f36de80d2687a78f383039aed87858460480026529e712b"),
    ("libc6", "2.39-0ubuntu8.14", "d8a19cfaa7f524f8027ba84763c984c2ca1667cc73f22c8bf9b9f8160e1019b6"),
    ("libexpat1", "2.6.1-2ubuntu0.10", "e059cb8b504046e381a472dbe5ae781c940f9cd0f2f958dfd819490b5e6ca942"),
    ("login", "1:4.13+dfsg1-4ubuntu3.4", "6b746d6b5a1181d3b966edcaa7c7fa7cdeda5049153ba6f41cfeedae973616b0"),
    ("passwd", "1:4.13+dfsg1-4ubuntu3.4", "58a25490f051a4e0d40407d908d619c60c0dfecf23fa6bc1fb8af3c93227a892"),
    ("perl-base", "5.38.2-3.2ubuntu0.9", "ce5c683479917ff4b70b0b2f772820a80cbe4ac6860a84091d05a4cf5921eba7"),
]
```

Compute row counts and distinct findings separately:

```python
def finding_key(row):
    return (
        row["target"], row["ecosystem"], row["package"], row["installed"],
        tuple(sorted(filter(None, row["advisories"].split(";")))),
    )

core_distinct = {finding_key(row) for row in core_rows}
accepted_distinct = {finding_key(row) for row in accepted_rows}
```

Render both `len(core_rows)`/`len(core_distinct)` and `len(accepted_rows)`/`len(accepted_distinct)`. Replace the hard-coded sentence about `183` acceptance records with:

```python
a(f"Owner acceptance recorded 2026-12-27T11:12:02Z. The exact {len(accepted_rows)} accepted rows represent {len(accepted_distinct)} distinct accepted findings in `advisory-scan/results-snapshot/owner-acceptance.json`; acceptance-request SHA-256 `{acceptance['request_sha256']}`. Acceptance is bound to exact target, image digest, package, installed version, and advisory group, and cannot transfer to another digest or target.")
```

Replace the generator's hard-coded `6/6`, `9/9`, `16/16`, and old Rust totals with the actual observed results from Task 6 Step 3, then regenerate the report after those commands complete. Use owner timestamp `2026-12-27T11:12:02Z`. Replace blanket acceptance wording with: `(devel)` rows with fixed versions require exact acceptance and target-specific applicability evidence; the gate checks exact acceptance records but does not automate applicability judgment.

Use these exact exposure distinctions:

```python
exposure = {
    "mirage": "Decoy only; internal zero-egress mirage-net; non-root mirage; read-only rootfs; cap_drop ALL; no-new-privileges; no real secrets",
    "attacker": "Local reference MCP harness; internal zero-egress mirage-net; non-root attacker; read-only rootfs; cap_drop ALL; no-new-privileges",
    "ollama": "Main service is inference-only on internal zero-egress mirage-net with no published ports, read-only rootfs, cap_drop ALL, and no-new-privileges; profile-gated pull-model and the CI host-network smoke/benchmark intentionally have egress",
}
```

Remove every stale statement that all Ollama uses are zero-egress, that `(devel)` can never be accepted, or that the old scan had zero blocking IDs. Do not claim bit-for-bit reproducibility or GPU testing.

- [ ] **Step 2: Generate and validate the report**

```bash
python advisory-scan/generate_runtime_report.py
python -c "from pathlib import Path; p=Path('runtime-base/docs/security/runtime-base-remediation-2026-12-25.md'); s=p.read_text(); assert '2026-12-27T11:12:02Z' in s; assert '20261227T230000Z' in s; assert 'pull-model' in s; assert 'distinct' in s; assert 'No fix-available core finding remains' in s; print('report assertions passed')"
```

Expected: generated report contains actual new counts and identities. Manually reconcile every numeric claim against the CSV and raw JSON; if the real gate still blocks, the final assertion must not be forced to pass and remediation remains incomplete.

- [ ] **Step 3: Run the complete local verification suite**

From `runtime-base`:

```bash
python tools/test_supply_chain.py
python tools/test_lab_hardening.py
python tools/test_runtime_triage_plan.py
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
git status --short
```

Expected: all commands exit 0; 22 triage tests pass; no Rust changes are needed. Record actual test counts rather than copying old values. Raw evidence remains untracked/outside Git.

- [ ] **Step 4: Commit and push the final evidence/source head**

```bash
git add docs/security/runtime-base-remediation-2026-12-25.md
git commit -m "docs: record Ollama snapshot remediation evidence"
git push origin security/runtime-base-remediation
```

Expected: remote PR head equals the new local `git rev-parse HEAD`. Update the PR body from the regenerated report using GitHub MCP. Do not reuse the withdrawn zero-block body.

---

### Task 7: Fresh Review, Green CI, and Explicit Merge Gate

**Files:**
- Verify: exact PR #18 head and required Actions jobs.
- Verify after merge only with owner confirmation: `main`, post-merge CI, automatic branch deletion.

- [ ] **Step 1: Obtain fresh Claude written review at the exact pushed head**

Send Claude the full new head SHA, final spec, source diff, corrected 22-test gate, regenerated report, and actual evidence summary. Request explicit blockers/no-blockers at that SHA. Any code or evidence change after the review invalidates it and requires another review. The old `02780a1` review and green run do not count.

- [ ] **Step 2: Verify both required hosted jobs at that same head**

Using GitHub MCP, confirm:

```text
build, test, clippy — success
attacker bench vs the decoy (qwen2.5:3b) — success
```

Require the workflow run head SHA to equal the reviewed local/remote head. Confirm CI built the derived tag, verified all seven packages and Ollama 0.40.26, pulled qwen2.5:3b, and passed the scoreboard. Any failure returns to the relevant task; do not merge.

- [ ] **Step 3: Request owner squash-merge confirmation**

Present the exact full head SHA, fresh Claude verdict, both green job names/run ID, residual-row/distinct-finding counts, blocking IDs, and a concise diff summary. Ask explicitly for permission to squash-merge PR #18 at that SHA. No earlier general approval authorizes the merge.

- [ ] **Step 4: Merge only after exact confirmation and verify afterward**

After explicit owner confirmation of that unchanged head, squash-merge through GitHub MCP. Verify `main` contains the squash commit, required post-merge CI is green, and GitHub deleted the remote branch automatically. Do not manually delete branches or perform extra cleanup without separate owner confirmation.

- [ ] **Step 5: Deliver the evidence-bounded closeout**

Report the final squash commit, Ollama parent and derived identities, snapshot/package lock, archive/report hashes, gate result, test/CI results, remaining accepted residuals, and limitations. State clearly that `pull-model` and CI have intentional egress, only linux/amd64 CPU behavior was exercised, and future trusted-agent bypass work is outside this remediation.
