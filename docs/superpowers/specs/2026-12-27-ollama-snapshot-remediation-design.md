# Deterministic Ollama Ubuntu Snapshot Remediation Design

Date: 2026-12-27
Status: Approved design direction; implementation pending written-spec review and implementation plan
PR: #18, `security/runtime-base-remediation`

## 1. Problem and non-negotiable outcome

The corrected PR #18 triage gate found seven blocking residual rows representing 19 advisory IDs in five Ubuntu source packages inside the pinned Ollama 0.40.26 image. The previous gate compared `Ubuntu:24.04` with OSV's `Ubuntu:24.04:LTS` literally and missed these fixes. The earlier "no fix-available core finding remains" claim is withdrawn.

Docker Hub still resolves `ollama/ollama:latest` to the same linux/amd64 manifest, so an official-image substitution cannot remediate the findings. These findings must not become owner-accepted residuals while compatible fixes exist.

Completion requires all of the following:

- The five source-package families are upgraded to the exact fixed versions below.
- The final Ollama image is rebuilt, functionally exercised, and scanned again.
- The corrected triage gate exits zero with no compatible-fix or unaccepted core blocks.
- The final report describes the actual new image and evidence, not the withdrawn result.
- Claude reviews the resulting PR head, both required CI jobs pass, and the owner separately confirms the merge.

## 2. Chosen approach and alternatives

Build a small derived Ollama image from the existing exact parent manifest. Configure APT to use Ubuntu snapshot `20261227T230000Z`, simulate the transaction, reject any change outside the explicit package allowlist, and install only exact fixed versions.

This preserves Ollama's published runtime layout and is intended to minimize GPU/library compatibility risk while making dependency resolution deterministic. It does not use `apt-get upgrade`, a moving archive, or an unversioned package install.

Rejected alternatives:

- Rebuilding Ollama on a different Ubuntu base: unnecessarily large runtime and GPU compatibility risk.
- Waiting for an upstream image refresh: leaves known fixable findings unresolved for an unknown period.
- Mutable package upgrade: identical source could resolve to different packages over time.
- Accepting the findings as residuals: prohibited while compatible fixes are available.

## 3. Exact immutable inputs

Parent image:

```text
ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0
```

The parent is the exact linux/amd64 image manifest, not the multi-architecture tag index. Its recorded tag index is `sha256:668c3d617fb5909328accbb74eb435e2fde5573a6b8227636c6d90fa0abf52b5`, and its config is `sha256:22d020f0ea3391e47f1dd554a3ca8e3b8725901a0e96893c8cdbd231c675d6e7`.

Ubuntu archive snapshot:

```text
20261227T230000Z
```

The snapshot's `noble-security/main/binary-amd64` package index was read over HTTPS on 2026-12-27. It contains every required package and records these exact artifact hashes. Signature verification has not yet been performed; it is mandatory during the APT build:

| Binary package | Exact version | Snapshot `.deb` SHA-256 |
|---|---|---|
| `dpkg` | `1.22.6ubuntu6.7` | `50bac6c36952bc5cef45d6c1feb6d103569d823560e2668dab3d7594eb684c7b` |
| `libc-bin` | `2.39-0ubuntu8.14` | `0e0338d2f768c6956f36de80d2687a78f383039aed87858460480026529e712b` |
| `libc6` | `2.39-0ubuntu8.14` | `d8a19cfaa7f524f8027ba84763c984c2ca1667cc73f22c8bf9b9f8160e1019b6` |
| `libexpat1` | `2.6.1-2ubuntu0.10` | `e059cb8b504046e381a472dbe5ae781c940f9cd0f2f958dfd819490b5e6ca942` |
| `login` | `1:4.13+dfsg1-4ubuntu3.4` | `6b746d6b5a1181d3b966edcaa7c7fa7cdeda5049153ba6f41cfeedae973616b0` |
| `passwd` | `1:4.13+dfsg1-4ubuntu3.4` | `58a25490f051a4e0d40407d908d619c60c0dfecf23fa6bc1fb8af3c93227a892` |
| `perl-base` | `5.38.2-3.2ubuntu0.9` | `ce5c683479917ff4b70b0b2f772820a80cbe4ac6860a84091d05a4cf5921eba7` |

These are the only installed binary packages in the parent whose source packages are the five blocked families. No separate `perl`, `perl-modules`, or other binary package from those source families is present in the parent.

Ubuntu's archive-signing key already present in the parent must authenticate the snapshot metadata. APT verifies each downloaded `.deb` against the signed index. The hashes above are recorded for independent evidence checks, not as a replacement for APT signature verification.

## 4. Components and data flow

### 4.1 Derived image definition

Add `images/ollama/Dockerfile` with the exact parent `FROM` reference. It will:

1. Remove the parent's comments-only legacy `/etc/apt/sources.list` so only the deb822 configuration remains. Rewrite both original moving `URIs:` entries in `/etc/apt/sources.list.d/ubuntu.sources` to `https://snapshot.ubuntu.com/ubuntu/20261227T230000Z` and set `Snapshot: no` in both stanzas, without changing suites, components, or signing keys. The direct URI is the immutable snapshot locator; `Snapshot: no` prevents this parent's APT from fetching snapshot indexes in addition to the original moving indexes, as observed when using `Snapshot: 20261227T230000Z` alone.
2. Run `apt-get update --error-on=any` with `Acquire::Retries=3`. Fail unless every acquired Ubuntu package index comes from `https://snapshot.ubuntu.com/ubuntu/20261227T230000Z`; a partial update, another host, or an unsigned/insecure source aborts the build.
3. Simulate installation of the seven exact `name=version` assignments with recommendations disabled.
4. Parse the simulated transaction and fail unless every changed package is in the seven-package allowlist. New dependencies, removals, downgrades, or unrelated upgrades abort the build.
5. Clear existing `.deb` files from `/var/cache/apt/archives`, fetch the same exact assignments using `apt-get install --download-only` with `Acquire::Retries=3`, verify the seven downloaded `.deb` files against the independent SHA-256 lock table in §3, and reject missing or additional artifacts.
6. Install those verified cached artifacts using `apt-get install --no-download` with the same exact assignments and without `--allow-downgrades`. Any unavailable version, hash/signature failure, attempted download, or dependency change fails the build.
7. Verify with `dpkg-query` that all seven installed versions exactly match this specification.
8. Remove APT package lists and temporary download artifacts. Do not remove Ollama files or alter its entrypoint, environment, exposed ports, volumes, or runtime user.

Package installation occurs only at image-build time. Runtime containers retain the existing read-only root filesystem, dropped capabilities, no-new-privileges setting, resource limits, and network policy. The build must not use `trusted=yes`, `--allow-unauthenticated`, insecure-repository options, or any other authentication bypass.

### 4.2 Compose consumers

Only the `ollama` service receives a `build` block, using the repository root as its context and `images/ollama/Dockerfile` as the Dockerfile. It uses `pull_policy: build`. The `pull-model` service uses the same local tag without a `build` block and with `pull_policy: never`, so it cannot fetch that name from a registry:

```text
miragers-ollama:snapshot-20261227T230000Z
```

On a fresh clone, `docker compose build ollama` is the required first step before starting either consumer. Update the root Compose header and `research/artex/README.md` so their existing `pull-model` commands are preceded by that build command. The tag identifies the intended input set; the final local image ID remains the identity used for scan evidence. No registry publication is part of this design. Because `pull_policy: build` can rebuild the tag on a later `up`, every evidence run must inspect the running container and fail unless its image ID matches the exact scanned image.

The long-running `ollama` service remains only on internal `mirage-net`. `pull-model` remains profile-gated and intentionally has egress to retrieve model weights. The final report must preserve this distinction rather than describing every use of the image as zero-egress.

### 4.3 CI consumer

The attacker-benchmark job builds the same Dockerfile and local tag before starting Ollama. It must not start the upstream image directly. The existing model pull and benchmark then exercise the rebuilt image. The required benchmark job therefore has a build-time dependency on snapshot-service availability; retries may handle transient failures but must not fall back to a moving archive.

The CI smoke path must verify:

- All seven installed package versions exactly match the lock table.
- `ollama --version` reports the expected 0.40.26 release.
- The Ollama API becomes ready, the qwen2.5:3b model pull succeeds, and the existing benchmark and scoreboard gate pass.

CI's host-network Ollama container is an intentional test environment with egress; the report must not misclassify it as isolated runtime evidence.

### 4.4 Policy tests and update monitoring

Extend `tools/test_supply_chain.py` and, where applicable, `tools/test_lab_hardening.py` to assert:

- The exact Ollama parent manifest and snapshot ID.
- The exact seven package/version assignments and no `apt-get upgrade`, moving Ubuntu archive substitution, downgrade permission, or APT authentication bypass.
- APT update uses `--error-on=any`, retries transient failures, and proves that the acquired Ubuntu indexes came only from the exact snapshot URL.
- Both Compose services and CI use the derived image, with no direct upstream runtime reference remaining.
- The local tag is a narrow exception to digest-only Compose references only when bound to the verified derived Dockerfile. Add that Dockerfile to `DOCKERFILES`, retain the exact parent-reference set, and keep its build context at the repository root.
- Only `ollama` has the build definition and `pull_policy: build`; `pull-model` has `pull_policy: never`. Add `pull_policy` to the lab-test field allowlist and assert these exact values.
- Both Compose services retain their existing isolation and profile behavior.
- CI builds before its Ollama smoke/benchmark steps and checks the exact package set.
- Dependabot has a Docker entry for `/images/ollama`, so parent-image update alerts continue after the upstream reference leaves Compose; update the expected Docker-entry count accordingly.

Mutation tests must demonstrate that removing a snapshot pin, changing a required version, omitting a package, adding an unrelated package, weakening APT source verification, bypassing the derived image in Compose or CI, or removing the transaction-set check fails policy validation. Negative-constraint checks must parse executable instructions or strip comments before matching, so explanatory comments cannot trigger false failures.

## 5. Verification and evidence regeneration

Implementation follows test-first changes for the policy and gate logic. All Docker build, run, save, scan, and cleanup operations remain separate broker plans requiring fresh owner confirmation of the exact plan ID. No existing application service is restarted.

After the derived image builds:

1. Inspect its configuration and exact installed package versions.
2. Run an isolated version/startup smoke test without publishing ports.
3. Save a fresh archive and record its SHA-256, final image ID, config, and RootFS diff IDs.
4. Run the pinned OSV scanner against the new archive and bind the new report hash and layer identities in a regenerated target-identity manifest. Reuse the existing archives, reports, and identities for the four unchanged images; do not rebuild them. If any of their image IDs changes, stop rather than copying its old acceptance records.
5. Run the corrected 21-test triage suite and all existing supply-chain, lab-hardening, Rust, formatting, and whitespace checks.
6. Preserve the original acceptance file unchanged. Generate a new acceptance file for the new five-target identity manifest by copying every record for the four unchanged targets exactly, including field names and values, and dropping every Ollama record. Validate that there are no other additions, removals, or modifications, and obtain the owner's explicit approval of that exact derived file before running the gate with it. This prevents the gate's identity-mismatch check from aborting on stale Ollama records. Any Ollama residual then requires fresh exact acceptance, even if its package version did not change; compatible fixes still cannot be accepted.
7. Regenerate the evidence report and PR description from the new CSV and raw scans.

The revised report must:

- Distinguish residual rows from distinct findings: the old 529 core rows represented 295 distinct findings, and the old 183 accepted rows represented 93 distinct accepted findings. New counts come from the regenerated evidence.
- Use the recorded owner-acceptance timestamp `2026-12-27T11:12:02Z` consistently.
- State that `(devel)` rows with fixed versions require exact acceptance and may be accepted only after target-specific evidence establishes the fixes are not applicable; the blanket "cannot be overridden" statement excludes that case. This evidence requirement is a documented review rule, not a claim that the gate script validates applicability evidence—the script checks only for an exact acceptance record.
- Describe Ollama's main-service isolation separately from `pull-model` and CI egress.
- Record the snapshot, package lock table, final image identity, scan/archive hashes, test results, and remaining limitations.

Deterministic dependency inputs are guaranteed by this design. Bit-for-bit identical image digests across independent rebuilds are not claimed unless a separate two-build comparison proves them.

## 6. Failure handling and rollback

Any of these conditions stops remediation and leaves PR #18 unmerged:

- Snapshot metadata or an exact package is unavailable.
- APT proposes any package change outside the allowlist.
- Signature, hash, installed-version, image-identity, or archive-integrity verification fails.
- Ollama version/startup/API/model-pull/benchmark behavior regresses.
- The new scan retains a compatible-fix block or introduces a new unreviewed core finding.
- Any required test or hosted job fails.

Do not fall back to a moving archive, drop a package from the lock, broaden owner acceptance, or restore the withdrawn zero-block claim. Preserve the failing evidence for review. The existing upstream image and Compose references remain available in Git history for rollback, but they are not a mergeable remediation result.

## 7. Scope and limitations

This design changes only the Ollama derived-image supply path, its Compose/CI consumers, policy tests, the corrected triage gate, and PR #18 evidence. It does not change MirageRS application behavior, personas, session state, the trusted-agent bypass, or private future product tracks.

Only linux/amd64 is built and scanned. CPU inference is exercised by the existing benchmark; GPU-specific runtime behavior requires separate hardware verification and is not claimed. Snapshot service availability is a build-time dependency, not a runtime dependency for the isolated Ollama service.
