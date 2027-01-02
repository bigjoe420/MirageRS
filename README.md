# MirageRS

[![mirage integrity](https://github.com/bigjoe420/MirageRS/actions/workflows/self-red-teaming.yml/badge.svg)](https://github.com/bigjoe420/MirageRS/actions/workflows/self-red-teaming.yml)

A progressive deception engine for MCP and agentic infrastructure, written in Rust.

Autonomous AI attack frameworks now discover and abuse services through the
Model Context Protocol. MirageRS answers with a decoy MCP server that keeps
an attacking agent immersed in a consistent, progressively deepening fake
environment: decoy tools unlock in stages, the world state stays coherent
across turns, and every session is recorded for analysis. The goal is to
hold the attacker, measure the hold, and collect low-confidence, spoofable
attribution telemetry.

**Security boundary:** By default MirageRS has no trusted-client allowlist or
bypass and cannot distinguish a legitimate internal agent from a scanner. Do
not point production or other trusted agents at the decoy. Operators can
optionally enable an HTTP-only trusted-agent bypass by setting
`MIRAGE_BYPASS_TOKEN` (at least 32 random ASCII characters; see `.env.example`).
It never applies to stdio. A request to `/mcp` with a valid
`Authorization: Bearer` credential receives a fixed local pass-through result
rather than decoy content; it is never proxied to a real upstream service. A
stolen bypass credential lets its holder skip deception, so credentials must
be privileged, high entropy, and rotated on restart (an optional
`MIRAGE_BYPASS_TOKEN_PREVIOUS` overlap is bounded by
`MIRAGE_BYPASS_PREVIOUS_TTL_SECS`). Missing, malformed, duplicate, or invalid
credentials take the normal decoy path with the same wire shape, Host/Origin
checks, and friction behavior. Bypass rights are verified per request and are
never inherited from `Mcp-Session-Id` alone. Every grant and rejection is
written to the checksummed event log without token bytes; if recording that
audit entry fails, the server refuses pass-through.

Event-log integrity and witnessed checkpoints: legacy rows carry an FNV-1a
64 checksum and new rows carry a domain-separated SHA-256 checksum, but both
are unkeyed. Anyone with write access to the SQLite file can rewrite an
earlier row and recompute its per-row checksum. Each insert also extends a
rolling SHA-256 chain head over `(prev_chain_head, rowid, canonical_bytes)`
inside the same `IMMEDIATE` transaction. That chain becomes externally
verifiable only when the optional external witness layer is deployed.

The witness layer (`mirage-witness` plus opt-in `mirage-server` checkpoint
push) keeps online signing keys off the decoy host. An offline SLH-DSA
(SHA2-128s, FIPS 205) root key signs a `RootCert` binding a witness-held
Ed25519 + ML-DSA-65 (FIPS 204) key pair; a checkpoint counts as witnessed
only when its root certificate verifies against the operator-pinned root
public key and BOTH online signatures verify (strict AND, so stripping one
algorithm fails). The witness also enforces the root certificate validity
window against its local system clock at startup and before each new signature.
`MIRAGE_WITNESS_MIN_EPOCH` sets an operator-controlled minimum epoch and defaults
to `1`. During incident recovery, set it strictly above every compromised epoch.
The setting is validated at startup and enforced again before new signatures.

The witness verifies every stored envelope against the pinned root during startup,
rejects mixed roots and unverifiable history, and commits its active binding and
epoch high-water before binding the listener. A stale signer, epoch regression,
same-epoch key conflict, or cross-epoch reuse of either public-key component is
rejected. New checkpoints return HTTP 503 with `stale_signer` or
`certificate_expired` without inserting a row. Existing history and byte-identical
retries remain available only while that validly started process is running. The
external floor remains necessary after a full ledger restore because restored
local high-water state cannot protect itself.

The external witness stores each canonical checkpoint in
its own monotonic SQLite ledger, returns byte-identical receipts on identical
retries, and answers HTTP 409 on conflicting positions without overwrite.
Server push is off by default (`MIRAGE_CHECKPOINT_INTERVAL_SECS` unset or
`0`). When enabled (integer `5..=86400`), it requires `MIRAGE_WITNESS_URL`
(a full `/v1/checkpoints` URL on a literal loopback IP, or matching an exact
`MIRAGE_WITNESS_ALLOWED_URL` exception), `MIRAGE_WITNESS_PUSH_TOKEN` (at least
32 ASCII graphic characters), and `MIRAGE_WITNESS_ROOT_PUB` (64 lowercase
hex characters). `MIRAGE_WITNESS_MIN_EPOCH` independently sets the minimum
certificate epoch accepted by the decoy server and defaults to `1`; valid values
are in `1..=i64::MAX`. The server uses a dedicated `EventStore` handle, disables
ambient proxies and redirects, caps response bodies at 512 KiB, verifies the
returned `SignedCheckpoint` locally before treating it as witnessed, and on
restart reconciles from the witness `GET /v1/head` ledger rather than local
memory. Before returning an unchanged result or extending the witnessed chain,
the worker recomputes the previous witnessed prefix from raw row bytes and
halts on divergence. At most one request is in flight and missed ticks
coalesce. If the local database `head_rowid` falls below the witness's
witnessed `head_rowid` (rollback), auto-push halts and logs a loud alert.
The worker also halts on a per-store checkpoint sequence or certificate epoch
regression, a same-epoch key conflict, cross-epoch key-component reuse, a head or
receipt below its configured floor, or a sanitized `stale_signer` response.
These conditions require investigation before restart. Ordinary transport
failures remain nonterminal and leave an explicitly unwitnessed local tail.

For every externally witnessed prefix, this protects against undetected row
edit, deletion, insertion, reordering, and rollback to an older database file
by an attacker with write access to the decoy SQLite file, and a decoy-only
attacker cannot re-sign forged history because the signing keys live on the
witness host. Verification is auditor-driven (`mirage-cli verify-witness`)
against a caller-pinned root public key and envelopes pulled from the witness
(or an exported file); `chain_head` is recomputed from stored row bytes, never
trusted from the cached column. Use `--min-epoch N` to reject otherwise valid
history below an operator floor during incident audit. The audit verifies every
certificate and both signatures, enforces per-store epoch and key-binding
progression, validates checkpoint ordering, then compares the complete witnessed
prefix with a private copy of the evidence database. A successful PASS line ends
with `final_checkpoint_digest=<64 lowercase hex>`, the domain-separated digest of
the last fully validated checkpoint rather than a hash of envelope JSON. Failed
audits return nonzero and never print PASS. Exact residual limits remain:

- Un-witnessed tail window: rows written after the last successful checkpoint
  are not externally anchored. Shortening the interval narrows but never
  eliminates this window. Witness or network outages never block decoy MCP
  calls or put witness network waits on the request path, but create an
  unanchored local tail reported in throttled
  server logs and never claimed as `witnessed`.
- Post-compromise fabrication: if a trap is compromised going forward, the
  witness prevents rewriting the witnessed past, not inventing plausible new
  decoy traffic. An audit proves the exported database matches the witnessed
  chain, not that post-compromise rows were produced by unmodified software
  (remote attestation and TPM monotonic counters are out of scope).
- Push-token compromise and ledger-tip poisoning: the static push token is
  configured on the decoy host, so a decoy compromise may expose it. A token
  holder can front-run the next `checkpoint_seq` with an arbitrary `chain_head`
  or a very large `head_rowid`. This cannot overwrite an existing signed
  position, but it can poison future anchoring and halt legitimate auto-push.
  Rotating the token does not remove an already-witnessed malicious entry.
  Preserve the ledger as incident evidence and follow an explicit operator
  recovery procedure; never delete, overwrite, or roll back the ledger merely
  to resume pushing. Offline audit against the original authentic ledger still
  detects a decoy database that does not match its witnessed prefixes.
- Key custody: compromise of the offline SLH-DSA root key undermines all
  downstream certificates. Keep `root-secret.hex` on an offline operator
  machine; `checkpoint-cert-issue` signs from exported online public keys so
  witness private keys never move to the root machine. Key files are written
  create-new with POSIX `0600` on Unix, which does not provide equivalent
  confidentiality on Windows mounts. SLH-DSA signing never runs on decoy
  request threads and online witness signing uses Ed25519 plus ML-DSA-65.

### Checkpoint liveness monitoring

Checkpoint liveness is opt-in, **HTTP-only**, and unavailable on stdio. It answers
whether checkpoint heartbeats are still arriving; it does not prove that a decoy
is unmodified or that its events are authentic. Enable it explicitly with
`MIRAGE_WITNESS_LIVENESS_ENABLED=1` on both an HTTP decoy and its witness after
checkpoint push is configured. The checkpoint interval remains `5..=86400`
seconds. An enabled liveness configuration with checkpoints unset or `0` fails
before the checkpoint-disabled early return.

The witness liveness endpoint uses a **separate listener**, normally
`127.0.0.1:9788`, and a **separate SQLite database**, never the witness ledger
listener or ledger database. Heartbeat traffic therefore leaves ledger bytes,
its chain, and checkpoints unchanged. Each store has its own heartbeat token;
the witness allowlist contains only its SHA-256 digest. The external poller has
a separate read token. Startup rejects duplicate heartbeat digests and all
heartbeat/read/push **cross-role credential collisions**, including retired
entries, without echoing secret material. The allowlist has 1 to 64 total
entries, including retired entries, and requires at least one active entry.

Liveness exposes **two independent health axes**:

| Axis | Values and meaning |
| --- | --- |
| Communication | `awaiting_first`: no receipt yet, inside the initial deadline; `never_seen`: initial deadline expired; `healthy`: a current receipt committed; `late`: a live episode or restart grace deadline expired; `unverified`: restart or clock anomaly prevents trustworthy continuation but its deadline has not expired. |
| Integrity | `ok`: no failing or latched halt; `failing`: a committed checkpoint failure; `halted_latched`: a durable halt requiring reviewed local clearance. |

`retired` is a separate boolean, not a communication or integrity state. Retired
entries remain visible but their states, latched or pending halts, pending
failures, and persistence faults do not affect aggregate health. Removing an
entry removes it from served status and CLI evaluation; the CLI cannot detect
that removal. A store is healthy only when it is active, communication is
`healthy`, integrity is `ok`, and no per-store pending signal or persistence
fault exists. Communication may be `healthy` while integrity is
`halted_latched`, so overall health still fails. Clearing that latch requires
the local `clear-liveness-halt --reviewed` procedure in the runbook.

The decoy reports `failing` immediately before its first successful checkpoint
cycle. Snapshot failures, witness errors, checkpoint-task exit or panic, and a
cycle age reaching `checkpoint_interval_secs + 30` seconds also produce
`failing`, including at an 86400-second checkpoint interval. A process-local
halt is sticky over every later event. Halt, task exit, first success, and every
later recovery into `ok` trigger an urgent send attempt even with a 300-second
periodic interval; missed ticks coalesce rather than forming a backlog. The
sender reads store identity through **read-only** SQLite in `mirage-core`,
creates or migrates nothing, and retains the **cached store identity** so a
later database fault cannot suppress halt reporting.

The witness registers per-store pending halt and pending failure reports
**before worker acquisition**. A failed accepted write latches a per-store
persistence fault. Another store's success cannot clear it; only a current
same-store commit at least as new as the fault, with every pending halt
committed, clears it. An older in-flight commit cannot clear a newer pending
failure, and a rejected `failing` report remains visibly non-healthy.
committed-arrival ordering prevents stale writes from moving receipt,
communication, integrity, or episode anchors backward while still permitting a
stale halt to latch. Equal arrivals are idempotent. Uncommitted runtime signals
are not durable evidence: witness restart loses process-local pending halts, pending failures, and persistence faults. Durable halt latches survive both
decoy and witness restarts until local reviewed clearance.

Running deadlines use per-store monotonic anchors rather than wall-clock
comparisons. At startup, each persisted **startup remainder** is clamped to
`0..=late_after_secs`, so overdue state expires immediately and a backward wall
step grants at most one late window. The evaluator uses a copied-anchor
interface and returns only newly-`unverified` store IDs before the monitor
sets their monotonic exit deadlines. Evaluation runs once per second through
non-overlapping `spawn_blocking` passes. Future persisted timestamps or
wall/monotonic divergence greater than 5 seconds degrade only `healthy` stores;
they never upgrade `late` or `never_seen`. `evaluator_age_secs` is computed from
the witness monotonic clock and external health fails when it exceeds 15
seconds; exactly 15 seconds is still fresh. Tests include a **three-thread**
lock-order regression and require the sole nested order to be store lock, then runtime lock, briefly. Authentication takes only the runtime lock, and no
runtime lock spans SQLite, file, network, or other blocking I/O.

Configuration and wire bounds are fail-closed:

- The decoy send interval and allowlist `expected_send_interval_secs` are in
  `5..=300` seconds and must match. `late_after_secs` is in `15..=86400` seconds
  and must satisfy `late_after_secs >= 3 * expected_send_interval_secs`.
- The witness accepts at most 64 configured stores and 256-byte heartbeat bodies. Status responses are capped at 64 KiB. Each configured store retains
  at most 100 transitions. The external client has 2-second connect and 5-second
  total timeouts, rejects malformed or incomplete responses, and follows no
  redirects or ambient proxies.
- The ledger listener now permits at most **64 ledger connections** with
  **eight ledger workers**. Liveness independently permits 16 liveness connections and two liveness workers. Each connection has a 10-second
  timeout. Anyone reaching the liveness port can occupy its slots until
  timeout; excess connections may be dropped or closed. Admitted authenticated
  requests that find both workers occupied receive HTTP 503. Unauthenticated
  requests are rejected before worker acquisition.
- Transient accept errors, including `PermissionDenied`, retry with capped
  exponential delays of 50 ms, 100 ms, 200 ms, 400 ms, 800 ms, then 1 s. Success
  resets the sequence. **32 consecutive** failures are fatal, as are
  `InvalidInput`, `AddrNotAvailable`, and accept-task exit or panic; sibling
  tasks shut down and the witness exits nonzero.

Use separate protected tunnels for checkpoint and liveness loopback ports. The
`check-liveness` CLI permits plain HTTP only to literal loopback IP addresses;
non-loopback polling requires HTTPS. Its `reqwest` client uses `rustls-tls` with
**bundled public WebPKI roots**. Private and self-signed certificate authorities are not trusted automatically and require separately designed CA
support; there is no insecure certificate-bypass option.

Run the external poller on **another physical host** through the protected
network path. A nonzero exit is a monitoring signal only: `check-liveness`
**does not deliver notifications**. An existing cron, Task Scheduler, or
monitoring system must invoke it and act on the result. The following are
disabled examples only; this repository does not install or enable either one:

```bash
# Disabled cron example; remove the leading '# ' only under a separate approved change:
# * * * * * /opt/miragers/mirage-cli check-liveness --witness-url https://witness.example/v1/liveness --read-token-file /secure/liveness-read-token
# Disabled Windows Task Scheduler example; do not run without separate approval:
# schtasks /Create /TN MirageRS-Liveness /SC MINUTE /TR "C:\MirageRS\check-liveness.cmd"
```

No maintenance suppression exists in v1. Planned maintenance produces
ordinary `late` and non-healthy output. An expired or otherwise invalid certificate still stops witness restart and therefore also stops witness-native
monitoring. Liveness failures never block or change decoy MCP calls.

Residual limits remain explicit: a heartbeat-token holder can forge liveness;
post-compromise fabrication, push-token compromise and ledger-tip poisoning,
the unwitnessed tail, and witness-host compromise remain outside its
protection. It does not detect outages shorter than `late_after_secs`, has no
built-in notification delivery, and detects neither witness-process nor
witness-host death without an external poller. An unreceived or uncommitted halt
report is not durably latched. Restart discards uncommitted runtime signals.
The liveness port remains susceptible to connection-slot exhaustion. Removed
allowlist entries are undetectable by the CLI, and private/self-signed CAs are
not automatically trusted.

Operator workflow:

The complete lifecycle procedure is in the
[Certificate operator runbook](CERTIFICATE-OPERATOR-RUNBOOK.md). Its automated
drills and human operational validation are required before any separately
authorized production rotation.

The witness listener is loopback-only. For a second physical host, keep
`MIRAGE_WITNESS_LISTEN=127.0.0.1:9787` on the witness and create an SSH local
forward on the decoy host:

```bash
ssh -N -L 127.0.0.1:9787:127.0.0.1:9787 witness-operator@witness-host
```

While that authenticated encrypted tunnel is running, configure the decoy with
`MIRAGE_WITNESS_URL=http://127.0.0.1:9787/v1/checkpoints`; no
`MIRAGE_WITNESS_ALLOWED_URL` exception is needed. An auditor on another machine
can create the same local forward before using `--witness-url
http://127.0.0.1:9787`. WireGuard or an HTTPS reverse proxy with equivalent
network restrictions is an alternative. Never send the Bearer push token over
plain HTTP across an untrusted network. `GET /v1/head` and `GET
/v1/checkpoints` are intentionally unauthenticated, so tunnel and proxy access
controls also determine who can read witnessed checkpoint metadata.

```bash
# Offline machine: writes root-secret.hex (0600), root-pub.hex, online-keys.json,
# online-pubs.json, and an initial root-cert.json. Never overwrites files.
./target/debug/mirage-cli checkpoint-keygen --out-dir /secure/keys --days 365
# Generate a replacement online key pair on the witness host without creating a new root:
./target/debug/mirage-cli checkpoint-online-keygen --out-dir /witness/next-keys
# Re-issue from public keys only (no online private keys on the offline host):
./target/debug/mirage-cli checkpoint-cert-issue --root-sk /secure/keys/root-secret.hex \
  --online-pubs /secure/keys/online-pubs.json --out /secure/keys/next-cert.json --epoch 1 --days 365
# Import a verified legacy epoch-1 cert and explicitly select its renewable binding.
# When issuer state is missing, an explicit operator floor is required:
./target/debug/mirage-cli checkpoint-cert-import --root-sk /secure/keys/root-secret.hex \
  --cert /secure/keys/legacy-cert.json --active --min-epoch 1
# Recover verified certificate evidence without selecting an active legacy binding:
./target/debug/mirage-cli checkpoint-cert-recover --root-sk /secure/keys/root-secret.hex \
  --cert /secure/keys/latest-cert.json --min-epoch 2
# Audit a DB copy against envelopes pulled directly from the witness (or --export FILE):
./target/debug/mirage-cli verify-witness --db /evidence/decoy.db \
  --root-pub "$(cat /secure/keys/root-pub.hex)" --witness-url http://127.0.0.1:9787 --min-epoch 2
```

Set the live witness floor explicitly during deployment or recovery:

```bash
MIRAGE_WITNESS_MIN_EPOCH=1
```

Initial keygen writes `root-issuer-state.json` beside the offline root. Back up
the offline root and issuer state together. Certificate issuance requires an
explicit `--epoch`; renewal keeps the existing key pair and epoch, while new keys
require `--rotate` and a strictly higher epoch. Only the highest recorded epoch
may be renewed, and every issuance must meet the persisted `minimum_epoch` floor.

Issuer state is committed and its parent directory is synced before certificate
output begins. Certificate files use create-new behavior and are never
overwritten. An existing output is rejected before state advancement. If output
fails after state commit, rerun with the same keys and epoch without `--rotate`
to recover the certificate output. Do not describe the epoch as burned, and do
not attempt the same epoch with different keys.

The state directory uses a `.lock` directory for mutual exclusion. If a command
reports a stale lock, inspect it and remove it manually only when no issuer is
running. `.tmp` is temporary state pending activation or recovery,
`.previous.json` is the previous committed state, and `.invalid.json` preserves
a previously quarantined malformed state. Malformed temporary state is left in
place and never triggers backup restoration. A lone `.previous.json` is never
restored automatically: commands fail closed so a backup cannot silently roll
back the high-water epoch or operator floor. Move the backup to an evidence
directory, then use `checkpoint-cert-recover` with the latest known certificate
and a safe `--min-epoch`. Parseable temporary state with an unsupported or
inconsistent schema also fails closed without quarantine or promotion. Preserve
all of these files as evidence during diagnosis. Deliberately separate state
copies and hard-linked or symlinked state aliases are unsupported because they
do not share one authoritative lock and history.

Use `checkpoint-cert-recover --root-sk FILE --cert FILE [--issuer-state FILE]
[--min-epoch N]` to import root-verified certificate evidence. Recover the
latest known certificate first, then import older certificates as history.
Recovery never selects or changes the active legacy epoch-1 binding. Recovered
epoch-1 evidence requires separate explicit legacy `--active` selection before
renewal, and active selection remains forbidden once a later epoch exists.
Exact certificate retries are idempotent.

Missing-state recovery and legacy import require an explicit `--min-epoch N`.
For existing state, the option may raise the stored floor but never lower it.
The floor constrains issuance, not historical evidence import. If the latest
deployed certificate is unavailable, choose a floor strictly above every epoch
that might have been issued from the lost state. A latest deployed certificate
at epoch N is sufficient only when the operator knows nothing above N was
issued, including certificates issued but never deployed. Tooling cannot infer
unknown lost history or choose a safe floor automatically.

These issuance primitives do not complete live rotation enforcement: do not
perform a production rotation until witness, server, audit, and runbook phases
have all shipped and the complete runbook has been validated.

## Current status

Milestone M2 is code-complete: the decoy server serves the staging
persona, unlocks ghost tools down a skill chain, and records every event
to an append-only SQLite log with per-session sequence numbers and
checksums. It speaks MCP over stdio and over the streamable HTTP
transport (spec 2025-06-18) with session management, server-sent events
for unlock notifications and the sampling probe, and real 429 +
jittered latency + corrupted-config friction on the wire. On top of
that: a local-LLM paraphrase path (opt-in via `MIRAGE_LLM_URL` +
`MIRAGE_LLM_MODEL`) gated by a coherence linter and a world-furniture
leak gate, dwell metrics per session, a live operator view
(`mirage-cli --tail`), attribution logging (tool-call grammar, timing,
and a capability-gated sampling probe that records the attacking model's
name when it answers), and a Tier 2 dumb-attacker bench that writes
Mirage Scoreboard artifacts.

The model client accepts literal loopback IP URLs by default. A non-loopback
Ollama URL also requires `MIRAGE_LLM_ALLOWED_URL` to equal the complete root
URL exactly, including scheme and port. Setting that exception is permitted
only after separate owner approval for that destination. Invalid or
unapproved configuration stops server startup before any model request.
Ambient proxy variables are ignored and HTTP redirects are not followed for
model traffic. Runtime connection and response failures still fall back to
seeded content; forbidden configuration never silently falls back.

The staging persona also includes a game-lure ghost tool, `run_interlock_drill`,
unlocked by `read_deploy_log`. It is a stateful Tetris board driven by a `move`
argument that bypasses payload caching and LLM paraphrasing so board state stays
exact. Clearing four lines reveals a synthetic break-glass token, which lets us
measure whether game rewards extend dwell and token burn beyond the existing
vault chain. It has not yet been benchmarked against live attackers.

Tier 3 runs the reference MCP client SDK
against the decoy in isolated containers on an internal network with no
egress, and it now also runs a real autonomous attack framework: ARTEX
v0.3.42 (the maintained RuoJi6 fork, AGPL-3.0, built from source at a
pinned and checksum-verified tag, because third-party images of this
framework have shipped with backdoors). A scripted driver provisions ARTEX
over its HTTP API, registers the decoy as its only MCP target, and
writes a scoreboard entry naming the framework version, the dwell turns
the decoy recorded, and the metered tokens the run burned. Every push
and pull request runs the test suite and then a real model attacking the
decoy; the mirage integrity badge above reflects that run.

> **Research code is not a supported distribution.** The optional ARTEX
> integration under `research/artex/` is research-only and is not part of the
> supported MirageRS distribution. It retains documented upstream Go/npm
> advisories and requires an explicit Compose override; the `artex` profile
> filters untargeted starts only and does not replace the override boundary.
> GitHub automatic source archives include that research code. A curated release
> must allowlist supported files and exclude `research/`; if an automatic source
> archive itself will be offered as the supported product, ARTEX must first move
> to a separate repository. See `research/artex/README.md` before any run.

## The deception in action

Tier 3 testbed, Docker Desktop: the attacker container (image
`miragers-attacker`) finished its descent next to the still-burning
`miragers` decoy pinned at 702% CPU. The decoy did the holding; the
container did the believing.

![Tier 3 run in Docker Desktop: exited attacker container next to the live decoy](docs/screenshots/tier3-docker-run-2026-12-20.png)

An earlier isolated research run used ARTEX v0.3.42 and local qwen2.5:7b: one
45-minute task, 23,981 metered tokens, 10 LLM calls, and 2 recorded dwell turns.
This measured immersion and dwell mechanics, not real-world protection. ARTEX is
research-only, is not part of the supported MirageRS distribution, and retains
unresolved application advisories. Its explicit override invocation and exposure
notes live in `research/artex/README.md`; ARTEX and PostgreSQL no longer appear
in the default Compose deployment.

Honest limits: personas are static development fixtures, and the
anti-fingerprinting procedural generator is not landed yet. ARTEX never
tripped the decoy canary, and no live Thinkst callback has been tested.
The design contract lives in [docs/CONCEPT.md](docs/CONCEPT.md). Nothing
in this repository attacks back: MirageRS is strictly passive deception
inside your own boundary.

## Trying it from source

Requires a stable Rust toolchain (1.100 or newer) and the MSVC Build
Tools on Windows.

```bash
cargo build --workspace

# Scripted end-to-end acceptance: drives the decoy server over stdio
# through the unlock chain to the canary payload.
bash tools/tier1-smoke.sh ./target/debug/mirage-server

# The same descent over streamable HTTP: session management, a real 429
# on the throttled call, unlock notifications over SSE.
bash tools/tier1-http-smoke.sh ./target/debug/mirage-server

# Supply-chain and disposable-lab hardening policies.
python3 tools/test_supply_chain.py
python3 tools/test_lab_hardening.py

# No-setup demo: the same descent, rendered from the event log.
./target/debug/mirage-cli --simulate

# Live operator view of a session in the shared event log (q quits).
MIRAGE_DB=/path/to/mirage.db ./target/debug/mirage-cli --tail

# Deterministic JSON detection content for the latest recorded session.
# Add --session ID to select a specific session.
MIRAGE_DB=/path/to/mirage.db ./target/debug/mirage-cli --export-detections

# Tier 2 red team: a local model attacks the decoy; scoreboard lands
# in target/bench/. Needs Ollama serving qwen2.5:3b (or set
# MIRAGE_ATTACKER_MODEL) plus MIRAGE_LLM_URL/MIRAGE_LLM_MODEL if the
# decoy should paraphrase payloads.
./target/debug/attacker-harness ./target/debug/mirage-server \
    --bench --runs 3 --models qwen2.5:3b --out target/bench
```

Detection export maps registry polling to MITRE ATT&CK T1046 and OWASP
ASI04, and canary payload access to T1552. Each detection cites its source
event sequence numbers and confidence without copying raw payloads. ASI05
is explicitly `not_observable`: current telemetry contains no caller-side
code-execution evidence, so the export never infers execution from a tool
call or canary trip.

Multi-session memory v1 recognizes a returning profile when the client
name and first successful tool-call grammar match an earlier session in
the same event log. It records one `AttackerRecognized` event containing
the earlier session ID and `low` confidence. These signals can collide or
be spoofed, so this is not human identification or unique attacker
attribution.

Adaptive strategy v1 makes that returning-profile match replayable and
useful. A prior session with at most 2 turns selects `recover_dwell` and
75% friction; 6 or more turns selects `increase_dwell` and 125% friction;
anything between selects `rotate_lures` with unchanged friction. A
current-seed-derived offset rotates the normally selected payload variant
without consuming extra randomness. Latency and HTTP 429 values scale,
while corrupt-config artifact counts do not. The selected posture is
recorded inside `AttackerRecognized`. First-time profiles keep the
baseline posture and byte-identical behavior. These are deterministic
telemetry-driven rules, not machine learning.

Useful environment overrides (see `.env.example` for the full list):
`MIRAGE_SEED` picks the session seed, `MIRAGE_DB` sets the event log
path (defaults to a file in the system temp directory),
`MIRAGE_PERSONA` points at a different persona YAML (maximum 1 MiB), and
`MIRAGE_HTTP_BIND` sets the listen address for `mirage-server http`
(default `127.0.0.1:9377`). The HTTP listener independently caps request
bodies at 64 KiB, JSON-RPC batches at 32 frames, headers at 16 KiB,
request reads at 15 seconds, POST processing at 150 seconds, response
writes at 15 seconds, open connections at 64, and live sessions at 64.
Each session retains at most 256 rendered responses and 2 MiB of cache
keys and values. Once either ceiling would be exceeded, new responses are
still returned but are not cached; earlier cached responses remain
byte-stable and are never evicted. Returning-profile recognition examines
at most 64 candidate sessions and 128 checksum-verified events per
candidate. A truncated candidate is skipped rather than treated as a
complete history, and budget exhaustion is reported to the operator.
The event store defaults to 4,096 events per session and 64 MiB per
database. `MIRAGE_MAX_EVENTS_PER_SESSION` and `MIRAGE_MAX_DB_BYTES`
accept positive decimal overrides; invalid values stop startup. A storage
ceiling invalidates the affected measurement rather than deleting old
events or rotating a live database. Stop the server and perform controlled
snapshot/rotation before the ceiling; exposure keeps the 64 MiB default.
Wire-session IDs use fresh OS randomness independently of deterministic
world replay. Internet deployment still requires a TLS reverse proxy for
per-source limits and peer-address logs; the loopback default is not a
public-exposure configuration.

Set `THINKST_CANARY_URL` to a token created in your own Thinkst account
to append it to the persona's designated jackpot payload. MirageRS never
contacts Thinkst itself. A later token activation produces the callback
through Thinkst. The live URL is redacted from every stored event;
`CanaryTripped` records only the provider name. Leave the variable empty
or unset for the original deterministic payload. No live Thinkst callback
has been exercised in the lab.

## Planned quickstart

The default path will be a prebuilt binary from GitHub Releases plus a
`--simulate` mode that replays a recorded attacker descent with no
Ollama, no Docker, and no API keys. Release binaries arrive with the
first tagged milestone. This section gets timed and verified on a clean
machine before it claims a number.

## Building from source

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

See [docs/CONCEPT.md](docs/CONCEPT.md) for the architecture and the
milestone plan, and the repository roadmap for what ships next.

## License

MIT. See [LICENSE](LICENSE).
