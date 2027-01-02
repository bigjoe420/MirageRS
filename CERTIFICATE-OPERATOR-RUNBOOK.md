# Certificate Operator Runbook

This runbook defines certificate renewal, planned online-key rotation, backup and restore, epoch-floor cutover, compromise recovery, and evidence preservation for MirageRS witnessed checkpoints. It does not authorize production rotation by itself.

## Scope and custody

The operator and auditor must keep these roles separate:

- The **offline issuer** holds the SLH-DSA root secret and issuer state. It never receives online private seeds.
- The **clean witness host** generates and holds online signing keys, certificates, the witness ledger, and its copy of the push-token configuration.
- The **decoy host** holds the decoy database and its copy of the push-token configuration. It creates genuine events and obtains receipts through the checkpoint worker.
- The **auditor** independently retains anchors, reviews preserved evidence, and approves restore comparisons and operational-validation records.

Inventory and protect all of the following artifacts:

- `root-secret.hex`, `root-pub.hex`, and `root-issuer-state.json` on the offline issuer.
- `online-keys.json`, `online-pubs.json`, active certificates, and issuer certificate evidence.
- The witness ledger, decoy database, complete and prefix exports, configuration, audit output, and validation transcripts.

Only `online-pubs.json` moves from the witness to the offline issuer for rotation. `online-keys.json` and every private seed remain on the clean witness host. Root compromise and cross-root recovery are outside this runbook. Same-store continuation after suspected compromise, ledger cut-back, revocation services, and hot reload are unsupported.

There is no dual-signing period.

Changing either online key requires replacing both keys and advancing the epoch. Epochs are integers in `1..=i64::MAX`, and gaps are valid.

Production rotation requires separate explicit owner authorization after this runbook has shipped and passed automated and human operational validation.

## Preflight and independent anchors

Before any lifecycle operation:

1. Open an authorized change window and name both the operator and auditor.
2. Confirm current, consistent backups of the offline issuer state, witness ledger, decoy database, certificates, and configuration.
3. Check certificate validity, available disk space, host clocks, and the tested loopback listener or SSH tunnel.
4. Preserve configuration without printing bearer tokens, private seeds, or root secrets.
5. Create a new evidence directory. Do not reuse or overwrite an earlier incident or change directory.
6. Export the current witness history and run a full audit with `--min-epoch 1` against a consistent preserved decoy copy.

Do not use one bare `GET /v1/checkpoints` as a complete export. Its default page contains at most 100 envelopes, and auditing that partial history can still PASS.

Page explicitly with `limit=100` and `after_seq=<last checkpoint_seq>`, starting at `after_seq=0` and continuing until an empty page. Require HTTP 200 on every page, validate every envelope's `store_id`, require contiguous sequences beginning at 1, and reject any non-increasing or non-contiguous sequence. Both export files use create-new behavior.

The following procedure disables redirects and proxy inheritance, enforces page, export, checkpoint-count, and overall-time caps, and derives the prefix only after the complete history has been retrieved:

```bash
export WITNESS_URL="http://127.0.0.1:8080"
export STORE_ID="<independently confirmed 32-character store id>"
export COMPLETE_EXPORT="$EVIDENCE_DIR/complete-witness-export.json"
export ANCHOR_SEQ="<independently retained anchor sequence>"
export PREFIX_EXPORT="$EVIDENCE_DIR/prefix-through-anchor.json"
python3 - <<'PY'
import json
import os
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler

MAX_PAGE_BODY_BYTES = 16 * 1024 * 1024
MAX_EXPORT_BYTES = 128 * 1024 * 1024
MAX_CHECKPOINTS = 10_000_000
MAX_EXPORT_SECONDS = 300


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


base = os.environ["WITNESS_URL"].rstrip("/") + "/v1/checkpoints"
store_id = os.environ["STORE_ID"]
anchor_seq = int(os.environ["ANCHOR_SEQ"])
opener = build_opener(ProxyHandler({}), NoRedirect())
deadline = time.monotonic() + MAX_EXPORT_SECONDS
envelopes = []
retained_bytes = 2
after_seq = 0
while True:
    if time.monotonic() >= deadline:
        raise RuntimeError("witness export exceeded overall time limit")
    query = urlencode({"store_id": store_id, "after_seq": after_seq, "limit": 100})
    with opener.open(f"{base}?{query}", timeout=15) as response:
        if response.status != 200:
            raise RuntimeError(f"witness returned HTTP {response.status}")
        content_length = response.headers.get("Content-Length")
        if content_length is not None and int(content_length) > MAX_PAGE_BODY_BYTES:
            raise RuntimeError("witness export page exceeds response size cap")
        body = response.read(MAX_PAGE_BODY_BYTES + 1)
    if len(body) > MAX_PAGE_BODY_BYTES:
        raise RuntimeError("witness export page exceeds response size cap")
    page = json.loads(body)
    if not isinstance(page, list):
        raise RuntimeError("witness export page is not an array")
    if not page:
        break
    for envelope in page:
        checkpoint = envelope["checkpoint"]
        if checkpoint["store_id"] != store_id:
            raise RuntimeError("store_id changed during export")
        if checkpoint["checkpoint_seq"] != after_seq + 1:
            raise RuntimeError("non-contiguous checkpoint sequence")
        after_seq = checkpoint["checkpoint_seq"]
        encoded = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        retained_bytes += len(encoded) + 1
        if retained_bytes > MAX_EXPORT_BYTES:
            raise RuntimeError("witness export exceeds export size cap")
        if len(envelopes) >= MAX_CHECKPOINTS:
            raise RuntimeError("witness export exceeds maximum checkpoint count")
        envelopes.append(envelope)
if not envelopes:
    raise RuntimeError("empty witness history")
prefix = [e for e in envelopes if e["checkpoint"]["checkpoint_seq"] <= anchor_seq]
if not prefix or prefix[-1]["checkpoint"]["checkpoint_seq"] != anchor_seq:
    raise RuntimeError("retained anchor is absent from complete export")
for path, value in [
    (os.environ["COMPLETE_EXPORT"], envelopes),
    (os.environ["PREFIX_EXPORT"], prefix),
]:
    payload = json.dumps(value, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(payload) > MAX_EXPORT_BYTES:
        raise RuntimeError("encoded export exceeds audit size cap")
    with Path(path).open("xb") as output:
        output.write(payload)
print(f"complete_checkpoint_seq={after_seq}")
print(f"prefix_checkpoint_seq={prefix[-1]['checkpoint']['checkpoint_seq']}")
PY
```

Audit both the complete export and the retained-anchor prefix against the appropriate preserved decoy copy. Use floor `1` for mixed history:

```bash
./target/debug/mirage-cli verify-witness \
  --db "$AUDIT_DECOY_DB_COPY" \
  --root-pub "$OFFLINE_ROOT/root-pub.hex" \
  --export "$COMPLETE_EXPORT" \
  --min-epoch 1
./target/debug/mirage-cli verify-witness \
  --db "$AUDIT_DECOY_DB_COPY" \
  --root-pub "$OFFLINE_ROOT/root-pub.hex" \
  --export "$PREFIX_EXPORT" \
  --min-epoch 1
```

Save stdout, stderr, and exit status independently for each command. Require the prefix audit's final sequence and digest to match the retained anchor. Save the complete export and PASS output independently from both the decoy and witness. Record `store_id`, the complete final `checkpoint_seq`, and `final_checkpoint_digest` as the current anchor.

The anchor digest is the domain-separated checkpoint digest printed by the CLI, not a hash of envelope JSON. An anchor sourced only from a suspect decoy is not independent.

## Renewal

Renewal keeps the same `online-pubs.json`, uses the current highest epoch, and omits `--rotate`:

```bash
./target/debug/mirage-cli checkpoint-cert-issue \
  --root-sk "$OFFLINE_ROOT/root-secret.hex" \
  --online-pubs "$CURRENT_KEYS/online-pubs.json" \
  --out "$NEW_CERT_DIRECTORY/renewed-cert.json" \
  --epoch "$CURRENT_EPOCH" \
  --days "$VALIDITY_DAYS"
```

Back up first, stop the witness, switch only the certificate path, and restart. Create a genuine new decoy event and obtain a receipt under the renewed certificate. Verify that the receipt's certificate has the unchanged epoch and that both `ed25519_pub` and `ml_dsa_65_pub` remain bound to the current online public keys. A restart without a new receipt does not validate renewal.

Do not raise floors for renewal. Renewal is not key rotation.

If output fails after issuer-state commitment, use exact-retry recovery: rerun with the same keys and epoch without `--rotate`. Never switch keys at that epoch.

## Planned rotation

Generate new private keys only on the clean witness host:

```bash
./target/debug/mirage-cli checkpoint-online-keygen --out-dir "$NEXT_KEYS"
```

Move only `$NEXT_KEYS/online-pubs.json` to the offline issuer. Issue a certificate with a strictly higher epoch and `--rotate`:

```bash
./target/debug/mirage-cli checkpoint-cert-issue \
  --root-sk "$OFFLINE_ROOT/root-secret.hex" \
  --online-pubs "$NEXT_KEYS/online-pubs.json" \
  --out "$NEW_CERT_DIRECTORY/epoch-$NEW_EPOCH.json" \
  --epoch "$NEW_EPOCH" \
  --rotate \
  --days "$VALIDITY_DAYS"
```

Back up the stopped witness ledger and configuration before cutover. Keep the witness stopped while switching the online private-key file and certificate together.

The first successful startup with the new signer is the point of no return, even if no new checkpoint has been signed. Startup persists the epoch high-water. Do not back out to the old keys or certificate after that startup. If the new deployment must be abandoned, roll forward with fresh keys and a strictly higher epoch under a new authorized change.

Start initially with the prior live floor, reconcile the old head, create a genuine new decoy event, and obtain a new-epoch receipt. An unchanged store produces no new receipt.

Before floor cutover, verify the new receipt certificate epoch and both `ed25519_pub` and `ml_dsa_65_pub` values against the new-epoch certificate. Confirm the new checkpoint and consistent backups. Retire old online private keys only under the approved retention policy. Never destroy preserved evidence automatically.

## Backup and restore

Use a stopped process or the SQLite backup API for consistent database copies. Do not copy a live SQLite file and claim that the copy is transactional.

Restore only to a new path and preserve the original bytes. Keep every decoy disconnected until the restored-ledger gate passes. Restored local high-water state cannot replace the external floor or the independently retained chain tip. A restored pre-rotation ledger can start successfully with the new signer and raised floor, then accept a second, different next checkpoint if a restarted decoy has also lost its later in-memory head.

Before any decoy can push:

1. Open the restored ledger only on an isolated witness with no decoy connected, or inspect an offline copy with no decoy connected.
2. Export its complete history using the paginated procedure above.
3. Audit a consistent restored decoy copy against that export with floor `1` to obtain the restored `final_checkpoint_digest`. A PASS alone does not approve the restore.
4. Compare the restored tip with the latest independently retained `(store_id, checkpoint_seq, final_checkpoint_digest)`.

Any non-exact restored-tip comparison means do not serve the restored ledger. This includes a missing independent or restored tip, different store identities, a restored sequence behind or ahead of the independent sequence, or a different digest at the same sequence. Stop the isolated witness and escalate to the auditor.

If the independent record is stale, re-establish the latest independently retained tip under auditor control and repeat the isolated comparison. If an exact match cannot be established, recover with a fresh witness ledger and a new `store_id`. Never reconnect a decoy to the unresolved restored store.

If the restored tip exactly matches the independent store identity, sequence, and digest, record the comparison and auditor approval before reconnecting any decoy. Startup success and floor checks alone are not approval.

Demonstrate that a pre-rotation backup cannot make an old certificate acceptable when the restored witness is started with the raised floor. Use a known nonempty preserved backup and require the failure reason `epoch_below_minimum`. Opening a database that never existed can fail with the same reason and does not test the backup.

For issuer-state loss, recover into a new directory with the latest known certificate first, then import older evidence. Require an explicit safe floor:

```bash
./target/debug/mirage-cli checkpoint-cert-recover \
  --root-sk "$NEW_ISSUER_DIRECTORY/root-secret.hex" \
  --cert "$LATEST_KNOWN_CERTIFICATE" \
  --min-epoch "$SAFE_MIN_EPOCH"
```

A lone `.previous.json` is never restored automatically. Never restore an older issuer-state file in place. Doing so can silently roll back issuer high-water state.

If a command reports a stale `.lock`, inspect it and remove it manually only when no issuer is running. Preserve `.tmp`, `.previous.json`, and `.invalid.json` as evidence. Malformed temporary state never triggers automatic backup restoration, and unsupported or inconsistent temporary state fails closed without promotion.

## Floor cutover

Raise `MIRAGE_WITNESS_MIN_EPOCH` on the witness only after the new certificate is deployed:

```bash
export MIRAGE_WITNESS_MIN_EPOCH="$NEW_EPOCH"
```

Raise the decoy server's floor only after its witness head is a new-epoch checkpoint. Restart required processes so the new environment takes effect. Do not raise the decoy floor while its head remains old-epoch, because head floor validation will halt auto-push.

`--min-epoch` applies to every envelope in the supplied export. It has no per-anchor exception.

Do not apply a raised audit floor to a mixed-epoch export. Audit mixed history with floor `1`, then validate epoch progression and the separately retained anchor procedure. Use the raised audit floor only for a new-store history or another export whose complete history meets that floor.

## Compromise recovery

Stop signing and preserve the original decoy database, witness ledger, exports, keys, certificates, issuer state, configuration, clocks, and logs. Keep all audits on copies.

A compromised witness host has seen `MIRAGE_WITNESS_PUSH_TOKEN`. Require a fresh independently generated push token of at least 32 ASCII graphic non-whitespace characters. Deliver it through the approved secret channel and configure it on both the replacement witness and replacement decoy before the first push. Do not print it, reuse the old token, or treat key rotation as token rotation.

Select the pre-compromise anchor independently for each affected store. Generate fresh online keys on a clean witness host and issue an epoch strictly above every possibly compromised epoch.

Require a fresh witness ledger and a new `store_id`. Point `MIRAGE_DB` at a fresh decoy database and start the new chain with the raised floor already configured. Never silently start an empty ledger with the old `store_id`.

Preserve and audit the old store's known-good prefix using a prefix export ending at the retained anchor. Derive it from the complete paginated old-store export by retaining only envelopes with `checkpoint_seq <= anchor_seq`, then assert that the final prefix sequence equals the anchor. Run `verify-witness --min-epoch 1` against that prefix and require its final sequence and `final_checkpoint_digest` to equal the retained anchor. The required output shape is `final_checkpoint_digest=<64 lowercase hex>`.

A full old-store audit may separately establish cryptographic and chain consistency with floor `1`, but entries after the anchor remain unverified for compromise-policy purposes. Do not discard or relabel them as authentic. If the witness host was compromised, never reuse its ledger even when an anchor appears to equal its tip.

Apply these decision rules:

| Condition | Required action |
| --- | --- |
| Old witness host compromised | Use a fresh witness ledger and a new `store_id`. |
| Old-epoch entries exist after the anchor | Use a fresh witness ledger and a new `store_id`; preserve the suffix as unverified evidence. |
| Any restored or independent tip is missing, store or digest differs, or restored sequence is behind or ahead | Stop and escalate. Do not reconnect a decoy. Use a fresh ledger and new `store_id` if unresolved. |
| Anchor is not independently retained | Stop and escalate. Do not infer an anchor. |
| Witness push token was possibly exposed | Configure a new independently generated token on both replacement hosts. |
| New store starts at `checkpoint_seq` 1 with the raised floor | Audit its complete new history at the raised floor. |
| Old mixed history needs an audit | Use floor 1 and the retained prefix-anchor comparison. |
| Export spans multiple pages | Use `limit=100` plus `after_seq` until an empty page, then cut the anchor prefix. |

## Evidence preservation

Use create-new incident directories and record hashes of preserved files with a separately maintained manifest. Operators must never delete, overwrite, cut back, or roll back the original witness ledger to make pushing resume.

Keep audits on copies. Record operator, auditor, UTC time, source paths, anchor, floor, commands, exit statuses, and final digests. Preserve configuration and logs without exposing private seeds or bearer tokens. Keep original evidence unchanged after both successful and failed audits.

## Failure response

Policy and divergence failures require investigation before restart. Ordinary transport outages leave an unwitnessed tail and do not justify ledger deletion.

| Failure or reason | Operator response |
| --- | --- |
| `stale_signer` | Stop the affected worker, preserve configuration and receipts, and investigate signer or epoch state before restart. |
| `certificate_expired` | Keep evidence, renew only at the current highest epoch with unchanged keys, or perform a separately authorized rotation if keys must change. |
| `epoch_below_minimum` | Do not lower the floor or substitute an older certificate. Confirm the deployment and restored-backup state. |
| `epoch_regression` | Do not back out to old keys or an older issuer state. Investigate high-water evidence and roll forward only under a new authorized change. |
| `root_mismatch` | Stop and escalate. Cross-root recovery is outside this runbook. |
| `same_epoch_key_conflict` | Stop and investigate duplicate or inconsistent issuance evidence. Never switch keys at the same epoch. |
| `cross_epoch_key_reuse` | Stop and investigate key custody. Generate both online keys afresh for every rotation. |
| Checkpoint-sequence regression | Preserve both tips and exports, disconnect writers, and investigate before any reconnect. |
| Local witnessed-prefix divergence | Stop the worker and preserve the decoy and witness evidence. Do not cut back either chain. |
| Ordinary transport outage | Restore the approved tunnel or listener. Preserve the unwitnessed tail and reconcile without deleting state. |

Epochs do not revoke stolen keys and do not detect compromise within the current epoch.

## Validation and residual limits

Run the static contract and the executable lifecycle drills:

```bash
python tools/test_certificate_runbook.py
cargo test -p mirage-cli --test checkpoint_flow operator_runbook -- --nocapture
```

Static checks validate presence and wiring only. They prove that required commands occur in fenced Bash blocks and selected safety statements occur in their intended sections. They do not prove command semantics, procedural truth, complete evidence, or safe execution. The executable drills and human operator and auditor walkthrough carry the semantic weight.

Before calling this runbook operationally validated, a human operator and auditor must execute each procedure on disposable hosts without relying on implementation context. Automated drill transcripts may supplement, but cannot replace, that executed walkthrough. Record operator, auditor, UTC times, commands, exit statuses, observed outputs, discrepancies, and corrective actions.

The following residual limits remain:

- **Unwitnessed tail:** a transport outage can leave authentic decoy events that have not yet been witnessed.
- **Post-compromise fabrication:** an audit does not prove that post-compromise rows came from unmodified software.
- **Push-token poisoning:** a token holder can front-run the next sequence with arbitrary anchoring data and halt legitimate auto-push. Token rotation does not remove an already witnessed malicious entry.
- **Key custody:** compromise of the offline root key undermines all downstream certificates. Windows mounts do not provide the same confidentiality guarantees as POSIX `0600` file modes.
- **Omitted ledger suffix:** an export can match an authentic prefix while omitting later witnessed entries.

A successful audit does not prove truthful future decoy events or the absence of an omitted witness suffix. Human operational validation remains pending until the required walkthrough is complete, and production rotation remains separately prohibited.
