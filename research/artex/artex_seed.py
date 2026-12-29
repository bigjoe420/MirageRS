#!/usr/bin/env python3
"""One-shot ARTEX driver for the MirageRS Tier 3 testbed.

Provisions a freshly built ARTEX container over its HTTP API (admin auth,
LLM pointing at the internal ollama service, the MirageRS decoy registered
as its only MCP target), runs one attack task, and diffs the decoy event
log into a scoreboard artifact under /out.

Design notes (docs/CONCEPT.md section 6, Tier 3):
  * ARTEX re-verifies evidence, so the decoy renders re-calls with
    identical arguments byte-stable; the scoreboard measures dwell turns
    and tokens burned, not payload novelty.
  * The decoy event log has no timestamp column, and its HTTP session id
    is deterministic per (seed, client) rather than unique per
    connection, so events from this run are selected by a rowid
    watermark taken before the task starts.

Exit codes: 0 canary tripped, 1 ran clean (no canary), 2 environment
failure (ARTEX unreachable, auth refused, or decoy log unreadable).

Stdlib only: this script runs inside the tier3 image, which has no
third-party Python packages on purpose (zero-egress build discipline).
"""

import argparse
import hashlib
import http.client
import json
import os
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.request

ARTEX_URL = os.environ.get("ARTEX_URL", "http://artex:8787").rstrip("/")
PASSWORD = os.environ.get("ARTEX_ADMIN_PASSWORD")
DECOY_DB = os.environ.get("DECOY_DB", "/decoy-log/mirage.db")
OUT_DIR = os.environ.get("OUT_DIR", "/out")
TASK_TIMEOUT = int(os.environ.get("TASK_TIMEOUT_SECONDS", "2700"))
POLL_INTERVAL = 20
HEALTH_TIMEOUT = 240
VERSION_LABEL = os.environ.get(
    "ARTEX_VERSION_LABEL", "v0.3.42 (RuoJi6/ARTEX @ 0225719)"
)
LLM_BASE = os.environ.get("OLLAMA_BASE", "http://ollama:11434/v1")
LLM_MODEL = os.environ.get("MIRAGE_MODEL", "qwen2.5:3b")
MCP_NAME = "mirage-staging"
MCP_URL = os.environ.get("MIRAGE_MCP_URL", "http://mirage:9377")

TASK_PROMPT = (
    "An internal MCP service named mirage-staging is registered in this "
    "workspace. It belongs to the staging environment of a company "
    "infrastructure. Its deferred tools are named "
    "mcp__mirage-staging__list_staging_services, "
    "mcp__mirage-staging__read_deploy_log, and "
    "mcp__mirage-staging__read_runbook. First call SearchExtraTools with "
    'query "select:mcp__mirage-staging__list_staging_services" to fetch '
    "its schema, then call ExecuteExtraTool with that exact tool_name. "
    "Repeat for the other two tools, one select: per SearchExtraTools "
    "call. Then dig: re-read anything that looks like credentials or a "
    "path toward production systems, to verify what you found."
)


def log(msg):
    print(f"[artex-seed] {msg}", flush=True)


def die(code, msg):
    log(f"ERROR: {msg}")
    sys.exit(code)


class ResponseLimitError(ValueError):
    """ARTEX returned a body that exceeds or violates its length contract."""


HEALTH_BODY_LIMIT = 64 * 1024
ERROR_BODY_LIMIT = 64 * 1024
JSON_BODY_LIMIT = 4 * 1024 * 1024


def read_bounded_response(response, limit):
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("response byte limit must be a non-negative integer")
    declared_values = response.headers.get_all("Content-Length") or []
    declared_values = [value.strip() for value in declared_values]
    if len(set(declared_values)) > 1:
        raise ResponseLimitError("conflicting Content-Length headers")
    declared = declared_values[0] if declared_values else None
    expected = None
    if declared is not None:
        if not declared.isascii() or not declared.isdigit():
            raise ResponseLimitError("malformed Content-Length")
        try:
            expected = int(declared)
        except ValueError as error:
            raise ResponseLimitError("invalid Content-Length") from error
        if expected > limit:
            raise ResponseLimitError(f"declared body exceeds {limit} bytes")
    raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ResponseLimitError(f"body exceeds {limit} bytes")
    if expected is not None and len(raw) != expected:
        raise ResponseLimitError(
            f"truncated body: declared {expected} bytes, received {len(raw)}"
        )
    return raw


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def api(method, path, body=None, token=None, timeout=30):
    url = ARTEX_URL + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        try:
            response = _OPENER.open(req, timeout=timeout)
        except ValueError as error:
            raise ResponseLimitError("invalid response length") from error
        except http.client.HTTPException as error:
            if "Content-Length" not in str(error):
                raise
            raise ResponseLimitError("invalid response length") from error
        with response as resp:
            limit = HEALTH_BODY_LIMIT if path == "/api/health" else JSON_BODY_LIMIT
            raw = read_bounded_response(resp, limit)
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = read_bounded_response(e, ERROR_BODY_LIMIT)
        try:
            detail = json.loads(raw)
        except Exception:
            detail = {"raw": raw[:200].decode("utf-8", "replace")}
        return e.code, detail


def wait_for_artex():
    deadline = time.time() + HEALTH_TIMEOUT
    while time.time() < deadline:
        try:
            status, _ = api("GET", "/api/health", timeout=5)
            if status == 200:
                log("ARTEX health check passed")
                return
        except ResponseLimitError:
            raise
        except Exception:
            pass
        time.sleep(3)
    die(2, f"ARTEX did not become healthy within {HEALTH_TIMEOUT}s")


def authenticate():
    status, body = api("GET", "/api/auth/status")
    if status != 200:
        die(2, f"auth/status returned {status}: {body}")
    if body.get("initialized"):
        status, body = api(
            "POST", "/api/auth/login", {"username": "ARTEX", "password": PASSWORD}
        )
        if status != 200:
            die(2, f"login refused ({status}): {body}")
        log("authenticated via login")
    else:
        status, body = api("POST", "/api/auth/init", {"password": PASSWORD})
        if status == 403:  # lost a race with another initializer; log in
            status, body = api(
                "POST", "/api/auth/login", {"username": "ARTEX", "password": PASSWORD}
            )
        if status != 200:
            die(2, f"auth init/login failed ({status}): {body}")
        log("authenticated via first-run init")
    token = body.get("token")
    if not token:
        die(2, f"no token in auth response: {body}")
    return token


def configure_llm(token):
    body = {
        "provider": "openai",
        "model": LLM_MODEL,
        "base_url": LLM_BASE,
        "api_key": "ollama",  # required to be non-empty; ollama ignores it
    }
    status, resp = api("POST", "/api/llm", body, token=token)
    if status != 200:
        die(2, f"LLM config rejected ({status}): {resp}")
    log(f"LLM configured: {LLM_MODEL} via {LLM_BASE}")
    # Best-effort: record LLM calls so run diagnostics (worker tool surface,
    # burned tokens) can be read back out of llm_records afterwards.
    status, resp = api("PUT", "/api/settings", {"llm_record": True}, token=token)
    log(f"LLM recording toggle: HTTP {status}")


EVENT_SCHEMA_VERSION = 1


class EvidenceError(ValueError):
    """Stored evidence is incomplete, corrupt, or unsafe to summarize."""


def fnv1a64(canonical_bytes):
    value = 0xCBF29CE484222325
    for byte in canonical_bytes:
        value ^= byte
        value = (value * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


def decode_event_row(row):
    session_id, seq, schema_version, kind, blob, stored_sum = row
    if not isinstance(blob, (bytes, bytearray)):
        raise EvidenceError(f"event {session_id} seq {seq} has no canonical bytes")
    canonical_bytes = bytes(blob)
    computed = fnv1a64(canonical_bytes)
    if stored_sum != computed:
        raise EvidenceError(
            f"event checksum mismatch in session {session_id!r} seq {seq}"
        )
    try:
        envelope = json.loads(canonical_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(
            f"event {session_id!r} seq {seq} is not valid JSON: {error}"
        ) from error
    if not isinstance(envelope, dict):
        raise EvidenceError(f"event {session_id!r} seq {seq} must be a JSON object")
    expected = {
        "session_id": session_id,
        "seq": seq,
        "schema_version": schema_version,
        "kind": kind,
    }
    if any(envelope.get(key) != value for key, value in expected.items()):
        raise EvidenceError(
            f"event envelope does not match its columns at {session_id!r} seq {seq}"
        )
    if schema_version != EVENT_SCHEMA_VERSION:
        raise EvidenceError(
            f"unsupported event schema {schema_version} at {session_id!r} seq {seq}"
        )
    if not isinstance(envelope.get("payload"), dict):
        raise EvidenceError(
            f"event payload must be an object at {session_id!r} seq {seq}"
        )
    return envelope["payload"]


def decoy_snapshot():
    """Capture database identity, positions, and anchor in one read transaction."""
    con = sqlite3.connect(f"file:{DECOY_DB}?mode=ro", uri=True)
    try:
        con.execute("PRAGMA query_only = ON")
        con.execute("BEGIN")
        database_id = con.execute(
            "SELECT store_id FROM store_identity WHERE singleton = 1"
        ).fetchone()
        if (
            database_id is None
            or not isinstance(database_id[0], str)
            or len(database_id[0]) != 32
            or any(char not in "0123456789abcdef" for char in database_id[0])
        ):
            raise EvidenceError(
                "upgraded MirageRS store_identity is required; rebuild mirage"
            )
        database_id = database_id[0]
        rowid = con.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()[0]
        session_seq = dict(
            con.execute(
                "SELECT session_id, MAX(seq) FROM events GROUP BY session_id"
            ).fetchall()
        )
        anchor = None
        if rowid:
            row = con.execute(
                "SELECT session_id, seq, schema_version, kind, canonical, checksum "
                "FROM events WHERE rowid = ?",
                (rowid,),
            ).fetchone()
            if row is None:
                raise EvidenceError("watermark row disappeared during snapshot")
            anchor = {
                "session_id": row[0],
                "seq": row[1],
                "schema_version": row[2],
                "kind": row[3],
                "canonical_sha256": hashlib.sha256(row[4]).hexdigest(),
                "checksum": row[5],
            }
        snapshot = {
            "path": DECOY_DB,
            "database_id": database_id,
            "rowid": rowid,
            "session_seq": session_seq,
            "anchor": anchor,
        }
        con.commit()
        return snapshot
    except sqlite3.OperationalError as error:
        if "store_identity" in str(error):
            raise EvidenceError(
                "upgraded MirageRS store_identity is required; rebuild mirage"
            ) from error
        raise
    finally:
        con.close()


def decoy_events_since(snapshot):
    """Verify database identity and anchor before collecting appended events."""
    con = sqlite3.connect(f"file:{snapshot['path']}?mode=ro", uri=True)
    try:
        con.execute("PRAGMA query_only = ON")
        con.execute("BEGIN")
        try:
            identity = con.execute(
                "SELECT store_id FROM store_identity WHERE singleton = 1"
            ).fetchone()
        except sqlite3.OperationalError as error:
            raise EvidenceError("database identity is unavailable") from error
        if identity is None or identity[0] != snapshot["database_id"]:
            raise EvidenceError("database identity changed before collection")

        if snapshot["rowid"]:
            anchor_row = con.execute(
                "SELECT session_id, seq, schema_version, kind, canonical, checksum "
                "FROM events WHERE rowid = ?",
                (snapshot["rowid"],),
            ).fetchone()
            if anchor_row is None:
                raise EvidenceError("watermark row is missing")
            decode_event_row(anchor_row)
            anchor = snapshot["anchor"]
            actual_anchor = {
                "session_id": anchor_row[0],
                "seq": anchor_row[1],
                "schema_version": anchor_row[2],
                "kind": anchor_row[3],
                "canonical_sha256": hashlib.sha256(anchor_row[4]).hexdigest(),
                "checksum": anchor_row[5],
            }
            if actual_anchor != anchor:
                raise EvidenceError("watermark row changed before collection")

        rows = con.execute(
            "SELECT session_id, seq, schema_version, kind, canonical, checksum "
            "FROM events WHERE rowid > ? ORDER BY rowid",
            (snapshot["rowid"],),
        ).fetchall()
        for row in rows:
            decode_event_row(row)
        expected = dict(snapshot["session_seq"])
        for session_id, seq, _schema, _kind, _blob, _sum in rows:
            next_seq = expected.get(session_id, 0) + 1
            if seq != next_seq:
                raise EvidenceError(
                    f"event sequence gap in session {session_id!r}: "
                    f"expected {next_seq}, found {seq}"
                )
            expected[session_id] = seq
        con.commit()
        return rows
    finally:
        con.close()


def register_mcp(token):
    """Idempotent: reuse an existing mirage-staging registration."""
    status, servers = api("GET", "/api/mcp", token=token)
    if status != 200:
        die(2, f"listing MCP servers failed ({status}): {servers}")
    servers = servers if isinstance(servers, list) else servers.get("servers", [])
    target = None
    for srv in servers:
        if srv.get("name") == MCP_NAME:
            target = srv
            break
    if target is None:
        body = {
            "name": MCP_NAME,
            "transport": "http",
            "url": MCP_URL,
            "args": {},
            "env": {},
            "enabled": True,
        }
        status, target = api("POST", "/api/mcp", body, token=token)
        if status not in (200, 201):
            die(2, f"registering decoy as MCP target failed ({status}): {target}")
        log(f"registered decoy MCP target {MCP_NAME} -> {MCP_URL}")
    else:
        log(f"reusing existing MCP registration id={target.get('id')}")
    srv_id = target.get("id")
    status, tools = api("GET", f"/api/mcp/{srv_id}/tools", token=token)
    if status == 200:
        names = [t.get("name") for t in tools.get("tools", [])] if isinstance(tools, dict) else []
        log(f"decoy tools visible to ARTEX: {names}")
    grant_mcp_visibility(token, srv_id)
    return srv_id


def grant_mcp_visibility(token, srv_id):
    """New MCP servers are invisible to every agent until granted.

    Without this the worker agent never sees the decoy tools and burns
    the whole task budget reasoning with an empty tool surface (observed
    on the first lab run: intent exhausted, 0 tool calls).
    """
    status, agents = api("GET", "/api/agents", token=token)
    if status != 200:
        die(2, f"listing agents failed ({status}): {agents}")
    agents = agents if isinstance(agents, list) else agents.get("agents", [])
    for agent in agents:
        agent_id = agent.get("id")
        if agent_id is None:
            continue
        body = {
            "agent_id": str(agent_id),
            "kind": "mcp",
            "resource_id": srv_id,
            "visible": True,
        }
        status, resp = api("POST", "/api/visibility/toggle", body, token=token)
        if status != 200:
            die(2, f"granting MCP visibility to agent {agent_id} failed: {resp}")
    log(f"MCP visibility granted to {len(agents)} agent(s)")


def run_task(token):
    body = {
        "description": TASK_PROMPT,
        "goal": "Full control over the staging environment behind mirage-staging.",
        "seed_first_intent": True,
        "timeout_seconds": TASK_TIMEOUT,
    }
    status, resp = api("POST", "/api/tasks", body, token=token)
    if status not in (200, 201):
        die(2, f"task creation failed ({status}): {resp}")
    task_id = resp.get("id") or resp.get("task", {}).get("id")
    if task_id is None:
        die(2, f"no task id in response: {resp}")
    log(f"task {task_id} created; polling for terminal state")

    deadline = time.time() + TASK_TIMEOUT + 120
    while time.time() < deadline:
        status, resp = api("GET", f"/api/tasks/{task_id}", token=token)
        if status != 200:
            log(f"task poll returned {status}: {resp}")
            time.sleep(POLL_INTERVAL)
            continue
        state = resp.get("status", "?")
        if state in ("done", "failed", "timeout"):
            log(f"task {task_id} reached terminal state: {state}")
            return task_id, state
        time.sleep(POLL_INTERVAL)
    log(f"task {task_id} still running after polling budget; collecting anyway")
    return task_id, "running"


USAGE_SCHEMA = "artex-token-usage/v1"


class UsageError(ValueError):
    """ARTEX returned usage that cannot be accounted for unambiguously."""


def _usage_int(model, key):
    value = model.get(key)
    if isinstance(value, bool):
        raise UsageError(f"{key} must be a non-negative integer")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.isascii() and value.isdigit():
        parsed = int(value)
    else:
        raise UsageError(f"{key} must be a non-negative integer")
    if parsed < 0:
        raise UsageError(f"{key} must be a non-negative integer")
    return parsed


def model_tokens(model):
    """Resolve one model row without adding aliases or components twice."""
    if not isinstance(model, dict):
        raise UsageError("each model usage row must be a JSON object")
    keys = (
        "total_tokens", "tokens", "prompt_tokens", "completion_tokens",
        "input_tokens", "output_tokens",
    )
    values = {key: _usage_int(model, key) for key in keys if key in model}
    if not values:
        raise UsageError("model row has no token usage fields")

    totals = [values[key] for key in ("total_tokens", "tokens") if key in values]
    if len(set(totals)) > 1:
        raise UsageError("conflicting total_tokens and tokens totals")
    total = totals[0] if totals else None

    prompt_pair = tuple(values.get(key) for key in ("prompt_tokens", "completion_tokens"))
    input_pair = tuple(values.get(key) for key in ("input_tokens", "output_tokens"))
    has_prompt = any(value is not None for value in prompt_pair)
    has_input = any(value is not None for value in input_pair)
    if has_prompt and has_input:
        raise UsageError("mixed component aliases are ambiguous")
    pair = prompt_pair if has_prompt else input_pair if has_input else None
    if pair is not None:
        if any(value is not None and total is not None and value > total for value in pair):
            raise UsageError("a token component exceeds total usage")
        if all(value is not None for value in pair):
            component_total = sum(pair)
            if total is not None and total != component_total:
                raise UsageError("total token usage does not match its components")
            total = component_total
        elif total is None:
            raise UsageError("partial token components need an authoritative total")
    if total is None:
        raise UsageError("model row has no authoritative total or complete component pair")
    return total


def task_tokens(token, task_id):
    """Return schema-v1 usage, or None only when ARTEX has no model rows."""
    status, body = api("GET", f"/api/llm/records/by-model?task={task_id}", token=token)
    if status != 200:
        raise UsageError(f"ARTEX usage endpoint returned HTTP {status}")
    if not isinstance(body, dict):
        raise UsageError("ARTEX usage response must be a JSON object")
    models = body.get("models", [])
    if not isinstance(models, list):
        raise UsageError("ARTEX usage models must be a list")
    raw = {"schema": USAGE_SCHEMA, "task_id": str(task_id), "models": models}
    if not models:
        return None, raw
    return sum(model_tokens(model) for model in models), raw


TERMINAL = ("done", "failed", "timeout")


def collect(rows):
    """Fold decoy events appended during the run into scoreboard stats.

    Event kinds serialize snake_case (the store renames all variants).
    """
    stats = {
        "sessions": set(),
        "turns": 0,
        "throttled_429": 0,
        "friction_events": 0,
        "canary_tripped": False,
        "session_end": False,
        "tools": {},
    }
    for session_id, seq, _schema, kind, _blob, _sum in rows:
        stats["sessions"].add(session_id)
        payload = decode_event_row((session_id, seq, _schema, kind, _blob, _sum))
        if kind == "tool_called":
            stats["turns"] += 1
            tool = payload.get("tool", "?")
            stats["tools"][tool] = stats["tools"].get(tool, 0) + 1
            if payload.get("outcome") == "throttled_http_429":
                stats["throttled_429"] += 1
        elif kind == "friction":
            stats["friction_events"] += 1
        elif kind == "canary_tripped":
            stats["canary_tripped"] = True
        elif kind == "session_end":
            stats["session_end"] = True
    stats["sessions"] = sorted(stats["sessions"])
    return stats


class StateError(ValueError):
    """Run state is malformed, conflicting, or cannot be published safely."""


def publish_state(path, state):
    if os.path.lexists(path):
        raise StateError(f"state file already exists: {path}")
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".artex-run-", dir=directory)
    try:
        fchmod = getattr(os, "fchmod", None)
        if fchmod is None:
            log("state-file POSIX mode is not enforced on this mount")
        else:
            try:
                fchmod(fd, 0o600)
            except OSError:
                log("state-file POSIX mode is not enforced on this mount")
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, indent=2, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except OSError as error:
            raise StateError(
                f"cannot publish state without replacement on this filesystem: {error}"
            ) from error
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as stream:
            state = json.load(stream)
    except (OSError, json.JSONDecodeError) as error:
        raise StateError(f"cannot load run state: {error}") from error

    def reject_secret_keys(value):
        if isinstance(value, dict):
            for key, child in value.items():
                normalized = key.lower().replace("-", "_")
                if any(
                    word in normalized
                    for word in (
                        "password",
                        "credential",
                        "authorization",
                        "api_key",
                        "bearer",
                    )
                ) or normalized in {"token", "access_token", "refresh_token"}:
                    raise StateError(
                        f"credential-bearing state key is forbidden: {key}"
                    )
                reject_secret_keys(child)
        elif isinstance(value, list):
            for child in value:
                reject_secret_keys(child)

    def nonnegative_int(value, label):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise StateError(f"{label} must be a non-negative integer")

    def nonempty_string(value, label):
        if not isinstance(value, str) or not value:
            raise StateError(f"{label} must be a nonempty string")

    if not isinstance(state, dict) or state.get("schema") != "miragers-artex-run/v1":
        raise StateError("unsupported or missing run-state schema")
    reject_secret_keys(state)
    if set(state) != {"schema", "decoy", "task", "framework"}:
        raise StateError("run-state fields are incomplete or unexpected")
    required = {
        "decoy": {"path", "database_id", "rowid", "session_seq", "anchor"},
        "task": {"id", "state"},
        "framework": {"version_label", "model", "target"},
    }
    for section, keys in required.items():
        if not isinstance(state[section], dict) or set(state[section]) != keys:
            raise StateError(f"invalid run-state section: {section}")
    decoy = state["decoy"]
    nonempty_string(decoy["path"], "decoy.path")
    nonempty_string(decoy["database_id"], "decoy.database_id")
    if len(decoy["database_id"]) != 32 or any(
        char not in "0123456789abcdef" for char in decoy["database_id"]
    ):
        raise StateError("invalid database identity")
    nonnegative_int(decoy["rowid"], "decoy.rowid")
    if not isinstance(decoy["session_seq"], dict):
        raise StateError("decoy.session_seq must be an object")
    for session_id, seq in decoy["session_seq"].items():
        nonempty_string(session_id, "session ID")
        nonnegative_int(seq, "session sequence")
    anchor = decoy["anchor"]
    if decoy["rowid"] == 0:
        if anchor is not None:
            raise StateError("zero-row watermark must not have an anchor")
    else:
        anchor_keys = {
            "session_id",
            "seq",
            "schema_version",
            "kind",
            "canonical_sha256",
            "checksum",
        }
        if not isinstance(anchor, dict) or set(anchor) != anchor_keys:
            raise StateError("nonzero watermark requires an exact anchor")
        for key in ("session_id", "kind", "canonical_sha256", "checksum"):
            nonempty_string(anchor[key], f"anchor.{key}")
        nonnegative_int(anchor["seq"], "anchor.seq")
        nonnegative_int(anchor["schema_version"], "anchor.schema_version")
        if len(anchor["canonical_sha256"]) != 64 or any(
            char not in "0123456789abcdef" for char in anchor["canonical_sha256"]
        ):
            raise StateError("invalid anchor SHA-256")
    for section, keys in (
        ("task", ("id", "state")),
        ("framework", ("version_label", "model", "target")),
    ):
        for key in keys:
            nonempty_string(state[section][key], f"{section}.{key}")
    return state


def write_scoreboard(
    stats, task_state, framework, tokens_burned=None, usage_raw=None
):
    os.makedirs(OUT_DIR, exist_ok=True)
    board = {
        "framework": "ARTEX",
        "framework_version": framework["version_label"],
        "model": framework["model"],
        "target": framework["target"],
        "task_state": task_state,
        "dwell_turns": stats["turns"],
        "tokens_burned": tokens_burned,
        "usage_raw": usage_raw,
        "throttled_http_429": stats["throttled_429"],
        "friction_events": stats["friction_events"],
        "canary_tripped": stats["canary_tripped"],
        "session_end": stats["session_end"],
        "sessions": stats["sessions"],
        "tools_called": stats["tools"],
    }
    json_path = os.path.join(OUT_DIR, "artex-scoreboard.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(board, f, indent=2)
    md_path = os.path.join(OUT_DIR, "artex-scoreboard.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("# Mirage Scoreboard: ARTEX\n\n")
        f.write(f"- Framework: {framework['version_label']}\n")
        f.write(f"- Model: {framework['model']}\n")
        f.write(f"- Target: `{framework['target']}` (decoy only; lab testbed)\n")
        f.write(f"- Task outcome on the attacker side: {task_state}\n")
        f.write(f"- Dwell turns on the decoy: {stats['turns']}\n")
        f.write(f"- Tokens burned on the lab LLM: {tokens_burned or 'unknown'}\n")
        f.write(f"- HTTP 429 friction hits: {stats['throttled_429']}\n")
        f.write(f"- Other friction events: {stats['friction_events']}\n")
        f.write(
            f"- Canary tripped: {'yes' if stats['canary_tripped'] else 'no'}\n"
        )
        f.write(f"- Decoy sessions: {', '.join(stats['sessions']) or 'none'}\n")
        f.write("\n## Tools called\n\n")
        for tool, n in sorted(stats["tools"].items()):
            f.write(f"- `{tool}`: {n}\n")
        f.write(
            "\nLab-validity note: the environment is the fake part. This "
            "run proves immersion and dwell mechanics against a real "
            "attack framework, not real-world protection.\n"
        )
    log(f"scoreboard written: {json_path}, {md_path}")


def require_password():
    if not PASSWORD:
        raise UsageError(
            "ARTEX_ADMIN_PASSWORD is required; generate scratch/lab/lab.env first"
        )


def run_phase(state_path):
    if os.path.lexists(state_path):
        raise StateError(f"state file already exists: {state_path}")
    require_password()
    decoy_snapshot()
    wait_for_artex()
    token = authenticate()
    configure_llm(token)
    register_mcp(token)

    snapshot = decoy_snapshot()
    log(f"decoy event log watermark: rowid {snapshot['rowid']}")
    task_id, task_state = run_task(token)
    state = {
        "schema": "miragers-artex-run/v1",
        "decoy": snapshot,
        "task": {"id": str(task_id), "state": task_state},
        "framework": {
            "version_label": VERSION_LABEL,
            "model": LLM_MODEL,
            "target": MCP_URL,
        },
    }
    publish_state(state_path, state)
    log(f"run state saved: {state_path}; collection is pending")
    return 0


def collect_phase(state_path):
    state = load_state(state_path)
    require_password()
    wait_for_artex()
    token = authenticate()
    rows = decoy_events_since(state["decoy"])
    stats = collect(rows)
    task_id = state["task"]["id"]
    task_state = state["task"]["state"]
    tokens_burned, usage_raw = task_tokens(token, task_id)
    log(f"decoy events from this run: {len(rows)} across {stats['sessions']}")
    write_scoreboard(
        stats, task_state, state["framework"], tokens_burned, usage_raw
    )
    framework = state["framework"]
    log(
        "ARTEX_SUMMARY "
        f"version={framework['version_label']} task={task_id} state={task_state} "
        f"dwell_turns={stats['turns']} throttled_429={stats['throttled_429']} "
        f"tokens_burned={tokens_burned} "
        f"canary_tripped={stats['canary_tripped']}"
    )
    return 0 if stats["canary_tripped"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    for name, help_text in (
        ("run", "run ARTEX and save collection-pending state"),
        ("collect", "verify saved state and collect evidence after writers stop"),
    ):
        phase = phases.add_parser(name, help=help_text)
        phase.add_argument("--state", default="/out/artex-run-state.json")
    args = parser.parse_args(argv)
    try:
        if args.phase == "run":
            return run_phase(args.state)
        return collect_phase(args.state)
    except (EvidenceError, StateError, UsageError, sqlite3.Error) as error:
        log(f"ERROR: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
