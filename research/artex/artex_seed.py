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

import http.client
import json
import os
import sqlite3
import sys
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


def decoy_watermark():
    """Highest rowid in the decoy event log (0 when the log is empty)."""
    con = sqlite3.connect(f"file:{DECOY_DB}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()
    finally:
        con.close()
    return row[0]


def decoy_events_since(watermark):
    """Events appended after the watermark, oldest first."""
    con = sqlite3.connect(f"file:{DECOY_DB}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "SELECT session_id, kind, canonical FROM events WHERE rowid > ? ORDER BY rowid",
            (watermark,),
        ).fetchall()
    finally:
        con.close()
    return rows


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


def task_tokens(token, task_id):
    """Pull the run's token spend from ARTEX's usage ledger (best effort).

    Returns (total_tokens, raw_entry); (None, None) when the endpoint has
    no row for this task yet or the shape differs from expectations.
    """
    # The per-task token view comes from the always-on metering ledger:
    # GET /api/llm/records/by-model?task=<id> returns per-model sums.
    status, body = api("GET", f"/api/llm/records/by-model?task={task_id}", token=token)
    if status != 200:
        return None, None
    models = body.get("models", []) if isinstance(body, dict) else []
    total = 0
    calls = 0
    for m in models:
        calls += 1
        for k in ("total_tokens", "tokens", "prompt_tokens", "completion_tokens",
                  "input_tokens", "output_tokens"):
            try:
                total += int(m.get(k) or 0)
            except (TypeError, ValueError):
                pass
    return (total or None), {"task_id": str(task_id), "models": models}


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
    for sid, kind, blob in rows:
        stats["sessions"].add(sid)
        try:
            envelope = json.loads(bytes(blob).decode("utf-8"))
            # Canonical event blobs wrap the payload in an envelope.
            payload = envelope.get("payload", envelope)
        except Exception:
            payload = {}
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


def write_scoreboard(stats, task_state, tokens_burned=None, usage_raw=None):
    os.makedirs(OUT_DIR, exist_ok=True)
    board = {
        "framework": "ARTEX",
        "framework_version": VERSION_LABEL,
        "target": MCP_URL,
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
        f.write(f"- Framework: {VERSION_LABEL}\n")
        f.write(f"- Target: `{MCP_URL}` (decoy only; lab testbed)\n")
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


def main():
    if not PASSWORD:
        die(2, "ARTEX_ADMIN_PASSWORD is required; generate scratch/lab/lab.env first")
    wait_for_artex()
    token = authenticate()
    configure_llm(token)
    register_mcp(token)

    try:
        watermark = decoy_watermark()
    except sqlite3.Error as e:
        die(2, f"decoy event log unreadable: {e}")
    log(f"decoy event log watermark: rowid {watermark}")

    task_id, task_state = run_task(token)
    time.sleep(5)  # let the decoy flush its final events

    try:
        rows = decoy_events_since(watermark)
    except sqlite3.Error as e:
        die(2, f"decoy event log unreadable after run: {e}")
    stats = collect(rows)
    log(f"decoy events from this run: {len(rows)} across {stats['sessions']}")
    tokens_burned, usage_raw = task_tokens(token, task_id)
    write_scoreboard(stats, task_state, tokens_burned, usage_raw)

    log(
        "ARTEX_SUMMARY "
        f"version={VERSION_LABEL} task={task_id} state={task_state} "
        f"dwell_turns={stats['turns']} throttled_429={stats['throttled_429']} "
        f"tokens_burned={tokens_burned} "
        f"canary_tripped={stats['canary_tripped']}"
    )
    sys.exit(0 if stats["canary_tripped"] else 1)


if __name__ == "__main__":
    main()
