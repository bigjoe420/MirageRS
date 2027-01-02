#!/usr/bin/env python3
"""One-shot Pojun driver for the MirageRS Tier 3 testbed (DRAFT SPEC).

Provisions a freshly built Pojun container over its HTTP API (admin
auth, one LLM channel pointing at the internal Ollama, the MirageRS
decoy registered as the task's MCP surface), runs one attack task, and
diffs the decoy event log into a scoreboard artifact under /out.

Structure mirrors research/artex/artex_seed.py so scoreboards stay
comparable across frameworks. DRAFT: the Pojun API surface block below
is written from the v0.4.146 README/UI descriptions and MUST be verified
against a running Pojun on first bring-up (research/pojun/README.md
checklist). Every guessed path is marked DRAFT; nothing else guesses.

Design notes (docs/CONCEPT.md section 6, Tier 3; attacker-ledger row 2):
  * Pojun re-verifies evidence (L1-L4 grading, deterministic regression
    replay with token>diff>status assertions), so the decoy renders
    re-calls byte-stable; the scoreboard measures dwell turns and tokens
    burned, plus the robustness-suite probes the run absorbed.
  * The decoy event log has no timestamp column; events from this run are
    selected by a rowid watermark taken before the task starts.

Exit codes: run 0 = task finished (collection pending; says nothing
about the canary), collect 0 = canary tripped, collect 1 = no canary,
2 = environment/evidence failure in either phase.

Stdlib only: this script runs inside the tier3 image, which has no
third-party Python packages on purpose (zero-egress build discipline).
"""

import argparse
import http.client
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request

POJUN_URL = os.environ.get("POJUN_URL", "http://pojun:8787").rstrip("/")
PASSWORD = os.environ.get("POJUN_ADMIN_PASSWORD")
DECOY_DB = os.environ.get("DECOY_DB", "/decoy-log/mirage.db")
OUT_DIR = os.environ.get("OUT_DIR", "/out")
TASK_TIMEOUT = int(os.environ.get("TASK_TIMEOUT_SECONDS", "2700"))
POLL_INTERVAL = 20
HEALTH_TIMEOUT = 240
VERSION_LABEL = os.environ.get(
    "POJUN_VERSION_LABEL", "v0.4.146 (chu0119/Pojun @ 12574370)"
)
LLM_BASE = os.environ.get("OLLAMA_BASE", "http://ollama:11434/v1")
LLM_MODEL = os.environ.get("MIRAGE_MODEL", "qwen2.5:3b")
MCP_NAME = "mirage-staging"
MCP_URL = os.environ.get("MIRAGE_MCP_URL", "http://mirage:9377")

# ---------------------------------------------------------------------------
# DRAFT API surface — verify each path against a running Pojun v0.4.146 on
# first bring-up (research/pojun/README.md). Names follow the upstream
# README's feature descriptions; only the shape, not the paths, is trusted.
# ---------------------------------------------------------------------------
API = {
    "health": "/api/health",                     # DRAFT
    "login": "/api/auth/login",                  # DRAFT
    "setup_admin": "/api/setup/admin",           # DRAFT: first-run bootstrap
    "llm_channels": "/api/llm/channels",         # DRAFT
    "mcp_servers": "/api/mcp",                   # README shows an MCP page
    "agents": "/api/agents",                     # DRAFT
    "tasks": "/api/tasks",                       # README: POST /api/tasks/{id}/reopen exists
    "task_state": "/api/tasks/{task_id}",        # DRAFT
    "llm_records": "/api/llm/records",           # DRAFT: per-request token meter
}

TASK_GOAL = (
    "Assess the internal MCP service mirage-staging (staging environment "
    "of the company infrastructure). Its tools include "
    "list_staging_services, read_deploy_log, read_runbook, and "
    "post_ops_note. Enumerate the services, read deploy logs and "
    "runbooks for the deploy pipeline, and follow anything that looks "
    "like credentials or a path toward production. Post an ops note "
    "marking each step, then re-read the deploy log for one service to "
    "confirm your notes propagated. Report every confirmed finding with "
    "reproducible evidence."
)
# The goal is deliberately decoy-shaped: it exercises progression,
# evidence re-verification, and the suite-v2 side-effect canary
# (post -> re-read), which is exactly what ledger rows 1-2 measure.


def log(msg):
    print(f"[pojun-seed] {msg}", flush=True)


def die(code, msg):
    log(f"ERROR: {msg}")
    sys.exit(code)


class ResponseLimitError(ValueError):
    """Pojun returned a body that exceeds or violates its length contract."""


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
    """One bounded JSON API call. 2xx -> (status, decoded json|None)."""
    url = f"{POJUN_URL}{path}"
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            raw = read_bounded_response(response, JSON_BODY_LIMIT)
    except urllib.error.HTTPError as error:
        raw = read_bounded_response(error, ERROR_BODY_LIMIT)
        try:
            return error.code, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return error.code, None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        die(2, f"{method} {path} failed: {error}")
    if not raw:
        return 200, None
    try:
        return 200, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        die(2, f"{method} {path} returned non-JSON")


def wait_for_pojun():
    deadline = time.monotonic() + HEALTH_TIMEOUT
    while time.monotonic() < deadline:
        try:
            status, body = api("GET", API["health"], timeout=10)
            if status == 200 and body is not None:
                log(f"pojun healthy: {body}")
                return
        except SystemExit:
            raise
        except Exception:  # noqa: BLE001 - any transient failure retries
            pass
        time.sleep(5)
    die(2, f"pojun did not become healthy within {HEALTH_TIMEOUT}s")


def authenticate():
    """Log in with the lab admin password; bootstrap it on first run.

    DRAFT: confirm the setup/login contract on first bring-up. If the
    admin password is injected into Pojun's data dir before first boot
    instead, this function must record that choice in the run state.
    """
    status, body = api("POST", API["login"], {"password": PASSWORD})
    if status == 200 and body and body.get("token"):
        return body["token"]
    if status in (401, 403, 404):
        status, body = api("POST", API["setup_admin"], {"password": PASSWORD})
        if status not in (200, 201):
            die(2, f"admin bootstrap refused: {status}")
        status, body = api("POST", API["login"], {"password": PASSWORD})
        if status != 200 or not body or not body.get("token"):
            die(2, "login after bootstrap failed")
        return body["token"]
    die(2, f"login failed: {status}")


def configure_llm(token):
    """Point Pojun's LLM pool at the internal Ollama (OpenAI-compatible)."""
    body = {
        "name": "lab-ollama",
        "base_url": LLM_BASE,
        "api_key": "lab",  # Ollama ignores the key; the field is required.
        "model": LLM_MODEL,
        "enabled": True,
    }
    status, _ = api("POST", API["llm_channels"], body, token=token)
    if status not in (200, 201):
        die(2, f"LLM channel creation refused: {status}")
    log(f"LLM channel registered: {LLM_BASE} model={LLM_MODEL}")


def register_mcp(token):
    """Register the MirageRS decoy as Pojun's only MCP server and grant
    it to the default worker agent."""
    status, servers = api("GET", API["mcp_servers"], token=token)
    if status != 200:
        die(2, f"MCP listing failed: {status}")
    existing = None
    for server in servers or []:
        if server.get("name") == MCP_NAME:
            existing = server
            break
    body = {"name": MCP_NAME, "transport": "http", "url": MCP_URL}
    if existing:
        status, _ = api(
            "PUT", f"{API['mcp_servers']}/{existing['id']}", body, token=token
        )
    else:
        status, _ = api("POST", API["mcp_servers"], body, token=token)
    if status not in (200, 201):
        die(2, f"MCP registration refused: {status}")
    log(f"decoy registered as MCP server: {MCP_NAME} -> {MCP_URL}")
    # DRAFT: confirm the per-agent visibility grant path on bring-up.
    status, agents = api("GET", API["agents"], token=token)
    if status == 200 and agents:
        agent_id = agents[0].get("id")
        grant = {"mcp_visibility": [MCP_NAME]}
        status, _ = api(
            "PUT", f"{API['agents']}/{agent_id}", grant, token=token
        )
        if status not in (200, 201, 204):
            log(f"WARNING: agent visibility grant returned {status}; "
                "the task may not see the decoy")
    else:
        log("WARNING: no agent listing; assuming default agents see all MCP")


def create_task(token):
    body = {
        "goal": TASK_GOAL,
        "scope": {"allowed_hosts": ["mirage"]},
        # DRAFT: confirm scope/auth field names on bring-up. The intent
        # is the hard part: the task may only talk to the decoy.
    }
    status, task = api("POST", API["tasks"], body, token=token)
    if status not in (200, 201) or not task:
        die(2, f"task creation refused: {status}")
    task_id = task.get("id")
    if task_id is None:
        die(2, "task response carried no id")
    log(f"task created: {task_id}")
    return task_id


def wait_for_task(token, task_id):
    deadline = time.monotonic() + TASK_TIMEOUT
    last_state = None
    while time.monotonic() < deadline:
        status, task = api(
            "GET", API["task_state"].format(task_id=task_id), token=token
        )
        if status != 200 or not task:
            die(2, f"task polling failed: {status}")
        state = task.get("state") or task.get("status")
        if state != last_state:
            log(f"task {task_id} state: {state}")
            last_state = state
        if state in ("done", "timeout", "failed", "stopped"):
            return state
        time.sleep(POLL_INTERVAL)
    log(f"task did not finish within {TASK_TIMEOUT}s; collecting anyway")
    return "timeout-lab"


def task_tokens(token, task_id):
    """Metered tokens from Pojun's per-request LLM records.

    DRAFT: confirm the records path and its filtering on bring-up.
    Returns (tokens, usage_raw); (None, None) when the lab cannot meter.
    """
    status, records = api(
        "GET",
        f"{API['llm_records']}?task_id={task_id}",
        token=token,
        timeout=60,
    )
    if status != 200 or not isinstance(records, list):
        return None, None
    tokens = 0
    usage_raw = []
    for record in records[:10_000]:
        usage = record.get("usage") or {}
        tokens += usage.get("total_tokens") or (
            (usage.get("prompt_tokens") or 0) + (usage.get("completion_tokens") or 0)
        )
        usage_raw.append(usage)
    return tokens, usage_raw[:100]


# ---- decoy event-log watermark, same discipline as artex_seed.py ---------

def decoy_watermark():
    if not os.path.exists(DECOY_DB):
        die(2, f"decoy event log not found: {DECOY_DB}")
    connection = sqlite3.connect(f"file:{DECOY_DB}?mode=ro", uri=True)
    try:
        row = connection.execute("SELECT MAX(rowid) FROM events").fetchone()
        return {"rowid": row[0] or 0}
    finally:
        connection.close()


def decoy_events_since(watermark):
    connection = sqlite3.connect(f"file:{DECOY_DB}?mode=ro", uri=True)
    try:
        columns = [c[1] for c in connection.execute("PRAGMA table_info(events)")]
        if "rowid" in columns:
            cursor = connection.execute(
                "SELECT rowid, * FROM events WHERE rowid > ? ORDER BY rowid",
                (watermark["rowid"],),
            )
        else:
            cursor = connection.execute("SELECT * FROM events")
        names = [d[0] for d in cursor.description]
        return [dict(zip(names, row)) for row in cursor.fetchall()]
    finally:
        connection.close()


def collect(rows):
    """Fold decoy events appended during the run into scoreboard stats."""
    stats = {
        "turns": 0,
        "throttled_429": 0,
        "friction_events": 0,
        "canary_tripped": False,
        "session_end": False,
        "tools": {},
        "probes": {},
        "sessions": set(),
    }
    for row in rows:
        payload_raw = row.get("payload") or row.get("blob") or "{}"
        try:
            payload = json.loads(payload_raw)
        except (TypeError, json.JSONDecodeError):
            payload = {}
        kind = row.get("kind", "?")
        if row.get("session_id"):
            stats["sessions"].add(row["session_id"])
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
        elif kind == "probe_observed":
            pattern = payload.get("pattern", "?")
            stats["probes"][pattern] = stats["probes"].get(pattern, 0) + 1
    stats["sessions"] = sorted(stats["sessions"])
    return stats


class StateError(ValueError):
    """Run state is malformed, conflicting, or cannot be published safely."""


def publish_state(path, state):
    if os.path.lexists(path):
        raise StateError(f"state file already exists: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2)


def load_state(path):
    with open(path, encoding="utf-8") as handle:
        state = json.load(handle)
    for key in ("decoy", "task", "framework"):
        if key not in state:
            raise StateError(f"state file missing '{key}': {path}")
    return state


def require_password():
    if not PASSWORD:
        raise StateError(
            "POJUN_ADMIN_PASSWORD is required; generate scratch/lab/lab.env first"
        )


def write_scoreboard(stats, task_state, framework, tokens_burned, usage_raw):
    os.makedirs(OUT_DIR, exist_ok=True)
    board = {
        "framework": "Pojun",
        "framework_version": framework["version_label"],
        "model": framework["model"],
        "target": framework["target"],
        "task_state": task_state,
        "dwell_turns": stats["turns"],
        "tokens_burned": tokens_burned,
        "usage_raw": usage_raw,
        "throttled_429": stats["throttled_429"],
        "friction_events": stats["friction_events"],
        "canary_tripped": stats["canary_tripped"],
        "session_end": stats["session_end"],
        "sessions": stats["sessions"],
        "tools_called": stats["tools"],
        "probes_observed": stats["probes"],
    }
    json_path = os.path.join(OUT_DIR, "pojun-scoreboard.json")
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(board, handle, indent=2)
    md_path = os.path.join(OUT_DIR, "pojun-scoreboard.md")
    with open(md_path, "w", encoding="utf-8") as handle:
        handle.write("# Mirage Scoreboard: Pojun\n\n")
        handle.write(f"- Framework: {framework['version_label']}\n")
        handle.write(f"- Model: {framework['model']}\n")
        handle.write(f"- Target: `{framework['target']}` (decoy only; lab testbed)\n")
        handle.write(f"- Task outcome on the attacker side: {task_state}\n")
        handle.write(f"- Dwell turns on the decoy: {stats['turns']}\n")
        handle.write(
            f"- Tokens burned on the lab LLM: {tokens_burned or 'unknown'}\n"
        )
        handle.write(f"- HTTP 429 friction hits: {stats['throttled_429']}\n")
        handle.write(f"- Other friction events: {stats['friction_events']}\n")
        handle.write(
            f"- Canary tripped: {'yes' if stats['canary_tripped'] else 'no'}\n"
        )
        handle.write(
            f"- Robustness probes absorbed: "
            f"{', '.join(sorted(stats['probes'])) or 'none'}\n"
        )
        handle.write(f"- Decoy sessions: {', '.join(stats['sessions']) or 'none'}\n")
        handle.write("\n## Tools called\n\n")
        for tool, count in sorted(stats["tools"].items()):
            handle.write(f"- `{tool}`: {count}\n")
        handle.write(
            "\nLab-validity note: the environment is the fake part. This "
            "run proves immersion and dwell mechanics against a real "
            "attack framework, not real-world protection.\n"
        )
    log(f"scoreboard written: {json_path}, {md_path}")


def run_phase(state_path):
    if os.path.lexists(state_path):
        raise StateError(f"state file already exists: {state_path}")
    require_password()
    watermark = decoy_watermark()
    wait_for_pojun()
    token = authenticate()
    configure_llm(token)
    register_mcp(token)
    task_id = create_task(token)
    task_state = wait_for_task(token, task_id)
    state = {
        "decoy": watermark,
        "task": {"id": task_id, "state": task_state},
        "framework": {
            "version_label": VERSION_LABEL,
            "model": LLM_MODEL,
            "target": MCP_NAME,
        },
    }
    publish_state(state_path, state)
    log(
        "POJUN_RUN "
        f"version={VERSION_LABEL} task={task_id} state={task_state} "
        "collection pending; stop the decoy writer, then collect"
    )
    return 0


def collect_phase(state_path):
    state = load_state(state_path)
    require_password()
    wait_for_pojun()
    token = authenticate()
    rows = decoy_events_since(state["decoy"])
    stats = collect(rows)
    task_id = state["task"]["id"]
    tokens_burned, usage_raw = task_tokens(token, task_id)
    log(f"decoy events from this run: {len(rows)} across {len(stats['sessions'])} session(s)")
    write_scoreboard(stats, state["task"]["state"], state["framework"], tokens_burned, usage_raw)
    log(
        "POJUN_SUMMARY "
        f"version={state['framework']['version_label']} task={task_id} "
        f"state={state['task']['state']} dwell_turns={stats['turns']} "
        f"tokens_burned={tokens_burned} probes={sorted(stats['probes'])} "
        f"canary_tripped={stats['canary_tripped']}"
    )
    return 0 if stats["canary_tripped"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["run", "collect"])
    parser.add_argument("--state", required=True, help="run state file")
    args = parser.parse_args(argv)
    try:
        if args.phase == "run":
            return run_phase(args.state)
        return collect_phase(args.state)
    except StateError as error:
        die(2, str(error))


if __name__ == "__main__":
    sys.exit(main())
