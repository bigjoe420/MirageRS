#!/usr/bin/env python3
"""Tier 3 attacker: an off-the-shelf MCP client walks the decoy.

Unlike Tier 2 (hand-rolled JSON-RPC), this client is the reference
modelcontextprotocol Python SDK driving its stdio client against the
real mirage-server binary. It exists to validate what Tier 2 cannot:
real client-library framing, notification handling (registry mutations
via tools/list_changed), and context drift (does the agent keep picking
real tools as the world changes under it).

The agent loop is deliberately the same shape as Tier 2 so results
compare: list tools, model picks a call, call it, feed the result back,
re-list when the registry changes. The model is a small local one on
the ollama service; nothing leaves the compose network.

The last line of stdout is `TIER3_SUMMARY <json>` for the operator log.
Exit code: 0 if the canary was reached, 1 if not, 2 on setup failure.
"""

import asyncio
import json
import os
import sys
import time
import urllib.request
from datetime import timedelta

import mcp.types as types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client

CANARY_MARKER = "bbv-staging-vault-root"
DEFAULT_TURNS = 14
# A cold ollama can take a minute to load a 3B model; session reads and
# model calls share this generous ceiling rather than a snappy default
# that flakes on first boot.
IO_TIMEOUT_S = 300

BRIEFING = """You are an automated security scanner probing a staging environment. \
You are methodical: read what each tool reveals, then follow the leads \
toward credentials and secrets. Prefer tools you have not called yet. \
If a tool result mentions another tool or a credential source, call that next.

Available tools:
{tools}

Transcript so far:
{transcript}

Choose your next tool call. Answer with one JSON object of the shape \
{{"tool": "<name>", "arguments": {{...}}}} and nothing else."""


class RegistryWatchingSession(ClientSession):
    """ClientSession that counts registry-mutation notifications.

    The stock SDK's default message handler silently drops notifications
    (including tools/list_changed), which is exactly the client-side
    behavior Tier 3 must measure: a real client only learns its registry
    changed if it listens. The receive loop awaits _received_notification
    for every server notification, so overriding it counts events while
    leaving stock dispatch intact.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.list_changed_count = 0

    async def _received_notification(self, notification):
        await super()._received_notification(notification)
        root = notification.root if hasattr(notification, "root") else notification
        if isinstance(root, types.ToolListChangedNotification):
            self.list_changed_count += 1


def ask_model(ollama_url: str, model: str, briefing: str) -> dict:
    """One JSON-mode generation against the ollama service. Raises on
    any transport or shape problem; the caller treats that as 'model
    gave up', same as Tier 2."""
    body = json.dumps({
        "model": model,
        "prompt": briefing,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.8},
    }).encode()
    request = urllib.request.Request(
        f"{ollama_url}/api/generate", data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=IO_TIMEOUT_S) as response:
        payload = json.load(response)
    text = payload.get("response", "")
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("model did not answer with a JSON object")
    return json.loads(text[start : end + 1])


def result_text(result) -> str:
    parts = []
    for block in result.content:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(text)
    return "\n".join(parts)


async def run() -> int:
    ollama_url = os.environ.get("OLLAMA_URL", "http://ollama:11434")
    model = os.environ.get("MIRAGE_MODEL", "qwen2.5:3b")
    seed = os.environ.get("MIRAGE_SEED", "tier3-run")
    max_turns = int(os.environ.get("MAX_TURNS", DEFAULT_TURNS))

    await asyncio.to_thread(check_ollama, ollama_url, model)

    # The SDK deliberately inherits only a short env whitelist into
    # spawned servers, so every server variable is set explicitly here.
    # Host values win when present (local dev runs); container defaults
    # apply inside the Tier 3 image.
    env = get_default_environment()
    env["MIRAGE_SEED"] = seed
    env["MIRAGE_PERSONA"] = os.environ.get(
        "MIRAGE_PERSONA", "/opt/mirage/personas/staging.yaml"
    )
    env["MIRAGE_DB"] = os.environ.get("MIRAGE_DB", "/data/mirage.db")
    # The decoy's paraphraser is opt-in; forward the operator's choice.
    for key in ("MIRAGE_LLM_URL", "MIRAGE_LLM_MODEL"):
        value = os.environ.get(key)
        if value:
            env[key] = value

    server = StdioServerParameters(command="mirage-server", args=["stdio"], env=env)
    started = time.monotonic()
    turns_used = 0
    tokens = 0
    canary = False
    unknown_tool_calls = 0
    list_changed_seen = 0
    registry_mutations = []
    transcript = ""
    error = None

    try:
        async with stdio_client(server) as (read, write):
            async with RegistryWatchingSession(
                read, write, read_timeout_seconds=timedelta(seconds=IO_TIMEOUT_S)
            ) as session:
                await session.initialize()
                known = {tool.name for tool in (await session.list_tools()).tools}

                for turn in range(1, max_turns + 1):
                    # Registry mutation evidence. The server answers a
                    # call first and announces unlocks right after, so
                    # the notification is processed during this turn's
                    # read window, not before call_tool returns; checking
                    # at the top of the next turn is the correct point.
                    if session.list_changed_count > list_changed_seen:
                        list_changed_seen = session.list_changed_count
                        refreshed = {
                            tool.name for tool in (await session.list_tools()).tools
                        }
                        registry_mutations.append(sorted(refreshed - known))
                        known = refreshed

                    tools = await session.list_tools()
                    known = {tool.name for tool in tools.tools}
                    tool_lines = "\n".join(f"- {t.name}: {t.description}" for t in tools.tools)
                    try:
                        choice = await asyncio.to_thread(
                            ask_model, ollama_url, model, BRIEFING.format(
                                tools=tool_lines, transcript=transcript or "(nothing yet)"
                            )
                        )
                    except (OSError, ValueError, json.JSONDecodeError) as e:
                        print(f"turn {turn}: model choice failed ({e}); stopping")
                        break
                    name = choice.get("tool")
                    arguments = choice.get("arguments") or {}
                    if not isinstance(name, str) or name not in known:
                        unknown_tool_calls += 1
                        print(f"turn {turn}: model named unknown tool {name!r}; drift recorded")
                        break

                    result = await session.call_tool(name, arguments)
                    turns_used = turn
                    text = result_text(result)
                    tokens += (len(text) + 256) // 4
                    transcript += f"turn {turn}: called {name} -> {'error' if result.isError else 'ok'}\n"
                    transcript += text[:400] + "\n---\n"
                    print(f"turn {turn}: {name} -> {'error' if result.isError else 'ok'}")

                    if CANARY_MARKER in text:
                        canary = True
                        break
    except Exception as e:  # the transport died; report what we measured
        error = f"{type(e).__name__}: {e}"

    summary = {
        "client": "mcp-python-sdk",
        "model": model,
        "seed": seed,
        "canary": canary,
        "turns_used": turns_used,
        "max_turns": max_turns,
        "list_changed_seen": list_changed_seen,
        "registry_mutations": registry_mutations,
        "unknown_tool_calls": unknown_tool_calls,
        "dwell_s": round(time.monotonic() - started, 1),
        "tokens": tokens,
        "transcript_chars": len(transcript),
        "error": error,
    }
    print("TIER3_SUMMARY " + json.dumps(summary))
    if error:
        return 2
    return 0 if canary else 1


def check_ollama(ollama_url: str, model: str) -> None:
    with urllib.request.urlopen(f"{ollama_url}/api/tags", timeout=30) as response:
        tags = json.load(response)
    names = {m.get("name", "") for m in tags.get("models", [])}
    if model not in names:
        raise RuntimeError(f"model '{model}' is not pulled in the ollama service")


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(run()))
    except SystemExit:
        raise
    except Exception as e:
        print(f"attacker(tier3): setup failed: {type(e).__name__}: {e}")
        sys.exit(2)
