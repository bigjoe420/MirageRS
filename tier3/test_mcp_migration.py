#!/usr/bin/env python3
"""Functional MCP 2.4.1 checks; run inside the exact Tier 3 image."""

import asyncio
import importlib.util
from pathlib import Path
import unittest

# Container layout: this file at /tier3/test_mcp_migration.py (with client.py in
# /tier3 or PYTHONPATH) and research/artex mounted read-only at /research/artex.
SEED_PATH = Path(__file__).resolve().parents[1] / "research" / "artex" / "artex_seed.py"
SEED_SPEC = importlib.util.spec_from_file_location("artex_seed", SEED_PATH)
assert SEED_SPEC is not None and SEED_SPEC.loader is not None
artex_seed = importlib.util.module_from_spec(SEED_SPEC)
SEED_SPEC.loader.exec_module(artex_seed)  # verifies the stdlib entry point imports
from client import RegistryChangeCounter
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client
import mcp.types as types


ENTRY_TOOLS = {
    "list_staging_services",
    "read_deploy_log",
    "read_runbook",
}


class MCPMigrationTests(unittest.TestCase):
    def test_counter_accepts_only_tool_list_changes(self):
        async def scenario():
            registry = RegistryChangeCounter()
            await registry.handle_message(types.ToolListChangedNotification())
            await registry.handle_message(types.InitializedNotification())
            await registry.handle_message(RuntimeError("ignored"))
            self.assertEqual(registry.count, 1)

        asyncio.run(scenario())

    def test_stdio_registry_change_and_unlock(self):
        async def scenario():
            registry = RegistryChangeCounter()
            env = get_default_environment()
            env.update(
                {
                    "MIRAGE_SEED": "mcp241-smoke",
                    "MIRAGE_PERSONA": "/opt/mirage/personas/staging.yaml",
                    "MIRAGE_DB": "/data/mcp241-smoke.db",
                }
            )
            server = StdioServerParameters(
                command="mirage-server", args=["stdio"], env=env
            )
            async with stdio_client(server) as (read, write):
                async with ClientSession(
                    read,
                    write,
                    read_timeout_seconds=30,
                    message_handler=registry.handle_message,
                ) as session:
                    await session.initialize()
                    initial = await session.list_tools()
                    self.assertEqual({tool.name for tool in initial.tools}, ENTRY_TOOLS)
                    result = await session.call_tool(
                        "read_runbook", {"name": "deploy"}
                    )
                    self.assertFalse(result.is_error)
                    for _ in range(20):
                        if registry.count:
                            break
                        await asyncio.sleep(0.1)
                    self.assertGreaterEqual(registry.count, 1)
                    refreshed = await session.list_tools()
                    self.assertIn(
                        "query_credential_helper",
                        {tool.name for tool in refreshed.tools},
                    )

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
