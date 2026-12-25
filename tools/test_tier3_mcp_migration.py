#!/usr/bin/env python3
"""Source-policy regressions for the Tier 3 MCP SDK v2 migration."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "tier3" / "client.py"


class Tier3MCPMigrationPolicyTests(unittest.TestCase):
    def test_client_uses_public_notification_handler(self):
        client = CLIENT.read_text(encoding="utf-8")
        self.assertIn("class RegistryChangeCounter:", client)
        self.assertIn("async def handle_message(self, message):", client)
        self.assertIn("message_handler=registry.handle_message", client)
        self.assertNotIn("RegistryWatchingSession", client)
        self.assertNotIn("_received_notification", client)
        self.assertNotIn("notification.root", client)

    def test_client_uses_v2_timeout_and_result_fields(self):
        client = CLIENT.read_text(encoding="utf-8")
        self.assertIn("read_timeout_seconds=IO_TIMEOUT_S", client)
        self.assertIn("result.is_error", client)
        self.assertNotIn("result.isError", client)
        self.assertNotIn("timedelta", client)


if __name__ == "__main__":
    unittest.main()
