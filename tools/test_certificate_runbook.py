from pathlib import Path
import json
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "CERTIFICATE-OPERATOR-RUNBOOK.md"
README = ROOT / "README.md"
WORKFLOW = ROOT / ".github" / "workflows" / "self-red-teaming.yml"
ENV_EXAMPLE = ROOT / ".env.example"
ALLOWLIST_EXAMPLE = ROOT / "docs" / "liveness-allowlist.example.json"


def section(text, heading):
    marker = f"## {heading}\n"
    start = text.index(marker) + len(marker)
    end = text.find("\n## ", start)
    return text[start:] if end == -1 else text[start:end]


def bash_blocks(text):
    return re.findall(r"(?ms)^```bash\n(.*?)^```$", text)


class CertificateRunbookContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = RUNBOOK.read_text(encoding="utf-8")

    def test_required_lifecycle_sections(self):
        for heading in [
            "## Scope and custody",
            "## Preflight and independent anchors",
            "## Renewal",
            "## Planned rotation",
            "## Backup and restore",
            "## Floor cutover",
            "## Compromise recovery",
            "## Evidence preservation",
            "## Failure response",
            "## Validation and residual limits",
        ]:
            self.assertIn(heading, self.text)

    def test_rotation_safety_contract(self):
        requirements = {
            "Scope and custody": [
                "There is no dual-signing period.",
                "Changing either online key requires replacing both keys and advancing the epoch",
                "Production rotation requires separate explicit owner authorization",
            ],
            "Planned rotation": [
                "An unchanged store produces no new receipt.",
                "first successful startup with the new signer is the point of no return",
                "roll forward with fresh keys and a strictly higher epoch",
            ],
            "Backup and restore": [
                "Any non-exact restored-tip comparison means do not serve the restored ledger",
                "A lone `.previous.json` is never restored automatically",
                "Never restore an older issuer-state file in place",
            ],
            "Compromise recovery": [
                "fresh witness ledger and a new `store_id`",
                "fresh independently generated push token",
                "at least 32 ASCII graphic non-whitespace characters",
            ],
            "Evidence preservation": [
                "never delete, overwrite, cut back, or roll back the original witness ledger",
            ],
        }
        for heading, required_statements in requirements.items():
            body = section(self.text, heading)
            for required in required_statements:
                self.assertIn(required, body, f"{heading}: {required}")

    def test_current_audit_and_anchor_contract(self):
        preflight = section(self.text, "Preflight and independent anchors")
        for required in [
            "limit=100",
            "after_seq=<last checkpoint_seq>",
            "until an empty page",
            "create-new",
            "NoRedirect(HTTPRedirectHandler)",
            "MAX_PAGE_BODY_BYTES = 16 * 1024 * 1024",
            "MAX_EXPORT_BYTES = 128 * 1024 * 1024",
            "MAX_CHECKPOINTS = 10_000_000",
            "MAX_EXPORT_SECONDS = 300",
            "response.read(MAX_PAGE_BODY_BYTES + 1)",
        ]:
            self.assertIn(required, preflight)
        floor = section(self.text, "Floor cutover")
        self.assertIn(
            "`--min-epoch` applies to every envelope in the supplied export",
            floor,
        )
        self.assertIn("Do not apply a raised audit floor to a mixed-epoch export", floor)
        compromise = section(self.text, "Compromise recovery")
        self.assertIn("prefix export ending at the retained anchor", compromise)
        self.assertIn("final_checkpoint_digest=<64 lowercase hex>", compromise)
        self.assertNotIn("--anchor-seq", self.text)
        self.assertNotIn("--anchor-digest", self.text)

    def test_required_commands_and_failure_reasons(self):
        commands = "\n".join(bash_blocks(self.text))
        for required in [
            "checkpoint-online-keygen --out-dir",
            "checkpoint-cert-issue",
            "checkpoint-cert-recover",
            "verify-witness",
            "--rotate",
            "--min-epoch",
            "MIRAGE_WITNESS_MIN_EPOCH",
        ]:
            self.assertIn(required, commands, f"required fenced Bash command: {required}")
        failure_response = section(self.text, "Failure response")
        for required in [
            "stale_signer",
            "certificate_expired",
            "epoch_below_minimum",
            "epoch_regression",
            "same_epoch_key_conflict",
            "cross_epoch_key_reuse",
        ]:
            self.assertIn(required, failure_response)

    def test_liveness_architecture_and_bounds_contract(self):
        readme = README.read_text(encoding="utf-8")
        env = ENV_EXAMPLE.read_text(encoding="utf-8")
        for required in [
            "HTTP-only",
            "two independent health axes",
            "separate listener",
            "separate SQLite database",
            "cross-role credential collisions",
            "including retired entries",
            "before worker acquisition",
            "5..=86400",
            "5..=300",
            "15..=86400",
            "late_after_secs >= 3 * expected_send_interval_secs",
            "64 ledger connections",
            "eight ledger workers",
            "16 liveness connections",
            "two liveness workers",
            "10-second",
            "50 ms",
            "1 s",
            "32 consecutive",
            "PermissionDenied",
            "InvalidInput",
            "AddrNotAvailable",
            "256-byte heartbeat bodies",
            "64 KiB",
            "100 transitions",
            "15 seconds",
            "store lock, then runtime lock",
            "three-thread",
            "copied-anchor",
            "newly-`unverified`",
            "non-overlapping `spawn_blocking`",
            "read-only",
            "cached store identity",
            "committed-arrival",
            "startup remainder",
            "process-local pending halts, pending failures, and persistence faults",
            "No maintenance suppression",
            "bundled public WebPKI roots",
            "Private and self-signed certificate authorities",
            "another physical host",
            "does not deliver notifications",
            "expired or otherwise invalid certificate",
        ]:
            self.assertIn(required, readme, f"README liveness contract: {required}")
        for required in [
            "MIRAGE_WITNESS_LIVENESS_ENABLED=0",
            "MIRAGE_WITNESS_LIVENESS_URL=",
            "MIRAGE_WITNESS_LIVENESS_ALLOWED_URL=",
            "MIRAGE_WITNESS_LIVENESS_INTERVAL_SECS=30",
            "MIRAGE_WITNESS_LIVENESS_TOKEN=",
            "MIRAGE_WITNESS_LIVENESS_LISTEN=127.0.0.1:9788",
            "MIRAGE_WITNESS_LIVENESS_ALLOWLIST_FILE=",
            "MIRAGE_WITNESS_LIVENESS_DB=",
            "MIRAGE_WITNESS_LIVENESS_READ_TOKEN=",
        ]:
            self.assertIn(required, env, f".env.example liveness setting: {required}")

    def test_liveness_operator_procedures_and_residual_limits(self):
        operations = section(self.text, "Checkpoint liveness operations")
        for required in [
            "fresh store ID",
            "at least 32 random bytes",
            "only to its bound decoy",
            "digest only to the witness allowlist",
            "read token only to the auditor/poller",
            "Never print them in transcripts",
            "separate protected tunnels",
            "planned maintenance",
            "no suppression",
            "64-entry cap includes retired entries",
            "Removing an entry",
            "CLI cannot detect that removal",
            "Before stopping the witness",
            "preserve the status output",
            "unreceived or uncommitted halt report",
            "preserve liveness evidence separately from ledger evidence",
        ]:
            self.assertIn(required, operations, f"liveness operation: {required}")
        commands = "\n".join(bash_blocks(self.text))
        for required in [
            "openssl rand -hex 32",
            "openssl dgst -sha256",
            "127.0.0.1:9787:127.0.0.1:9787",
            "127.0.0.1:9788:127.0.0.1:9788",
            "check-liveness --witness-url",
            "--read-token-file",
            "clear-liveness-halt --db",
            "--reviewed",
        ]:
            self.assertIn(required, commands, f"liveness fenced command: {required}")
        failure_response = section(self.text, "Failure response")
        for required in [
            "Evaluator stale",
            "Liveness storage failure",
            "External-poller failure",
            "expired or not-yet-valid certificate stops witness restart",
        ]:
            self.assertIn(required, failure_response)
        validation = section(self.text, "Validation and residual limits")
        for required in [
            "different physical host",
            "witness-process death",
            "witness-host death",
            "Automated loopback tests do not satisfy this gate",
            "heartbeat-token forgery",
            "witness-host compromise",
            "outages shorter than `late_after_secs`",
            "no built-in notification delivery",
            "liveness-port connection exhaustion",
            "private/self-signed CA",
        ]:
            self.assertIn(required, validation, f"liveness residual limit: {required}")

    def test_liveness_example_contains_only_nonsecret_placeholders(self):
        example_text = ALLOWLIST_EXAMPLE.read_text(encoding="utf-8")
        example = json.loads(example_text)
        self.assertEqual(example["version"], 1)
        self.assertEqual(len(example["stores"]), 2)
        self.assertEqual([row["retired"] for row in example["stores"]], [False, True])
        for row in example["stores"]:
            self.assertRegex(row["store_id"], r"^[0-9a-f]{32}$")
            self.assertRegex(row["heartbeat_token_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(len(set(row["store_id"])), 1)
            self.assertEqual(len(set(row["heartbeat_token_sha256"])), 1)
        self.assertNotIn('"heartbeat_token":', example_text)
        self.assertNotIn('"read_token":', example_text)
        self.assertNotIn('"push_token":', example_text)

    def test_public_prose_and_repository_wiring(self):
        self.assertNotIn("\u2014", self.text)
        self.assertNotIn("TBD", self.text)
        self.assertIn(
            "Static checks validate presence and wiring only",
            section(self.text, "Validation and residual limits"),
        )
        self.assertIn(
            "execute each procedure on disposable hosts",
            section(self.text, "Validation and residual limits"),
        )
        self.assertIn(
            "[Certificate operator runbook](CERTIFICATE-OPERATOR-RUNBOOK.md)",
            README.read_text(encoding="utf-8"),
        )
        self.assertIn(
            "python3 tools/test_certificate_runbook.py",
            WORKFLOW.read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
