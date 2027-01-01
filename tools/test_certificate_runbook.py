from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "CERTIFICATE-OPERATOR-RUNBOOK.md"
README = ROOT / "README.md"
WORKFLOW = ROOT / ".github" / "workflows" / "self-red-teaming.yml"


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
