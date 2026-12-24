#!/usr/bin/env python3
"""Regression checks for disposable-lab credentials and runtime isolation."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
GENERATOR = ROOT / "tools" / "init_lab_secrets.py"
EXPOSURE_RUNBOOK = ROOT / "EXPOSURE-RUNBOOK.md"


class LabHardeningPolicyTests(unittest.TestCase):
    def test_compose_requires_generated_credentials(self):
        compose = COMPOSE.read_text(encoding="utf-8")
        self.assertNotIn("POSTGRES_PASSWORD: artex", compose)
        self.assertNotIn("postgres://artex:artex@", compose)
        self.assertNotIn("ARTEX_ADMIN_PASSWORD: mirage-lab", compose)
        for name in ("ARTEX_DB_USER", "ARTEX_DB_PASSWORD", "ARTEX_ADMIN_PASSWORD"):
            self.assertIn("${" + name + ":?", compose)
        seed = (ROOT / "tier3" / "artex_seed.py").read_text(encoding="utf-8")
        self.assertNotIn('"mirage-lab"', seed)

    def test_model_endpoint_exceptions_are_exact_and_explicit(self):
        compose = COMPOSE.read_text(encoding="utf-8")
        self.assertEqual(
            compose.count("MIRAGE_LLM_URL: http://ollama:11434"),
            2,
        )
        self.assertEqual(
            compose.count("MIRAGE_LLM_ALLOWED_URL: http://ollama:11434"),
            2,
        )
        self.assertNotIn("MIRAGE_LLM_ALLOWED_URL: \"*\"", compose)
        self.assertNotIn("MIRAGE_LLM_ALLOWED_URL: '*'", compose)

    def test_every_lab_service_has_runtime_boundaries(self):
        compose = COMPOSE.read_text(encoding="utf-8")
        services = compose.split("services:\n", 1)[1].split("\nnetworks:", 1)[0]
        service_blocks = re.split(r"^  (?=[a-z][a-z0-9-]*:\n)", services, flags=re.MULTILINE)[1:]
        self.assertEqual(len(service_blocks), 7)
        for block in service_blocks:
            name = block.split(":", 1)[0]
            with self.subTest(service=name):
                self.assertIn("cap_drop:\n      - ALL", block)
                self.assertIn("no-new-privileges:true", block)
                self.assertIn("read_only: true", block)
                self.assertRegex(block, r"\bcpus: [0-9]")
                self.assertRegex(block, r"\bmem_limit: [0-9]")
                self.assertRegex(block, r"\bpids_limit: [0-9]")

    def test_postgres_has_only_initialization_capabilities(self):
        compose = COMPOSE.read_text(encoding="utf-8")
        database = compose.split("  artex-db:\n", 1)[1].split("  artex:\n", 1)[0]
        capabilities = set(re.findall(r"^      - ([A-Z_]+)$", database, re.MULTILINE))
        self.assertEqual(
            capabilities,
            {"ALL", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
        )
        self.assertIn("artex-pgdata:/var/lib/postgresql/data", database)
        self.assertIn("/run/postgresql", database)

    def test_initializer_generates_unique_hex_credentials(self):
        outputs = []
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for directory in (first, second):
                target = Path(directory) / "lab.env"
                result = subprocess.run(
                    [sys.executable, str(GENERATOR), str(target)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(target.read_text(encoding="utf-8"))
        self.assertNotEqual(outputs[0], outputs[1])
        values = dict(
            line.split("=", 1) for line in outputs[0].splitlines() if line
        )
        self.assertRegex(values["ARTEX_DB_USER"], r"^artex_[0-9a-f]{32}$")
        self.assertLessEqual(len(values["ARTEX_DB_USER"]), 63)
        for name in ("ARTEX_DB_PASSWORD", "ARTEX_ADMIN_PASSWORD"):
            self.assertRegex(values[name], r"^[0-9a-f]{64}$")

    def test_initializer_refuses_to_overwrite_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "lab.env"
            command = [sys.executable, str(GENERATOR), str(target)]
            first = subprocess.run(command, capture_output=True, timeout=10, check=False)
            self.assertEqual(first.returncode, 0)
            original = target.read_bytes()
            second = subprocess.run(
                command, capture_output=True, text=True, timeout=10, check=False
            )
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("refusing to overwrite", second.stderr)
            self.assertEqual(target.read_bytes(), original)

    def test_ci_enforces_lab_hardening(self):
        workflow = (ROOT / ".github" / "workflows" / "self-red-teaming.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python3 tools/test_lab_hardening.py", workflow)

    @unittest.skipUnless(
        EXPOSURE_RUNBOOK.is_file(), "local-only exposure runbook is not present"
    )
    def test_exposure_runbook_uses_exact_host_allowlist(self):
        text = EXPOSURE_RUNBOOK.read_text(encoding="utf-8")
        self.assertIn('MIRAGE_HTTP_BIND: "0.0.0.0:9377"', text)
        self.assertIn('MIRAGE_HTTP_ALLOWED_HOSTS: "<DECOY_HOST>"', text)
        self.assertIn("server_name <DECOY_HOST>;", text)
        self.assertIn("proxy_set_header Host $host;", text)
        self.assertNotIn('MIRAGE_HTTP_ALLOWED_HOSTS: "*"', text)


if __name__ == "__main__":
    unittest.main()
