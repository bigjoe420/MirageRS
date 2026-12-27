#!/usr/bin/env python3
"""Regression checks for supported-core and research-lab isolation."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
RESEARCH_COMPOSE = ROOT / "research" / "artex" / "docker-compose.yml"
GENERATOR = ROOT / "tools" / "init_lab_secrets.py"
CORE_SERVICES = {"mirage", "attacker", "ollama", "pull-model"}
RESEARCH_SERVICES = {"artex-db", "artex", "artex-seed"}


def _uncommented(text):
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    return "\n".join(lines) + "\n"


def service_blocks(path):
    compose = _uncommented(path.read_text(encoding="utf-8"))
    service_yaml = compose.split("services:\n", 1)[1]
    services = re.split(r"\n(?:networks|volumes):\n", service_yaml, maxsplit=1)[0]
    blocks = re.split(
        r"^  (?=[a-z][a-z0-9_-]*:\n)", services, flags=re.MULTILINE
    )[1:]
    return {block.split(":", 1)[0]: block for block in blocks}


def service_block(path, name):
    return service_blocks(path)[name]


class LabHardeningPolicyTests(unittest.TestCase):
    def test_default_compose_contains_only_supported_core(self):
        blocks = service_blocks(COMPOSE)
        self.assertEqual(set(blocks), CORE_SERVICES)
        for stray in ("compose.yaml", "compose.yml", "docker-compose.override.yml", "docker-compose.override.yaml"):
            self.assertFalse((COMPOSE.parent / stray).exists(), f"stray Compose file: {stray}")
        compose = _uncommented(COMPOSE.read_text(encoding="utf-8"))
        self.assertNotIn("ARTEX_", compose)
        self.assertNotRegex(compose, r"(?m)^\s*image:\s*postgres:")
        network_section = re.search(
            r"(?m)^networks:\n(.*?)^volumes:\n", compose, flags=re.DOTALL
        )
        self.assertIsNotNone(network_section)
        self.assertRegex(
            network_section.group(1), r"(?m)^  mirage-net:\n    internal: true$"
        )
        volumes = compose.split("\nvolumes:\n", 1)[1]
        self.assertEqual(
            {line.strip().rstrip(":") for line in volumes.splitlines() if line.strip()},
            {"mirage-data", "tier3-data", "ollama-models"},
        )
        self.assertIn('profiles: ["setup"]', blocks["pull-model"])
        self.assertNotIn("profiles:", blocks["mirage"])
        self.assertNotIn("profiles:", blocks["attacker"])
        self.assertNotIn("profiles:", blocks["ollama"])

    def test_research_services_are_explicitly_profile_gated(self):
        research_compose = _uncommented(RESEARCH_COMPOSE.read_text(encoding="utf-8"))
        self.assertNotRegex(research_compose, r"(?m)^networks:")
        blocks = service_blocks(RESEARCH_COMPOSE)
        self.assertEqual(set(blocks), RESEARCH_SERVICES)
        for name, block in blocks.items():
            with self.subTest(service=name):
                self.assertIn('profiles: ["artex"]', block)
                self.assertIn("- mirage-net", block)
        self.assertIn("condition: service_healthy", blocks["artex"])
        self.assertIn("dockerfile: research/artex/artex.Dockerfile", blocks["artex"])
        self.assertIn("dockerfile: tier3/Dockerfile", blocks["artex-seed"])
        self.assertIn("./research/artex:/research/artex:ro", blocks["artex-seed"])
        self.assertIn("/research/artex/artex_seed.py", blocks["artex-seed"])
        self.assertIn("./target/bench:/out", blocks["artex-seed"])

    def test_every_core_and_research_service_has_runtime_boundaries(self):
        for path in (COMPOSE, RESEARCH_COMPOSE):
            for name, block in service_blocks(path).items():
                with self.subTest(file=path.name, service=name):
                    self.assertRegex(block, r"(?m)^    cap_drop:\n      - ALL$")
                    self.assertRegex(block, r"(?m)^      - no-new-privileges:true$")
                    self.assertRegex(block, r"(?m)^    read_only: true$")
                    self.assertNotRegex(block, r"(?m)^    privileged:\s*true")
                    self.assertNotRegex(block, r"(?m)^    ports:")
                    self.assertNotRegex(block, r"(?m)^    user:\s*root\b")
                    if "networks:" in block:
                        padded = block if block.endswith("\n") else block + "\n"
                        entries = re.findall(
                            r"(?m)^    networks:\n((?:      [^\n]+\n)+)", padded
                        )
                        self.assertEqual(entries, ["      - mirage-net\n"])
                    self.assertRegex(block, r"(?m)^    cpus: [0-9]")
                    self.assertRegex(block, r"(?m)^    mem_limit: [0-9]")
                    self.assertRegex(block, r"(?m)^    pids_limit: [0-9]")

    def test_research_requires_generated_credentials(self):
        compose = _uncommented(RESEARCH_COMPOSE.read_text(encoding="utf-8"))
        self.assertNotIn("POSTGRES_PASSWORD: artex", compose)
        self.assertNotIn("postgres://artex:artex@", compose)
        self.assertNotIn("ARTEX_ADMIN_PASSWORD: mirage-lab", compose)
        for name in ("ARTEX_DB_USER", "ARTEX_DB_PASSWORD", "ARTEX_ADMIN_PASSWORD"):
            self.assertIn("${" + name + ":?", compose)
        seed = (ROOT / "research" / "artex" / "artex_seed.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"mirage-lab"', seed)

    def test_postgres_has_only_initialization_capabilities(self):
        database = service_block(RESEARCH_COMPOSE, "artex-db")
        capabilities = set(re.findall(r"^      - ([A-Z_]+)$", database, re.MULTILINE))
        self.assertEqual(
            capabilities,
            {"ALL", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
        )
        self.assertIn("artex-pgdata:/var/lib/postgresql\n", database)
        self.assertNotIn("artex-pgdata:/var/lib/postgresql/data", database)
        self.assertIn("/run/postgresql", database)

    def test_research_warning_and_archive_boundary_are_prominent(self):
        research = (ROOT / "research" / "artex" / "README.md").read_text(
            encoding="utf-8"
        )
        top = (ROOT / "README.md").read_text(encoding="utf-8")
        for text in (research, top):
            self.assertIn("research-only", text)
            self.assertIn("not part of the supported MirageRS distribution", text)
        for phrase in ("158", "8 Go", "16 api-recon npm", "134 web npm"):
            self.assertIn(phrase, research)
        self.assertIn("static export", research)
        self.assertIn("compiled Go binary", research)
        self.assertIn("MODEL=qwen2.5:7b", research)
        self.assertIn("--profile artex down", research)
        self.assertIn("automatic source archives", top)
        self.assertIn("separate repository", top)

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
        values = dict(line.split("=", 1) for line in outputs[0].splitlines() if line)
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


if __name__ == "__main__":
    unittest.main()
