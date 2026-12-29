#!/usr/bin/env python3
"""Regression checks for supported-core and research-lab isolation."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
RESEARCH_COMPOSE = ROOT / "research" / "artex" / "docker-compose.yml"
GENERATOR = ROOT / "tools" / "init_lab_secrets.py"
EXPOSURE_RUNBOOK = ROOT / "EXPOSURE-RUNBOOK.md"
CORE_SERVICES = {"mirage", "attacker", "ollama", "pull-model"}
RESEARCH_SERVICES = {"artex-db", "artex", "artex-seed"}
STRAY_COMPOSE_FILES = (
    "compose.yaml",
    "compose.yml",
    "compose.override.yml",
    "compose.override.yaml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
)
EXPECTED_MOUNTS = {
    "mirage": {
        "/data": ("volume", "mirage-data"),
        "/personas": ("bind", ROOT / "personas"),
    },
    "attacker": {"/data": ("volume", "tier3-data")},
    "ollama": {"/root/.ollama": ("volume", "ollama-models")},
    "pull-model": {"/root/.ollama": ("volume", "ollama-models")},
    "artex-db": {"/var/lib/postgresql": ("volume", "artex-pgdata")},
    "artex": {"/app/data": ("volume", "artex-data")},
    "artex-seed": {
        "/research/artex": ("bind", ROOT / "research" / "artex"),
        "/decoy-log": ("volume", "mirage-data"),
        "/out": ("bind", ROOT / "target" / "bench"),
    },
}
EXPECTED_CAP_ADD = {
    "artex-db": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
}

_CACHE = {}


def docker_binary():
    found = shutil.which("docker")
    if found:
        return found
    fallback = Path(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe")
    if fallback.is_file():
        return str(fallback)
    raise AssertionError("docker CLI with the compose plugin is required for policy tests")


def render_compose(research=False):
    """Return resolved `docker compose config` JSON without reading credentials."""
    key = bool(research)
    if key not in _CACHE:
        command = [
            docker_binary(),
            "compose",
            "--project-directory",
            str(ROOT),
            "-f",
            str(COMPOSE),
        ]
        if research:
            command += [
                "-f",
                str(RESEARCH_COMPOSE),
                "--profile",
                "artex",
            ]
        command += ["config", "--format", "json", "--no-interpolate"]
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(
                f"docker compose config failed ({result.returncode}): {result.stderr}"
            )
        _CACHE[key] = json.loads(result.stdout)
    return _CACHE[key]


class LabHardeningPolicyTests(unittest.TestCase):
    def assert_declared_topology(self, config):
        net = dict(config["networks"]["mirage-net"])
        net.pop("ipam", None)
        self.assertEqual(net, {"name": config["name"] + "_mirage-net", "internal": True})
        for key, volume in (config.get("volumes") or {}).items():
            self.assertEqual(volume, {"name": config["name"] + "_" + key})

    def assert_hardening_boundaries(self, services):
        allowed = set(
            "build cap_add cap_drop command cpus depends_on entrypoint "
            "environment healthcheck image mem_limit networks pids_limit profiles "
            "pull_policy read_only security_opt tmpfs volumes".split()
        )
        for name, service in services.items():
            with self.subTest(service=name):
                self.assertLessEqual(set(service), allowed)
                if "build" in service:
                    self.assertLessEqual(
                        set(service["build"]), {"context", "dockerfile"}
                    )
                    self.assertEqual(
                        service["build"].get("network"), None
                    )
                    self.assertEqual(
                        Path(service["build"]["context"]).resolve(), ROOT.resolve()
                    )
                self.assertEqual(service.get("cap_drop"), ["ALL"])
                self.assertEqual(
                    set(service.get("cap_add") or []), EXPECTED_CAP_ADD.get(name, set())
                )
                self.assertEqual(
                    service.get("security_opt"), ["no-new-privileges:true"]
                )
                self.assertIs(service.get("read_only"), True)
                self.assertFalse(service.get("privileged", False))
                self.assertIsNone(service.get("user"))
                self.assertGreater(service.get("cpus") or 0, 0)
                self.assertTrue(service.get("mem_limit"))
                self.assertGreater(service.get("pids_limit") or 0, 0)

                mounts = {m["target"]: m for m in service.get("volumes") or []}
                self.assertEqual(set(mounts), set(EXPECTED_MOUNTS[name]))
                for target, (kind, expected_source) in EXPECTED_MOUNTS[name].items():
                    mount = mounts[target]
                    self.assertEqual(mount.get("type"), kind)
                    self.assertNotIn("docker.sock", mount.get("source", "").lower())
                    if kind == "volume":
                        self.assertEqual(mount.get("source"), expected_source)
                    else:
                        self.assertEqual(
                            Path(mount["source"]).resolve(), expected_source.resolve()
                        )
                for mount in mounts.values():
                    self.assertNotIn("docker.sock", mount["target"].lower())
                if name == "artex-seed":
                    self.assertIs(mounts["/decoy-log"].get("read_only"), True)
                if name == "mirage":
                    self.assertIs(mounts["/personas"].get("read_only"), True)

    def test_default_compose_contains_only_supported_core(self):
        config = render_compose(False)
        services = config["services"]
        self.assertEqual(set(services), CORE_SERVICES)
        for stray in STRAY_COMPOSE_FILES:
            self.assertFalse((ROOT / stray).exists(), f"stray Compose file: {stray}")
        self.assertNotRegex(COMPOSE.read_text(encoding="utf-8"), r"(?m)^include:")
        self.assert_declared_topology(config)
        self.assertEqual(services["ollama"]["pull_policy"], "build")
        self.assertEqual(services["pull-model"]["pull_policy"], "never")
        self.assertNotIn("build", services["pull-model"])
        for name in ("ollama", "pull-model"):
            self.assertEqual(
                services[name]["image"],
                "miragers-ollama:snapshot-20261227T230000Z",
            )
        for name, service in services.items():
            expected_networks = {"default"} if name == "pull-model" else {"mirage-net"}
            self.assertEqual(set(service.get("networks") or {}), expected_networks)
            if name == "pull-model":
                self.assertEqual(service.get("profiles"), ["setup"])
            else:
                self.assertFalse(service.get("profiles"))
            self.assertNotIn("ARTEX_", json.dumps(service.get("environment") or {}))
            self.assertFalse(
                str(service.get("image", "")).startswith("postgres:")
            )
        self.assertEqual(
            set(config.get("volumes") or {}),
            {"mirage-data", "tier3-data", "ollama-models"},
        )
        self.assert_hardening_boundaries(services)

    def test_research_services_are_explicitly_profile_gated(self):
        config = render_compose(True)
        services = config["services"]
        self.assertEqual(set(services), CORE_SERVICES | RESEARCH_SERVICES)
        for name in RESEARCH_SERVICES:
            self.assertEqual(services[name].get("profiles"), ["artex"])
            self.assertEqual(set(services[name].get("networks") or {}), {"mirage-net"})
        self.assert_declared_topology(config)
        self.assertEqual(
            services["artex"]["depends_on"]["artex-db"]["condition"], "service_healthy"
        )
        self.assertEqual(services["ollama"]["pull_policy"], "build")
        self.assertEqual(services["pull-model"]["pull_policy"], "never")
        self.assertNotIn("build", services["pull-model"])
        for name in ("ollama", "pull-model"):
            self.assertEqual(
                services[name]["image"],
                "miragers-ollama:snapshot-20261227T230000Z",
            )
        for name, dockerfile in (
            ("artex", "research/artex/artex.Dockerfile"),
            ("artex-seed", "tier3/Dockerfile"),
            ("attacker", "tier3/Dockerfile"),
            ("mirage", "Dockerfile"),
            ("ollama", "images/ollama/Dockerfile"),
        ):
            self.assertEqual(services[name]["build"]["dockerfile"], dockerfile)
        self.assertTrue(
            Path(services["artex"]["build"]["context"]).resolve() == ROOT.resolve()
        )
        self.assertEqual(
            services["artex-seed"]["entrypoint"],
            ["python", "/research/artex/artex_seed.py"],
        )
        mounts = {m["target"]: m for m in services["artex-seed"]["volumes"]}
        self.assertIs(mounts["/research/artex"].get("read_only"), True)
        self.assertIs(mounts["/decoy-log"].get("read_only"), True)
        self.assert_hardening_boundaries(services)

    def test_every_core_and_research_service_has_runtime_boundaries(self):
        # Covered exhaustively against resolved Compose JSON in the two tests above,
        # including fields Compose normalizes away from raw YAML spelling.
        for research in (False, True):
            self.assert_hardening_boundaries(render_compose(research)["services"])

    def test_research_requires_generated_credentials(self):
        compose = RESEARCH_COMPOSE.read_text(encoding="utf-8")
        self.assertNotIn("POSTGRES_PASSWORD: artex", compose)
        self.assertNotIn("postgres://artex:artex@", compose)
        self.assertNotIn("ARTEX_ADMIN_PASSWORD: mirage-lab", compose)
        for name in ("ARTEX_DB_USER", "ARTEX_DB_PASSWORD", "ARTEX_ADMIN_PASSWORD"):
            self.assertIn("${" + name + ":?", compose)
        seed = (ROOT / "research" / "artex" / "artex_seed.py").read_text(
            encoding="utf-8"
        )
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

    def test_postgres_has_only_initialization_capabilities(self):
        database = render_compose(True)["services"]["artex-db"]
        self.assertEqual(set(database.get("cap_drop") or []), {"ALL"})
        self.assertEqual(set(database.get("cap_add") or []), EXPECTED_CAP_ADD["artex-db"])
        self.assertTrue(any(t.startswith("/run/postgresql") for t in database.get("tmpfs", [])))
        self.assertEqual(database.get("network_mode"), None)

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

    def test_attribution_is_low_confidence_and_artex_tests_run_in_ci(self):
        readme = " ".join(
            (ROOT / "README.md").read_text(encoding="utf-8").split()
        )
        self.assertNotIn("learn who sent it", readme)
        self.assertIn("low-confidence, spoofable attribution telemetry", readme)
        workflow = (ROOT / ".github" / "workflows" / "self-red-teaming.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python3 research/artex/test_artex_seed.py", workflow)

    def test_artex_collection_is_externally_bounded_and_documented(self):
        research = (ROOT / "research" / "artex" / "README.md").read_text(
            encoding="utf-8"
        )
        commands = (
            "build mirage",
            "run --rm artex-seed run --state /out/artex-run-state.json",
            "stop mirage",
            "run --rm artex-seed collect --state /out/artex-run-state.json",
        )
        position = -1
        for command in commands:
            position = research.index(command, position + 1)
        for phrase in (
            "No phase argument exits 2",
            "run exit 0 means collection is pending",
            "collect exit 0 means the canary tripped",
            "collect exit 1 means no canary",
            "no-replace publication is unsupported",
            "does not provide confidentiality on Windows-backed mounts",
        ):
            self.assertIn(phrase, research)
        seed = (ROOT / "research" / "artex" / "artex_seed.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("DECOY_WRITERS_STOPPED", seed)
        workflow = (ROOT / ".github" / "workflows" / "self-red-teaming.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python3 research/artex/test_artex_seed.py", workflow)
        self.assertIn("python3 .github/ci/test_scoreboard_gate.py", workflow)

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
