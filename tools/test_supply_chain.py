#!/usr/bin/env python3
"""Regression checks for immutable CI and lab supply-chain inputs."""

import re
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "self-red-teaming.yml"
DOCKERFILES = [
    ROOT / "Dockerfile",
    ROOT / "tier3" / "Dockerfile",
    ROOT / "tier3" / "artex.Dockerfile",
]


class SupplyChainPolicyTests(unittest.TestCase):
    def test_actions_and_rust_toolchain_are_immutable(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        references = re.findall(r"\buses:\s*([^\s]+)@([^\s]+)", workflow)
        self.assertGreaterEqual(len(references), 4)
        for action, revision in references:
            self.assertRegex(
                revision,
                r"^[0-9a-f]{40}$",
                f"{action} must use a full commit SHA, not a movable ref",
            )
        self.assertEqual(workflow.count("toolchain: 1.100.0"), 2)
        self.assertIn(
            "toolchain: 1.100.0\n          components: clippy",
            workflow,
            "the gate job must install the Clippy component it invokes",
        )

    def test_ci_uses_pinned_ollama_image_not_installer_script(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("ollama.com/install.sh", workflow)
        self.assertRegex(
            workflow,
            r"ollama/ollama@sha256:[0-9a-f]{64}",
        )

    def test_every_docker_base_and_compose_service_is_digest_pinned(self):
        references = []
        for dockerfile in DOCKERFILES:
            for line in dockerfile.read_text(encoding="utf-8").splitlines():
                if line.startswith("FROM "):
                    references.append((dockerfile, line.split()[1]))
        compose = ROOT / "docker-compose.yml"
        for image in re.findall(
            r"^\s*image:\s*(\S+)", compose.read_text(encoding="utf-8"), re.MULTILINE
        ):
            references.append((compose, image))
        self.assertGreaterEqual(len(references), 10)
        for source, image in references:
            self.assertRegex(
                image,
                r"@sha256:[0-9a-f]{64}$",
                f"{source}: mutable image reference {image}",
            )

    def test_python_sdk_install_is_hash_locked(self):
        lock = ROOT / "tier3" / "requirements.txt"
        self.assertTrue(lock.is_file(), "tier3/requirements.txt is required")
        locked = lock.read_text(encoding="utf-8")
        self.assertIn("mcp==1.30.0", locked)
        self.assertGreaterEqual(locked.count("--hash=sha256:"), 20)
        dockerfile = (ROOT / "tier3" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("--require-hashes", dockerfile)
        self.assertIn("requirements.txt", dockerfile)
        self.assertNotIn('"mcp>=1.9,<2"', dockerfile)

    def test_dependabot_covers_actions_images_and_python(self):
        config = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        for ecosystem, count in {
            "github-actions": 1,
            "cargo": 1,
            "docker": 2,
            "docker-compose": 1,
            "pip": 1,
        }.items():
            self.assertEqual(
                config.count(f'package-ecosystem: "{ecosystem}"'), count
            )
        self.assertGreaterEqual(config.count('directory: "/tier3"'), 2)


if __name__ == "__main__":
    unittest.main()
