#!/usr/bin/env python3
"""Regression checks for immutable CI and lab supply-chain inputs."""

import hashlib
import re
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "self-red-teaming.yml"
DOCKERFILES = [
    ROOT / "Dockerfile",
    ROOT / "tier3" / "Dockerfile",
    ROOT / "research" / "artex" / "artex.Dockerfile",
    ROOT / "images" / "ollama" / "Dockerfile",
]
OLLAMA_PARENT = "ollama/ollama:latest@sha256:e9bc8a42cd42adeb2b53c7d8d0da89044b8f70e4a77980a6cf8093d0f61a96d0"
OLLAMA_TAG = "miragers-ollama:snapshot-20261227T230000Z"
OLLAMA_SNAPSHOT_URL = "https://snapshot.ubuntu.com/ubuntu/20261227T230000Z"
OLLAMA_LOCK = {
    "dpkg": "1.22.6ubuntu6.7",
    "libc-bin": "2.39-0ubuntu8.14",
    "libc6": "2.39-0ubuntu8.14",
    "libexpat1": "2.6.1-2ubuntu0.10",
    "login": "1:4.13+dfsg1-4ubuntu3.4",
    "passwd": "1:4.13+dfsg1-4ubuntu3.4",
    "perl-base": "5.38.2-3.2ubuntu0.9",
}
EXPECTED_IMAGE_REFERENCES = {
    "rust:1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6",
    "debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b",
    "python:3.15-slim@sha256:82b100fe5a2c095d1a0fa420414f8a0aff2703543f886fa20938c1b75aceeb20",
    "node:26-bookworm-slim@sha256:4efb752c7d33702f7c9411ee09342c53b41dacc97fa06620593b20c33521bc7c",
    "golang:1.27-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65",
    "postgres:19-bookworm@sha256:f421e087ff12ad46b3e93ae17172e618f48084308185c87d187140ed3c0bc4ed",
    OLLAMA_PARENT,
    OLLAMA_TAG,
}


def assert_ollama_snapshot_policy(case, dockerfile, compose, workflow, dependabot, research):
    executable = "\n".join(
        line.split("#", 1)[0] for line in dockerfile.splitlines()
    )
    required_dockerfile = [
        f"FROM {OLLAMA_PARENT}",
        f"URIs: {OLLAMA_SNAPSHOT_URL}",
        "Snapshot: no",
        "rm -f /etc/apt/sources.list",
        f"-e 's|^URIs: .*|URIs: {OLLAMA_SNAPSHOT_URL}|'",
        "-e '/^Signed-By:/i Snapshot: no'",
        "apt-get -o Acquire::Retries=3 update --error-on=any",
        OLLAMA_SNAPSHOT_URL,
        "if grep -q '^Remv ' /tmp/apt-simulation.log; then exit 1; fi",
        "diff -u /tmp/apt-expected /tmp/apt-changed",
        "awk '/^(Get|Hit):/ { if ($2 != \"https://snapshot.ubuntu.com/ubuntu/20261227T230000Z\") exit 1; count++ } END { if (!count) exit 1 }'",
        "--download-only",
        "--no-download",
        "echo \"${expected[$key]}  $deb\" | sha256sum -c -",
        "dpkg-query",
    ]
    for text in required_dockerfile:
        case.assertIn(text, dockerfile)
    case.assertEqual(
        hashlib.sha256(dockerfile.encode()).hexdigest(),
        "f00f49768c0ababeaf66732792a83afd72fe8a73be369d1af25494e803187f20",
        "the reviewed Ollama Dockerfile must match its exact approved bytes",
    )
    assignments = dict(
        assignment.split("=", 1)
        for assignment in re.findall(r'"([a-z0-9][a-z0-9+.-]*=[^"]+)"', dockerfile)
    )
    case.assertEqual(assignments, OLLAMA_LOCK)
    for name, version in OLLAMA_LOCK.items():
        case.assertIn(f'"{name}={version}"', dockerfile)
    for forbidden in (
        "apt-get upgrade",
        "--allow-downgrades",
        "--allow-unauthenticated",
        "--force-yes",
        "trusted=yes",
        "allow-insecure=yes",
        "Snapshot: 20261227T230000Z",
        "archive.ubuntu.com",
        "security.ubuntu.com",
    ):
        case.assertNotIn(forbidden, executable)
    case.assertEqual(dockerfile.count("FROM "), 1)
    case.assertIn(f"image: {OLLAMA_TAG}", compose)
    case.assertEqual(compose.count(f"image: {OLLAMA_TAG}"), 2)
    case.assertIn("dockerfile: images/ollama/Dockerfile", compose)
    case.assertIn("pull_policy: build", compose)
    case.assertIn("pull_policy: never", compose)
    case.assertIn("docker compose build ollama", compose)
    case.assertNotIn("ollama/ollama:latest@sha256:", compose)
    case.assertIn(f"--tag {OLLAMA_TAG}", workflow)
    case.assertIn("Warning: client version is 0.40.26", workflow)
    case.assertIn("dpkg-query", workflow)
    case.assertNotIn("ollama/ollama@sha256:", workflow)
    case.assertRegex(
        workflow,
        r"docker run --detach --name ollama --network host \\\n\s+"
        + re.escape(OLLAMA_TAG)
        + r"\n",
    )
    case.assertIn('directory: "/images/ollama"', dependabot)
    case.assertEqual(dependabot.count('package-ecosystem: "docker"'), 4)
    case.assertGreaterEqual(research.count("docker compose"), 3)
    case.assertIn(
        "docker compose --project-directory . --env-file scratch/lab/lab.env build ollama",
        research,
    )


class SupplyChainPolicyTests(unittest.TestCase):
    def test_official_bases_match_verified_security_refresh(self):
        references = set()
        for dockerfile in DOCKERFILES:
            for line in dockerfile.read_text(encoding="utf-8").splitlines():
                if line.startswith("FROM "):
                    references.add(line.split()[1])
        for compose in (
            ROOT / "docker-compose.yml",
            ROOT / "research" / "artex" / "docker-compose.yml",
        ):
            references.update(
                re.findall(
                    r"^\s*image:\s*(\S+)",
                    compose.read_text(encoding="utf-8"),
                    re.MULTILINE,
                )
            )
        workflow = WORKFLOW.read_text(encoding="utf-8")
        references.update(re.findall(r"ollama/ollama@sha256:[0-9a-f]{64}", workflow))
        references = {
            reference.replace("ollama/ollama@", "ollama/ollama:latest@")
            for reference in references
        }
        self.assertEqual(references, EXPECTED_IMAGE_REFERENCES)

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

    def test_ci_uses_derived_ollama_image_not_installer_script(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("ollama.com/install.sh", workflow)
        self.assertIn(f"--tag {OLLAMA_TAG}", workflow)
        self.assertNotIn("ollama/ollama@sha256:", workflow)

    def test_every_docker_base_and_compose_service_is_digest_pinned(self):
        references = []
        for dockerfile in DOCKERFILES:
            for line in dockerfile.read_text(encoding="utf-8").splitlines():
                if line.startswith("FROM "):
                    references.append((dockerfile, line.split()[1]))
        compose_files = [
            ROOT / "docker-compose.yml",
            ROOT / "research" / "artex" / "docker-compose.yml",
        ]
        for compose in compose_files:
            for image in re.findall(
                r"^\s*image:\s*(\S+)", compose.read_text(encoding="utf-8"), re.MULTILINE
            ):
                references.append((compose, image))
        self.assertGreaterEqual(len(references), 10)
        for source, image in references:
            if source == ROOT / "docker-compose.yml" and image == OLLAMA_TAG:
                continue
            self.assertRegex(
                image,
                r"@sha256:[0-9a-f]{64}$",
                f"{source}: mutable image reference {image}",
            )

    def test_ollama_snapshot_and_consumers_are_exactly_locked(self):
        assert_ollama_snapshot_policy(
            self,
            (ROOT / "images/ollama/Dockerfile").read_text(encoding="utf-8"),
            (ROOT / "docker-compose.yml").read_text(encoding="utf-8"),
            WORKFLOW.read_text(encoding="utf-8"),
            (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"),
            (ROOT / "research/artex/README.md").read_text(encoding="utf-8"),
        )

    def test_ollama_snapshot_policy_rejects_mutations(self):
        values = [
            (ROOT / "images/ollama/Dockerfile").read_text(encoding="utf-8"),
            (ROOT / "docker-compose.yml").read_text(encoding="utf-8"),
            WORKFLOW.read_text(encoding="utf-8"),
            (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"),
            (ROOT / "research/artex/README.md").read_text(encoding="utf-8"),
        ]
        mutations = {
            "legacy moving source retained": (0, "rm -f /etc/apt/sources.list", ""),
            "snapshot URI rewrite removed": (
                0,
                f"-e 's|^URIs: .*|URIs: {OLLAMA_SNAPSHOT_URL}|'",
                "",
            ),
            "snapshot transformation enabled": (
                0,
                "Snapshot: no",
                "Snapshot: 20261227T230000Z",
            ),
            "required version changed": (0, "1.22.6ubuntu6.7", "1.22.6ubuntu6.6"),
            "package omitted": (0, '"perl-base=5.38.2-3.2ubuntu0.9"', ""),
            "unrelated package added": (
                0,
                '"dpkg=1.22.6ubuntu6.7"',
                '"dpkg=1.22.6ubuntu6.7" "curl=8.0.0"',
            ),
            "source authentication weakened": (
                0,
                "--error-on=any",
                "--allow-unauthenticated",
            ),
            "transaction download check removed": (0, "--no-download", ""),
            "removal guard removed": (
                0,
                "if grep -q '^Remv ' /tmp/apt-simulation.log; then exit 1; fi",
                "",
            ),
            "package allowlist diff removed": (
                0,
                "diff -u /tmp/apt-expected /tmp/apt-changed",
                "",
            ),
            "snapshot source URL check removed": (
                0,
                "awk '/^(Get|Hit):/ { if ($2 != \"https://snapshot.ubuntu.com/ubuntu/20261227T230000Z\") exit 1; count++ } END { if (!count) exit 1 }'",
                "",
            ),
            "deb hash verification removed": (
                0,
                'echo "${expected[$key]}  $deb" | sha256sum -c -',
                "",
            ),
            "locked deb hash changed": (
                0,
                "50bac6c36952bc5cef45d6c1feb6d103569d823560e2668dab3d7594eb684c7b",
                "0" * 64,
            ),
            "unauthenticated force enabled": (
                0,
                "--download-only",
                "--download-only --force-yes",
            ),
            "Compose bypassed": (1, OLLAMA_TAG, "ollama/ollama:latest"),
            "CI bypassed": (2, f"--tag {OLLAMA_TAG}", "--tag ollama/ollama:latest"),
            "CI starts upstream instead of build": (
                2,
                "docker run --detach --name ollama --network host \\\n            " + OLLAMA_TAG,
                "docker run --detach --name ollama --network host \\\n            ollama/ollama:latest",
            ),
            "Dependabot removed": (3, 'directory: "/images/ollama"', ""),
            "quickstart build removed": (4, " build ollama", ""),
        }
        for label, (index, old, new) in mutations.items():
            with self.subTest(label=label):
                changed = list(values)
                self.assertIn(old, changed[index], "mutation must apply to the policy input")
                changed[index] = changed[index].replace(old, new, 1)
                with self.assertRaises(AssertionError):
                    assert_ollama_snapshot_policy(self, *changed)

    def test_python_sdk_install_is_hash_locked(self):
        source = ROOT / "tier3" / "requirements.in"
        lock = ROOT / "tier3" / "requirements.txt"
        self.assertTrue(source.is_file(), "tier3/requirements.in is required")
        self.assertTrue(lock.is_file(), "tier3/requirements.txt is required")
        unlocked = source.read_text(encoding="utf-8")
        locked = lock.read_text(encoding="utf-8")
        for requirements in (unlocked, locked):
            self.assertIn("mcp==2.4.1", requirements)
            self.assertNotIn("mcp==1.30.0", requirements)
            self.assertNotIn("mcp==2.4.0", requirements)
        self.assertIn("autogenerated by pip-compile with Python 3.15", locked)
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
            "docker": 4,
            "docker-compose": 2,
            "pip": 1,
        }.items():
            self.assertEqual(
                config.count(f'package-ecosystem: "{ecosystem}"'), count
            )
        self.assertGreaterEqual(config.count('directory: "/tier3"'), 2)
        self.assertEqual(config.count('directory: "/research/artex"'), 2)


if __name__ == "__main__":
    unittest.main()
