#!/usr/bin/env python3
"""Regression tests for the fail-closed runtime triage plan."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "docs/superpowers/plans/2026-12-25-runtime-base-remediation.md"
TARGETS = ("mirage", "attacker", "artex", "postgres", "ollama")
DIGEST = "sha256:" + "a" * 64


def triage_script():
    match = re.search(
        r"python3 - <<'PY'\n(import csv\n.*?)\nPY", PLAN.read_text(encoding="utf-8"), re.DOTALL
    )
    if not match:
        raise AssertionError("Runtime triage script not found in plan")
    return match.group(1)


def digest_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RuntimeTriagePlanTests(unittest.TestCase):
    def make_workspace(
        self,
        root,
        *,
        include_kev=True,
        catalog_entries=None,
        group=None,
        vulnerabilities=None,
        package_version="1.0.0",
        package_name="example",
        ecosystem="Go",
        acceptance_records=None,
    ):
        results = root / "advisory-scan/results-remediated"
        inputs = root / "advisory-scan/inputs-remediated"
        catalog = root / "advisory-scan/inputs"
        results.mkdir(parents=True)
        inputs.mkdir(parents=True)
        catalog.mkdir(parents=True)
        if include_kev:
            entries = (
                [{"cveID": "CVE-2026-0001"}]
                if catalog_entries is None
                else catalog_entries
            )
            (catalog / "known_exploited_vulnerabilities.json").write_text(
                json.dumps({"vulnerabilities": entries}), encoding="utf-8"
            )

        identities = {}
        for target in TARGETS:
            archive = inputs / f"{target}.tar"
            archive.write_bytes(target.encode("utf-8"))
            report = results / f"{target}-image.json"
            packages = []
            if target == "mirage" and group is not None:
                packages = [
                    {
                        "package": {
                            "name": package_name,
                            "version": package_version,
                            "ecosystem": ecosystem,
                        },
                        "vulnerabilities": vulnerabilities or [],
                        "groups": [group],
                    }
                ]
            report.write_text(
                json.dumps(
                    {
                        "image_metadata": {
                            "layer_metadata": [
                                {"diff_id": "sha256:" + target[0] * 64},
                                {"is_empty": True},
                            ]
                        },
                        "results": [{"packages": packages}],
                    }
                ),
                encoding="utf-8",
            )
            identities[target] = {
                "image_digest": DIGEST,
                "diff_ids": ["sha256:" + target[0] * 64],
                "archive_sha256": digest_file(archive),
                "archive_path": str(archive),
                "report_sha256": digest_file(report),
            }
        (inputs / "target-identities.json").write_text(
            json.dumps(identities), encoding="utf-8"
        )
        if acceptance_records is not None:
            (results / "owner-acceptance.json").write_text(
                json.dumps({"advisories": acceptance_records}), encoding="utf-8"
            )

    def acceptance_record(self, package_version="1.0.0", advisories=("GHSA-fixed",)):
        return {
            "target": "mirage",
            "image_digest": DIGEST,
            "package": "example",
            "installed": package_version,
            "advisories": list(advisories),
        }

    def assert_clean(self, expected_rows=1, **kwargs):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_workspace(root, **kwargs)
            completed = self.run_triage(root)
            self.assertEqual(
                completed.returncode,
                0,
                f"Gate blocked a non-actionable row\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
            )
            self.assertIn(
                f"residual rows: {expected_rows} blocking IDs: 0", completed.stdout
            )

    def run_triage(self, root, extra_env=None):
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-c", triage_script()],
            cwd=root,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )

    def assert_blocked(self, expected, **kwargs):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_workspace(root, **kwargs)
            completed = self.run_triage(root)
            output = completed.stdout + completed.stderr
            self.assertNotEqual(
                completed.returncode,
                0,
                f"Gate failed open\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
            )
            self.assertIn(expected, output)

    def test_clean_scan_exits_successfully(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_workspace(root)
            completed = self.run_triage(root)
            self.assertEqual(
                completed.returncode,
                0,
                f"Clean scan was rejected\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
            )
            self.assertIn("residual rows: 0 blocking IDs: 0", completed.stdout)

    def test_explicit_acceptance_path_avoids_stale_default_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_workspace(root)
            results = root / "advisory-scan/results-remediated"
            stale = dict(self.acceptance_record())
            stale["target"] = "ollama"
            stale["image_digest"] = "sha256:" + "b" * 64
            (results / "owner-acceptance.json").write_text(
                json.dumps({"advisories": [stale]}), encoding="utf-8"
            )
            selected = root / "advisory-scan/results-snapshot/owner-acceptance.json"
            selected.parent.mkdir(parents=True)
            selected.write_text(json.dumps({"advisories": []}), encoding="utf-8")
            completed = self.run_triage(
                root,
                {"MIRAGE_OWNER_ACCEPTANCE_PATH": str(selected)},
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("residual rows: 0 blocking IDs: 0", completed.stdout)

    def test_unscored_core_finding_requires_acceptance(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-unscored",
            group={"ids": ["GHSA-unscored"], "max_severity": ""},
        )

    def test_known_exploited_core_finding_requires_acceptance(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: CVE-2026-0001",
            group={"ids": ["CVE-2026-0001"], "max_severity": "4.0"},
            vulnerabilities=[{"id": "CVE-2026-0001"}],
        )

    def test_missing_kev_catalog_fails_closed(self):
        self.assert_blocked("Missing KEV catalog", include_kev=False)

    def test_empty_kev_catalog_fails_closed(self):
        self.assert_blocked("Empty or invalid KEV catalog", catalog_entries=[])

    def test_kev_match_includes_advisory_aliases(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GO-2026-0001",
            group={"ids": ["GO-2026-0001"], "max_severity": "4.0"},
            vulnerabilities=[
                {"id": "GO-2026-0001", "aliases": ["CVE-2026-0001"]}
            ],
        )

    def test_kev_match_includes_group_aliases(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GO-2026-0001",
            group={
                "ids": ["GO-2026-0001"],
                "aliases": ["CVE-2026-0001"],
                "max_severity": "4.0",
            },
            vulnerabilities=[{"id": "GO-2026-0001"}],
        )

    def test_kev_match_includes_upstream(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GO-2026-0001",
            group={"ids": ["GO-2026-0001"], "max_severity": "4.0"},
            vulnerabilities=[
                {"id": "GO-2026-0001", "upstream": ["CVE-2026-0001"]}
            ],
        )

    def test_compatible_fix_still_blocks_low_severity_finding(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "2.0"},
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go"},
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}],
                        }
                    ],
                }
            ],
        )

    def test_cross_package_fixed_version_does_not_block(self):
        self.assert_clean(
            group={"ids": ["DEBIAN-CVE-2023-45853"], "max_severity": "4.0"},
            vulnerabilities=[
                {
                    "id": "DEBIAN-CVE-2023-45853",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "other-package"},
                            "ranges": [{"events": [{"fixed": "1.1-8+deb12u1"}]}],
                        },
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": []}],
                        },
                    ],
                }
            ],
        )

    def test_same_package_newer_fixed_version_still_blocks(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}],
                        }
                    ],
                }
            ],
        )

    def test_go_installed_at_or_above_fixed_does_not_block(self):
        self.assert_clean(
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [
                                {"events": [{"fixed": "0.17.1"}]},
                                {"events": [{"fixed": "1.0.0"}]},
                            ],
                        }
                    ],
                }
            ],
        )

    def test_go_prerelease_fixed_version_newer_than_installed_blocks(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            package_version="1.0.0-ci1",
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "1.0.0"}]}],
                        }
                    ],
                }
            ],
        )

    def test_unparsable_go_installed_version_requires_acceptance(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "9.1"},
            package_version="(devel)",
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "0.17.1"}]}],
                        }
                    ],
                }
            ],
        )

    def test_acceptance_cannot_override_genuine_same_package_fix(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}],
                        }
                    ],
                }
            ],
            acceptance_records=[self.acceptance_record()],
        )

    def test_unparsable_go_version_with_exact_acceptance_passes(self):
        self.assert_clean(
            group={"ids": ["GHSA-fixed"], "max_severity": "9.1"},
            package_version="(devel)",
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "0.17.1"}]}],
                        }
                    ],
                }
            ],
            acceptance_records=[self.acceptance_record(package_version="(devel)")],
        )

    def test_ubuntu_lts_ecosystem_suffix_still_detects_fix(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: UBUNTU-CVE-fixed",
            group={"ids": ["UBUNTU-CVE-fixed"], "max_severity": "4.0"},
            ecosystem="Ubuntu:24.04",
            vulnerabilities=[
                {
                    "id": "UBUNTU-CVE-fixed",
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "Ubuntu:24.04:LTS",
                                "name": "example",
                            },
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}],
                        }
                    ],
                }
            ],
        )

    def test_go_dotted_prerelease_numbers_use_numeric_ordering(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            package_version="1.0.0-rc.9",
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "1.0.0-rc.10"}]}],
                        }
                    ],
                }
            ],
        )

    def test_unparsable_go_installed_version_blocks_low_severity_without_acceptance(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            package_version="(devel)",
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "0.17.1"}]}],
                        }
                    ],
                }
            ],
        )

    def test_unparsable_go_fixed_version_blocks_low_severity(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example"},
                            "ranges": [{"events": [{"fixed": "not-semver"}]}],
                        }
                    ],
                }
            ],
        )

    def test_pypi_package_names_match_case_insensitively(self):
        self.assert_blocked(
            "Remediation gate is not satisfied: GHSA-fixed",
            group={"ids": ["GHSA-fixed"], "max_severity": "4.0"},
            package_name="Pillow",
            ecosystem="PyPI",
            vulnerabilities=[
                {
                    "id": "GHSA-fixed",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "pillow"},
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}],
                        }
                    ],
                }
            ],
        )


if __name__ == "__main__":
    unittest.main()
