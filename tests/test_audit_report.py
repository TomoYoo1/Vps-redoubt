import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.helpers import hardened_root, weak_root
from vps_redoubt.audit import run_audit
from vps_redoubt.checks import CHECKS
from vps_redoubt.models import Status
from vps_redoubt.report import build_payload, render_json, render_markdown, render_text

FIXED_NOW = datetime(2026, 12, 25, 7, 30, 0, tzinfo=timezone.utc)


class RegistryTests(unittest.TestCase):
    def test_ids_are_unique_and_well_formed(self):
        ids = [check.id for check in CHECKS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(CHECKS), 22)
        for check in CHECKS:
            self.assertRegex(check.id, r"^[A-Z]+-\d{3}$")
            self.assertTrue(check.title)
            self.assertTrue(check.description)
            self.assertTrue(check.remediation)
            self.assertTrue(check.category)
            self.assertTrue(check.fn)

    def test_every_check_is_documented_in_both_readmes(self):
        repo_root = Path(__file__).resolve().parents[1]
        for name in ("README.md", "README.zh-CN.md"):
            text = (repo_root / name).read_text(encoding="utf-8")
            for check in CHECKS:
                self.assertIn(check.id, text, f"{check.id} is missing from {name}")

    def test_every_check_is_wired_into_a_category(self):
        categories = {check.category for check in CHECKS}
        self.assertEqual(
            categories,
            {
                "SSH",
                "Accounts and sudo",
                "Host firewall",
                "Automatic updates",
                "File permissions",
                "Kernel hardening",
                "Network exposure",
                "TLS certificates",
            },
        )


class HardenedHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        ctx = hardened_root(cls.root)
        cls.result = run_audit(ctx, now=FIXED_NOW)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_hardened_host_scores_100(self):
        self.assertEqual(self.result.score, 100)
        self.assertEqual(self.result.grade, "A")

    def test_only_optional_checks_are_skipped(self):
        skipped = {f.id for f in self.result.findings if f.status == Status.SKIP}
        self.assertEqual(skipped, {"DOCKER-001", "TLS-001"})
        self.assertEqual(self.result.counts["fail"], 0)
        self.assertEqual(self.result.counts["warn"], 0)
        self.assertEqual(self.result.counts["pass"], 20)

    def test_os_release_is_reported(self):
        self.assertEqual(self.result.host.get("os"), "Ubuntu 24.04.1 LTS")

    def test_payload_shape(self):
        payload = build_payload(self.result)
        self.assertEqual(payload["tool"], {"name": "vps-redoubt", "version": "0.1.0"})
        self.assertEqual(payload["generated_at"], "2026-12-25T07:30:00Z")
        self.assertEqual(payload["score"], 100)
        self.assertEqual(payload["grade"], "A")
        summary = payload["summary"]
        self.assertEqual(summary["total"], len(CHECKS))
        self.assertEqual(summary["total"], summary["pass"] + summary["warn"] + summary["fail"] + summary["skip"])
        self.assertEqual(len(payload["findings"]), len(CHECKS))
        first = payload["findings"][0]
        for key in ("id", "title", "category", "severity", "status", "detail", "remediation", "references"):
            self.assertIn(key, first)

    def test_json_is_parsable_and_unicode_friendly(self):
        payload = json.loads(render_json(self.result))
        self.assertEqual(payload["score"], 100)

    def test_text_renderer_has_no_ansi_by_default(self):
        output = render_text(self.result)
        self.assertIn("Score: 100/100 (grade A)", output)
        self.assertIn("[PASS] SSH-001", output)
        self.assertNotIn("\033[", output)
        self.assertIn("Summary: 20 pass, 0 warn, 0 fail, 2 skip", output)

    def test_text_renderer_colors_when_requested(self):
        output = render_text(self.result, color=True)
        self.assertIn("\033[32m[PASS]\033[0m", output)

    def test_markdown_renderer(self):
        output = render_markdown(self.result)
        self.assertTrue(output.startswith("# vps-redoubt audit report"))
        self.assertIn("**Score:** 100/100 (grade A)", output)
        self.assertIn("| `SSH-001` SSH root login is disabled | high | PASS |", output)
        self.assertNotIn("## Remediation", output)


class WeakHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        cls.ctx = weak_root(cls.root)
        cls.result = run_audit(cls.ctx, now=FIXED_NOW)
        cls.by_id = {f.id: f for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_weak_host_scores_zero(self):
        self.assertEqual(self.result.score, 0)
        self.assertEqual(self.result.grade, "F")

    def test_expected_statuses(self):
        expected = {
            "SSH-001": Status.FAIL,
            "SSH-002": Status.FAIL,
            "SSH-003": Status.PASS,
            "SSH-004": Status.WARN,
            "SSH-005": Status.WARN,
            "SSH-006": Status.PASS,
            "USER-001": Status.FAIL,
            "USER-002": Status.FAIL,
            "SUDO-001": Status.FAIL,
            "AUTH-001": Status.FAIL,
            "FW-001": Status.FAIL,
            "UPD-001": Status.FAIL,
            "UPD-002": Status.WARN,
            "FS-001": Status.FAIL,
            "FS-002": Status.FAIL,
            "FS-003": Status.FAIL,
            "FS-004": Status.FAIL,
            "SYS-001": Status.FAIL,
            "SYS-002": Status.FAIL,
            "NET-001": Status.FAIL,
            "DOCKER-001": Status.FAIL,
            "TLS-001": Status.SKIP,
        }
        actual = {f.id: f.status for f in self.result.findings}
        self.assertEqual(actual, expected)

    def test_failing_findings_carry_remediation(self):
        for finding in self.result.findings:
            if finding.status in (Status.FAIL, Status.WARN):
                self.assertTrue(finding.remediation, f"{finding.id} has no remediation")
            else:
                self.assertEqual(finding.remediation, "")

    def test_details_are_specific(self):
        self.assertIn("toor", self.by_id["USER-001"].detail)
        self.assertIn("ghost", self.by_id["USER-002"].detail)
        self.assertIn("NOPASSWD", self.by_id["SUDO-001"].detail)
        self.assertIn("redis-server", self.by_id["NET-001"].detail)
        self.assertIn("tcp://0.0.0.0:2375", self.by_id["DOCKER-001"].detail)
        self.assertIn("0644", self.by_id["FS-001"].detail)
        self.assertIn("toor", self.by_id["USER-001"].detail)
        self.assertIn("No active host firewall", self.by_id["FW-001"].detail)

    def test_text_output_shows_failures_and_fixes(self):
        output = render_text(self.result)
        self.assertIn("Score: 0/100 (grade F)", output)
        self.assertIn("[FAIL] SSH-001", output)
        self.assertIn("Fix: Set `PermitRootLogin no`", output)
        self.assertIn("[SKIP] TLS-001", output)

    def test_markdown_output_has_remediation_section(self):
        output = render_markdown(self.result)
        self.assertIn("## Remediation", output)
        self.assertIn("### SSH-001: SSH root login is disabled (FAIL, high)", output)
        self.assertIn("**Suggested fix:**", output)
        self.assertNotIn("### TLS-001", output)

    def test_markdown_escapes_pipes(self):
        from vps_redoubt.report import _md_cell

        self.assertEqual(_md_cell("a | b\nc"), "a \\| b c")


if __name__ == "__main__":
    unittest.main()
