import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from tests.helpers import hardened_root, weak_root
from vps_redoubt import __version__
from vps_redoubt.checks import CHECKS
from vps_redoubt.cli import main


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        cls.strong = hardened_root(cls.root)
        cls.weak = weak_root(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_json_audit(self):
        code, out, _ = run_cli(["audit", "--root", str(self.strong.root), "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"]["name"], "vps-redoubt")
        self.assertEqual(payload["tool"]["version"], __version__)
        self.assertEqual(payload["score"], 100)
        self.assertEqual(len(payload["findings"]), len(CHECKS))

    def test_markdown_audit(self):
        code, out, _ = run_cli(["audit", "--root", str(self.strong.root), "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("# vps-redoubt audit report", out)

    def test_text_audit_weak_host(self):
        code, out, _ = run_cli(["audit", "--root", str(self.weak.root), "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("[FAIL]", out)
        self.assertNotIn("\033[", out)

    def test_fail_under_threshold(self):
        code, _, _ = run_cli(["audit", "--root", str(self.strong.root), "--fail-under", "100", "--format", "json"])
        self.assertEqual(code, 0)
        code, _, _ = run_cli(["audit", "--root", str(self.weak.root), "--fail-under", "60", "--format", "json"])
        self.assertEqual(code, 1)

    def test_fail_under_with_no_evaluated_checks_fails(self):
        empty = self.root / "empty"
        empty.mkdir(exist_ok=True)
        code, out, _ = run_cli(["audit", "--root", str(empty), "--fail-under", "1", "--format", "json"])
        self.assertEqual(code, 1)
        self.assertIsNone(json.loads(out)["score"])
        self.assertEqual(json.loads(out)["grade"], "N/A")

    def test_output_file(self):
        report = self.root / "reports" / "latest.json"
        report.parent.mkdir(exist_ok=True)
        code, out, _ = run_cli(
            ["audit", "--root", str(self.strong.root), "--format", "json", "--output", str(report)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        payload = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(payload["score"], 100)

    def test_unwritable_output_returns_2(self):
        target = self.root / "no-such-dir" / "report.json"
        code, _, err = run_cli(
            ["audit", "--root", str(self.strong.root), "--format", "json", "--output", str(target)]
        )
        self.assertEqual(code, 2)
        self.assertIn("could not write", err)

    def test_checks_command_lists_registry(self):
        code, out, _ = run_cli(["checks"])
        self.assertEqual(code, 0)
        for check in CHECKS:
            self.assertIn(check.id, out)

    def test_no_command_prints_help(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("usage: vps-redoubt", out)

    def test_version(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as caught:
                main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn(__version__, stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
