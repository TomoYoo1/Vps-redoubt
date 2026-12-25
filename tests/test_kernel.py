import tempfile
import unittest
from pathlib import Path

from tests.helpers import make_runner, result, write
from vps_redoubt.checks import kernel
from vps_redoubt.context import Context
from vps_redoubt.models import Status

SYNC = ("sysctl", "-n", "net.ipv4.tcp_syncookies")
ASLR = ("sysctl", "-n", "kernel.randomize_va_space")


class SysctlCheckTests(unittest.TestCase):
    def test_runtime_values_pass(self):
        runner = make_runner({SYNC: result(list(SYNC), 0, "1\n"), ASLR: result(list(ASLR), 0, "2\n")})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(root=Path(tmp), run=runner)
            sync = kernel.check_syn_cookies(ctx)
            aslr = kernel.check_aslr(ctx)
        self.assertEqual(sync.status, Status.PASS)
        self.assertIn("runtime", sync.detail)
        self.assertEqual(aslr.status, Status.PASS)

    def test_runtime_zero_values_fail(self):
        runner = make_runner({SYNC: result(list(SYNC), 0, "0\n"), ASLR: result(list(ASLR), 0, "0\n")})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(root=Path(tmp), run=runner)
            self.assertEqual(kernel.check_syn_cookies(ctx).status, Status.FAIL)
            self.assertEqual(kernel.check_aslr(ctx).status, Status.FAIL)

    def test_partial_aslr_is_a_warning(self):
        runner = make_runner({ASLR: result(list(ASLR), 0, "1\n")})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(root=Path(tmp), run=runner)
            self.assertEqual(kernel.check_aslr(ctx).status, Status.WARN)

    def test_falls_back_to_configuration_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(
                root,
                "/etc/sysctl.d/99-hardening.conf",
                "net.ipv4.tcp_syncookies = 1\nkernel.randomize_va_space = 2\n",
            )
            ctx = Context(root=root, run=make_runner({}))
            sync = kernel.check_syn_cookies(ctx)
            aslr = kernel.check_aslr(ctx)
        self.assertEqual(sync.status, Status.PASS)
        self.assertIn("not verified at runtime", sync.detail)
        self.assertEqual(aslr.status, Status.PASS)

    def test_unknown_value_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(root=Path(tmp), run=make_runner({}))
            self.assertEqual(kernel.check_syn_cookies(ctx).status, Status.SKIP)
            self.assertEqual(kernel.check_aslr(ctx).status, Status.SKIP)

    def test_failed_probe_with_nonzero_exit_uses_files(self):
        failing = make_runner({SYNC: result(list(SYNC), 1, "", "permission denied")})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "/etc/sysctl.conf", "net.ipv4.tcp_syncookies = 0\n")
            ctx = Context(root=root, run=failing)
            self.assertEqual(kernel.check_syn_cookies(ctx).status, Status.FAIL)


if __name__ == "__main__":
    unittest.main()
