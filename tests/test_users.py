import tempfile
import unittest
from pathlib import Path

from tests.helpers import make_runner, result, write
from vps_redoubt.checks import users
from vps_redoubt.models import Status


def tree(files, runner=None):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, content in files.items():
        write(root, rel, content)
    ctx = users.Context(root=root, run=runner)
    return tmp, ctx


class AccountChecksTests(unittest.TestCase):
    def test_uid_zero_detects_extra_root_accounts(self):
        tmp, ctx = tree({"/etc/passwd": "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n"})
        try:
            outcome = users.check_uid_zero(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("toor", outcome.detail)

    def test_uid_zero_pass(self):
        tmp, ctx = tree({"/etc/passwd": "root:x:0:0::/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n"})
        try:
            outcome = users.check_uid_zero(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)

    def test_missing_passwd_is_skipped(self):
        tmp, ctx = tree({})
        try:
            self.assertEqual(users.check_uid_zero(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()

    def test_empty_shadow_password(self):
        tmp, ctx = tree(
            {
                "/etc/shadow": (
                    "root:!:$6$x:19000:0:99999:7:::\n"
                    "ubuntu:$6$abc$xyz:19000:0:99999:7:::\n"
                    "ghost::19000:0:99999:7:::\n"
                )
            }
        )
        try:
            outcome = users.check_empty_shadow_passwords(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("ghost", outcome.detail)

    def test_unreadable_shadow_is_skipped(self):
        tmp, ctx = tree({})
        try:
            outcome = users.check_empty_shadow_passwords(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.SKIP)

    def test_nopasswd_rule_in_dropin_fails(self):
        tmp, ctx = tree(
            {
                "/etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
                "/etc/sudoers.d/90-deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
                "/etc/sudoers.d/README": "ignored\n",
            }
        )
        try:
            outcome = users.check_sudo_nopasswd(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("/etc/sudoers.d/90-deploy", outcome.detail)
        self.assertIn("NOPASSWD", outcome.detail)

    def test_sudoers_backslash_continuation(self):
        tmp, ctx = tree({"/etc/sudoers": "deploy ALL=(ALL) \\\n  NOPASSWD: ALL\n"})
        try:
            outcome = users.check_sudo_nopasswd(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)

    def test_clean_sudoers_pass(self):
        tmp, ctx = tree({"/etc/sudoers": "%sudo ALL=(ALL:ALL) ALL\n"})
        try:
            outcome = users.check_sudo_nopasswd(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)

    def test_files_named_with_dot_are_ignored_like_sudo_does(self):
        tmp, ctx = tree(
            {
                "/etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
                "/etc/sudoers.d/90-deploy.bak": "deploy ALL=(ALL) NOPASSWD: ALL\n",
            }
        )
        try:
            self.assertEqual(users.check_sudo_nopasswd(ctx).status, Status.PASS)
        finally:
            tmp.cleanup()

    def test_no_sudoers_is_skipped(self):
        tmp, ctx = tree({})
        try:
            self.assertEqual(users.check_sudo_nopasswd(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


class Fail2banTests(unittest.TestCase):
    def test_active_via_systemd(self):
        runner = make_runner(
            {("systemctl", "is-active", "fail2ban"): result(["systemctl"], 0, "active\n")}
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = users.Context(root=Path(tmp), run=runner)
            self.assertEqual(users.check_fail2ban(ctx).status, Status.PASS)

    def test_active_via_client_fallback(self):
        runner = make_runner(
            {
                ("systemctl", "is-active", "fail2ban"): result(["systemctl"], 3, "inactive\n"),
                ("fail2ban-client", "ping"): result(["fail2ban-client"], 0, "Server replied: pong\n"),
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = users.Context(root=Path(tmp), run=runner)
            self.assertEqual(users.check_fail2ban(ctx).status, Status.PASS)

    def test_inactive_fails(self):
        runner = make_runner(
            {("systemctl", "is-active", "fail2ban"): result(["systemctl"], 3, "inactive\n")}
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = users.Context(root=Path(tmp), run=runner)
            self.assertEqual(users.check_fail2ban(ctx).status, Status.FAIL)

    def test_no_probe_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = users.Context(root=Path(tmp), run=make_runner({}))
            self.assertEqual(users.check_fail2ban(ctx).status, Status.SKIP)


if __name__ == "__main__":
    unittest.main()
