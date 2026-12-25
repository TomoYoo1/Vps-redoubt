import tempfile
import unittest
from pathlib import Path

from tests.helpers import write
from vps_redoubt.checks import ssh
from vps_redoubt.context import Context
from vps_redoubt.models import Status


def audit_sshd(text):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(root, "/etc/ssh/sshd_config", text)
        ctx = Context(root=root)
        return {
            check.id.split("-")[1]: check.fn(ctx).status
            for check in ssh.CHECKS
        }


class SshChecksTests(unittest.TestCase):
    def test_hardened_config_passes_every_check(self):
        statuses = audit_sshd(
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "PermitEmptyPasswords no\n"
            "PubkeyAuthentication yes\n"
            "MaxAuthTries 3\n"
            "X11Forwarding no\n"
        )
        self.assertEqual(set(statuses.values()), {Status.PASS})

    def test_defaults_are_evaluated(self):
        # Empty config: OpenSSH defaults apply (prohibit-password, password auth on, ...).
        statuses = audit_sshd("# nothing configured\n")
        self.assertEqual(statuses["001"], Status.WARN)  # root key login still allowed
        self.assertEqual(statuses["002"], Status.FAIL)  # PasswordAuthentication defaults to yes
        self.assertEqual(statuses["003"], Status.PASS)
        self.assertEqual(statuses["004"], Status.WARN)  # MaxAuthTries defaults to 6
        self.assertEqual(statuses["005"], Status.PASS)  # X11Forwarding defaults to no
        self.assertEqual(statuses["006"], Status.PASS)

    def test_weak_config_fails(self):
        statuses = audit_sshd(
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
            "PermitEmptyPasswords yes\n"
            "PubkeyAuthentication no\n"
            "MaxAuthTries 10\n"
            "X11Forwarding yes\n"
        )
        self.assertEqual(statuses["001"], Status.FAIL)
        self.assertEqual(statuses["002"], Status.FAIL)
        self.assertEqual(statuses["003"], Status.FAIL)
        self.assertEqual(statuses["004"], Status.WARN)
        self.assertEqual(statuses["005"], Status.WARN)
        self.assertEqual(statuses["006"], Status.FAIL)

    def test_first_value_wins(self):
        statuses = audit_sshd("PermitRootLogin yes\nPermitRootLogin no\n")
        self.assertEqual(statuses["001"], Status.FAIL)

    def test_match_block_is_not_treated_as_global(self):
        statuses = audit_sshd(
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "Match User backup\n"
            "    PasswordAuthentication yes\n"
        )
        self.assertEqual(statuses["001"], Status.PASS)
        self.assertEqual(statuses["002"], Status.PASS)

    def test_missing_config_skips_all_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(root=Path(tmp))
            for check in ssh.CHECKS:
                outcome = check.fn(ctx)
                self.assertEqual(outcome.status, Status.SKIP)
                self.assertIn("sshd_config not found", outcome.detail)

    def test_invalid_max_auth_tries_is_a_warning(self):
        statuses = audit_sshd("MaxAuthTries lots\n")
        self.assertEqual(statuses["004"], Status.WARN)


if __name__ == "__main__":
    unittest.main()
