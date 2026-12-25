import tempfile
import unittest
from pathlib import Path

from tests.helpers import TreeContext, write
from vps_redoubt.checks import filesystem
from vps_redoubt.models import Status


def ctx_with(files, modes):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel in files:
        write(root, rel, "dummy\n")
    return tmp, TreeContext(root=root, modes=modes)


class ShadowPermissionTests(unittest.TestCase):
    def test_world_readable_shadow_fails(self):
        tmp, ctx = ctx_with(["/etc/shadow"], {"/etc/shadow": 0o644})
        try:
            outcome = filesystem.check_shadow_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("world-readable", outcome.detail)
        self.assertIn("0644", outcome.detail)

    def test_group_writable_shadow_fails(self):
        tmp, ctx = ctx_with(["/etc/shadow"], {"/etc/shadow": 0o660})
        try:
            outcome = filesystem.check_shadow_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)

    def test_mode_640_passes(self):
        tmp, ctx = ctx_with(["/etc/shadow"], {"/etc/shadow": 0o640})
        try:
            outcome = filesystem.check_shadow_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)

    def test_missing_file_is_skipped(self):
        tmp, ctx = ctx_with([], {})
        try:
            self.assertEqual(filesystem.check_shadow_permissions(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


class AccountDatabaseTests(unittest.TestCase):
    def test_group_writable_passwd_fails(self):
        tmp, ctx = ctx_with(
            ["/etc/passwd", "/etc/group"], {"/etc/passwd": 0o664, "/etc/group": 0o644}
        )
        try:
            outcome = filesystem.check_account_database_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("/etc/passwd", outcome.detail)
        self.assertNotIn("/etc/group", outcome.detail)

    def test_standard_modes_pass(self):
        tmp, ctx = ctx_with(
            ["/etc/passwd", "/etc/group"], {"/etc/passwd": 0o644, "/etc/group": 0o644}
        )
        try:
            outcome = filesystem.check_account_database_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)


class HostKeyTests(unittest.TestCase):
    def test_group_readable_host_key_fails(self):
        tmp, ctx = ctx_with(
            ["/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub"],
            {"/etc/ssh/ssh_host_ed25519_key": 0o640, "/etc/ssh/ssh_host_ed25519_key.pub": 0o644},
        )
        try:
            outcome = filesystem.check_ssh_host_key_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("ssh_host_ed25519_key", outcome.detail)

    def test_mode_600_passes_and_public_key_is_not_checked(self):
        tmp, ctx = ctx_with(
            ["/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub"],
            {"/etc/ssh/ssh_host_ed25519_key": 0o600, "/etc/ssh/ssh_host_ed25519_key.pub": 0o644},
        )
        try:
            outcome = filesystem.check_ssh_host_key_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("1 host private key", outcome.detail)

    def test_no_host_keys_is_skipped(self):
        tmp, ctx = ctx_with([], {})
        try:
            self.assertEqual(filesystem.check_ssh_host_key_permissions(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


class AuthorizedKeysTests(unittest.TestCase):
    def test_group_writable_file_and_directory_fail(self):
        files = [
            "/root/.ssh/authorized_keys",
            "/home/ubuntu/.ssh/authorized_keys",
            "/etc/passwd",
        ]
        modes = {
            "/root/.ssh": 0o700,
            "/root/.ssh/authorized_keys": 0o600,
            "/home/ubuntu/.ssh": 0o775,
            "/home/ubuntu/.ssh/authorized_keys": 0o664,
        }
        tmp, ctx = ctx_with(files, modes)
        try:
            write(Path(tmp.name), "/etc/passwd", "ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n")
            outcome = filesystem.check_authorized_keys_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("/home/ubuntu/.ssh/authorized_keys", outcome.detail)
        self.assertIn("ubuntu", outcome.detail)
        self.assertIn("directory mode 0775", outcome.detail)
        self.assertNotIn("/root/.ssh/authorized_keys", outcome.detail)

    def test_clean_permissions_pass(self):
        files = ["/root/.ssh/authorized_keys", "/home/ubuntu/.ssh/authorized_keys"]
        modes = {
            "/root/.ssh": 0o700,
            "/root/.ssh/authorized_keys": 0o600,
            "/home/ubuntu/.ssh": 0o700,
            "/home/ubuntu/.ssh/authorized_keys": 0o600,
        }
        tmp, ctx = ctx_with(files, modes)
        try:
            outcome = filesystem.check_authorized_keys_permissions(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("2 authorized_keys", outcome.detail)

    def test_no_files_is_skipped(self):
        tmp, ctx = ctx_with([], {})
        try:
            self.assertEqual(filesystem.check_authorized_keys_permissions(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
