import tempfile
import unittest
from pathlib import Path

from tests.helpers import write
from vps_redoubt.checks import updates
from vps_redoubt.context import Context
from vps_redoubt.models import Status


class UpdateChecksTests(unittest.TestCase):
    def _ctx(self, files):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        for rel, content in files.items():
            write(root, rel, content)
        return tmp, Context(root=root)

    def test_enabled_pass(self):
        tmp, ctx = self._ctx(
            {
                "/etc/apt/apt.conf.d/20auto-upgrades": (
                    'APT::Periodic::Update-Package-Lists "1";\n'
                    'APT::Periodic::Unattended-Upgrade "1";\n'
                )
            }
        )
        try:
            outcome = updates.check_unattended_upgrades(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)

    def test_later_file_overrides_earlier_one(self):
        tmp, ctx = self._ctx(
            {
                "/etc/apt/apt.conf.d/10periodic": 'APT::Periodic::Update-Package-Lists "1";\n',
                "/etc/apt/apt.conf.d/20auto-upgrades": (
                    'APT::Periodic::Update-Package-Lists "1";\n'
                    'APT::Periodic::Unattended-Upgrade "0";\n'
                ),
            }
        )
        try:
            outcome = updates.check_unattended_upgrades(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)

    def test_list_refresh_disabled_is_a_warning(self):
        tmp, ctx = self._ctx(
            {
                "/etc/apt/apt.conf.d/20auto-upgrades": (
                    'APT::Periodic::Update-Package-Lists "0";\n'
                    'APT::Periodic::Unattended-Upgrade "1";\n'
                )
            }
        )
        try:
            outcome = updates.check_unattended_upgrades(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.WARN)
        self.assertIn("stale package lists", outcome.detail)

    def test_missing_apt_is_skipped(self):
        tmp, ctx = self._ctx({})
        try:
            self.assertEqual(updates.check_unattended_upgrades(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()

    def test_apt_dir_without_config_fails(self):
        tmp, ctx = self._ctx({"/etc/apt/apt.conf.d/README": "nothing\n"})
        try:
            self.assertEqual(updates.check_unattended_upgrades(ctx).status, Status.FAIL)
        finally:
            tmp.cleanup()

    def test_pending_reboot_is_a_warning(self):
        tmp, ctx = self._ctx(
            {
                "/var/run/reboot-required": "*** Reboot required ***\n",
                "/var/run/reboot-required.pkgs": "linux-image-generic\nlibc6\n",
            }
        )
        try:
            outcome = updates.check_pending_reboot(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.WARN)
        self.assertIn("linux-image-generic", outcome.detail)

    def test_no_reboot_marker_passes(self):
        tmp, ctx = self._ctx({"/run/.keep": ""})
        try:
            self.assertEqual(updates.check_pending_reboot(ctx).status, Status.PASS)
        finally:
            tmp.cleanup()

    def test_missing_run_directory_is_skipped(self):
        tmp, ctx = self._ctx({})
        try:
            self.assertEqual(updates.check_pending_reboot(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
