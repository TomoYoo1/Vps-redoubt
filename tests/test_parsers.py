import tempfile
import unittest
from pathlib import Path

from tests.helpers import write
from vps_redoubt.context import Context
from vps_redoubt.parsers import (
    find_nopasswd_rules,
    load_sshd_effective,
    parse_apt_periodic,
    parse_passwd,
    parse_shadow_hashes,
    parse_sshd_text,
    parse_sysctl_text,
)


class SshdParserTests(unittest.TestCase):
    def test_first_value_wins_and_match_block_is_ignored(self):
        text = (
            "# comment\n"
            "PermitRootLogin yes\n"
            "PermitRootLogin no\n"
            'PasswordAuthentication = "no"\n'
            "Match User backup\n"
            "    PermitRootLogin yes\n"
            "    PasswordAuthentication yes\n"
        )
        entries = parse_sshd_text(text)
        self.assertEqual(
            entries,
            [
                ("permitrootlogin", "yes"),
                ("permitrootlogin", "no"),
                ("passwordauthentication", "no"),
            ],
        )

    def test_load_effective_expands_includes_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(
                root,
                "/etc/ssh/sshd_config",
                "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n",
            )
            write(
                root,
                "/etc/ssh/sshd_config.d/50-cloud-init.conf",
                "PermitRootLogin yes\nPasswordAuthentication no\n",
            )
            write(root, "/etc/ssh/sshd_config.d/10-first.conf", "MaxAuthTries 2\n")
            write(root, "/etc/ssh/sshd_config.d/README", "not a config file\n")
            effective = load_sshd_effective(Context(root=root))
        self.assertEqual(effective["permitrootlogin"], "yes")
        self.assertEqual(effective["passwordauthentication"], "no")
        self.assertEqual(effective["maxauthtries"], "2")

    def test_load_effective_returns_none_without_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(load_sshd_effective(Context(root=Path(tmp))))


class AccountParserTests(unittest.TestCase):
    def test_passwd_parsing(self):
        text = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "# comment\n"
            "broken line\n"
            "app:x:999:999:app:/opt/app:/usr/sbin/nologin\n"
        )
        entries = parse_passwd(text)
        self.assertEqual([e.name for e in entries], ["root", "app"])
        self.assertEqual(entries[1].uid, 999)
        self.assertEqual(entries[1].shell, "/usr/sbin/nologin")

    def test_shadow_preserves_empty_hash(self):
        hashes = parse_shadow_hashes(
            "root:!:$6$x:19000:0:99999:7:::\nghost::19000:0:99999:7:::\n"
        )
        self.assertEqual(hashes["root"], "!")
        self.assertEqual(hashes["ghost"], "")


class SudoersParserTests(unittest.TestCase):
    def test_detects_nopasswd_including_continuations(self):
        text = (
            "# comment\n"
            "Defaults env_reset\n"
            "root ALL=(ALL:ALL) ALL\n"
            "deploy ALL=(ALL) \\\n"
            "    NOPASSWD: ALL\n"
            "%sudo ALL=(ALL:ALL) ALL\n"
        )
        rules = find_nopasswd_rules(text)
        self.assertEqual(len(rules), 1)
        self.assertIn("deploy ALL=(ALL) NOPASSWD: ALL", rules[0])

    def test_does_not_match_plain_rules(self):
        self.assertEqual(find_nopasswd_rules("%sudo ALL=(ALL:ALL) ALL\n"), [])


class SysctlAndAptParserTests(unittest.TestCase):
    def test_sysctl_normalises_keys(self):
        values = parse_sysctl_text(
            "# c\n-net/ipv4/tcp_syncookies = 1\nkernel.randomize_va_space=2\n"
        )
        self.assertEqual(values["net.ipv4.tcp_syncookies"], "1")
        self.assertEqual(values["kernel.randomize_va_space"], "2")

    def test_apt_periodic(self):
        values = parse_apt_periodic(
            'APT::Periodic::Update-Package-Lists "1";\n'
            'APT::Periodic::Unattended-Upgrade "1";\n'
            '// APT::Periodic::AutocleanInterval "7";\n'
        )
        self.assertEqual(values["Update-Package-Lists"], "1")
        self.assertEqual(values["Unattended-Upgrade"], "1")
        self.assertEqual(len(values), 2)


if __name__ == "__main__":
    unittest.main()
