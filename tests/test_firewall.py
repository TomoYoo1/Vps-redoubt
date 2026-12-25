import re
import tempfile
import unittest
from pathlib import Path

from tests.helpers import make_runner, result, write
from vps_redoubt.checks import firewall
from vps_redoubt.context import Context
from vps_redoubt.models import Status


def ctx_with(table, files=None):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, content in (files or {}).items():
        write(root, rel, content)
    return tmp, Context(root=root, run=make_runner(table))


class FirewallTests(unittest.TestCase):
    def test_ufw_active(self):
        tmp, ctx = ctx_with({("ufw", "status"): result(["ufw", "status"], 0, "Status: active\n")})
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("ufw", outcome.detail)

    def test_firewalld_active(self):
        tmp, ctx = ctx_with(
            {("systemctl", "is-active", "firewalld"): result(["systemctl"], 0, "active\n")}
        )
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("firewalld", outcome.detail)

    def test_nftables_rules_pass(self):
        ruleset = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
        tmp, ctx = ctx_with({("nft", "list", "ruleset"): result(["nft"], 0, ruleset)})
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("nftables", outcome.detail)

    def test_iptables_rules_pass(self):
        rules = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
        tmp, ctx = ctx_with({("iptables", "-S"): result(["iptables"], 0, rules)})
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("iptables", outcome.detail)

    def test_only_default_policies_count_as_no_rules(self):
        default = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
        tmp, ctx = ctx_with({("iptables", "-S"): result(["iptables"], 0, default)})
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)

    def test_inactive_firewall_fails(self):
        table = {
            ("ufw", "status"): result(["ufw"], 0, "Status: inactive\n"),
            ("systemctl", "is-active", "firewalld"): result(["systemctl"], 3, "inactive\n"),
        }
        tmp, ctx = ctx_with(table)
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("ufw: inactive", outcome.detail)

    def test_no_probe_and_no_static_hint_is_skipped(self):
        tmp, ctx = ctx_with({})
        try:
            self.assertEqual(firewall.check_firewall(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()

    def test_static_ufw_config_is_used_only_without_probes(self):
        tmp, ctx = ctx_with({}, {"/etc/ufw/ufw.conf": 'ENABLED="yes"\n'})
        try:
            outcome = firewall.check_firewall(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("static", outcome.detail)

    def test_failed_runtime_probe_does_not_claim_firewall_is_absent(self):
        # exit 127 means the command could not run; it is not evidence of absence.
        table = {("nft", "list", "ruleset"): result(["nft"], 127, "", "not found")}
        tmp, ctx = ctx_with(table)
        try:
            self.assertEqual(firewall.check_firewall(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
