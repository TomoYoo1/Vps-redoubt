"""Host firewall detection (FW-001)."""

from __future__ import annotations

import re
from typing import Optional, Tuple

from ..context import Context
from ..models import Check, CheckResult, Severity, Status


def _has_nft_rules(output: str) -> bool:
    return any(line.strip().startswith("chain ") for line in output.splitlines())


def _has_iptables_rules(output: str) -> bool:
    return any(line.strip().startswith(("-A ", "-N ")) for line in output.splitlines())


def _detect_firewall(ctx: Context) -> Tuple[Optional[bool], str]:
    """Return ``(is_active, evidence)``; ``None`` means inconclusive."""
    evidence = []
    probed = False

    ufw = ctx.run(["ufw", "status"])
    if ufw is not None:
        if "Status: active" in ufw.stdout:
            return True, "ufw reports 'Status: active'."
        if "Status: inactive" in ufw.stdout:
            probed = True
            evidence.append("ufw: inactive")

    firewalld = ctx.run(["systemctl", "is-active", "firewalld"])
    if firewalld is not None:
        state = firewalld.stdout.strip()
        if state == "active":
            return True, "firewalld is active."
        if state in ("inactive", "failed"):
            probed = True
            evidence.append(f"firewalld: {state}")

    nft = ctx.run(["nft", "list", "ruleset"])
    if nft is not None and nft.returncode == 0:
        probed = True
        if _has_nft_rules(nft.stdout):
            return True, "nftables ruleset is loaded."
        evidence.append("nftables: no rules")

    iptables = ctx.run(["iptables", "-S"])
    if iptables is not None and iptables.returncode == 0:
        probed = True
        if _has_iptables_rules(iptables.stdout):
            return True, "iptables rules are present."
        evidence.append("iptables: no rules")

    if probed:
        return False, "; ".join(evidence) if evidence else "firewall tools report no active rules"

    # No usable runtime probes (for example auditing a mounted snapshot).
    # Fall back to a static hint only when it is unambiguous.
    ufw_conf = ctx.read_text("/etc/ufw/ufw.conf") or ""
    if re.search(r'^\s*ENABLED\s*=\s*"?yes"?\s*$', ufw_conf, re.MULTILINE):
        return True, "ufw is marked enabled in /etc/ufw/ufw.conf (static check; runtime status not verified)."
    return None, ""


def check_firewall(ctx: Context) -> CheckResult:
    active, evidence = _detect_firewall(ctx)
    if active is True:
        return CheckResult(Status.PASS, evidence)
    if active is False:
        return CheckResult(
            Status.FAIL,
            f"No active host firewall detected ({evidence}).",
        )
    return CheckResult(
        Status.SKIP,
        "Could not determine the firewall state: no ufw, firewalld, nftables or iptables probe is available.",
    )


CHECKS = [
    Check(
        id="FW-001",
        title="A host firewall is active",
        category="Host firewall",
        severity=Severity.HIGH,
        description=(
            "Probes ufw, firewalld, nftables and iptables for an active ruleset, "
            "falling back to /etc/ufw/ufw.conf only when no probe is available."
        ),
        remediation=(
            "Enable a default-deny inbound firewall and allow only the ports you need. "
            "For example: `ufw default deny incoming && ufw allow OpenSSH && ufw enable`, "
            "then verify with `ufw status verbose` from a second session."
        ),
        fn=check_firewall,
        references=("https://help.ubuntu.com/community/UFW",),
    ),
]
