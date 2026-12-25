"""Automatic updates and pending reboots (UPD-001, UPD-002)."""

from __future__ import annotations

from typing import Optional

from ..context import Context
from ..models import Check, CheckResult, Severity, Status
from ..parsers import parse_apt_periodic


def _apt_periodic(ctx: Context) -> Optional[dict]:
    if not ctx.is_dir("/etc/apt"):
        return None
    merged: dict = {}
    for path in ctx.glob_abs("/etc/apt/apt.conf.d/*"):
        if not path.is_file():
            continue
        text = ctx.read_path(path)
        if text is None:
            continue
        # Files are visited in lexical order, so later fragments win.
        merged.update(parse_apt_periodic(text))
    return merged


def check_unattended_upgrades(ctx: Context) -> CheckResult:
    periodic = _apt_periodic(ctx)
    if periodic is None:
        return CheckResult(
            Status.SKIP,
            "/etc/apt not found; automatic updates were only evaluated for APT-based systems.",
        )
    auto = periodic.get("Unattended-Upgrade", "0").strip()
    lists = periodic.get("Update-Package-Lists", "0").strip()
    if auto == "1" and lists == "1":
        return CheckResult(
            Status.PASS,
            "APT::Periodic::Unattended-Upgrade and Update-Package-Lists are both enabled in /etc/apt/apt.conf.d.",
        )
    if auto == "1":
        return CheckResult(
            Status.WARN,
            f"Unattended-Upgrade is enabled but Update-Package-Lists is '{lists}'; "
            "security updates may run against stale package lists.",
        )
    return CheckResult(
        Status.FAIL,
        f"APT::Periodic::Unattended-Upgrade is '{auto}' (expected '1'); "
        "security updates may not be installed automatically.",
    )


def check_pending_reboot(ctx: Context) -> CheckResult:
    if not ctx.exists("/run") and not ctx.exists("/var/run"):
        return CheckResult(
            Status.SKIP,
            "Neither /run nor /var/run exists, so the pending-reboot marker could not be evaluated.",
        )
    for marker in ("/var/run/reboot-required", "/run/reboot-required"):
        if not ctx.exists(marker):
            continue
        packages = ctx.read_text("/var/run/reboot-required.pkgs") or ""
        names = [line.strip() for line in packages.splitlines() if line.strip()]
        extra = ""
        if names:
            shown = ", ".join(names[:5])
            if len(names) > 5:
                shown += f", +{len(names) - 5} more"
            extra = f" Triggered by: {shown}."
        return CheckResult(
            Status.WARN,
            f"A reboot is pending: {marker} exists.{extra} Running services still use the old kernel or libraries.",
        )
    return CheckResult(Status.PASS, "No pending-reboot marker found.")


CHECKS = [
    Check(
        id="UPD-001",
        title="Unattended security updates are enabled",
        category="Automatic updates",
        severity=Severity.MEDIUM,
        description="Reads APT periodic settings for unattended upgrades and package list refreshes.",
        remediation=(
            "Install and enable unattended-upgrades (`apt install unattended-upgrades`), then make sure "
            "/etc/apt/apt.conf.d/20auto-upgrades contains `APT::Periodic::Update-Package-Lists \"1\";` "
            "and `APT::Periodic::Unattended-Upgrade \"1\";`."
        ),
        fn=check_unattended_upgrades,
        references=("https://wiki.debian.org/UnattendedUpgrades",),
    ),
    Check(
        id="UPD-002",
        title="No system restart is pending",
        category="Automatic updates",
        severity=Severity.LOW,
        description="Checks for /var/run/reboot-required, which Ubuntu and Debian set after kernel or core library updates.",
        remediation=(
            "Schedule a reboot during a maintenance window (after confirming you can log back in) so the "
            "new kernel and libraries take effect. On Ubuntu you can check why with `cat /var/run/reboot-required.pkgs`."
        ),
        fn=check_pending_reboot,
        references=("https://manpages.ubuntu.com/manpages/noble/man8/needrestart.8.html",),
    ),
]
