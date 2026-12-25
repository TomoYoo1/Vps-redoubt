"""Kernel hardening parameters (SYS-001, SYS-002)."""

from __future__ import annotations

from typing import Optional, Tuple

from ..context import Context
from ..models import Check, CheckResult, Severity, Status
from ..parsers import parse_sysctl_text


def _sysctl_value(ctx: Context, key: str) -> Tuple[Optional[str], str]:
    """Return ``(value, source)`` from the runtime kernel or sysctl files."""
    result = ctx.run(["sysctl", "-n", key])
    if result is not None and result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip(), "runtime kernel value"

    paths = [path for path in ctx.glob_abs("/etc/sysctl.d/*.conf") if path.is_file()]
    main_conf = ctx.path("/etc/sysctl.conf")
    if main_conf.is_file():
        paths.append(main_conf)
    merged: dict = {}
    for path in paths:
        text = ctx.read_path(path)
        if text is not None:
            merged.update(parse_sysctl_text(text))
    if key in merged:
        return merged[key], "sysctl configuration files (not verified at runtime)"
    return None, ""


def check_syn_cookies(ctx: Context) -> CheckResult:
    value, source = _sysctl_value(ctx, "net.ipv4.tcp_syncookies")
    if value is None:
        return CheckResult(
            Status.SKIP,
            "Could not determine net.ipv4.tcp_syncookies (probe failed and no sysctl config entry was found).",
        )
    token = value.split()[0]
    if token == "1":
        return CheckResult(Status.PASS, f"net.ipv4.tcp_syncookies = 1 (from {source}).")
    if token == "0":
        return CheckResult(
            Status.FAIL,
            f"net.ipv4.tcp_syncookies = 0 (from {source}); the host is more exposed to SYN flood exhaustion.",
        )
    return CheckResult(Status.WARN, f"Unexpected net.ipv4.tcp_syncookies value '{value}' (from {source}).")


def check_aslr(ctx: Context) -> CheckResult:
    value, source = _sysctl_value(ctx, "kernel.randomize_va_space")
    if value is None:
        return CheckResult(
            Status.SKIP,
            "Could not determine kernel.randomize_va_space (probe failed and no sysctl config entry was found).",
        )
    token = value.split()[0]
    if token == "2":
        return CheckResult(Status.PASS, f"kernel.randomize_va_space = 2 (from {source}).")
    if token == "0":
        return CheckResult(
            Status.FAIL,
            f"kernel.randomize_va_space = 0 (from {source}); address space layout randomisation is disabled.",
        )
    return CheckResult(
        Status.WARN,
        f"kernel.randomize_va_space = {token} (from {source}); full randomisation is recommended.",
    )


CHECKS = [
    Check(
        id="SYS-001",
        title="TCP SYN cookies are enabled",
        category="Kernel hardening",
        severity=Severity.MEDIUM,
        description="Reads net.ipv4.tcp_syncookies from the running kernel, falling back to sysctl configuration files.",
        remediation=(
            "Run `sysctl -w net.ipv4.tcp_syncookies=1` and persist it in /etc/sysctl.d/99-hardening.conf, "
            "then apply with `sysctl --system`."
        ),
        fn=check_syn_cookies,
        references=("https://docs.kernel.org/networking/ip-sysctl.html",),
    ),
    Check(
        id="SYS-002",
        title="Address space layout randomisation is fully enabled",
        category="Kernel hardening",
        severity=Severity.LOW,
        description="Reads kernel.randomize_va_space from the running kernel, falling back to sysctl configuration files.",
        remediation=(
            "Run `sysctl -w kernel.randomize_va_space=2` and persist it in /etc/sysctl.d/99-hardening.conf."
        ),
        fn=check_aslr,
        references=("https://docs.kernel.org/admin-guide/sysctl/kernel.html",),
    ),
]
