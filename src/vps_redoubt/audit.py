"""Run every check and assemble an :class:`AuditResult`."""

from __future__ import annotations

import platform
from datetime import datetime, timezone
from typing import Iterable, Optional

from . import __version__
from .checks import CHECKS
from .context import Context
from .models import AuditResult, Check, CheckResult, Finding, Status
from .scoring import compute_score


def _os_pretty_name(ctx: Context) -> str:
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        text = ctx.read_text(path)
        if not text:
            continue
        for line in text.splitlines():
            if line.startswith("PRETTY_NAME="):
                value = line.split("=", 1)[1].strip().strip('"')
                if value:
                    return value
    return ""


def collect_host_info(ctx: Context) -> dict:
    info = {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "root": str(ctx.root),
    }
    os_name = _os_pretty_name(ctx)
    if os_name:
        info["os"] = os_name
    return info


def run_audit(
    ctx: Context,
    checks: Iterable[Check] = CHECKS,
    now: Optional[datetime] = None,
) -> AuditResult:
    findings = []
    for check in checks:
        try:
            outcome = check.fn(ctx)
        except Exception as exc:  # one broken check must never abort the audit
            outcome = CheckResult(
                Status.SKIP,
                f"internal error while running check: {type(exc).__name__}: {exc}",
            )
        remediation = check.remediation if outcome.status in (Status.FAIL, Status.WARN) else ""
        findings.append(
            Finding(
                id=check.id,
                title=check.title,
                category=check.category,
                severity=check.severity,
                status=outcome.status,
                detail=outcome.detail,
                remediation=remediation,
                references=check.references,
            )
        )
    score, grade = compute_score(findings)
    return AuditResult(
        findings=tuple(findings),
        score=score,
        grade=grade,
        generated_at=now or datetime.now(timezone.utc),
        root=str(ctx.root),
        host=collect_host_info(ctx),
        version=__version__,
    )
