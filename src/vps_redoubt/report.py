"""Rendering an :class:`AuditResult` as text, Markdown or JSON."""

from __future__ import annotations

import json
import textwrap
from datetime import datetime, timezone
from typing import Any, List

from .models import AuditResult, Finding, Status

STATUS_LABELS = {
    Status.PASS: "PASS",
    Status.FAIL: "FAIL",
    Status.WARN: "WARN",
    Status.SKIP: "SKIP",
}

_COLORS = {
    Status.PASS: "\033[32m",
    Status.FAIL: "\033[31m",
    Status.WARN: "\033[33m",
    Status.SKIP: "\033[2m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _paint(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def _host_line(result: AuditResult) -> str:
    host = result.host
    kernel = f"{host.get('system', 'unknown')} {host.get('release', '')}".strip()
    os_name = host.get("os")
    return f"{os_name} ({kernel})" if os_name else kernel


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def build_payload(result: AuditResult) -> dict:
    counts = result.counts
    return {
        "tool": {"name": "vps-redoubt", "version": result.version},
        "generated_at": _iso(result.generated_at),
        "host": result.host,
        "root": result.root,
        "score": result.score,
        "grade": result.grade,
        "summary": {
            "total": len(result.findings),
            "pass": counts["pass"],
            "warn": counts["warn"],
            "fail": counts["fail"],
            "skip": counts["skip"],
        },
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity.value,
                "status": f.status.value,
                "detail": f.detail,
                "remediation": f.remediation,
                "references": list(f.references),
            }
            for f in result.findings
        ],
    }


def render_json(result: AuditResult) -> str:
    return json.dumps(build_payload(result), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Plain text
# ---------------------------------------------------------------------------

def _wrapped(lines: List[str], text: str, indent: str, hang: int = 0, width: int = 88) -> None:
    subsequent = indent + " " * hang
    paragraphs = text.splitlines() or [""]
    for paragraph in paragraphs:
        wrapped = textwrap.wrap(
            paragraph,
            width=width,
            initial_indent=indent,
            subsequent_indent=subsequent,
        )
        lines.extend(wrapped or [indent.rstrip()])


def render_text(result: AuditResult, color: bool = False) -> str:
    counts = result.counts
    lines: List[str] = []
    lines.append(_paint(f"vps-redoubt {result.version} - read-only security audit", _BOLD, color))
    lines.append(f"Host: {_host_line(result)} | root: {result.root}")
    lines.append(f"Generated: {_iso(result.generated_at)}")
    if result.score is None:
        lines.append("Score: n/a (no checks could be evaluated)")
    else:
        lines.append(_paint(f"Score: {result.score}/100 (grade {result.grade})", _BOLD, color))
    lines.append(
        f"Summary: {counts['pass']} pass, {counts['warn']} warn, "
        f"{counts['fail']} fail, {counts['skip']} skip"
    )

    categories: List[str] = []
    for finding in result.findings:
        if finding.category not in categories:
            categories.append(finding.category)
    id_width = max((len(f.id) for f in result.findings), default=6)
    sev_width = max((len(f.severity.value) for f in result.findings), default=8)

    for category in categories:
        lines.append("")
        lines.append(_paint(category, _BOLD, color))
        for finding in result.findings:
            if finding.category != category:
                continue
            tag = f"[{STATUS_LABELS[finding.status]}]"
            colored_tag = _paint(tag, _COLORS[finding.status], color)
            lines.append(
                f"  {colored_tag} {finding.id.ljust(id_width)}  "
                f"{finding.severity.value.ljust(sev_width)}  {finding.title}"
            )
            if finding.status == Status.PASS:
                continue
            if finding.detail:
                _wrapped(lines, finding.detail, " " * 9)
            if finding.remediation:
                _wrapped(lines, "Fix: " + finding.remediation, " " * 9, hang=5)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def _md_cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def render_markdown(result: AuditResult) -> str:
    counts = result.counts
    lines: List[str] = ["# vps-redoubt audit report", ""]
    if result.score is None:
        lines.append("- **Score:** n/a (no checks could be evaluated)")
    else:
        lines.append(f"- **Score:** {result.score}/100 (grade {result.grade})")
    lines.append(f"- **Host:** {_host_line(result)}")
    lines.append(f"- **Root:** `{result.root}`")
    lines.append(f"- **Generated:** {_iso(result.generated_at)}")
    lines.append(
        "- **Summary:** "
        f"{counts['pass']} passed, {counts['warn']} warnings, "
        f"{counts['fail']} failed, {counts['skip']} skipped"
    )
    lines += ["", "## Findings", "", "| Check | Severity | Status | Finding |", "| --- | --- | --- | --- |"]
    for finding in result.findings:
        check_cell = f"`{finding.id}` {_md_cell(finding.title)}"
        detail = _md_cell(finding.detail) if finding.detail else ""
        lines.append(
            f"| {check_cell} | {finding.severity.value} | "
            f"{STATUS_LABELS[finding.status]} | {detail} |"
        )

    attention = [f for f in result.findings if f.status in (Status.FAIL, Status.WARN)]
    if attention:
        lines += ["", "## Remediation", ""]
        for finding in attention:
            lines.append(
                f"### {finding.id}: {finding.title} "
                f"({STATUS_LABELS[finding.status]}, {finding.severity.value})"
            )
            lines.append("")
            if finding.detail:
                lines.append(finding.detail)
                lines.append("")
            if finding.remediation:
                lines.append(f"**Suggested fix:** {finding.remediation}")
                lines.append("")
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines) + "\n"
