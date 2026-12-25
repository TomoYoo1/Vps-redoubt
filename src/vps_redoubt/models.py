"""Core data types shared by checks, scoring and reporters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, Callable, Optional

if TYPE_CHECKING:
    from .context import Context


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"
    SKIP = "skip"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Points removed from a perfect score of 100 when a check fails.
# A warning removes half of the weight.
SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 20.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}


@dataclass(frozen=True)
class CommandResult:
    """Result of a read-only probe command."""

    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str = ""


@dataclass(frozen=True)
class CheckResult:
    """What a single check observed."""

    status: Status
    detail: str = ""


@dataclass(frozen=True)
class Check:
    """A registered check: metadata plus the function that evaluates it."""

    id: str
    title: str
    category: str
    severity: Severity
    description: str
    remediation: str
    fn: Callable[["Context"], CheckResult]
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """A check result enriched with the check metadata, ready for a report."""

    id: str
    title: str
    category: str
    severity: Severity
    status: Status
    detail: str
    remediation: str = ""
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditResult:
    """The complete outcome of one audit run."""

    findings: tuple[Finding, ...]
    score: Optional[int]
    grade: str
    generated_at: datetime
    root: str
    host: dict
    version: str

    @property
    def counts(self) -> dict:
        counts = {status.value: 0 for status in Status}
        for finding in self.findings:
            counts[finding.status.value] += 1
        return counts
