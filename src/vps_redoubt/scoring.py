"""Turn findings into a 0-100 score and a letter grade."""

from __future__ import annotations

import math
from typing import Iterable, Optional, Tuple

from .models import SEVERITY_WEIGHTS, Finding, Status


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def compute_score(findings: Iterable[Finding]) -> Tuple[Optional[int], str]:
    """Return ``(score, grade)``.

    Skipped checks are not scored. A failed check removes its full severity
    weight from 100; a warning removes half of it. When nothing could be
    evaluated the score is ``None`` and the grade is ``N/A``.
    """
    evaluated = 0
    deducted = 0.0
    for finding in findings:
        if finding.status == Status.SKIP:
            continue
        evaluated += 1
        weight = SEVERITY_WEIGHTS[finding.severity]
        if finding.status == Status.FAIL:
            deducted += weight
        elif finding.status == Status.WARN:
            deducted += weight / 2.0
    if evaluated == 0:
        return None, "N/A"
    score = max(0, int(math.floor(100.0 - deducted + 0.5)))
    return score, grade_for(score)
