import unittest

from vps_redoubt.models import Finding, Severity, Status
from vps_redoubt.scoring import compute_score, grade_for


def finding(severity, status):
    return Finding(
        id="TEST-001",
        title="test",
        category="Test",
        severity=severity,
        status=status,
        detail="",
    )


class ScoringTests(unittest.TestCase):
    def test_all_pass_is_100(self):
        score, grade = compute_score([finding(Severity.CRITICAL, Status.PASS)] * 5)
        self.assertEqual((score, grade), (100, "A"))

    def test_skipped_checks_do_not_count(self):
        findings = [finding(Severity.CRITICAL, Status.PASS), finding(Severity.CRITICAL, Status.SKIP)]
        self.assertEqual(compute_score(findings), (100, "A"))

    def test_nothing_evaluated_has_no_score(self):
        self.assertEqual(compute_score([finding(Severity.HIGH, Status.SKIP)]), (None, "N/A"))
        self.assertEqual(compute_score([]), (None, "N/A"))

    def test_fail_removes_full_weight(self):
        self.assertEqual(compute_score([finding(Severity.HIGH, Status.FAIL)]), (90, "A"))
        self.assertEqual(compute_score([finding(Severity.CRITICAL, Status.FAIL)]), (80, "B"))
        self.assertEqual(compute_score([finding(Severity.MEDIUM, Status.FAIL)]), (95, "A"))
        self.assertEqual(compute_score([finding(Severity.LOW, Status.FAIL)]), (98, "A"))

    def test_warn_removes_half_weight(self):
        self.assertEqual(compute_score([finding(Severity.MEDIUM, Status.WARN)]), (98, "A"))
        self.assertEqual(compute_score([finding(Severity.LOW, Status.WARN)]), (99, "A"))
        self.assertEqual(compute_score([finding(Severity.HIGH, Status.WARN)]), (95, "A"))

    def test_info_findings_never_affect_score(self):
        self.assertEqual(compute_score([finding(Severity.INFO, Status.FAIL), finding(Severity.INFO, Status.WARN)]), (100, "A"))

    def test_score_never_goes_below_zero(self):
        findings = [finding(Severity.CRITICAL, Status.FAIL)] * 8
        self.assertEqual(compute_score(findings), (0, "F"))

    def test_grade_boundaries(self):
        self.assertEqual(grade_for(100), "A")
        self.assertEqual(grade_for(90), "A")
        self.assertEqual(grade_for(89), "B")
        self.assertEqual(grade_for(80), "B")
        self.assertEqual(grade_for(79), "C")
        self.assertEqual(grade_for(70), "C")
        self.assertEqual(grade_for(69), "D")
        self.assertEqual(grade_for(60), "D")
        self.assertEqual(grade_for(59), "F")
        self.assertEqual(grade_for(0), "F")

    def test_combination(self):
        findings = [
            finding(Severity.CRITICAL, Status.FAIL),  # -20
            finding(Severity.HIGH, Status.FAIL),      # -10
            finding(Severity.MEDIUM, Status.WARN),    # -2.5
            finding(Severity.LOW, Status.WARN),       # -1
            finding(Severity.HIGH, Status.PASS),
        ]
        # 100 - 33.5 = 66.5 -> 67 (rounded up at .5)
        self.assertEqual(compute_score(findings), (67, "D"))


if __name__ == "__main__":
    unittest.main()
