import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from vps_redoubt.checks import tls
from vps_redoubt.context import Context
from vps_redoubt.models import Status

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


class ExpiryTests(unittest.TestCase):
    def test_far_future_passes(self):
        status, days = tls.evaluate_expiry(NOW + timedelta(days=30), NOW)
        self.assertEqual(status, Status.PASS)
        self.assertAlmostEqual(days, 30.0, places=3)

    def test_within_review_window_warns(self):
        status, days = tls.evaluate_expiry(NOW + timedelta(days=10), NOW)
        self.assertEqual(status, Status.WARN)
        self.assertAlmostEqual(days, 10.0, places=3)

    def test_exactly_fifteen_days_passes(self):
        status, _ = tls.evaluate_expiry(NOW + timedelta(days=15), NOW)
        self.assertEqual(status, Status.PASS)

    def test_expired_fails(self):
        status, days = tls.evaluate_expiry(NOW - timedelta(days=2), NOW)
        self.assertEqual(status, Status.FAIL)
        self.assertLess(days, 0)

    def test_naive_datetimes_are_treated_as_utc(self):
        status, _ = tls.evaluate_expiry((NOW + timedelta(days=30)).replace(tzinfo=None), NOW.replace(tzinfo=None))
        self.assertEqual(status, Status.PASS)


class TargetTests(unittest.TestCase):
    def test_default_port(self):
        self.assertEqual(tls.split_target("example.com"), ("example.com", 443))

    def test_explicit_port(self):
        self.assertEqual(tls.split_target("example.com:8443"), ("example.com", 8443))


class NoTargetsTests(unittest.TestCase):
    def test_without_targets_check_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(root=Path(tmp))
            outcome = tls.check_tls_expiry(ctx)
        self.assertEqual(outcome.status, Status.SKIP)
        self.assertIn("--tls", outcome.detail)


if __name__ == "__main__":
    unittest.main()
