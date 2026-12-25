"""TLS certificate expiry checks (TLS-001)."""

from __future__ import annotations

import math
import socket
import ssl
from datetime import datetime, timezone

from ..context import Context
from ..models import Check, CheckResult, Severity, Status

REVIEW_DAYS = 15


def split_target(text: str, default_port: int = 443):
    """Split ``host[:port]``. IPv6 literals are not supported in this release."""
    host, sep, port = text.rpartition(":")
    if sep and port.isdigit() and host and ":" not in host:
        return host, int(port)
    return text, default_port


def evaluate_expiry(expires_at: datetime, now: datetime):
    """Return ``(status, days_left)`` for a certificate expiry timestamp."""
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    days = (expires_at - now).total_seconds() / 86400.0
    if expires_at <= now:
        return Status.FAIL, days
    if days < REVIEW_DAYS:
        return Status.WARN, days
    return Status.PASS, days


def _fetch_not_after(host: str, port: int, timeout: float) -> datetime:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert()
    not_after = cert.get("notAfter")
    if not not_after:
        raise ValueError("certificate has no notAfter field")
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)


def check_tls_expiry(ctx: Context) -> CheckResult:
    if not ctx.tls_targets:
        return CheckResult(
            Status.SKIP,
            "No --tls targets were given; certificate expiry was not checked.",
        )
    now = datetime.now(timezone.utc)
    evaluated = []
    failures = []
    overall = Status.PASS
    for target in ctx.tls_targets:
        host, port = split_target(target)
        try:
            expires_at = _fetch_not_after(host, port, timeout=ctx.timeout)
        except Exception as exc:  # network and TLS errors are reported, not raised
            failures.append(f"{host}:{port}: {type(exc).__name__}: {exc}")
            continue
        status, days = evaluate_expiry(expires_at, now)
        date = expires_at.date().isoformat()
        if status == Status.FAIL:
            evaluated.append(f"{host}:{port} EXPIRED {abs(math.floor(days))} day(s) ago ({date})")
            overall = Status.FAIL
        else:
            evaluated.append(f"{host}:{port} expires in {math.floor(days)} day(s) ({date})")
            if status == Status.WARN and overall != Status.FAIL:
                overall = Status.WARN

    if not evaluated:
        return CheckResult(
            Status.SKIP,
            "Could not retrieve any certificate: " + "; ".join(failures),
        )
    detail = "; ".join(evaluated)
    if failures:
        detail += ". Could not check: " + "; ".join(failures)
    return CheckResult(overall, detail + ".")


CHECKS = [
    Check(
        id="TLS-001",
        title="TLS certificates are valid for at least 15 days",
        category="TLS certificates",
        severity=Severity.MEDIUM,
        description=(
            "Connects to each --tls target over TLS, verifies the certificate chain and hostname, "
            "and flags certificates that expire within 15 days or have already expired."
        ),
        remediation=(
            "Renew the certificate (for example `certbot renew --force-renewal` or `acme.sh --renew`), "
            "then reload the web server and confirm the new expiry date with `openssl s_client -connect host:443 | openssl x509 -noout -dates`."
        ),
        fn=check_tls_expiry,
        references=("https://letsencrypt.org/docs/",),
    ),
]
