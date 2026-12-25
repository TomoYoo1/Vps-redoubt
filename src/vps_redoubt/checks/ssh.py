"""OpenSSH server configuration checks (SSH-001 .. SSH-006)."""

from __future__ import annotations

from ..context import Context
from ..models import Check, CheckResult, Severity, Status
from ..parsers import load_sshd_effective

CATEGORY = "SSH"

# OpenSSH defaults for the keywords we evaluate (man sshd_config).
DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "pubkeyauthentication": "yes",
}


def _config(ctx: Context):
    return ctx.cache("sshd_effective", lambda: load_sshd_effective(ctx))


def _missing() -> CheckResult:
    return CheckResult(
        Status.SKIP,
        "/etc/ssh/sshd_config not found; SSH checks were not evaluated.",
    )


def _value(cfg: dict, key: str) -> str:
    return str(cfg.get(key, DEFAULTS[key])).strip()


def check_root_login(ctx: Context) -> CheckResult:
    cfg = _config(ctx)
    if cfg is None:
        return _missing()
    value = _value(cfg, "permitrootlogin").lower()
    if value == "no":
        return CheckResult(Status.PASS, "PermitRootLogin no")
    if value in ("prohibit-password", "without-password", "forced-commands-only"):
        return CheckResult(
            Status.WARN,
            f"PermitRootLogin is '{value}': root can still log in with an SSH key. "
            "Set it to 'no' once a non-root sudo user has working keys.",
        )
    if value == "yes":
        return CheckResult(
            Status.FAIL,
            "PermitRootLogin is 'yes': root may log in over SSH with a password.",
        )
    return CheckResult(Status.WARN, f"Unrecognised PermitRootLogin value '{value}'.")


def check_password_auth(ctx: Context) -> CheckResult:
    cfg = _config(ctx)
    if cfg is None:
        return _missing()
    value = _value(cfg, "passwordauthentication").lower()
    if value == "no":
        return CheckResult(Status.PASS, "PasswordAuthentication no")
    if value == "yes":
        return CheckResult(
            Status.FAIL,
            "PasswordAuthentication is 'yes'; accounts can be attacked by password guessing.",
        )
    return CheckResult(Status.WARN, f"Unrecognised PasswordAuthentication value '{value}'.")


def check_empty_passwords(ctx: Context) -> CheckResult:
    cfg = _config(ctx)
    if cfg is None:
        return _missing()
    value = _value(cfg, "permitemptypasswords").lower()
    if value == "no":
        return CheckResult(Status.PASS, "PermitEmptyPasswords no")
    return CheckResult(
        Status.FAIL,
        "PermitEmptyPasswords is 'yes'; accounts without a password can log in over SSH.",
    )


def check_max_auth_tries(ctx: Context) -> CheckResult:
    cfg = _config(ctx)
    if cfg is None:
        return _missing()
    raw = _value(cfg, "maxauthtries")
    try:
        tries = int(raw)
    except ValueError:
        return CheckResult(Status.WARN, f"MaxAuthTries '{raw}' is not an integer.")
    if tries <= 4:
        return CheckResult(Status.PASS, f"MaxAuthTries {tries}")
    return CheckResult(
        Status.WARN,
        f"MaxAuthTries is {tries}; values above 4 allow more authentication attempts per connection.",
    )


def check_x11_forwarding(ctx: Context) -> CheckResult:
    cfg = _config(ctx)
    if cfg is None:
        return _missing()
    value = _value(cfg, "x11forwarding").lower()
    if value == "no":
        return CheckResult(Status.PASS, "X11Forwarding no")
    return CheckResult(Status.WARN, "X11Forwarding is 'yes' and widens the SSH attack surface.")


def check_pubkey_auth(ctx: Context) -> CheckResult:
    cfg = _config(ctx)
    if cfg is None:
        return _missing()
    value = _value(cfg, "pubkeyauthentication").lower()
    if value == "yes":
        return CheckResult(Status.PASS, "PubkeyAuthentication yes")
    return CheckResult(
        Status.FAIL,
        f"PubkeyAuthentication is '{value}'; key-based login is disabled.",
    )


CHECKS = [
    Check(
        id="SSH-001",
        title="SSH root login is disabled",
        category=CATEGORY,
        severity=Severity.HIGH,
        description="Validates PermitRootLogin in the effective sshd configuration.",
        remediation=(
            "Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a drop-in under "
            "/etc/ssh/sshd_config.d/), run `sshd -t`, reload sshd, and keep a second "
            "sudo-capable session open until you confirm you can still log in."
        ),
        fn=check_root_login,
        references=("https://man.openbsd.org/sshd_config#PermitRootLogin",),
    ),
    Check(
        id="SSH-002",
        title="SSH password authentication is disabled",
        category=CATEGORY,
        severity=Severity.HIGH,
        description="Validates PasswordAuthentication in the effective sshd configuration.",
        remediation=(
            "Set `PasswordAuthentication no` (and usually `KbdInteractiveAuthentication no`) "
            "after confirming key-based login works for every user who needs SSH."
        ),
        fn=check_password_auth,
        references=("https://man.openbsd.org/sshd_config#PasswordAuthentication",),
    ),
    Check(
        id="SSH-003",
        title="Empty SSH passwords are rejected",
        category=CATEGORY,
        severity=Severity.HIGH,
        description="Validates PermitEmptyPasswords in the effective sshd configuration.",
        remediation=(
            "Set `PermitEmptyPasswords no` and lock any account that should not have a password (`passwd -l <user>`)."
        ),
        fn=check_empty_passwords,
        references=("https://man.openbsd.org/sshd_config#PermitEmptyPasswords",),
    ),
    Check(
        id="SSH-004",
        title="SSH MaxAuthTries is limited to 4 or fewer",
        category=CATEGORY,
        severity=Severity.MEDIUM,
        description="Validates MaxAuthTries, the number of authentication attempts allowed per connection.",
        remediation="Set `MaxAuthTries 4` (or lower) in /etc/ssh/sshd_config, then run `sshd -t` and reload sshd.",
        fn=check_max_auth_tries,
        references=("https://man.openbsd.org/sshd_config#MaxAuthTries",),
    ),
    Check(
        id="SSH-005",
        title="SSH X11 forwarding is disabled",
        category=CATEGORY,
        severity=Severity.LOW,
        description="Validates X11Forwarding in the effective sshd configuration.",
        remediation="Set `X11Forwarding no` unless you actively use X11 forwarding over SSH.",
        fn=check_x11_forwarding,
        references=("https://man.openbsd.org/sshd_config#X11Forwarding",),
    ),
    Check(
        id="SSH-006",
        title="SSH public key authentication is enabled",
        category=CATEGORY,
        severity=Severity.HIGH,
        description="Validates PubkeyAuthentication in the effective sshd configuration.",
        remediation="Set `PubkeyAuthentication yes` and prefer keys over passwords.",
        fn=check_pubkey_auth,
        references=("https://man.openbsd.org/sshd_config#PubkeyAuthentication",),
    ),
]
