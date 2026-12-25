"""Local accounts, sudo rules and brute-force protection (USER-*, SUDO-*, AUTH-*)."""

from __future__ import annotations

from ..context import Context
from ..models import Check, CheckResult, Severity, Status
from ..parsers import find_nopasswd_rules, parse_passwd, parse_shadow_hashes


def check_uid_zero(ctx: Context) -> CheckResult:
    text = ctx.read_text("/etc/passwd")
    if text is None:
        return CheckResult(Status.SKIP, "/etc/passwd not found.")
    entries = parse_passwd(text)
    extra = sorted(entry.name for entry in entries if entry.uid == 0 and entry.name != "root")
    if extra:
        return CheckResult(
            Status.FAIL,
            "Non-root accounts with UID 0 (full root privileges): " + ", ".join(extra) + ".",
        )
    return CheckResult(Status.PASS, f"Only 'root' has UID 0 ({len(entries)} accounts checked).")


def check_empty_shadow_passwords(ctx: Context) -> CheckResult:
    text = ctx.read_text("/etc/shadow")
    if text is None:
        return CheckResult(
            Status.SKIP,
            "Cannot read /etc/shadow (run the audit as root to evaluate password hashes).",
        )
    hashes = parse_shadow_hashes(text)
    empty = sorted(name for name, value in hashes.items() if value == "")
    if empty:
        return CheckResult(
            Status.FAIL,
            "Accounts with an empty password field (passwordless login): " + ", ".join(empty) + ".",
        )
    return CheckResult(Status.PASS, f"{len(hashes)} shadow entries checked; none has an empty password.")


def check_sudo_nopasswd(ctx: Context) -> CheckResult:
    files = []
    main = ctx.read_text("/etc/sudoers")
    if main is not None:
        files.append(("/etc/sudoers", main))
    for path in ctx.glob_abs("/etc/sudoers.d/*"):
        if not path.is_file():
            continue
        name = path.name
        # sudo ignores drop-ins whose names contain '.' or end with '~'
        if "." in name or name.endswith("~"):
            continue
        content = ctx.read_path(path)
        if content is not None:
            files.append((f"/etc/sudoers.d/{name}", content))
    if not files:
        return CheckResult(Status.SKIP, "No /etc/sudoers or /etc/sudoers.d files found.")

    rules = []
    for path, content in files:
        for rule in find_nopasswd_rules(content):
            rules.append(f"{path}: {rule}")
    if rules:
        shown = "; ".join(rules[:5])
        if len(rules) > 5:
            shown += f"; (+{len(rules) - 5} more)"
        return CheckResult(
            Status.FAIL,
            f"NOPASSWD sudo rules found ({len(rules)}): {shown}.",
        )
    return CheckResult(Status.PASS, f"{len(files)} sudoers file(s) checked; no NOPASSWD rules.")


def check_fail2ban(ctx: Context) -> CheckResult:
    systemctl = ctx.run(["systemctl", "is-active", "fail2ban"])
    if systemctl is not None and systemctl.returncode == 0 and systemctl.stdout.strip() == "active":
        return CheckResult(Status.PASS, "systemd reports fail2ban is active.")

    client = ctx.run(["fail2ban-client", "ping"])
    if client is not None and client.returncode == 0 and "pong" in client.stdout.lower():
        return CheckResult(Status.PASS, "fail2ban-client answered 'pong'.")

    if systemctl is None and client is None:
        return CheckResult(
            Status.SKIP,
            "Neither systemctl nor fail2ban-client is available to probe fail2ban.",
        )
    return CheckResult(Status.FAIL, "fail2ban does not appear to be installed or running.")


CHECKS = [
    Check(
        id="USER-001",
        title="No extra UID 0 accounts exist",
        category="Accounts and sudo",
        severity=Severity.CRITICAL,
        description="Looks for accounts other than root that share UID 0.",
        remediation=(
            "Give each account its own UID (`usermod -u <new-uid> <user>`) and review how the extra UID 0 account was created."
        ),
        fn=check_uid_zero,
        references=("https://man7.org/linux/man-pages/man5/passwd.5.html",),
    ),
    Check(
        id="USER-002",
        title="No account has an empty password field",
        category="Accounts and sudo",
        severity=Severity.CRITICAL,
        description="Inspects /etc/shadow for accounts whose password field is empty.",
        remediation=(
            "Lock the account (`passwd -l <user>`), or set a strong password, and investigate how an empty hash appeared. "
            "Locked hashes (`!` or `*`) are fine."
        ),
        fn=check_empty_shadow_passwords,
        references=("https://man7.org/linux/man-pages/man5/shadow.5.html",),
    ),
    Check(
        id="SUDO-001",
        title="sudo rules do not grant NOPASSWD",
        category="Accounts and sudo",
        severity=Severity.HIGH,
        description="Scans /etc/sudoers and /etc/sudoers.d for NOPASSWD rules.",
        remediation=(
            "Remove `NOPASSWD:` from the listed rules in /etc/sudoers or /etc/sudoers.d/ "
            "(validate with `visudo -c`). If automation needs passwordless sudo, restrict it "
            "to a single command instead of ALL."
        ),
        fn=check_sudo_nopasswd,
        references=("https://man7.org/linux/man-pages/man5/sudoers.5.html",),
    ),
    Check(
        id="AUTH-001",
        title="fail2ban is active",
        category="Accounts and sudo",
        severity=Severity.LOW,
        description="Checks whether the fail2ban service is running via systemd or fail2ban-client.",
        remediation=(
            "Install fail2ban (`apt install fail2ban` or `dnf install fail2ban`) and enable the sshd jail, "
            "or disable SSH password authentication so brute-force protection matters less."
        ),
        fn=check_fail2ban,
        references=("https://github.com/fail2ban/fail2ban",),
    ),
]
