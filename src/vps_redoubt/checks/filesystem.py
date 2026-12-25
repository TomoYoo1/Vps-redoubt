"""Permission checks for credentials and SSH key material (FS-001 .. FS-004)."""

from __future__ import annotations

from ..context import Context
from ..models import Check, CheckResult, Severity, Status
from ..parsers import parse_passwd


def _abs(ctx: Context, path) -> str:
    """Convert a real path under ``ctx.root`` back to its logical absolute path."""
    return "/" + path.relative_to(ctx.root).as_posix()


def check_shadow_permissions(ctx: Context) -> CheckResult:
    if not ctx.exists("/etc/shadow"):
        return CheckResult(Status.SKIP, "/etc/shadow not found.")
    mode = ctx.mode("/etc/shadow")
    if mode is None:
        return CheckResult(Status.SKIP, "File permission bits are unavailable on this platform.")
    problems = []
    if mode & 0o004:
        problems.append("world-readable")
    if mode & 0o022:
        problems.append("writable by group or others")
    if problems:
        return CheckResult(
            Status.FAIL,
            f"/etc/shadow has mode {mode:04o} ({', '.join(problems)}); password hashes may be exposed or tampered with.",
        )
    return CheckResult(Status.PASS, f"/etc/shadow has mode {mode:04o}.")


def check_account_database_permissions(ctx: Context) -> CheckResult:
    targets = ["/etc/passwd", "/etc/group"]
    present = [target for target in targets if ctx.exists(target)]
    if not present:
        return CheckResult(Status.SKIP, "Neither /etc/passwd nor /etc/group was found.")
    bad = []
    checked = 0
    for target in present:
        mode = ctx.mode(target)
        if mode is None:
            continue
        checked += 1
        if mode & 0o022:
            bad.append(f"{target} ({mode:04o})")
    if checked == 0:
        return CheckResult(Status.SKIP, "File permission bits are unavailable on this platform.")
    if bad:
        return CheckResult(
            Status.FAIL,
            "Writable by group or others: " + ", ".join(bad) + "; local users could add accounts or change group membership.",
        )
    return CheckResult(
        Status.PASS,
        "Not writable by group or others: " + ", ".join(present) + ".",
    )


def check_ssh_host_key_permissions(ctx: Context) -> CheckResult:
    keys = [path for path in ctx.glob_abs("/etc/ssh/ssh_host_*_key") if path.is_file()]
    if not keys:
        return CheckResult(Status.SKIP, "No SSH host private keys found under /etc/ssh.")
    bad = []
    checked = 0
    for path in keys:
        mode = ctx.mode(_abs(ctx, path))
        if mode is None:
            continue
        checked += 1
        if mode & 0o077:
            bad.append(f"{path.name} ({mode:04o})")
    if checked == 0:
        return CheckResult(Status.SKIP, "File permission bits are unavailable on this platform.")
    if bad:
        return CheckResult(
            Status.FAIL,
            "Host private keys accessible to group or others: " + ", ".join(bad) + ".",
        )
    return CheckResult(Status.PASS, f"{checked} host private key(s) are readable only by their owner.")


def _authorized_keys_files(ctx: Context):
    candidates = list(ctx.glob_abs("/root/.ssh/authorized_keys"))
    candidates += list(ctx.glob_abs("/home/*/.ssh/authorized_keys"))
    return [path for path in candidates if path.is_file()]


def check_authorized_keys_permissions(ctx: Context) -> CheckResult:
    files = _authorized_keys_files(ctx)
    if not files:
        return CheckResult(Status.SKIP, "No authorized_keys files found under /root or /home.")
    passwd_text = ctx.read_text("/etc/passwd")
    home_dirs = {}
    if passwd_text:
        for entry in parse_passwd(passwd_text):
            if entry.home:
                home_dirs[entry.home.rstrip("/")] = entry.name

    bad = []
    checked = 0
    for path in files:
        file_mode = ctx.mode(_abs(ctx, path))
        dir_mode = ctx.mode(_abs(ctx, path.parent))
        if file_mode is None or dir_mode is None:
            continue
        checked += 1
        issues = []
        if file_mode & 0o022:
            issues.append(f"file mode {file_mode:04o}")
        if dir_mode & 0o022:
            issues.append(f".ssh directory mode {dir_mode:04o}")
        if issues:
            logical = _abs(ctx, path)
            rel = logical[len("/home/"):] if logical.startswith("/home/") else None
            owner = ""
            if rel and "/" in rel:
                owner = home_dirs.get("/home/" + rel.split("/", 1)[0], "")
            label = f"{logical} ({owner + ': ' if owner else ''}{'; '.join(issues)})"
            bad.append(label)
    if checked == 0:
        return CheckResult(Status.SKIP, "File permission bits are unavailable on this platform.")
    if bad:
        return CheckResult(
            Status.FAIL,
            "Writable by group or others, so another local user could add SSH keys: " + "; ".join(bad) + ".",
        )
    return CheckResult(
        Status.PASS,
        f"{checked} authorized_keys file(s) and their .ssh directories are not writable by group or others.",
    )


CHECKS = [
    Check(
        id="FS-001",
        title="/etc/shadow is protected from other users",
        category="File permissions",
        severity=Severity.CRITICAL,
        description="Checks that /etc/shadow is not world-readable and not writable by group or others.",
        remediation=(
            "Run `chown root:shadow /etc/shadow && chmod 640 /etc/shadow` "
            "(use `chown root:root` where no shadow group exists)."
        ),
        fn=check_shadow_permissions,
        references=("https://man7.org/linux/man-pages/man5/shadow.5.html",),
    ),
    Check(
        id="FS-002",
        title="Account databases are not writable by other users",
        category="File permissions",
        severity=Severity.CRITICAL,
        description="Checks /etc/passwd and /etc/group for group or world write permission.",
        remediation="Run `chown root:root /etc/passwd /etc/group && chmod 644 /etc/passwd /etc/group`.",
        fn=check_account_database_permissions,
        references=("https://man7.org/linux/man-pages/man5/passwd.5.html",),
    ),
    Check(
        id="FS-003",
        title="SSH host private keys are not accessible to other users",
        category="File permissions",
        severity=Severity.HIGH,
        description="Ensures /etc/ssh/ssh_host_*_key files are not readable or writable by group or others.",
        remediation="Run `chmod 600 /etc/ssh/ssh_host_*_key` (leave the matching `.pub` files readable).",
        fn=check_ssh_host_key_permissions,
        references=("https://man.openbsd.org/sshd#FILES",),
    ),
    Check(
        id="FS-004",
        title="SSH authorized_keys files are not writable by other users",
        category="File permissions",
        severity=Severity.HIGH,
        description="Checks authorized_keys and its .ssh directory under /root and /home for group or world write permission.",
        remediation=(
            "For each listed account run `chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys`. "
            "Also confirm the home directory itself is not group- or world-writable."
        ),
        fn=check_authorized_keys_permissions,
        references=("https://man.openbsd.org/sshd#Authorized_keys_File",),
    ),
]
