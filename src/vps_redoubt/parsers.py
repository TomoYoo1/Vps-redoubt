"""Parsers for Linux configuration files.

Every parser is a pure function over text so it can be tested against fixture
strings without touching a real host. Loaders that need several files take a
:class:`~vps_redoubt.context.Context`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .context import Context


# ---------------------------------------------------------------------------
# OpenSSH server configuration
# ---------------------------------------------------------------------------

# Accepts "Keyword value", "Keyword = value" and "Keyword=value".
_SSHD_LINE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$")


def parse_sshd_text(text: str) -> List[Tuple[str, str]]:
    """Return ``(key, value)`` pairs in file order.

    OpenSSH uses the first obtained value for each keyword, so callers must
    keep file order and ignore later duplicates. ``Match`` starts a
    conditional block; everything after it is not global configuration and
    is therefore skipped.
    """
    entries: List[Tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _SSHD_LINE_RE.match(line)
        if not match:
            continue
        key = match.group(1).lower()
        if key == "match":
            break
        value = match.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        if value:
            entries.append((key, value))
    return entries


def load_sshd_effective(ctx: Context) -> Optional[dict]:
    """Resolve the effective global ``sshd_config``, following ``Include``.

    Returns ``None`` when ``/etc/ssh/sshd_config`` does not exist. Includes are
    expanded in place, mirroring how sshd reads them, and the first value
    seen for a keyword wins.
    """
    main = ctx.read_text("/etc/ssh/sshd_config")
    if main is None:
        return None

    effective: dict = {}

    def process(text: str, depth: int) -> None:
        for key, value in parse_sshd_text(text):
            if key == "include" and depth < 4:
                for token in value.split():
                    pattern = token if token.startswith("/") else "/etc/ssh/" + token
                    for included_path in ctx.glob_abs(pattern):
                        if not included_path.is_file():
                            continue
                        included = ctx.read_path(included_path)
                        if included is not None:
                            process(included, depth + 1)
            elif key not in effective:
                effective[key] = value

    process(main, 0)
    return effective


# ---------------------------------------------------------------------------
# Account databases
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PasswdEntry:
    name: str
    uid: int
    gid: int
    home: str
    shell: str


def parse_passwd(text: str) -> List[PasswdEntry]:
    entries: List[PasswdEntry] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 7:
            continue
        try:
            uid = int(fields[2])
            gid = int(fields[3])
        except ValueError:
            continue
        entries.append(PasswdEntry(fields[0], uid, gid, fields[5], fields[6]))
    return entries


def parse_shadow_hashes(text: str) -> dict:
    """Map account name to its password field (``""`` means no password)."""
    hashes: dict = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        fields = line.split(":")
        if len(fields) >= 2:
            hashes[fields[0]] = fields[1]
    return hashes


# ---------------------------------------------------------------------------
# sudoers
# ---------------------------------------------------------------------------

_NOPASSWD_RE = re.compile(r"\bNOPASSWD\s*:")


def find_nopasswd_rules(text: str) -> List[str]:
    """Return logical sudoers lines that grant password-less sudo."""
    logical: List[str] = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if buffer:
            line = buffer + line.lstrip()
            buffer = ""
        if line.endswith("\\"):
            buffer = line[:-1] + " "
            continue
        logical.append(line)
    if buffer:
        logical.append(buffer)

    rules: List[str] = []
    for line in logical:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code = stripped.split(" #", 1)[0].strip()
        if _NOPASSWD_RE.search(code):
            rules.append(" ".join(code.split()))
    return rules


# ---------------------------------------------------------------------------
# sysctl
# ---------------------------------------------------------------------------

def parse_sysctl_text(text: str) -> dict:
    """Parse ``key = value`` lines, normalising ``/`` separators and ``-``."""
    values: dict = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lstrip("-").replace("/", ".")
        value = value.strip()
        if key and value:
            values[key] = value
    return values


# ---------------------------------------------------------------------------
# APT periodic settings
# ---------------------------------------------------------------------------

_APT_PERIODIC_RE = re.compile(r'^\s*APT::Periodic::([A-Za-z0-9-]+)\s+"?([^";]+)"?\s*;')


def parse_apt_periodic(text: str) -> dict:
    """Extract ``APT::Periodic::*`` settings from an apt.conf.d fragment."""
    values: dict = {}
    for line in text.splitlines():
        match = _APT_PERIODIC_RE.match(line)
        if match:
            values[match.group(1)] = match.group(2).strip()
    return values
