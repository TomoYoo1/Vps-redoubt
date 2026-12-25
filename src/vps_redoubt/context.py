"""Inspection context: read-only file access and guarded command probes."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

from .models import CommandResult

Runner = Callable[[list], Optional[CommandResult]]


class Context:
    """Everything a check needs in order to inspect one host.

    ``root`` lets the whole audit run against a prepared directory tree
    (handy for tests and for auditing a mounted snapshot). Probes are only
    executed for real when auditing the live Linux host; otherwise the
    caller may inject a ``run`` callable.
    """

    def __init__(
        self,
        root: Union[str, Path] = "/",
        run: Optional[Runner] = None,
        tls_targets: Iterable[str] = (),
        timeout: float = 5.0,
    ) -> None:
        self.root = Path(root)
        self.tls_targets = tuple(tls_targets)
        self.timeout = timeout
        self._runner = run
        self._cache = {}

    @property
    def is_live_linux(self) -> bool:
        """True only when auditing the running Linux host as root ``/``."""
        return sys.platform.startswith("linux") and str(self.root) in ("/", "\\")

    def path(self, abspath: str) -> Path:
        """Map an absolute POSIX path onto the inspected root."""
        return self.root / abspath.lstrip("/")

    def read_path(self, path: Path) -> Optional[str]:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def read_text(self, abspath: str) -> Optional[str]:
        return self.read_path(self.path(abspath))

    def exists(self, abspath: str) -> bool:
        return self.path(abspath).exists()

    def is_dir(self, abspath: str) -> bool:
        return self.path(abspath).is_dir()

    def glob_abs(self, pattern: str) -> list:
        """Glob an absolute pattern relative to ``root``; returns sorted paths."""
        rel = pattern.lstrip("/")
        try:
            return sorted(self.root.glob(rel))
        except (OSError, ValueError):
            return []

    def mode(self, abspath: str) -> Optional[int]:
        """Permission bits for a file, or ``None`` when unavailable."""
        if os.name != "posix":
            return None
        try:
            return stat.S_IMODE(os.stat(self.path(abspath)).st_mode)
        except OSError:
            return None

    def run(self, args: list, timeout: Optional[float] = None) -> Optional[CommandResult]:
        """Run a read-only probe; return ``None`` when it is unavailable."""
        if self._runner is not None:
            return self._runner(list(args))
        if not self.is_live_linux:
            return None
        try:
            proc = subprocess.run(
                args,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout or self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return CommandResult(tuple(args), proc.returncode, proc.stdout or "", proc.stderr or "")

    def cache(self, key: str, factory: Callable[[], object]) -> object:
        """Memoise expensive parses for the lifetime of one audit."""
        if key not in self._cache:
            self._cache[key] = factory()
        return self._cache[key]
