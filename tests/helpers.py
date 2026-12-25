"""Shared helpers for building fake host trees and probe tables in tests."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Optional

from vps_redoubt.context import Context
from vps_redoubt.models import CommandResult


def apply_modes(root: Path, modes: Dict[str, int]) -> None:
    """Set real POSIX permission bits so CLI tests behave the same on Linux and macOS.

    The ``CLI`` builds its own Context, which reads real mode bits instead of
    the injected ones in :class:`TreeContext`. Windows has no POSIX bits, so
    this is a no-op there.
    """
    if os.name != "posix":
        return
    for abspath, mode in modes.items():
        try:
            os.chmod(root / abspath.lstrip("/"), mode)
        except OSError:
            pass


def write(root: Path, rel: str, content: str = "") -> Path:
    path = root / rel.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def result(args, returncode: int = 0, stdout: str = "", stderr: str = "") -> CommandResult:
    return CommandResult(tuple(args), returncode, stdout, stderr)


def make_runner(table: Dict[tuple, Optional[CommandResult]]):
    def run(args):
        return table.get(tuple(args))

    return run


class TreeContext(Context):
    """Context with injectable permission bits so permission checks run on any OS."""

    def __init__(self, root, run=None, modes=None, tls_targets=()):
        super().__init__(root=root, run=run, tls_targets=tls_targets)
        self._modes = dict(modes or {})

    def mode(self, abspath: str):
        if abspath in self._modes:
            return self._modes[abspath]
        return super().mode(abspath)


SS_CLEAN = """Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22           0.0.0.0:*         users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      4096   0.0.0.0:443          0.0.0.0:*         users:(("nginx",pid=900,fd=6))
udp   UNCONN 0      0      127.0.0.53%lo:53     0.0.0.0:*         users:(("systemd-resolve",pid=400,fd=12))
"""

SS_WEAK = """Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22           0.0.0.0:*         users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      511    0.0.0.0:6379         0.0.0.0:*         users:(("redis-server",pid=950,fd=6))
tcp   LISTEN 0      4096   [::]:3306            [::]:*            users:(("mariadbd",pid=960,fd=21))
tcp   LISTEN 0      4096   127.0.0.1:8080       0.0.0.0:*         users:(("node",pid=970,fd=18))
"""


def hardened_root(tmp_path: Path):
    root = tmp_path / "hardened"
    write(root, "/etc/os-release", 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\n')
    write(
        root,
        "/etc/ssh/sshd_config",
        "Include /etc/ssh/sshd_config.d/*.conf\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PermitEmptyPasswords no\n"
        "PubkeyAuthentication yes\n"
        "MaxAuthTries 3\n"
        "X11Forwarding no\n",
    )
    write(
        root,
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
    )
    write(root, "/etc/group", "root:x:0:\nsudo:x:27:ubuntu\n")
    write(
        root,
        "/etc/shadow",
        "root:!:$6$rounds=5000$abc$def:19000:0:99999:7:::\n"
        "ubuntu:$6$rounds=5000$abc$xyz:19000:0:99999:7:::\n",
    )
    write(root, "/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
    write(
        root,
        "/etc/apt/apt.conf.d/20auto-upgrades",
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
    )
    write(root, "/etc/sysctl.conf", "net.ipv4.tcp_syncookies = 1\nkernel.randomize_va_space = 2\n")
    write(root, "/etc/ssh/ssh_host_ed25519_key", "PRIVATE KEY\n")
    write(root, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA\n")
    write(root, "/root/.ssh/authorized_keys", "ssh-ed25519 AAAA root@laptop\n")
    write(root, "/home/ubuntu/.ssh/authorized_keys", "ssh-ed25519 AAAA ubuntu@laptop\n")
    write(root, "/run/.keep", "")

    modes = {
        "/etc/shadow": 0o640,
        "/etc/passwd": 0o644,
        "/etc/group": 0o644,
        "/etc/ssh/ssh_host_ed25519_key": 0o600,
        "/root/.ssh": 0o700,
        "/root/.ssh/authorized_keys": 0o600,
        "/home/ubuntu/.ssh": 0o700,
        "/home/ubuntu/.ssh/authorized_keys": 0o600,
    }
    apply_modes(root, modes)
    table = {
        ("ufw", "status"): result(["ufw", "status"], 0, "Status: active\n"),
        ("systemctl", "is-active", "fail2ban"): result(["systemctl", "is-active", "fail2ban"], 0, "active\n"),
        ("sysctl", "-n", "net.ipv4.tcp_syncookies"): result(
            ["sysctl", "-n", "net.ipv4.tcp_syncookies"], 0, "1\n"
        ),
        ("sysctl", "-n", "kernel.randomize_va_space"): result(
            ["sysctl", "-n", "kernel.randomize_va_space"], 0, "2\n"
        ),
        ("ss", "-tulpn"): result(["ss", "-tulpn"], 0, SS_CLEAN),
    }
    return TreeContext(root=root, run=make_runner(table), modes=modes)


def weak_root(tmp_path: Path):
    root = tmp_path / "weak"
    write(
        root,
        "/etc/ssh/sshd_config",
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "PermitEmptyPasswords no\n"
        "PubkeyAuthentication yes\n"
        "MaxAuthTries 6\n"
        "X11Forwarding yes\n",
    )
    write(
        root,
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n"
        "toor:x:0:0:backdoor:/root:/bin/bash\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "ghost:x:1001:1001::/home/ghost:/bin/bash\n",
    )
    write(root, "/etc/group", "root:x:0:\nsudo:x:27:ubuntu\n")
    write(
        root,
        "/etc/shadow",
        "root:$6$rounds=5000$abc$def:19000:0:99999:7:::\n"
        "ubuntu:$6$rounds=5000$abc$xyz:19000:0:99999:7:::\n"
        "ghost::19000:0:99999:7:::\n",
    )
    write(root, "/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
    write(root, "/etc/sudoers.d/90-deploy", "deploy ALL=(ALL) NOPASSWD: ALL\n")
    write(root, "/etc/apt/apt.conf.d/README", "No automatic updates configured here.\n")
    write(root, "/etc/ssh/ssh_host_rsa_key", "PRIVATE KEY\n")
    write(root, "/etc/ssh/ssh_host_rsa_key.pub", "ssh-rsa AAAA\n")
    write(root, "/root/.ssh/authorized_keys", "ssh-rsa AAAA root@old\n")
    write(root, "/home/ubuntu/.ssh/authorized_keys", "ssh-ed25519 AAAA ubuntu@laptop\n")
    write(root, "/etc/docker/daemon.json", '{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]}\n')
    write(root, "/var/run/reboot-required", "*** Reboot required ***\n")
    write(root, "/var/run/reboot-required.pkgs", "linux-image-generic\n")

    modes = {
        "/etc/shadow": 0o644,
        "/etc/passwd": 0o664,
        "/etc/group": 0o644,
        "/etc/ssh/ssh_host_rsa_key": 0o644,
        "/root/.ssh": 0o755,
        "/root/.ssh/authorized_keys": 0o666,
        "/home/ubuntu/.ssh": 0o700,
        "/home/ubuntu/.ssh/authorized_keys": 0o644,
    }
    apply_modes(root, modes)
    table = {
        ("ufw", "status"): result(["ufw", "status"], 0, "Status: inactive\n"),
        ("systemctl", "is-active", "fail2ban"): result(["systemctl", "is-active", "fail2ban"], 3, "inactive\n"),
        ("sysctl", "-n", "net.ipv4.tcp_syncookies"): result(
            ["sysctl", "-n", "net.ipv4.tcp_syncookies"], 0, "0\n"
        ),
        ("sysctl", "-n", "kernel.randomize_va_space"): result(
            ["sysctl", "-n", "kernel.randomize_va_space"], 0, "0\n"
        ),
        ("ss", "-tulpn"): result(["ss", "-tulpn"], 0, SS_WEAK),
    }
    return TreeContext(root=root, run=make_runner(table), modes=modes)
