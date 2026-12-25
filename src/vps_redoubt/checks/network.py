"""Network exposure checks (NET-001, DOCKER-001)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..context import Context
from ..models import Check, CheckResult, Severity, Status

RISKY_PORTS = {
    2375: "Docker Engine API, plain TCP",
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    5984: "CouchDB",
    8500: "Consul",
    2181: "ZooKeeper",
}


@dataclass(frozen=True)
class Listener:
    proto: str
    address: str
    port: int
    process: str

    @property
    def is_public(self) -> bool:
        return self.address in ("0.0.0.0", "::", "*", "")


def _split_host_port(local: str):
    host, sep, port = local.rpartition(":")
    if not sep:
        return local, -1
    try:
        port_number = int(port)
    except ValueError:
        return host, -1
    host = host.strip("[]")
    if "%" in host:
        host = host.split("%", 1)[0]
    return host, port_number


def parse_ss_output(text: str) -> list:
    """Parse ``ss -tulpn`` output into listeners."""
    listeners = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Netid", "State")):
            continue
        tokens = line.split()
        if len(tokens) < 6:
            continue
        proto = tokens[0].lower()
        if not (proto.startswith("tcp") or proto.startswith("udp")):
            continue
        host, port = _split_host_port(tokens[4])
        if port <= 0:
            continue
        tail = " ".join(tokens[6:]) if len(tokens) > 6 else ""
        match = re.search(r'users:\(\("([^"]+)"', tail)
        process = match.group(1) if match else (tail or "unknown")
        listeners.append(Listener(proto, host, port, process))
    return listeners


def _format_address(listener: Listener) -> str:
    if ":" in listener.address:
        return f"[{listener.address}]:{listener.port}"
    return f"{listener.address}:{listener.port}"


def check_public_services(ctx: Context) -> CheckResult:
    result = ctx.run(["ss", "-tulpn"])
    if result is None:
        return CheckResult(Status.SKIP, "The `ss` command is not available; listening sockets were not inspected.")
    if result.returncode != 0:
        reason = result.stderr.strip() or "no error output"
        return CheckResult(Status.SKIP, f"`ss -tulpn` failed (exit {result.returncode}): {reason}")

    listeners = parse_ss_output(result.stdout)
    public = [listener for listener in listeners if listener.is_public]
    risky = [listener for listener in public if listener.port in RISKY_PORTS]
    if risky:
        rows = []
        for listener in risky:
            row = (
                f"{listener.process} {listener.proto} {_format_address(listener)} "
                f"({RISKY_PORTS[listener.port]})"
            )
            if row not in rows:
                rows.append(row)
        shown = "; ".join(rows[:8])
        if len(rows) > 8:
            shown += f"; (+{len(rows) - 8} more)"
        return CheckResult(Status.FAIL, "Publicly reachable high-risk listeners: " + shown + ".")
    return CheckResult(
        Status.PASS,
        f"{len(public)} public listener(s) checked; none is on the high-risk port list.",
    )


def check_docker_plain_tcp(ctx: Context) -> CheckResult:
    text = ctx.read_text("/etc/docker/daemon.json")
    if text is None:
        return CheckResult(
            Status.SKIP,
            "/etc/docker/daemon.json not found (Docker may not be installed or uses default settings).",
        )
    try:
        data = json.loads(text)
    except ValueError as exc:
        return CheckResult(Status.SKIP, f"Could not parse /etc/docker/daemon.json ({exc}).")
    if not isinstance(data, dict):
        return CheckResult(Status.SKIP, "Unexpected structure in /etc/docker/daemon.json.")

    hosts = data.get("hosts") or []
    if isinstance(hosts, str):
        hosts = [hosts]
    tcp_hosts = [item for item in hosts if isinstance(item, str) and item.lower().startswith("tcp://")]
    if not tcp_hosts:
        return CheckResult(Status.PASS, "No TCP socket is configured in /etc/docker/daemon.json.")
    tls_enabled = data.get("tls") is True or data.get("tlsverify") is True
    if tls_enabled:
        return CheckResult(Status.PASS, "Docker TCP socket(s) are configured with TLS: " + ", ".join(tcp_hosts) + ".")
    return CheckResult(
        Status.FAIL,
        "Docker daemon listens on plain TCP without TLS: " + ", ".join(tcp_hosts) + ".",
    )


CHECKS = [
    Check(
        id="NET-001",
        title="No high-risk services are exposed to the public internet",
        category="Network exposure",
        severity=Severity.HIGH,
        description=(
            "Parses `ss -tulpn` and flags wildcard listeners on commonly exposed data services "
            "(Redis, databases, Docker API, Elasticsearch and similar)."
        ),
        remediation=(
            "Bind the service to 127.0.0.1, or block its port with the host firewall and reach it through "
            "an SSH tunnel or a private network. For example, set `bind 127.0.0.1 ::1` in redis.conf and restart Redis."
        ),
        fn=check_public_services,
        references=("https://www.ssh.com/academy/ssh/tunneling",),
    ),
    Check(
        id="DOCKER-001",
        title="Docker daemon is not exposed over plain TCP",
        category="Network exposure",
        severity=Severity.HIGH,
        description="Looks for a tcp:// host in /etc/docker/daemon.json that is configured without TLS.",
        remediation=(
            "Remove the tcp:// entry from the `hosts` array in /etc/docker/daemon.json and keep the local unix socket. "
            "If remote access is required, enable TLS (`tls`, `tlscacert`, `tlscert`, `tlskey`) and restrict the port with a firewall."
        ),
        fn=check_docker_plain_tcp,
        references=("https://docs.docker.com/engine/security/protect-access/",),
    ),
]
