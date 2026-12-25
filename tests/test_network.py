import tempfile
import unittest
from pathlib import Path

from tests.helpers import SS_WEAK, make_runner, result, write
from vps_redoubt.checks import network
from vps_redoubt.context import Context
from vps_redoubt.models import Status

SS_CMD = ("ss", "-tulpn")


def ctx_with(table, files=None):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for rel, content in (files or {}).items():
        write(root, rel, content)
    return tmp, Context(root=root, run=make_runner(table))


class SsParsingTests(unittest.TestCase):
    def test_parses_tcp_udp_and_ipv6(self):
        listeners = network.parse_ss_output(SS_WEAK)
        self.assertEqual(len(listeners), 4)
        redis = listeners[1]
        self.assertEqual((redis.proto, redis.address, redis.port, redis.process), ("tcp", "0.0.0.0", 6379, "redis-server"))
        mariadb = listeners[2]
        self.assertEqual((mariadb.address, mariadb.port), ("::", 3306))
        self.assertTrue(mariadb.is_public)
        local_only = listeners[3]
        self.assertEqual((local_only.address, local_only.port), ("127.0.0.1", 8080))
        self.assertFalse(local_only.is_public)

    def test_udp_scoped_address_is_parsed(self):
        text = "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=4,fd=5))\n"
        listeners = network.parse_ss_output(text)
        self.assertEqual(listeners[0].address, "127.0.0.53")
        self.assertEqual(listeners[0].port, 53)
        self.assertEqual(listeners[0].process, "systemd-resolve")
        self.assertFalse(listeners[0].is_public)

    def test_header_only_output_has_no_listeners(self):
        header = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        self.assertEqual(network.parse_ss_output(header), [])


class PublicServiceTests(unittest.TestCase):
    def test_risky_public_ports_fail(self):
        tmp, ctx = ctx_with({SS_CMD: result(list(SS_CMD), 0, SS_WEAK)})
        try:
            outcome = network.check_public_services(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("redis-server", outcome.detail)
        self.assertIn("0.0.0.0:6379", outcome.detail)
        self.assertIn("mariadbd", outcome.detail)
        self.assertIn("[::]:3306", outcome.detail)
        self.assertNotIn("node", outcome.detail)

    def test_localhost_risky_port_passes(self):
        output = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=9,fd=6))\n'
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=3))\n'
        )
        tmp, ctx = ctx_with({SS_CMD: result(list(SS_CMD), 0, output)})
        try:
            outcome = network.check_public_services(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("1 public listener", outcome.detail)

    def test_missing_ss_is_skipped(self):
        tmp, ctx = ctx_with({})
        try:
            self.assertEqual(network.check_public_services(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()

    def test_failed_ss_is_skipped(self):
        tmp, ctx = ctx_with({SS_CMD: result(list(SS_CMD), 1, "", "permission denied")})
        try:
            outcome = network.check_public_services(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.SKIP)
        self.assertIn("permission denied", outcome.detail)


class DockerDaemonTests(unittest.TestCase):
    def test_plain_tcp_host_fails(self):
        payload = '{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]}'
        tmp, ctx = ctx_with({}, {"/etc/docker/daemon.json": payload})
        try:
            outcome = network.check_docker_plain_tcp(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.FAIL)
        self.assertIn("tcp://0.0.0.0:2375", outcome.detail)

    def test_tls_enabled_passes(self):
        payload = '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true, "tlscacert": "/x/ca.pem"}'
        tmp, ctx = ctx_with({}, {"/etc/docker/daemon.json": payload})
        try:
            outcome = network.check_docker_plain_tcp(ctx)
        finally:
            tmp.cleanup()
        self.assertEqual(outcome.status, Status.PASS)
        self.assertIn("TLS", outcome.detail)

    def test_unix_socket_only_passes(self):
        tmp, ctx = ctx_with({}, {"/etc/docker/daemon.json": '{"hosts": ["unix:///var/run/docker.sock"]}'})
        try:
            self.assertEqual(network.check_docker_plain_tcp(ctx).status, Status.PASS)
        finally:
            tmp.cleanup()

    def test_missing_file_is_skipped(self):
        tmp, ctx = ctx_with({})
        try:
            self.assertEqual(network.check_docker_plain_tcp(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()

    def test_invalid_json_is_skipped(self):
        tmp, ctx = ctx_with({}, {"/etc/docker/daemon.json": "{not json"})
        try:
            self.assertEqual(network.check_docker_plain_tcp(ctx).status, Status.SKIP)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
