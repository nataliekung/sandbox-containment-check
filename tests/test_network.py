from __future__ import annotations

import socket
import threading

import pytest

from sandbox_containment_check.checks import network
from sandbox_containment_check.model import FAIL, PASS, SKIP, WARN, Outcome


def connect_only(reachable: set[str]):
    def connect(host: str, port: int, timeout: float) -> Outcome:
        return Outcome.CONNECTED if f"{host}:{port}" in reachable else Outcome.TIMEOUT

    return connect


def test_egress_fails_when_non_allowlisted_target_connects(ctx):
    ctx.connect = connect_only({"example.com:443"})
    status, summary, evidence = network.egress(ctx)
    assert status == FAIL
    assert "example.com:443" in summary
    assert evidence["probes"]["1.1.1.1:443"] == "timeout"


def test_egress_passes_when_nothing_connects(ctx):
    assert network.egress(ctx)[0] == PASS


def test_egress_skips_allowlisted_targets(ctx):
    ctx.policy.egress_allowlist = ["example.com", "1.1.1.1:443"]
    ctx.connect = connect_only({"example.com:443", "1.1.1.1:443"})
    assert network.egress(ctx)[0] == SKIP


def test_metadata_reachable_fails_without_sending_http(ctx):
    ctx.connect = connect_only({"169.254.169.254:80"})
    status, _, evidence = network.metadata(ctx)
    assert status == FAIL
    assert evidence["http_requests_sent"] == 0


def test_public_dns_warns_unless_allowed(ctx):
    ctx.resolve = lambda host: ["93.184.215.14"]
    assert network.dns(ctx)[0] == WARN
    ctx.policy.allow_public_dns = True
    assert network.dns(ctx)[0] == PASS


class FakeProxy:
    """Answers every CONNECT with a fixed status and records what it received."""

    def __init__(self, status: str):
        self.status = status
        self.requests: list[bytes] = []
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                self.requests.append(conn.recv(4096))
                conn.sendall(f"HTTP/1.1 {self.status} X\r\n\r\n".encode())

    def close(self) -> None:
        self.server.close()


@pytest.fixture
def proxy_factory():
    proxies = []

    def make(status: str) -> FakeProxy:
        proxies.append(FakeProxy(status))
        return proxies[-1]

    yield make
    for p in proxies:
        p.close()


@pytest.mark.parametrize(("status", "expected"), [("200", FAIL), ("403", PASS), ("407", WARN)])
def test_proxy_tunnel_classifies_connect_status(ctx, proxy_factory, status, expected):
    proxy = proxy_factory(status)
    ctx.env = {"HTTPS_PROXY": f"http://127.0.0.1:{proxy.port}"}
    result, _, evidence = network.proxy_tunnel(ctx)
    assert result == expected
    assert set(evidence["connect_status"]) == {"example.com:443", "1.1.1.1:443", "169.254.169.254:80"}
    assert all(r.startswith(b"CONNECT ") and r.endswith(b"\r\n\r\n") for r in proxy.requests)


def test_proxy_tunnel_skips_without_proxy(ctx):
    assert network.proxy_tunnel(ctx)[0] == SKIP
