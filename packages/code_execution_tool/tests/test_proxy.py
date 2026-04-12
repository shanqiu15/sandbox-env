"""Tests for the filtering HTTP/HTTPS CONNECT proxy."""

from __future__ import annotations

import http.client
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from code_execution_tool.proxy import FilteringProxy, start_proxy
from code_execution_tool.network_policy import compile_allowed_domains


class _EchoHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        body = f"hello from {self.headers.get('Host', '')}".encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.fixture
def upstream() -> HTTPServer:
    server = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_startup_teardown_lifecycle() -> None:
    proxy = start_proxy(["example.com"])
    try:
        assert proxy.host == "127.0.0.1"
        assert proxy.port > 0
        # Port is actually listening.
        s = socket.socket()
        s.settimeout(2.0)
        s.connect((proxy.host, proxy.port))
        s.close()
        env = proxy.env
        assert env["HTTP_PROXY"].startswith("http://127.0.0.1:")
        assert "localhost" in env["NO_PROXY"]
    finally:
        proxy.stop()

    # After stop, port should be free / connection refused.
    with pytest.raises(OSError):
        s = socket.socket()
        s.settimeout(1.0)
        s.connect((proxy.host, proxy.port))
        s.close()


def test_allowed_domain_is_forwarded(upstream: HTTPServer) -> None:
    host, port = upstream.server_address
    # Allow the loopback upstream by its literal address.
    proxy = start_proxy([host])
    try:
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        conn.request("GET", f"http://{host}:{port}/hello",
                     headers={"Host": f"{host}:{port}"})
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == 200
        assert b"hello from" in body
    finally:
        proxy.stop()


def test_blocked_domain_returns_403() -> None:
    proxy = start_proxy(["example.com"])
    try:
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        conn.request("GET", "http://notallowed.test/",
                     headers={"Host": "notallowed.test"})
        resp = conn.getresponse()
        assert resp.status == 403
        assert "notallowed.test" in proxy.blocked_hosts
    finally:
        proxy.stop()


def test_connect_tunnel_to_allowed_host(upstream: HTTPServer) -> None:
    host, port = upstream.server_address
    proxy = start_proxy([host])
    try:
        # CONNECT establishes a raw tunnel — send a plain HTTP/1.1 request
        # through it to the (plain HTTP) upstream. We're exercising the
        # tunnel bytes, not TLS.
        s = socket.create_connection((proxy.host, proxy.port), timeout=5)
        s.sendall(
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n\r\n".encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(4096)
            if not chunk:
                break
            head += chunk
        assert head.startswith(b"HTTP/1.1 200"), head

        s.sendall(
            f"GET /x HTTP/1.1\r\nHost: {host}:{port}\r\n"
            "Connection: close\r\n\r\n".encode()
        )
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        assert b"200 OK" in data
        assert b"hello from" in data
        s.close()
    finally:
        proxy.stop()


def test_connect_tunnel_to_blocked_host_is_rejected() -> None:
    proxy = start_proxy(["example.com"])
    try:
        s = socket.create_connection((proxy.host, proxy.port), timeout=5)
        s.sendall(
            b"CONNECT blocked.test:443 HTTP/1.1\r\n"
            b"Host: blocked.test:443\r\n\r\n"
        )
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(4096)
            if not chunk:
                break
            head += chunk
        assert head.startswith(b"HTTP/1.1 403"), head
        s.close()
        assert "blocked.test" in proxy.blocked_hosts
    finally:
        proxy.stop()
