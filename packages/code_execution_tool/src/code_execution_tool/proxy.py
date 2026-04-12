"""Minimal stdlib-only HTTP/HTTPS CONNECT filtering proxy.

The proxy binds ``127.0.0.1:<ephemeral>`` and accepts both plain HTTP
requests and HTTPS ``CONNECT`` tunnels. Each inbound connection's target
host is checked against a :class:`~code_execution_tool.network_policy.DomainMatcher`;
non-matching hosts receive ``403 Forbidden`` and the connection is
closed. Matching hosts are forwarded transparently.
"""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from code_execution_tool.content_scanner import Finding, scan_text
from code_execution_tool.network_policy import DomainMatcher, compile_allowed_domains

_BUFFER = 65536
_CONNECT_TIMEOUT = 10.0
_IDLE_TIMEOUT = 120.0


@dataclass
class FilteringProxy:
    """Host-side filtering proxy.

    Instances are single-use: call :meth:`start` once, then
    :meth:`stop` to tear down. ``host``/``port`` are populated after
    ``start`` returns.
    """

    matcher: DomainMatcher
    host: str = "127.0.0.1"
    port: int = 0
    scan_mode: str = "warn"  # "off" | "warn" | "block"
    scan_allowlist: list[str] = field(default_factory=list)
    _server: Optional[socket.socket] = None
    _thread: Optional[threading.Thread] = None
    _stop_flag: threading.Event = field(default_factory=threading.Event)
    blocked_hosts: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    _findings_lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, 0))
        server.listen(16)
        server.settimeout(0.5)
        self.host, self.port = server.getsockname()[:2]
        self._server = server
        self._thread = threading.Thread(
            target=self._serve_forever,
            name="sandbox-proxy",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_flag.set()
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def env(self) -> dict[str, str]:
        """Environment variables to inject into child processes."""
        url = f"http://{self.address}"
        return {
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "http_proxy": url,
            "https_proxy": url,
            "NO_PROXY": "localhost,127.0.0.1",
            "no_proxy": "localhost,127.0.0.1",
        }

    def _scan_and_maybe_block(self, text: str, *, origin: str) -> bool:
        """Run the content scanner; record findings; return True if this
        request should be blocked (scan_mode='block' and verdict='dangerous').
        """
        if self.scan_mode == "off":
            return False
        result = scan_text(text, origin=origin, allowlist=self.scan_allowlist)
        if result.findings:
            with self._findings_lock:
                self.findings.extend(result.findings)
        if self.scan_mode == "block" and result.verdict == "dangerous":
            return True
        return False

    # --- internals ---

    def _serve_forever(self) -> None:
        server = self._server
        if server is None:
            return
        while not self._stop_flag.is_set():
            try:
                client, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            t = threading.Thread(
                target=self._handle_client,
                args=(client,),
                daemon=True,
            )
            t.start()

    def _handle_client(self, client: socket.socket) -> None:
        try:
            client.settimeout(_IDLE_TIMEOUT)
            header_buf = _read_until_headers(client)
            if not header_buf:
                return
            first_line, _, rest = header_buf.partition(b"\r\n")
            try:
                parts = first_line.decode("iso-8859-1").split(" ", 2)
            except Exception:
                _send(client, b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            if len(parts) < 3:
                _send(client, b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            method, target, _version = parts

            if method.upper() == "CONNECT":
                self._handle_connect(client, target)
            else:
                self._handle_http(client, method, target, rest, header_buf)
        except Exception:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _handle_connect(self, client: socket.socket, target: str) -> None:
        host, _, port_s = target.partition(":")
        try:
            port = int(port_s) if port_s else 443
        except ValueError:
            _send(client, b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        if not self.matcher.match(host):
            self.blocked_hosts.append(host)
            _send(
                client,
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n",
            )
            return

        if self._scan_and_maybe_block(
            f"CONNECT {host}:{port}", origin=f"proxy:{host}"
        ):
            self.blocked_hosts.append(host)
            _send(
                client,
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n",
            )
            return

        try:
            upstream = socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT)
        except OSError:
            _send(client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        _send(client, b"HTTP/1.1 200 Connection Established\r\n\r\n")
        _tunnel(client, upstream)

    def _handle_http(
        self,
        client: socket.socket,
        method: str,
        target: str,
        rest: bytes,
        header_buf: bytes,
    ) -> None:
        split = urlsplit(target)
        host = split.hostname or ""
        port = split.port or 80
        if not host:
            # Fall back to the Host: header.
            host = _extract_host_header(rest) or ""
        if not self.matcher.match(host):
            self.blocked_hosts.append(host)
            _send(
                client,
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n",
            )
            return

        # Scan the HTTP request line + headers + up to 64KiB of body.
        scan_blob = header_buf.decode("iso-8859-1", errors="replace")
        if self._scan_and_maybe_block(scan_blob, origin=f"proxy:{host}"):
            self.blocked_hosts.append(host)
            _send(
                client,
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n",
            )
            return

        path = split.path or "/"
        if split.query:
            path += "?" + split.query
        new_first = f"{method} {path} HTTP/1.1\r\n".encode("iso-8859-1")
        forwarded = new_first + rest

        try:
            upstream = socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT)
        except OSError:
            _send(client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        try:
            upstream.sendall(forwarded)
            _tunnel(client, upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass


def _read_until_headers(sock: socket.socket) -> bytes:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        try:
            chunk = sock.recv(_BUFFER)
        except (socket.timeout, OSError):
            return bytes(buf)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > 65536:
            break
    return bytes(buf)


def _send(sock: socket.socket, data: bytes) -> None:
    try:
        sock.sendall(data)
    except OSError:
        pass


def _tunnel(a: socket.socket, b: socket.socket) -> None:
    def pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                try:
                    data = src.recv(_BUFFER)
                except (socket.timeout, OSError):
                    return
                if not data:
                    return
                try:
                    dst.sendall(data)
                except OSError:
                    return
        finally:
            try:
                src.shutdown(socket.SHUT_RD)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=pipe, args=(a, b), daemon=True)
    t2 = threading.Thread(target=pipe, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


def _extract_host_header(header_block: bytes) -> str | None:
    for line in header_block.split(b"\r\n"):
        if line.lower().startswith(b"host:"):
            value = line.split(b":", 1)[1].strip().decode("iso-8859-1")
            # Strip port if present
            if value.count(":") == 1:
                value = value.rsplit(":", 1)[0]
            return value
    return None


def start_proxy(
    allowed_domains: list[str],
    *,
    scan_mode: str = "warn",
    scan_allowlist: list[str] | None = None,
) -> FilteringProxy:
    """Convenience: compile matcher and start a proxy."""
    matcher = compile_allowed_domains(allowed_domains)
    proxy = FilteringProxy(
        matcher=matcher,
        scan_mode=scan_mode,
        scan_allowlist=list(scan_allowlist or []),
    )
    proxy.start()
    return proxy
