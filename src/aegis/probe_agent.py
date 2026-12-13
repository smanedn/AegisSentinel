"""Lightweight remote probe agent for VLANs without a trunk port to the main sensor."""

from __future__ import annotations

import hmac
import io
import json
import logging
import ssl
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from aegis import worker
from aegis.config import ConfigError

log = logging.getLogger(__name__)

_MAX_TASK_BYTES = 512 * 1024


class _AgentHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], token: str) -> None:
        self.token = token
        super().__init__(server_address, _AgentHandler)


class _AgentHandler(BaseHTTPRequestHandler):
    server: _AgentHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        log.debug("probe-agent: " + format, *args)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        candidate = auth[7:].strip()
        return hmac.compare_digest(candidate, self.server.token)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "role": "probe-agent"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/task":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not self._authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
            return
        if length <= 0 or length > _MAX_TASK_BYTES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid request body size"})
            return
        try:
            task = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid JSON: {exc}"})
            return
        if not isinstance(task, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "task must be a JSON object"})
            return

        try:
            result = worker.execute(task)
            self._send_json(HTTPStatus.OK, {"ok": True, "result": result})
        except Exception as exc:  # noqa: BLE001 - report worker failure to coordinator
            self._send_json(
                HTTPStatus.OK,
                {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
            )


class _InMemorySocket:
    def __init__(self, req_bytes: bytes) -> None:
        self._in = io.BytesIO(req_bytes)
        self.out = io.BytesIO()

    def makefile(self, mode: str, buffering: int = -1) -> io.BytesIO:
        return self._in if "r" in mode else self.out

    def sendall(self, data: bytes) -> None:
        self.out.write(data)


class ProbeAgentServer:
    """HTTP(S) worker endpoint executing ``aegis.worker`` tasks for a remote VLAN."""

    def __init__(
        self,
        bind: str = "127.0.0.1",
        port: int = 8099,
        token: str = "",
        *,
        tls_cert: Path | None = None,
        tls_key: Path | None = None,
    ) -> None:
        if not token or not token.strip():
            raise ConfigError("probe-agent requires a non-empty authentication token")
        if bool(tls_cert) != bool(tls_key):
            raise ConfigError("probe-agent requires both tls_cert and tls_key when TLS is enabled")
        self._httpd = _AgentHTTPServer((bind, port), token.strip())
        self._serving = False
        self._thread: threading.Thread | None = None
        if tls_cert is not None and tls_key is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            try:
                ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
            except OSError as exc:
                self._httpd.server_close()
                raise ConfigError(f"cannot load probe-agent TLS cert/key: {exc}") from exc
            self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = {"Host": "localhost", **(headers or {})}
        if body is not None:
            hdrs.setdefault("Content-Length", str(len(body)))
        lines = [f"{method} {path} HTTP/1.1", *(f"{k}: {v}" for k, v in hdrs.items()), "", ""]
        raw_req = "\r\n".join(lines).encode("utf-8") + (body or b"")
        sock = _InMemorySocket(raw_req)
        _AgentHandler(sock, ("127.0.0.1", 12345), self._httpd)  # type: ignore[arg-type]
        head_bytes, _, resp_body = sock.out.getvalue().partition(b"\r\n\r\n")
        head_lines = head_bytes.decode("iso-8859-1").split("\r\n")
        status_code = int(head_lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        return status_code, resp_headers, resp_body

    def serve_forever(self) -> None:
        self._serving = True
        try:
            self._httpd.serve_forever()
        finally:
            self._serving = False

    def start_background(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self.serve_forever, name="aegis-probe-agent", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        if self._serving or self._thread is not None:
            self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
