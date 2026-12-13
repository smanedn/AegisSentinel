"""Stdlib HTTP REST API & embedded dashboard server."""

from __future__ import annotations

import hmac
import io
import ipaddress
import json
import logging
import ssl
import threading
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from aegis.api.dashboard import LOGO_MARK_SVG, render_dashboard
from aegis.config import ConfigError
from aegis.domain import CATEGORIES, DeviceStatus, fmt_ts
from aegis.enrichment.mac import InvalidMac, normalize_mac
from aegis.export import export_devices_csv, render_html_report, render_prometheus_metrics
from aegis.healthcheck import run_healthcheck
from aegis.pipeline import Pipeline
from aegis.segmentation.checker import check_placement

log = logging.getLogger(__name__)

_MAX_BODY_BYTES = 1024 * 1024


def _is_loopback(bind: str) -> bool:
    if bind in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(bind).is_loopback
    except ValueError:
        return False


class _AegisHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], pipeline: Pipeline) -> None:
        self.pipeline = pipeline
        super().__init__(server_address, _RequestHandler)


class _RequestHandler(BaseHTTPRequestHandler):
    server: _AegisHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        log.debug("api: " + format, *args)

    def _send_json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str, headers: dict[str, str] | None = None) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_text(
        self,
        status: int,
        text: str,
        content_type: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length_hdr = self.headers.get("Content-Length", "0")
        try:
            length = int(length_hdr)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValueError("request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("expected JSON object")
        return data

    def _check_auth(self, query: dict[str, list[str]], *, allow_query_token: bool) -> str | None:
        """Return None if authorized, else error message. Returns set-cookie if query token used."""
        token = self.server.pipeline.config.api.token
        if not token:
            return None
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            candidate = auth[7:].strip()
            if hmac.compare_digest(candidate, token):
                return None

        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            cookie = SimpleCookie()
            cookie.load(cookie_hdr)
            morsel = cookie.get("aegis_token")
            if morsel and hmac.compare_digest(morsel.value, token):
                return None

        if allow_query_token and "token" in query and query["token"]:
            if hmac.compare_digest(query["token"][0], token):
                return None

        return "unauthorized"

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/health":
            full = query.get("full", ["0"])[0].lower() in ("1", "true", "yes")
            if full:
                if self._check_auth(query, allow_query_token=False) is not None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                    return
                healthy, items = run_healthcheck(self.server.pipeline.config.source_path)
                self._send_json(
                    HTTPStatus.OK if healthy else HTTPStatus.SERVICE_UNAVAILABLE,
                    {
                        "status": "ok" if healthy else "unhealthy",
                        "healthy": healthy,
                        "checks": [i.to_dict() for i in items],
                    },
                )
                return
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if path == "/favicon.svg":
            body = LOGO_MARK_SVG.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/favicon.svg")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/":
            if self._check_auth(query, allow_query_token=True) is not None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
            extra_headers: dict[str, str] = {}
            token = self.server.pipeline.config.api.token
            if token and "token" in query and query["token"] and hmac.compare_digest(query["token"][0], token):
                extra_headers["Set-Cookie"] = f"aegis_token={token}; HttpOnly; SameSite=Strict; Path=/"
            self._send_html(HTTPStatus.OK, render_dashboard(), headers=extra_headers)
            return

        if self._check_auth(query, allow_query_token=False) is not None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        store = self.server.pipeline.store

        if path == "/api/summary":
            devices = store.list_devices()
            alerts = store.list_alerts(unacknowledged_only=True, limit=1000)
            latest_seg = store.latest_seg_run()
            self._send_json(
                HTTPStatus.OK,
                {
                    "devices_total": len(devices),
                    "devices_new": sum(1 for d in devices if d.status == DeviceStatus.NEW),
                    "alerts_unacked": len(alerts),
                    "latest_seg_violations": latest_seg.violations if latest_seg else None,
                },
            )
            return

        if path == "/api/devices":
            zone = query.get("zone", [None])[0]
            status_raw = query.get("status", [None])[0]
            status = None
            if status_raw:
                try:
                    status = DeviceStatus(status_raw)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid status {status_raw!r}"})
                    return
            devices = store.list_devices(zone=zone, status=status)
            self._send_json(HTTPStatus.OK, {"devices": [d.to_dict() for d in devices]})
            return

        if path.startswith("/api/devices/"):
            raw_mac = urllib.parse.unquote(path[len("/api/devices/"):])
            try:
                mac = normalize_mac(raw_mac)
            except InvalidMac:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid MAC {raw_mac!r}"})
                return
            dev = store.get_device(mac)
            if dev is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "device not found"})
                return
            svcs = [
                {
                    "kind": s.kind,
                    "name": s.name,
                    "port": s.port,
                    "txt": s.txt,
                    "hostname": s.hostname,
                    "instance": s.instance,
                }
                for s in store.services_for(mac)
            ]
            obs = [
                {
                    "ip": o.ip,
                    "zone": o.zone,
                    "vlan": o.vlan,
                    "source": o.source.value,
                    "ts": fmt_ts(o.ts),
                }
                for o in store.observations_for(mac, limit=20)
            ]
            self._send_json(
                HTTPStatus.OK,
                {"device": dev.to_dict(), "services": svcs, "observations": obs},
            )
            return

        if path == "/api/alerts":
            unacked = query.get("unacked", ["false"])[0].lower() in ("1", "true", "yes")
            try:
                limit = min(500, max(1, int(query.get("limit", ["100"])[0])))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid limit"})
                return
            raw_mac = query.get("mac", [None])[0]
            mac_filter: str | None = None
            if raw_mac:
                try:
                    mac_filter = normalize_mac(raw_mac)
                except InvalidMac:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid MAC {raw_mac!r}"})
                    return
            alerts = store.list_alerts(unacknowledged_only=unacked, limit=limit, mac=mac_filter)
            self._send_json(HTTPStatus.OK, {"alerts": [a.to_dict() for a in alerts]})
            return

        if path == "/api/segmentation/latest":
            run = store.latest_seg_run()
            if run is None:
                self._send_json(HTTPStatus.OK, {"run": None, "results": []})
                return
            results = store.seg_results(run.id)
            self._send_json(
                HTTPStatus.OK,
                {
                    "run": {
                        "id": run.id,
                        "started": fmt_ts(run.started),
                        "finished": fmt_ts(run.finished),
                        "total": run.total,
                        "violations": run.violations,
                        "inconclusive": run.inconclusive,
                    },
                    "results": [r.to_dict() for r in results],
                },
            )
            return

        if path == "/api/segmentation/history":
            try:
                limit = min(100, max(1, int(query.get("limit", ["10"])[0])))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid limit"})
                return
            runs = store.list_seg_runs(limit=limit)
            diff: dict[str, list[dict[str, Any]]] = {
                "new_violations": [],
                "resolved_violations": [],
            }
            if len(runs) >= 2:
                latest_map = {
                    (r.rule, r.src_zone, r.dst_ip, r.protocol, r.port): r
                    for r in store.seg_results(runs[0].id)
                    if r.violation
                }
                prev_map = {
                    (r.rule, r.src_zone, r.dst_ip, r.protocol, r.port): r
                    for r in store.seg_results(runs[1].id)
                    if r.violation
                }
                diff["new_violations"] = [
                    r.to_dict() for k, r in latest_map.items() if k not in prev_map
                ]
                diff["resolved_violations"] = [
                    r.to_dict() for k, r in prev_map.items() if k not in latest_map
                ]
            self._send_json(
                HTTPStatus.OK,
                {
                    "runs": [
                        {
                            "id": r.id,
                            "started": fmt_ts(r.started),
                            "finished": fmt_ts(r.finished),
                            "total": r.total,
                            "violations": r.violations,
                            "inconclusive": r.inconclusive,
                        }
                        for r in runs
                    ],
                    "diff": diff,
                },
            )
            return

        if path == "/api/export/devices.csv":
            self._send_text(
                HTTPStatus.OK,
                export_devices_csv(store),
                "text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="aegis-devices.csv"'},
            )
            return

        if path == "/api/export/report.html":
            self._send_html(
                HTTPStatus.OK,
                render_html_report(store),
                headers={"Content-Disposition": 'attachment; filename="aegis-report.html"'},
            )
            return

        if path == "/api/metrics":
            self._send_text(
                HTTPStatus.OK,
                render_prometheus_metrics(store),
                "text/plain; version=0.0.4; charset=utf-8",
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_PATCH(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if self._check_auth(query, allow_query_token=False) is not None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        if not parsed.path.startswith("/api/devices/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        raw_mac = urllib.parse.unquote(parsed.path[len("/api/devices/"):])
        try:
            mac = normalize_mac(raw_mac)
        except InvalidMac:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid MAC {raw_mac!r}"})
            return

        store = self.server.pipeline.store
        dev = store.get_device(mac)
        if dev is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "device not found"})
            return

        try:
            body = self._read_json_body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if "status" in body:
            try:
                dev.status = DeviceStatus(str(body["status"]))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid status {body['status']!r}"})
                return
        if "category_override" in body:
            val = body["category_override"]
            if val is not None and val not in CATEGORIES:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"unknown category {val!r}"})
                return
            dev.category_override = val
        if "owner" in body:
            dev.owner = str(body["owner"]) if body["owner"] is not None else None
        if "notes" in body:
            dev.notes = str(body["notes"]) if body["notes"] is not None else None
        if "critical" in body:
            dev.critical = bool(body["critical"])

        store.save_device(dev)
        if "category_override" in body and self.server.pipeline.policy is not None:
            zones_map = {z.name: z for z in self.server.pipeline.config.zones}
            placement_alerts = check_placement([dev], self.server.pipeline.policy, zones_map)
            if placement_alerts:
                self.server.pipeline.dispatcher.emit_many(placement_alerts)
        self._send_json(HTTPStatus.OK, {"device": dev.to_dict()})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if self._check_auth(query, allow_query_token=False) is not None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        if path.startswith("/api/alerts/") and path.endswith("/ack"):
            id_part = path[len("/api/alerts/") : -len("/ack")]
            try:
                alert_id = int(id_part)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid alert id"})
                return
            if not self.server.pipeline.store.ack_alert(alert_id):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "alert not found"})
                return
            self._send_json(HTTPStatus.OK, {"acknowledged": True, "id": alert_id})
            return

        if path == "/api/scan":
            try:
                body = self._read_json_body()
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            zones = body.get("zones")
            enrich = bool(body.get("enrich", True))
            summary = self.server.pipeline.full_scan(zones, enrich=enrich)
            self._send_json(HTTPStatus.OK, summary.to_dict())
            return

        if path == "/api/segmentation/check":
            if self.server.pipeline.policy is None:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "no segmentation policy configured"},
                )
                return
            run, results, alerts = self.server.pipeline.check_segmentation()
            self._send_json(
                HTTPStatus.OK,
                {
                    "run": {
                        "id": run.id,
                        "total": run.total,
                        "violations": run.violations,
                        "inconclusive": run.inconclusive,
                    },
                    "alerts_emitted": len(alerts),
                    "results": [r.to_dict() for r in results],
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})


class _InMemorySocket:
    """In-memory stream adapter for testing ``_RequestHandler`` without TCP sockets."""

    def __init__(self, req_bytes: bytes) -> None:
        self._in = io.BytesIO(req_bytes)
        self.out = io.BytesIO()

    def makefile(self, mode: str, buffering: int = -1) -> io.BytesIO:
        return self._in if "r" in mode else self.out

    def sendall(self, data: bytes) -> None:
        self.out.write(data)


class ApiServer:
    """Lifecycle wrapper around ``_AegisHTTPServer``."""

    def __init__(self, pipeline: Pipeline) -> None:
        api_cfg = pipeline.config.api
        if not _is_loopback(api_cfg.bind) and not api_cfg.token and not api_cfg.allow_insecure_bind:
            raise ConfigError(
                f"refusing to bind API to non-loopback address {api_cfg.bind!r} without api.token "
                "(set api.token, bind to 127.0.0.1, or set allow_insecure_bind = true)"
            )
        if bool(api_cfg.tls_cert) != bool(api_cfg.tls_key):
            raise ConfigError("api: both tls_cert and tls_key must be set together")
        self._httpd = _AegisHTTPServer((api_cfg.bind, api_cfg.port), pipeline)
        self._thread: threading.Thread | None = None
        self._tls_enabled = False
        if api_cfg.tls_cert is not None and api_cfg.tls_key is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            try:
                ctx.load_cert_chain(
                    certfile=str(api_cfg.tls_cert),
                    keyfile=str(api_cfg.tls_key),
                )
            except OSError as exc:
                self._httpd.server_close()
                raise ConfigError(f"api: cannot load TLS certificate/key: {exc}") from exc
            self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
            self._tls_enabled = True

    @property
    def scheme(self) -> str:
        return "https" if self._tls_enabled else "http"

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
        """Dispatch a raw HTTP/1.1 request in-process through ``_RequestHandler``."""
        hdrs = {"Host": "localhost", **(headers or {})}
        if body is not None:
            hdrs.setdefault("Content-Length", str(len(body)))
        lines = [f"{method} {path} HTTP/1.1", *(f"{k}: {v}" for k, v in hdrs.items()), "", ""]
        raw_req = "\r\n".join(lines).encode("utf-8") + (body or b"")
        sock = _InMemorySocket(raw_req)
        _RequestHandler(sock, ("127.0.0.1", 12345), self._httpd)  # type: ignore[arg-type]
        raw_resp = sock.out.getvalue()
        head_bytes, _, resp_body = raw_resp.partition(b"\r\n\r\n")
        head_lines = head_bytes.decode("iso-8859-1").split("\r\n")
        status_code = int(head_lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        return status_code, resp_headers, resp_body

    def start_background(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self.serve_forever, name="aegis-api", daemon=True
        )
        self._thread.start()

    def serve_forever(self) -> None:
        self._serving = True
        try:
            self._httpd.serve_forever()
        finally:
            self._serving = False

    def stop(self) -> None:
        if getattr(self, "_serving", False) or self._thread is not None:
            self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
