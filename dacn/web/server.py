"""TASK 12 K2/K3: loopback HTTP server (standard library only) for the dashboard API and the static `webui/` files.

Guards: bind 127.0.0.1 only; exact Host (DNS rebinding); exact Origin; no CORS; strict CSP; per-run token for the single
POST; request body must be empty or {}; static files come from a map built at startup, so a URL never becomes a path."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .api import Api, ApiError
from .report_html import STYLE, render

HOST = "127.0.0.1"
WEBUI = Path(__file__).resolve().parents[2] / "webui"
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; "
       "form-action 'none'; frame-ancestors 'none'")
REPORT_CSP = ("default-src 'none'; style-src 'sha256-" + base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
              + "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox")
MAX_BODY = 64
DRAIN_BYTES, DRAIN_S = 1024 * 1024, 1.0   # unread request body discarded after an error reply (TASK 12D)
TOKEN_HEADER = "X-DACN-Token"
_FILE = re.compile(r"/api/v1/files/([A-Za-z0-9-]{1,64})")
_REPORT = re.compile(r"/api/v1/files/([A-Za-z0-9-]{1,64})/report")
_JOB = re.compile(r"/api/v1/jobs/([A-Za-z0-9-]{1,64})")
_INVESTIGATE = re.compile(r"/api/v1/cases/([A-Za-z0-9-]{1,64})/investigate")


def static_files(root: Path = WEBUI):
    out = {"/" + p.relative_to(root).as_posix(): (TYPES[p.suffix], p) for p in root.rglob("*")
           if p.is_file() and p.suffix in TYPES}
    if "/index.html" in out:
        out["/"] = out["/index.html"]
    return out


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "dacn", "", "HTTP/1.1"
    timeout = 15

    _drain = False

    def log_message(self, *a):
        pass

    def finish(self):
        """TASK 12D: closing a Windows socket with unread data sends RST, and the client may then lose the error reply
        (ConnectionAbortedError). After an error reply: flush, half-close, discard what the client still sends
        (bounded in bytes and time), then close."""
        try:
            if self._drain and not self.wfile.closed:
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                self.connection.settimeout(0.2)
                end, left = time.monotonic() + DRAIN_S, DRAIN_BYTES
                while left > 0 and time.monotonic() < end:
                    chunk = self.connection.recv(min(65536, left))
                    if not chunk:
                        break
                    left -= len(chunk)
        except OSError:
            pass
        super().finish()

    def _send(self, status: int, body: bytes, ctype: str, csp: str = CSP, extra=()):
        self.send_response(status)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Content-Security-Policy", csp),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                     ("Cross-Origin-Resource-Policy", "same-origin"), ("Cross-Origin-Opener-Policy", "same-origin"),
                     ("Cache-Control", "no-store"), *extra):
            self.send_header(k, v)
        if status >= 400:   # an unread request body must not be parsed as the next request
            self.send_header("Connection", "close")
            self.close_connection = True
            self._drain = True
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8", "replace"),
                   "application/json; charset=utf-8")

    def send_error(self, code, message=None, explain=None):   # the default page would reflect request text
        try:
            self._json(code, {"error": {"code": "HTTP_ERROR", "message": "Yêu cầu không hợp lệ."}})
        except OSError:
            self.close_connection = True

    def _guard(self, *, write: bool) -> str:
        port = self.server.server_address[1]
        hosts = {f"{HOST}:{port}", f"localhost:{port}"}
        if len(self.headers.get_all("Host") or []) != 1 or self.headers["Host"].lower() not in hosts:
            raise ApiError(403, "BAD_HOST", "Địa chỉ truy cập không được phép.")
        origin = self.headers.get("Origin")
        if (origin is None and write) or (origin is not None and origin != "http://" + self.headers["Host"].lower()):
            raise ApiError(403, "BAD_ORIGIN", "Yêu cầu đến từ trang khác nên bị từ chối.")
        u = urlsplit(self.path)
        if u.scheme or u.netloc or u.query:
            raise ApiError(400, "BAD_PATH", "Địa chỉ không hợp lệ.")
        if u.path.startswith("/api/") and self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            raise ApiError(403, "BAD_ORIGIN", "Yêu cầu đến từ trang khác nên bị từ chối.")
        return u.path

    def _run(self, fn):
        try:
            fn()
        except ApiError as exc:
            self._json(exc.status, exc.body)
        except (BrokenPipeError, ConnectionError, socket.timeout):
            self.close_connection = True
        except Exception as exc:   # never leak a stack trace or a path to the browser
            print(f"dacn dashboard error: {type(exc).__name__}: {exc}", file=sys.stderr)
            self._json(500, {"error": {"code": "INTERNAL", "message": "Dashboard gặp lỗi khi đọc dữ liệu."}})

    def do_GET(self):
        self._run(self._get)

    def do_POST(self):
        self._run(self._post)

    def _get(self):
        path, api = self._guard(write=False), self.server.api
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0").strip() not in ("", "0"):
            raise ApiError(400, "BAD_BODY", "Yêu cầu không hợp lệ.")   # a GET body must never become the next request
        plain = {"/api/v1/files": api.files, "/api/v1/activity": api.activity, "/api/v1/prevention": api.prevention,
                 "/api/v1/health": api.health, "/api/v1/session": lambda: {"token": self.server.token}}
        if path in plain:
            return self._json(200, plain[path]())
        if m := _FILE.fullmatch(path):
            return self._json(200, api.file(m.group(1)))
        if m := _JOB.fullmatch(path):
            return self._json(200, api.job(m.group(1)))
        if m := _REPORT.fullmatch(path):
            f = api.file(m.group(1))
            if f.get("replay"):
                raise ApiError(404, "NOT_FOUND", "Ca minh họa không có báo cáo tải về.")
            return self._send(200, render(f).encode("utf-8", "replace"), TYPES[".html"], REPORT_CSP,
                              [("Content-Disposition", f'attachment; filename="dacn-report-{f["id"]}.html"')])
        hit = self.server.static.get(path)
        if hit is None:
            raise ApiError(404, "NOT_FOUND", "Không có trang này.")
        self._send(200, hit[1].read_bytes(), hit[0])

    def _post(self):
        path = self._guard(write=True)
        m = _INVESTIGATE.fullmatch(path)
        if not m:
            raise ApiError(404, "NOT_FOUND", "Không có thao tác này.")
        if not secrets.compare_digest(self.headers.get(TOKEN_HEADER, "").encode("utf-8", "replace"), self.server.token.encode()):
            raise ApiError(403, "BAD_TOKEN", "Phiên làm việc đã cũ. Hãy tải lại trang.")
        n = self.headers.get("Content-Length", "")
        if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,4}", n) or int(n) > MAX_BODY:
            raise ApiError(400, "BAD_BODY", "Yêu cầu không hợp lệ.")
        if self.rfile.read(int(n)).strip() not in (b"", b"{}"):
            raise ApiError(400, "BAD_BODY", "Thao tác này không nhận tham số.")
        self._json(202, self.server.api.investigate(m.group(1)))


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False   # on Windows SO_REUSEADDR would let another process share the port

    def __init__(self, api: Api, port: int, static=None):
        self.api, self.token = api, secrets.token_urlsafe(32)
        self.static = static_files() if static is None else static
        super().__init__((HOST, port), Handler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        pass   # a dropped connection is not an application error


def serve(config, port: int, *, demo_replay: bool = False) -> int:
    replay = None
    if demo_replay:
        from .replay import load
        replay = load()
        if replay is None:
            print("dacn dashboard error: TASK 08 replay files are missing or changed", file=sys.stderr)
            return 7
    api = Api(config, replay=replay)
    try:
        srv = DashboardServer(api, port)
    except OSError as exc:
        print(f"dacn dashboard error: cannot open {HOST}:{port} ({exc})", file=sys.stderr)
        return 7
    print(f"dashboard: http://{HOST}:{srv.server_address[1]}/  (home: {config.home}; Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        api.jobs.shutdown()   # no investigation process is left behind
        srv.server_close()
    return 0
