"""Launcher handshake tests: local synthetic HTTP only, never opens a browser."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import threading

import pytest

from dacn import launcher
from dacn.config import AppConfig
from dacn.web.api import Api
from dacn.web.server import DashboardServer


class Child:
    pid = os.getpid()
    returncode = None
    def poll(self): return self.returncode


@pytest.fixture
def competing():
    received = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.path)
            self.send_response(302 if self.path.startswith("/redirect") else 200)
            if self.path.startswith("/redirect"):
                self.send_header("Location", "http://outside.invalid/stolen")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
        def log_message(self, *args): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    yield server, received
    server.shutdown()
    server.server_close()
    worker.join()


def test_occupied_health_server_rejected_without_spawn_or_browser(competing, monkeypatch, tmp_path):
    server, seen = competing
    def forbidden(*args, **kwargs): pytest.fail("occupied server must not start child or browser")
    monkeypatch.setattr(launcher.subprocess, "Popen", forbidden)
    monkeypatch.setattr(launcher.webbrowser, "open", forbidden)
    assert launcher.main(["--home", str(tmp_path), "--port", str(server.server_port)]) == 7
    assert seen == []


def test_arbitrary_200_is_not_child_readiness(competing, tmp_path):
    server, seen = competing
    assert launcher.wait_ready(Child(), f"http://127.0.0.1:{server.server_port}", tmp_path, b"a"*32, attempts=1) is False
    assert seen == ["/api/v1/launch-ready"]


def test_readiness_never_follows_redirect_or_proxy(competing, monkeypatch, tmp_path):
    server, seen = competing
    original = http.client.HTTPConnection.connect
    connected = []
    def only_local(conn):
        connected.append(conn.host)
        assert conn.host == "127.0.0.1", "external redirect/proxy connection attempted"
        return original(conn)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", only_local)
    monkeypatch.setenv("http_proxy", "http://outside.invalid:1234")
    assert launcher.wait_ready(Child(), f"http://127.0.0.1:{server.server_port}/redirect", tmp_path, b"a"*32, attempts=1) is False
    assert connected == ["127.0.0.1"] and seen == ["/redirect/api/v1/launch-ready"]


def test_child_home_secret_and_challenge_are_verified(tmp_path):
    config = AppConfig.from_home(tmp_path / "correct-home")
    secret = b"fixture per launch secret value!!"
    api = Api(config, ollama=lambda: {"reachable": False})
    server = DashboardServer(api, 0, launch_secret=secret)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert launcher.wait_ready(Child(), url, config.home, secret, attempts=1)
        assert not launcher.wait_ready(Child(), url, config.home, b"different secret", attempts=1)
        assert not launcher.wait_ready(Child(), url, tmp_path / "wrong-home", secret, attempts=1)
    finally:
        server.shutdown()
        server.server_close()
        worker.join()
        api.shutdown()


def test_startup_child_death_never_opens_browser(monkeypatch, tmp_path):
    class DeadChild(Child):
        returncode = 7
        stdin = io.BytesIO()
    monkeypatch.setattr(launcher, "port_available", lambda port: True)
    monkeypatch.setattr(launcher, "spawn_in_job", lambda argv: (DeadChild(), None))   # TASK 18B: spawn moved into a Job Object
    monkeypatch.setattr(launcher.webbrowser, "open", lambda *a: pytest.fail("child died during startup"))
    assert launcher.main(["--home", str(tmp_path)]) == 7
