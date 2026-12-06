"""Local HTTP fixtures only; no Ollama inference or external connection."""
import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.config import AgentConfig
from agent.planner import OllamaPlanner, PlannerError, local_ollama_json


@pytest.mark.parametrize("method", ["decide", "decide_with_schema"])
@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("target", ["http://example.invalid/stolen", "/another-local-endpoint"])
def test_all_planner_calls_refuse_redirect_before_forwarding(monkeypatch, method, code, target):
    received, connects = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(code)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    original = http.client.HTTPConnection.connect

    def local_only(conn):
        connects.append(conn.host)
        assert conn.host == "127.0.0.1", "redirect attempted an external connection"
        return original(conn)

    monkeypatch.setattr(http.client.HTTPConnection, "connect", local_only)
    monkeypatch.setenv("http_proxy", "http://example.invalid:9999")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        planner = OllamaPlanner(AgentConfig(ollama_host=f"http://127.0.0.1:{server.server_port}"))
        with pytest.raises(PlannerError, match="redirects are forbidden"):
            if method == "decide":
                planner.decide({"system": "synthetic", "user": "fixture"})
            else:
                planner.decide_with_schema({"system": "synthetic", "user": "fixture"}, {"type": "object"})
        assert len(received) == 1 and connects == ["127.0.0.1"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("method", ["decide", "decide_with_schema"])
@pytest.mark.parametrize("host", ["http://example.invalid", "http://localhost@evil", "http://localhost:bad",
                                  "http://localhost:0", "https://127.0.0.1", "http://127.0.0.1/other"])
def test_mutated_config_rejected_before_http_object(monkeypatch, method, host):
    cfg = AgentConfig()
    planner = OllamaPlanner(cfg)
    object.__setattr__(cfg, "ollama_host", host)
    object.__setattr__(cfg, "is_local_loopback", lambda: True)

    def forbidden(*args, **kwargs):
        pytest.fail("invalid URL reached HTTP object construction")

    monkeypatch.setattr("urllib.request.Request", forbidden)
    with pytest.raises(PlannerError, match="local loopback"):
        if method == "decide":
            planner.decide({"system": "fixture", "user": "fixture"})
        else:
            planner.decide_with_schema({"system": "fixture", "user": "fixture"}, {})


def test_metadata_response_budget_and_endpoint_allowlist(monkeypatch):
    import io
    monkeypatch.setattr("urllib.request.OpenerDirector.open", lambda *a, **k: io.BytesIO(b" " * 65))
    with pytest.raises(PlannerError, match="output budget"):
        local_ollama_json("http://127.0.0.1:11434", "/api/tags", max_bytes=64)
    with pytest.raises(PlannerError, match="allowlisted"):
        local_ollama_json("http://127.0.0.1:11434", "http://example.invalid")
