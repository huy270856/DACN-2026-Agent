"""Batch 2 regression tests for BUG-04 (Ollama model check, runtime config fail-closed, planner reported_model, setup.cmd check)."""
import hashlib
import io
import json
import os
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent.config import AgentConfig
from agent.planner import OllamaPlanner, PlannerError
from dacn import cli, mvp
from dacn.web import api as A
from tests.test_task12_web import cfg, make_case, make_scan, post, running  # noqa: F401

REPO = Path(__file__).resolve().parents[1]


def _serve_tags(payload, status=200):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(payload).encode("utf-8") if isinstance(payload, dict) else str(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t


def test_ollama_state_checks_model_and_api_refuses_missing_model(monkeypatch, running, cfg):
    srv, t = _serve_tags({"models": [{"name": "other:latest", "model": "other:latest"}]})
    try:
        monkeypatch.setenv("DACN_OLLAMA_HOST", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.delenv("DACN_AGENT_MODEL", raising=False)
        st = A.ollama_state()
        assert st["reachable"] is True
        assert st["model_ready"] is False
        assert st["model"] == "qwen3.5:4b"

        cid = make_case(cfg)
        make_scan(cfg, 1, case_id=cid)
        api, req, token, port = running(ollama=A.ollama_state)
        h = req("GET", "/api/v1/health")[1]
        assert h["ollama"]["reachable"] is True and h["ollama"]["model_ready"] is False

        r1, body1 = post(req, token, port, cid)
        assert r1.status == 503 and body1["error"]["code"] == "OLLAMA_MODEL_MISSING"
        assert not api.jobs.all()

        r2, body2 = req(
            "POST", "/api/v2/investigations",
            {"Origin": f"http://127.0.0.1:{port}", "X-DACN-Token": token, "Content-Type": "application/json"},
            json.dumps({"case_id": cid, "idempotency_key": "batch2-missing-model-0001"}).encode("utf-8"),
        )
        assert r2.status == 503 and body2["error"]["code"] == "OLLAMA_MODEL_MISSING"
        assert api._user_jobs is None or not api._user_jobs.all()
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def test_ollama_state_ready_when_configured_model_present(monkeypatch):
    srv, t = _serve_tags({"models": [{"name": "qwen3:1.7b", "model": "qwen3:1.7b"}]})
    try:
        monkeypatch.setenv("DACN_OLLAMA_HOST", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("DACN_AGENT_MODEL", "qwen3:1.7b")
        st = A.ollama_state()
        assert st["reachable"] is True
        assert st["model_ready"] is True
        assert st["model"] == "qwen3:1.7b"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


@pytest.mark.parametrize("env_key,env_val", [
    ("DACN_AGENT_MODEL", "llama3:latest"),
    ("DACN_OLLAMA_HOST", "http://8.8.8.8:11434"),
    ("DACN_OLLAMA_HOST", "http://127.0.0.1:99999"),
    ("DACN_AGENT_MAX_ITERS", "not-an-int"),
])
def test_invalid_env_config_fails_closed_everywhere(monkeypatch, tmp_path, capsys, env_key, env_val):
    monkeypatch.setenv(env_key, env_val)
    st = A.ollama_state()
    assert st["reachable"] is False
    assert st["model_ready"] is False
    assert st.get("config_error")

    rc_inv = cli.main(["--home", str(tmp_path / "h1"), "investigate", "--file", "nonexistent.exe"])
    assert rc_inv == 5
    assert "Invalid agent configuration" in capsys.readouterr().err

    rc_scan = cli.main(["--home", str(tmp_path / "h2"), "scan", "--file", "nonexistent.exe"])
    assert rc_scan == 5
    assert "Invalid agent configuration" in capsys.readouterr().err


def test_cli_scan_full_warns_when_env_differs_from_pinned_v5_defaults(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DACN_AGENT_MODEL", "qwen3:1.7b")
    monkeypatch.setattr(mvp, "scan_file", lambda *a, **kw: {"scan_id": "SCAN-1", "overall_status": "COMPLETED"})
    rc = cli.main(["--home", str(tmp_path), "scan", "--file", "x.exe"])
    assert rc == 0
    err = capsys.readouterr().err
    assert "dacn warning:" in err and "qwen3:1.7b" in err and "qwen3.5:4b" in err

    monkeypatch.setattr(mvp, "scan_file_fast", lambda *a, **kw: {"scan_id": "SCAN-2", "overall_status": "COMPLETED"})
    rc_fast = cli.main(["--home", str(tmp_path), "scan", "--fast", "--file", "x.exe"])
    assert rc_fast == 0 and "dacn warning:" not in capsys.readouterr().err


def test_ollama_state_refuses_redirects_and_reports_unreachable(monkeypatch):
    import socket as _sock
    with _sock.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    monkeypatch.setenv("DACN_OLLAMA_HOST", f"http://127.0.0.1:{closed_port}")
    st_closed = A.ollama_state()
    assert st_closed == {"reachable": False, "model_ready": False, "model": "qwen3.5:4b"}

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/api/tags")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("DACN_OLLAMA_HOST", f"http://127.0.0.1:{srv.server_port}")
        st_redir = A.ollama_state()
        assert st_redir["reachable"] is False and st_redir["model_ready"] is False
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def test_ollama_planner_records_reported_model_and_mismatch(monkeypatch):
    ctx = {"system": "s", "user": "u", "remaining_s": 5, "output_token_limit": 64}

    def run_with_payload(payload):
        def fake_open(self, req, **kwargs):
            return io.BytesIO(json.dumps(payload).encode("utf-8"))
        monkeypatch.setattr(urllib.request.OpenerDirector, "open", fake_open)
        return OllamaPlanner(AgentConfig()).decide(ctx)

    r_match = run_with_payload({"model": "qwen3.5:4b", "message": {"content": "{}"}})
    assert r_match.meta["reported_model"] == "qwen3.5:4b"
    assert "model_mismatch" not in r_match.meta

    r_diff = run_with_payload({"model": "other-model:7b", "message": {"content": "{}"}})
    assert r_diff.meta["reported_model"] == "other-model:7b"
    assert r_diff.meta["model_mismatch"] is True
    assert r_diff.meta["model"] == "qwen3.5:4b"  # metadata never retargets the request config

    r_none = run_with_payload({"message": {"content": "{}"}})
    assert "reported_model" not in r_none.meta and "model_mismatch" not in r_none.meta


def test_setup_cmd_verifies_sha256_in_check_model_branch(tmp_path):
    setup_text = (REPO / "setup.cmd").read_text(encoding="ascii")
    assert ":check_model" in setup_text
    check_section = setup_text.split(":check_model", 1)[1].split("goto venv_missing", 1)[0]
    assert "load_model_manifest" in check_section
    assert "if errorlevel 1 goto bad_model" in check_section

    if os.name == "nt":
        # Verify the exact python check in :check_model fails when model bytes are modified by 1 byte
        model = tmp_path / "model.txt"
        manifest = tmp_path / "manifest.json"
        good = b"valid-model-bytes"
        model.write_bytes(good)
        manifest.write_text(json.dumps({"model_sha256": hashlib.sha256(good).hexdigest(), "feature_count": 2381,
                                        "feature_version": 2, "threshold_selection": {"primary_threshold": 0.83}}))
        probe = (
            "from pathlib import Path; import dacn.investigation as inv; "
            f"inv.MODEL_PATH = Path(r'{model}'); inv.MANIFEST_PATH = Path(r'{manifest}'); "
            "inv.load_model_manifest()"
        )
        ok = subprocess.run([os.sys.executable, "-B", "-c", probe], cwd=REPO, capture_output=True,
                            env=dict(os.environ, DACN_DETECTOR="ember2018"))
        assert ok.returncode == 0
        model.write_bytes(b"Valid-model-bytes")  # 1 byte changed
        bad = subprocess.run([os.sys.executable, "-B", "-c", probe], cwd=REPO, capture_output=True,
                            env=dict(os.environ, DACN_DETECTOR="ember2018"))
        assert bad.returncode != 0


def test_ollama_state_handles_deeply_nested_json_without_500(monkeypatch, running, cfg):
    deep = "[" * 50000 + "]" * 50000
    srv, t = _serve_tags(deep)
    try:
        monkeypatch.setenv("DACN_OLLAMA_HOST", f"http://127.0.0.1:{srv.server_port}")
        st = A.ollama_state()
        assert st["reachable"] is True and st["model_ready"] is False
        _, req, _, _ = running(ollama=A.ollama_state)
        r, health = req("GET", "/api/v1/health")
        assert r.status == 200 and health["ollama"]["model_ready"] is False
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def test_webui_app_js_handles_model_ready_and_config_error():
    app_js = (REPO / "webui" / "js" / "app.js").read_text(encoding="utf-8")
    assert "config_error" in app_js and "Cấu hình AI lỗi" in app_js
    assert "model_ready === false" in app_js and "Thiếu model" in app_js
    assert "is-ATTENTION" in app_js and "is-ERROR" in app_js


def test_setup_warning_names_configured_model_without_hardcoded_default():
    text = (REPO / "setup.cmd").read_text(encoding="ascii")
    probe = next(line.split('-B -c "', 1)[1].rsplit('"', 1)[0] for line in text.splitlines()
                 if '-B -c "' in line and 'ollama_state' in line)
    # Execute only the readiness Python probe, with synthetic metadata; never setup/install.
    prefix = "from dacn.web import api; api.ollama_state=lambda: {'reachable': True, 'model_ready': False, 'model':'qwen3:1.7b'}; "
    result = subprocess.run([os.sys.executable, "-B", "-c", prefix + probe], cwd=REPO,
                            capture_output=True, text=True, timeout=10)
    assert "qwen3:1.7b" in result.stdout
    assert "qwen3.5:4b" not in result.stdout


@pytest.mark.parametrize("body", [b"{broken", b"\xff", b"null", b"[]",
    b'{"models":{}}', b'{"models":[null,1,{"name":[]},{"name":"other"}]}',
    b'{"models":[{"name":"qwen3.5:4b"}]}'+b" " * A.MAX_SMALL_JSON])
def test_malformed_or_oversized_tags_fail_closed_with_bounded_read(monkeypatch, body):
    reads = []
    class Response(io.BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)
    def open_metadata(self, req, **kwargs):
        assert req.full_url == "http://127.0.0.1:11434/api/tags"
        assert req.method == "GET" and kwargs == {"timeout": 1.0}
        return Response(body)
    monkeypatch.delenv("DACN_AGENT_MODEL", raising=False)
    monkeypatch.delenv("DACN_OLLAMA_HOST", raising=False)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", open_metadata)
    assert A.ollama_state() == {"reachable": True, "model_ready": False, "model": "qwen3.5:4b"}
    assert reads == [A.MAX_SMALL_JSON + 1]


def test_metadata_ignores_environment_proxy_without_proxy_io(monkeypatch):
    proxy_hits = []
    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            proxy_hits.append(self.path)
            self.send_error(502)
        def log_message(self, *args):
            pass
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    pt = threading.Thread(target=proxy.serve_forever, daemon=True)
    pt.start()
    srv, t = _serve_tags({"models": [{"name": "qwen3.5:4b"}]})
    try:
        endpoint = f"http://127.0.0.1:{proxy.server_port}"
        monkeypatch.setenv("HTTP_PROXY", endpoint)
        monkeypatch.setenv("ALL_PROXY", endpoint)
        monkeypatch.setenv("NO_PROXY", "")
        monkeypatch.setattr(urllib.request, "getproxies", lambda: {"http": endpoint})
        monkeypatch.setenv("DACN_OLLAMA_HOST", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.delenv("DACN_AGENT_MODEL", raising=False)
        assert A.ollama_state()["model_ready"] is True
        assert proxy_hits == []
    finally:
        for server, thread in ((srv, t), (proxy, pt)):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


@pytest.mark.parametrize("missing", ["model", "manifest"])
def test_existing_model_verifier_rejects_missing_fixture(monkeypatch, tmp_path, missing):
    from dacn import investigation as inv
    model, manifest = tmp_path / "model.txt", tmp_path / "manifest.json"
    model.write_bytes(b"fixture-only")
    manifest.write_text(json.dumps({"model_sha256": hashlib.sha256(model.read_bytes()).hexdigest(), "feature_count": 2381}))
    monkeypatch.setattr(inv, "MODEL_PATH", model)
    monkeypatch.setattr(inv, "MANIFEST_PATH", manifest)
    monkeypatch.setenv("DACN_DETECTOR", "ember2018")   # TASK 16: these fixtures are the 2018 detector's paths
    (model if missing == "model" else manifest).unlink()
    with pytest.raises(inv.DetectorUnavailableError, match="not found"):
        inv.load_model_manifest()


def test_cli_actual_config_reaches_planner_scan_pinned_investigate_env(monkeypatch, cfg):
    from investigation_v4 import application as v43, application_v5 as v5
    cid = make_case(cfg)
    captured = []
    monkeypatch.setenv("DACN_AGENT_MODEL", "qwen3:1.7b")
    monkeypatch.setenv("DACN_OLLAMA_HOST", "http://127.0.0.1:12345")
    monkeypatch.setenv("DACN_AGENT_THINK", "1")
    monkeypatch.setattr(v5, "prepare_t0", lambda *a, **kw: {
        "stop": None, "path": cfg.cases_dir / cid / "case_state.json", "registry": None, "orch": None, "collection": []})
    monkeypatch.setattr(v5.audit, "attach", lambda *a: None)
    def capture(actual, decoding):
        captured.append(actual)
        raise cli.app.ApplicationError("SYNTHETIC_STOP_AT_PLANNER_NO_INFERENCE")
    monkeypatch.setattr(v5.v4w, "V4Planner", capture)
    # Existing scan CLI returns 0 after persisting a per-file SCAN_ERROR.
    assert cli.main(["--home", str(cfg.home), "scan", "--file", "fixture-only.exe"]) == 0
    assert cli.main(["--home", str(cfg.home), "investigate", "--case-id", cid]) == 5
    assert captured == [v43.agent_config(), v43.agent_config(AgentConfig.from_env())]
    assert captured[0].model == "qwen3.5:4b" and captured[1].model == "qwen3:1.7b"
    for actual in captured:
        assert {k: getattr(actual, k) for k in v43.DEFAULT_AGENT} == v43.DEFAULT_AGENT


@pytest.mark.parametrize("reported", ["qwen3.5:4b", "other-model:7b", None])
@pytest.mark.parametrize("thinking", [None, "synthetic thinking"])
def test_empty_content_preserves_reported_model_diagnostic(monkeypatch, reported, thinking):
    payload = {"message": {"content": "", "thinking": thinking}, "done_reason": "length"}
    if reported is not None:
        payload["model"] = reported
    monkeypatch.setattr("agent.planner.local_ollama_json", lambda *a, **kw: payload)
    with pytest.raises(PlannerError, match="Ollama returned empty content") as failure:
        OllamaPlanner(AgentConfig()).decide({"system": "s", "user": "u"})
    raw = failure.value.payload
    assert raw["content"] == "" and raw["thinking"] == thinking
    if reported is None:
        assert "reported_model" not in raw and "model_mismatch" not in raw
    else:
        assert raw["reported_model"] == reported
        assert raw.get("model_mismatch", False) is (reported != "qwen3.5:4b")
