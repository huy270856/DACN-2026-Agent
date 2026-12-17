"""TASK 13A-1 Bậc 1b/1c (+ TASK 24: gate 16 MiB with ember2024, 8 MiB with ember2018): bounded detector read, gate on the legacy path, and files over 8 MiB still pass
Node B (case + SHA-256) with the status "Chưa phân tích: file lớn hơn 8 MiB" (never an error, never "no alert").
Deterministic tests; no analyzer and no SLM runs on the large file."""
import json
import os
from pathlib import Path

import pytest

import case_manager as cm
from dacn import application as app, investigation as inv, mvp
from dacn.config import AppConfig
from dacn.web import views as V
from investigation_v4 import application_v5 as v5, triage_policy as TP
from research.independent_static_ml import pe_extractor as PX
from tests.test_task12_web import running  # noqa: F401  (fixture)

LIMIT = 8 * 1024 * 1024          # EMBER2018 extractor budget (unchanged by TASK 24)
GATE = 16 * 1024 * 1024          # TASK 24: analysis gate with the default detector (ember2024)


@pytest.fixture
def cfg(tmp_path):
    return AppConfig.from_home(tmp_path / "home")


NOTEPAD = Path("C:/Windows/System32/notepad.exe")


def _pe(tmp_path, size, name="big.exe"):
    """A real benign PE (copy of notepad.exe, never executed) padded with zeros, or a stub if smaller."""
    p = tmp_path / name
    head = NOTEPAD.read_bytes() if NOTEPAD.exists() and NOTEPAD.stat().st_size <= size else b"MZ" + b"\0" * 62
    with open(p, "wb") as f:
        f.write(head)
        f.truncate(size)
    return p


def _text(tmp_path, size):
    p = tmp_path / "big.exe"
    with open(p, "wb") as f:
        f.write(b"plain text, not a PE\n")
        f.truncate(size)
    return p


def _no_backend(*a, **k):
    raise AssertionError("no analyzer may be prepared for a file over the budget")


# ---------------------------------------------------------------- 1b: bounded read in the detector adapter
def test_extractor_refuses_large_file_before_reading(tmp_path, monkeypatch):
    p = _pe(tmp_path, LIMIT + 1)
    monkeypatch.setattr(PX, "extract_from_bytes", lambda b: pytest.fail("bytes must not be parsed"))
    r = PX.extract_from_file(str(p), max_bytes=PX.MAX_TARGET_BYTES)
    assert r.status == "TOO_LARGE" and r.vector is None and PX.MAX_TARGET_BYTES == LIMIT


def test_extractor_reads_at_most_the_budget(tmp_path, monkeypatch):
    p = _pe(tmp_path, 1000)
    seen = []
    monkeypatch.setattr(PX, "extract_from_bytes", lambda b: seen.append(len(b)) or "parsed")
    assert PX.extract_from_file(str(p), max_bytes=1000) == "parsed" and seen == [1000]
    assert PX.extract_from_file(str(p), max_bytes=999).status == "TOO_LARGE"


def test_d5_adapter_passes_the_budget(tmp_path, monkeypatch):
    from research.independent_static_ml import FEATURE_VERSION, d5_adapter as D5
    model = tmp_path / "m.txt"
    model.write_bytes(b"model")
    calls = []

    def fake(path, max_bytes=None):
        calls.append(max_bytes)
        return PX.PEExtractResult(None, "TOO_LARGE", error="x")
    monkeypatch.setattr(D5.pe_extractor, "extract_from_file", fake)
    monkeypatch.setattr("sys.argv", ["d5", "--model", str(model), "--expected-model-sha256", D5._sha256_file(model),
                                     "--model-id", "m", "--threshold", "0.5", "--target", str(tmp_path / "t"),
                                     "--arguments-json", json.dumps({"feature_version": FEATURE_VERSION})])
    with pytest.raises(SystemExit) as e:
        D5.main()
    assert e.value.code != 0 and calls == [LIMIT]   # refused: never scored


# ---------------------------------------------------------------- 1b: legacy path gate
@pytest.mark.skipif(os.name != "nt", reason="Windows only path")
def test_legacy_investigate_real_has_the_size_gate(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(inv, "load_model_manifest", lambda: {})
    monkeypatch.setattr(inv, "build_detector_backend", _no_backend)
    out = app.investigate_real(cfg, file=str(_pe(tmp_path, GATE + 1)))
    assert out["overall_status"] == "NOT_ANALYZED_TOO_LARGE" and out["case_id"] and out["size_bytes"] == GATE + 1
    assert out["limit_bytes"] == GATE


# ---------------------------------------------------------------- 1c: Node B first, then the gate
def test_large_file_gets_a_case_with_sha256_and_no_analyzer(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(inv, "build_detector_backend", _no_backend)
    out = v5.investigate(cfg, file=str(_pe(tmp_path, GATE + 1)))
    assert out["overall_status"] == "NOT_ANALYZED_TOO_LARGE" and out["error"] is None
    assert out["recommendation_action"] is None and out["detector_verdict"] is None
    assert "16 MiB" in out["reason"] and out["limit_bytes"] == GATE
    state = cm.validate_case(cm.read_json(cm.case_path(cfg.cases_dir, out["case_id"])))
    assert len(state["target_ref"]["verified_digest"]["value"]) == 64
    assert [r["tool"] for r in state["tool_runs"]] == ["context_collector"]   # Node B only


def test_exactly_the_gate_still_goes_to_the_analyzers(cfg, tmp_path, monkeypatch):
    def unavailable(*a, **k):
        raise inv.DetectorUnavailableError("stop here")
    monkeypatch.setattr(inv, "build_detector_backend", unavailable)
    monkeypatch.setattr(inv, "source_format_of", lambda st: "RAW_PE")   # the padded stub is not a full PE
    for size in (LIMIT + 1, GATE):   # TASK 24: 8-16 MiB now reach the analyzers with ember2024
        out = v5.investigate(cfg, file=str(_pe(tmp_path, size, name=f"f{size}.exe")))
        assert out["overall_status"] == "BLOCKED_DETECTOR"   # passed the size gate


def test_unknown_size_is_refused(cfg, tmp_path, monkeypatch):
    """A case whose Node B snapshot has no usable size is treated as too large (fail-closed), also via --case-id."""
    monkeypatch.setattr(inv, "build_detector_backend", _no_backend)
    monkeypatch.setattr(inv, "source_format_of", lambda st: "RAW_PE")
    cid = app.intake_file(str(_pe(tmp_path, 1000)), cfg)["case_id"]
    path = cm.case_path(cfg.cases_dir, cid)
    st = cm.read_json(path)
    st["target_ref"]["snapshot"]["size_bytes"] = True
    path.write_text(json.dumps(st), encoding="utf-8")
    assert v5.investigate(cfg, case_id=cid)["overall_status"] == "NOT_ANALYZED_TOO_LARGE"


def test_fast_and_full_scan_records(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(inv, "build_detector_backend", _no_backend)
    p = _pe(tmp_path, GATE + 5)
    fast = mvp.scan_file_fast(cfg, str(p))
    full = mvp.scan_file(cfg, str(p), investigate=v5.investigate)
    assert fast["triage_status"] == TP.NOT_ANALYZED_TOO_LARGE and fast["policy"] == "triage-policy-v1.1"
    assert fast["overall_status"] == full["overall_status"] == "NOT_ANALYZED_TOO_LARGE"
    for r in (fast, full):
        assert r["case_id"] and r["effective_action"] is None and r["size_bytes"] == GATE + 5
        assert V.status_of(r) == V.TOO_LARGE and V.STATUS_VI[V.TOO_LARGE] == "Chưa phân tích: file lớn hơn 16 MiB"
        assert "prevention_request" not in r
    assert not list((Path(cfg.home) / "mvp").glob("requests/*.json"))


def test_too_large_is_never_no_alert_even_with_a_stale_benign_label():
    r = {"overall_status": "NOT_ANALYZED_TOO_LARGE", "detector_verdict": "benign", "effective_action": "MONITOR",
         "scan_mode": "FAST_T0", "triage_status": "NO_ALERT"}
    assert V.status_of(r) == V.TOO_LARGE
    head, _ = V.conclusion(r, V.TOO_LARGE)
    assert "16 MiB" in head


# ---------------------------------------------------------------- dashboard: AI button locked with the reason
def test_dashboard_refuses_ai_for_large_file(running, cfg):
    from tests.test_task12_web import make_case, make_scan, post
    cid = make_case(cfg)
    p = Path(cfg.cases_dir) / cid / "case_state.json"
    st = json.loads(p.read_text(encoding="utf-8"))
    st["target_ref"]["snapshot"]["size_bytes"] = GATE + 1
    p.write_text(json.dumps(st), encoding="utf-8")
    sid = make_scan(cfg, 1, case_id=cid, overall_status="NOT_ANALYZED_TOO_LARGE", triage_status="NOT_ANALYZED_TOO_LARGE",
                    detector_verdict=None, effective_action=None, policy="triage-policy-v1.1")
    _, req, token, port = running()
    files = req("GET", "/api/v1/files")[1]
    assert files["files"][0]["status"] == "TOO_LARGE" and files["counts"]["TOO_LARGE"] == 1
    f = req("GET", f"/api/v1/files/{sid}")[1]
    want = "AI chỉ điều tra file tối đa 16 MiB, vì các bước kiểm tra mà AI dựa vào chưa được kiểm chứng trên file lớn hơn."
    assert f["status_text"] == "Chưa phân tích: file lớn hơn 16 MiB" and not f["investigation"]["allowed"]
    assert f["investigation"]["reason"] == want
    r = post(req, token, port, cid)
    assert r[0].status == 409 and r[1]["error"]["code"] == "FILE_TOO_LARGE"


def test_large_non_pe_keeps_the_pe_only_outcome(cfg, tmp_path, monkeypatch):
    """Format is checked before size: a large non-PE file is reported like a small one, not as 'too large'."""
    monkeypatch.setattr(inv, "build_detector_backend", _no_backend)
    p = _text(tmp_path, LIMIT + 1)
    with pytest.raises(app.ApplicationError):
        v5.investigate(cfg, file=str(p))
    rec = mvp.scan_file_fast(cfg, str(p))
    assert rec["overall_status"] == "SCAN_ERROR" and V.status_of(rec) == V.ERROR and "size_bytes" not in rec
