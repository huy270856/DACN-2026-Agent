"""TASK 12A (K1): `--fast` = Node B + D1-D9 + T0 with the same code as v5.2, Agent deferred, triage-policy-v1.
Deterministic verification on a benign Windows PE; MOCK_LLM only where the v5.2 path is compared."""
import json
import socket
from pathlib import Path

import pytest

import case_manager as cm
from dacn import cli, investigation as inv, mvp
from dacn.config import AppConfig
from investigation_v4 import application_v5 as v5, triage_policy as TP
from tests.test_task09d_mvp import JAllSuspicious, MockBlockF

NOTEPAD = Path("C:/Windows/System32/notepad.exe")
needs_pe = pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows benign PE required")
T0_TOOLS = ["static.pe_structure", "static.pe_imports_table", "static.pe_strings", "static.signature",
            "static.version_info", "context.file_location"]
OK = [{"tool_id": t, "outcome": "SUCCESS", "reason_code": None} for t in T0_TOOLS]


@pytest.fixture
def cfg(tmp_path):
    return AppConfig.from_home(tmp_path / "home")


def _scan_files(cfg):
    return [json.loads(p.read_text(encoding="utf-8")) for p in (Path(cfg.home) / "mvp" / "scans").glob("SCAN-*.json")]


def _tool_trail(cfg, case_id):
    state = cm.validate_case(cm.read_json(cm.case_path(cfg.cases_dir, case_id)))
    ledger = [json.loads(x) for x in Path(cfg.run_ledger_path).read_text(encoding="utf-8").splitlines()]
    return state, [r["tool"] for r in state["tool_runs"]], ledger


@pytest.mark.parametrize("label,status,action", [("malicious", "NEEDS_ATTENTION", "MANUAL_REVIEW"),
                                                 ("benign", "NO_ALERT", "MONITOR"),
                                                 (None, "ERROR", None), ("unknown", "ERROR", None)])
def test_triage_status_table(label, status, action):
    r = TP.decide(label, OK)
    assert (r["triage_status"], r["action"], r["t0_missing"], r["policy"]) == (status, action, [], "triage-policy-v1.1")   # TASK 13A-1: v1.1 keeps these three states unchanged
    assert r["action"] not in ("ALLOW", "BLOCK_EXECUTION_PROPOSED")


def test_missing_t0_keeps_detector_status_and_is_listed():
    col = OK[:2] + [{"tool_id": "static.pe_strings", "outcome": "TIMEOUT", "reason_code": "X"}] + OK[3:]
    for label, status in (("malicious", "NEEDS_ATTENTION"), ("benign", "NO_ALERT")):
        r = TP.decide(label, col)
        assert r["triage_status"] == status and [m["tool_id"] for m in r["t0_missing"]] == ["static.pe_strings"]


@needs_pe
def test_fast_no_network_same_t0_as_v5(cfg, tmp_path, monkeypatch):
    full = v5.investigate(AppConfig.from_home(tmp_path / "full"), file=str(NOTEPAD), planner=MockBlockF(),
                          j_planner_for_seed=JAllSuspicious())
    _, full_tools, _ = _tool_trail(AppConfig.from_home(tmp_path / "full"), full["case_id"])

    def refuse(*a, **k):
        raise AssertionError("--fast must not open a network connection")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(v5.v4w, "run", refuse)
    monkeypatch.setattr(v5.J, "run_judgments", refuse)
    rec = mvp.scan_file_fast(cfg, str(NOTEPAD))
    assert (rec["overall_status"], rec["triage_status"], rec["effective_action"]) == ("COMPLETED", "NO_ALERT", "MONITOR")
    assert rec["scan_mode"] == "FAST_T0" and rec["policy"] == "triage-policy-v1.1" and rec["agent_status"] == "DEFERRED"
    assert "prevention_request" not in rec and not mvp.list_requests(cfg)
    state, tools, ledger = _tool_trail(cfg, rec["case_id"])
    assert tools == full_tools                                  # Node B collection, detector, then the six T0 tools
    full_state = cm.validate_case(cm.read_json(cm.case_path(tmp_path / "full" / "cases", full["case_id"])))
    full_prediction = inv.read_prediction_evidence(full_state)["value"]
    fast_prediction = inv.read_prediction_evidence(state)["value"]
    for field in ("target_sha256", "model_sha256", "raw_score", "threshold", "predicted_label", "feature_count"):
        assert fast_prediction[field] == full_prediction[field]

    assert tools[0] == "context_collector" and tools[2:] == [t.replace(".", "_") for t in T0_TOOLS]
    assert all(r["outcome"] == "SUCCESS" and r["phase"] == "COMMITTED" and r["decision_id"] and r["run_id"]
               for r in ledger) and len(ledger) == len(tools) - 1                   # D4 decision + receipt + D9 commit
    assert len(state["authorization_audit"]) == len(tools) - 1                      # D8-signed, D9-verified commits
    assert _scan_files(cfg) == [rec]


@needs_pe
def test_detector_unavailable_or_failed_is_an_error(cfg, monkeypatch):
    def gone(*a, **k):
        raise inv.DetectorUnavailableError("no model")
    with monkeypatch.context() as m:
        m.setattr(inv, "build_detector_backend", gone)
        a = mvp.scan_file_fast(cfg, str(NOTEPAD))

    class Rec:
        outcome, reason_code = "FAILED", "EXECUTION_FAILED"
    with monkeypatch.context() as m:
        m.setattr(inv, "run_static_prediction", lambda *x, **k: Rec())
        b = mvp.scan_file_fast(cfg, str(NOTEPAD))
    c = mvp.scan_file_fast(cfg, str(Path(cfg.home) / "missing.exe"))
    assert [r["overall_status"] for r in (a, b, c)] == ["BLOCKED_DETECTOR", "DETECTOR_FAILED", "SCAN_ERROR"]
    for r in (a, b, c):
        assert r["triage_status"] == "ERROR" and r["effective_action"] is None and r["policy"] is None and r["error"]
    assert len(_scan_files(cfg)) == 3      # every failure is persisted


def test_fast_malicious_label_creates_no_block_request(cfg):
    t = lambda config, file: {"case_id": "CASE-" + "0" * 32, "overall_status": "COMPLETED",   # noqa: E731
                              "detector_verdict": "malicious", **{k: v for k, v in TP.decide("malicious", OK).items()
                                                                  if k in ("triage_status", "policy", "t0_missing")},
                              "recommendation_action": "MANUAL_REVIEW"}
    r = mvp.scan_file_fast(cfg, "x.exe", triage=t)
    assert r["triage_status"] == "NEEDS_ATTENTION" and "prevention_request" not in r and not mvp.list_requests(cfg)


def test_fast_and_cache_rejected(cfg, tmp_path, capsys):
    with pytest.raises(SystemExit):
        cli.main(["--home", str(cfg.home), "scan", "--file", "x.exe", "--fast", "--use-cache"])
    assert "--use-cache" in capsys.readouterr().err
    with pytest.raises(mvp.MvpError, match="FAST_NO_CACHE"):
        mvp.scan_dir(cfg, str(tmp_path), fast=True, use_cache=True)


def test_default_still_calls_agent_and_records_mode(cfg, monkeypatch):
    calls = []

    def fake(config, *, file):
        calls.append(file)
        return {"case_id": None, "overall_status": "COMPLETED", "detector_verdict": "benign",
                "recommendation_action": "ALLOW"}
    monkeypatch.setattr(v5, "investigate", fake)
    assert cli.main(["--home", str(cfg.home), "scan", "--file", "x.exe"]) == 0
    assert calls == ["x.exe"]
    rec = _scan_files(cfg)[0]
    assert rec["scan_mode"] == "FULL_V5" and rec["policy"] == "action-policy-v2.1"


def test_watch_sink_fast_uses_triage(cfg, monkeypatch):
    monkeypatch.setattr(v5, "investigate", lambda *a, **k: pytest.fail("Agent must not run"))
    monkeypatch.setattr(v5, "fast_triage", lambda config, file: {
        "case_id": None, "overall_status": "COMPLETED", "detector_verdict": "benign", "triage_status": "NO_ALERT",
        "recommendation_action": "MONITOR", "policy": TP.POLICY})
    from monitoring.schemas import ScanCandidate, build_target_ref
    sink = mvp.InvestigateSink(cfg, fast=True)
    sink.submit_candidate(ScanCandidate(candidate_id="C1", source_event_id="E1", source="file_watcher",
                                        created_at_utc="t", target_kind="FILE",
                                        target_ref=build_target_ref("FILE", "C:\\x.exe"),
                                        pe_probe={"status": "VALID_PE"}, reason="test"))
    assert sink.results[0]["scan_mode"] == "FAST_T0" and sink.results[0]["source"] == "WATCH"


@needs_pe
@pytest.mark.parametrize("fast", [False, True])
def test_file_still_open_for_writing_is_recorded_as_error(cfg, tmp_path, fast):
    """TASK 12C review H1: Node B 1.2.1 refuses a file that a writer still holds; the scan must leave an error
    record (never drop the file, never look clean) in both the full and the fast path."""
    target = tmp_path / "busy.exe"
    target.write_bytes(NOTEPAD.read_bytes())
    with open(target, "r+b"):
        rec = mvp.scan_file_fast(cfg, str(target)) if fast else mvp.scan_file(cfg, str(target))
    assert rec["overall_status"] != "COMPLETED" and rec["effective_action"] is None
    assert [r["scan_id"] for r in _scan_files(cfg)] == [rec["scan_id"]]
    from dacn.web.views import status_of
    assert status_of(rec) == "ERROR" and "file_open_for_writing" in rec["error"]
    from dacn.web.views import conclusion
    assert "đang được chương trình khác ghi" in conclusion(rec, "ERROR")[0]
