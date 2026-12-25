"""TASK 24: analysis size limit 16 MiB with the default detector (EMBER2024), 8 MiB with EMBER2018 (not measured
above 8 MiB). Every constant moves together; files of 8-16 MiB that were analysed carry a plain note."""
import json
from pathlib import Path

import pytest

from dacn import application as app, investigation as inv
from dacn.config import AppConfig
from dacn.web import api as API
from investigation_v4 import application as v43, application_v5 as v5
from investigation_v4 import imports_table_adapter as IMP, structure_adapter as STR
from research.ember2024_detector import extractor as X24
from research.independent_static_ml import pe_extractor as PX
from tests.test_task12_web import running  # noqa: F401  (fixture)

MIB = 1024 * 1024


@pytest.fixture
def cfg(tmp_path):
    return AppConfig.from_home(tmp_path / "home")


def _pe(tmp_path, size, name="big.exe"):
    p = tmp_path / name
    with open(p, "wb") as f:
        f.write(b"MZ" + b"\0" * 62)
        f.truncate(size)
    return p


def _no_backend(*a, **k):
    raise AssertionError("no analyzer may be prepared for a file over the budget")


def test_constants_move_together():
    assert inv.DETECTOR_MAX_TARGET_BYTES == {"ember2018": 8 * MIB, "ember2024": 16 * MIB}
    assert X24.MAX_TARGET_BYTES == STR.MAX_PE_BYTES == IMP.MAX_BYTES == 16 * MIB
    assert v43.MAX_BYTES == app.LEGACY_MAX_BYTES == API.TOO_LARGE_BYTES == 16 * MIB
    assert PX.MAX_TARGET_BYTES == 8 * MIB                       # EMBER2018 extractor unchanged
    assert inv.analysis_limit_bytes("ember2024") == 16 * MIB and inv.analysis_limit_bytes("ember2018") == 8 * MIB
    with pytest.raises(inv.DetectorUnavailableError):
        inv.analysis_limit_bytes("other")


def test_default_detector_gate_is_16_mib(monkeypatch):
    monkeypatch.delenv(inv.DETECTOR_ENV, raising=False)
    assert inv.analysis_limit_bytes() == 16 * MIB


def test_ember2018_keeps_the_8_mib_gate(cfg, tmp_path, monkeypatch):
    monkeypatch.setenv(inv.DETECTOR_ENV, "ember2018")
    monkeypatch.setattr(inv, "build_detector_backend", _no_backend)
    monkeypatch.setattr(inv, "source_format_of", lambda st: "RAW_PE")
    out = v5.investigate(cfg, file=str(_pe(tmp_path, 8 * MIB + 1)))
    assert out["overall_status"] == "NOT_ANALYZED_TOO_LARGE" and out["limit_bytes"] == 8 * MIB
    assert "tối đa 8 MiB" in out["reason"]


def test_ember2024_extractor_refuses_above_16_mib_before_parsing(tmp_path, monkeypatch):
    monkeypatch.setattr(X24, "extract_from_bytes", lambda *a, **k: pytest.fail("bytes must not be parsed"), raising=False)
    r = X24.extract_from_file(str(_pe(tmp_path, 16 * MIB + 1)))
    assert r.status != "OK" and getattr(r, "vector", None) is None


def test_adapters_refuse_above_16_mib():
    with pytest.raises(ValueError, match="16 MiB"):
        IMP.inspect_bytes(b"MZ" + b"0" * IMP.MAX_BYTES)


def _scan_with_size(cfg, size, **kw):
    from tests.test_task12_web import make_case, make_scan
    cid = make_case(cfg)
    p = Path(cfg.cases_dir) / cid / "case_state.json"
    st = json.loads(p.read_text(encoding="utf-8"))
    st["target_ref"]["snapshot"]["size_bytes"] = size
    p.write_text(json.dumps(st), encoding="utf-8")
    return make_scan(cfg, kw.pop("n", 1), case_id=cid, **kw)


def test_large_analysed_file_gets_the_plain_note(running, cfg):
    big = _scan_with_size(cfg, 12 * MIB, n=1)
    small = _scan_with_size(cfg, 1 * MIB, n=2)
    _, req, _token, _port = running()
    assert req("GET", f"/api/v1/files/{big}")[1]["notes"][0] == API.LARGE_NOTE_VI
    assert API.LARGE_NOTE_VI not in req("GET", f"/api/v1/files/{small}")[1]["notes"]


def test_too_large_file_has_no_large_note(running, cfg):
    sid = _scan_with_size(cfg, 17 * MIB, overall_status="NOT_ANALYZED_TOO_LARGE",
                          triage_status="NOT_ANALYZED_TOO_LARGE", detector_verdict=None, effective_action=None,
                          policy="triage-policy-v1.1")
    _, req, _token, _port = running()
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["status"] == "TOO_LARGE" and API.LARGE_NOTE_VI not in f["notes"]


def test_code_view_keeps_its_own_8_mib_limit(running, cfg):
    """TASK 24: analysis opens to 16 MiB but "Xem sâu" stays at 8 MiB (5 benign 10-32 MiB files: 1/5 clean)."""
    from dacn.web import server as S
    from investigation_v4 import code_view_adapter as CA, code_view_tool as CV
    assert API.CODE_VIEW_MAX_BYTES == CV.MAX_TARGET_BYTES == CA.MAX_PE_BYTES == 8 * MIB
    sid = _scan_with_size(cfg, 12 * MIB, n=3)
    api, req, token, port = running()
    h = {"Origin": f"http://127.0.0.1:{port}", S.TOKEN_HEADER: token, "Content-Type": "application/json"}
    r, body = req("POST", "/api/v2/code-view", h, json.dumps({"scan_id": sid}).encode())
    assert r.status == 409 and body["error"]["code"] == "FILE_TOO_LARGE"
    assert body["error"]["message"] == "Chỉ xem sâu được file tối đa 8 MiB."
    assert api.code_view_case() is None                                       # nothing started


def test_status_write_retries_a_refused_replace(cfg, monkeypatch):
    """TASK 24 E2E: os.replace is refused on Windows while the dashboard reads the status file."""
    from investigation_v4 import code_view_tool as CV
    real, calls = CV.os.replace, []

    def flaky(a, b):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError(5, "Access is denied")
        return real(a, b)
    monkeypatch.setattr(CV.os, "replace", flaky)
    monkeypatch.setattr(CV.time, "sleep", lambda s: None)
    cid = "CASE-" + "b" * 32
    CV.write_status(cfg, cid, {"case_id": cid, "state": "DONE"})
    assert len(calls) == 3 and CV.read_status(cfg, cid)["state"] == "DONE"
    assert not list(CV.status_path(cfg, cid).parent.glob("*.tmp"))
