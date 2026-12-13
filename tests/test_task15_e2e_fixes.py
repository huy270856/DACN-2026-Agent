"""TASK 15B fixes found by the real host E2E smoke. Each test failed before its fix.

E-04: with Ollama down the dashboard accepted FULL (AI) scan/watch jobs; the AI step then failed and a
benign file was shown as "Cần chú ý" only because the AI infrastructure was off. The job intake now
refuses FULL work up front, exactly like the "Nhờ AI điều tra" button. FAST work is unaffected and
the v5.2 fail-closed policy / Node C triage are unchanged.
"""
import pytest

from dacn.web import api as A


class _Jobs:
    def __init__(self):
        self.calls = []

    def submit(self, *args):
        self.calls.append(("scan",) + args)
        return {"job_id": "UJOB-x"}


class _Watches:
    def __init__(self):
        self.calls = []

    def start(self, *args):
        self.calls.append(("watch",) + args)
        return {"watch_id": "WATCH-x"}


def _api(tmp_path, state):
    class Cfg:
        home = tmp_path
    api = A.Api(Cfg(), ollama=lambda: dict(state))
    jobs, watches = _Jobs(), _Watches()
    api.user_jobs = lambda: jobs
    api.watches = lambda: watches
    return api, jobs, watches


OFFLINE = {"reachable": False, "model_ready": False, "model": "qwen3.5:4b"}
NO_MODEL = {"reachable": True, "model_ready": False, "model": "qwen3.5:4b"}
READY = {"reachable": True, "model_ready": True, "model": "qwen3.5:4b"}
SCAN = {"selection_id": "SEL-" + "0" * 32, "limit": 1, "idempotency_key": "t15-e04-0000001"}
WATCH = {"selection_id": "SEL-" + "0" * 32, "idempotency_key": "t15-e04-0000002"}


@pytest.mark.parametrize("state,code", [(OFFLINE, "OLLAMA_OFFLINE"), (NO_MODEL, "OLLAMA_MODEL_MISSING")])
def test_full_scan_and_watch_refused_when_ai_not_ready(tmp_path, state, code):
    api, jobs, watches = _api(tmp_path, state)
    with pytest.raises(A.ApiError) as e1:
        api.user_command("scan", dict(SCAN, mode="FULL"))
    with pytest.raises(A.ApiError) as e2:
        api.user_command("watch_start", dict(WATCH, mode="FULL"))
    for e in (e1, e2):
        assert e.value.status == 503 and e.value.body["error"]["code"] == code
    assert jobs.calls == [] and watches.calls == []          # nothing was queued


def test_fast_work_never_needs_ai(tmp_path):
    api, jobs, watches = _api(tmp_path, OFFLINE)
    api.user_command("scan", dict(SCAN, mode="FAST"))
    api.user_command("watch_start", dict(WATCH, mode="FAST"))
    assert [c[0] for c in jobs.calls] == ["scan"] and [c[0] for c in watches.calls] == ["watch"]


def test_full_work_accepted_when_ai_ready(tmp_path):
    api, jobs, watches = _api(tmp_path, READY)
    api.user_command("scan", dict(SCAN, mode="FULL"))
    api.user_command("watch_start", dict(WATCH, mode="FULL"))
    assert len(jobs.calls) == 1 and len(watches.calls) == 1


# E-05: pe-structure-rules-v1.4 drops STR_EMBEDDED_MZ (EMBER strings.MZ counts the bytes "MZ" anywhere in the
# file: ~1 chance hit per 64 KiB; notepad.exe has 7 hits but one real PE header). Frozen v1..v1.3 unchanged.
from investigation_v4 import structure_rules as SR, structure_tool as ST  # noqa: E402
from investigation_v4.structure_adapter import RULES_FOR  # noqa: E402


def _raw(mz=7, **strings):
    return {"general": {"has_signature": False, "has_tls": True}, "imports": {"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]},
            "exports": ["f"], "strings": {"MZ": mz, "urls": 1, "registry": 2, "paths": 3, **strings},
            "header": {"coff": {"timestamp": 0, "characteristics": ["RELOCS_STRIPPED"]}, "optional": {}},
            "section": {"entry": ".text", "sections": [
                {"name": ".text", "props": ["CNT_CODE", "MEM_EXECUTE", "MEM_WRITE"], "size": 4096, "vsize": 4096, "entropy": 7.5},
                {"name": "fothk", "props": [], "size": 0, "vsize": 8192, "entropy": 0}]}}


def _ids(version):
    return [f["rule_id"] for f in SR.facts(_raw(), version, now_ts=10)]


def test_v14_emits_no_embedded_mz_fact():
    assert "STR_EMBEDDED_MZ" not in _ids(SR.RULES_VERSION_14)
    assert "STR_EMBEDDED_MZ" not in SR.descriptions(SR.RULES_VERSION_14)


def test_v13_history_still_emits_it():
    assert "STR_EMBEDDED_MZ" in _ids(SR.RULES_VERSION_13)


def test_v14_other_rules_identical_to_v13():
    def strip(v):
        return [{k: f[k] for k in ("rule_id", "observed", "description")}
                for f in SR.facts(_raw(), v, now_ts=10) if f["rule_id"] != "STR_EMBEDDED_MZ"]
    assert strip(SR.RULES_VERSION_14) == strip(SR.RULES_VERSION_13)


def test_raw_pe_pinned_to_v14_and_cache_key_uses_it(tmp_path):
    from dacn import mvp
    assert RULES_FOR["RAW_PE"] == SR.RULES_VERSION_14 == "pe-structure-rules-v1.4"
    assert ST.ARGUMENTS_RAW == {"rules_version": SR.RULES_VERSION_14}
    import inspect
    assert "structure_rules.RULES_VERSION_14" in inspect.getsource(mvp.cache_components)


def test_schemas_accept_v14():
    import json
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "d0" / "schemas"
    for name in ("pe-structure-input-v1.schema.json", "pe-structure-output-v1.schema.json"):
        assert "pe-structure-rules-v1.4" in (root / name).read_text(encoding="utf-8")


# E-04b (review Low): a FULL job that already ran while Ollama was down (e.g. a FULL watch) left a benign file
# labelled only "Cần chú ý". Display-only fix: same ATTENTION status (fail-closed, filters unchanged), but the
# text says the AI could not run and what the detector said. Policy v5.2 / Node C untouched.
from tests.test_audit_batch1 import _write_bound_report  # noqa: E402
from tests.test_task12_web import cfg, make_case, make_scan, running  # noqa: E402,F401

FULL_INCOMPLETE = dict(scan_mode="FULL_V5", overall_status="INVESTIGATION_INCOMPLETE", triage_status=None,
                       effective_action="MANUAL_REVIEW", detector_verdict="benign")


def _failed_report(cfg, cid, failure):
    _write_bound_report(cfg, cid, status="INVESTIGATION_INCOMPLETE", final=None, failure=failure,
                        effective_recommendation={"action": "MANUAL_REVIEW", "agent_proposed_action": None,
                                                  "flag_classes": {"blocking": ["no_valid_final"], "advisory": []}})


@pytest.mark.parametrize("failure", [
    "Ollama inference failed: URLError: <urlopen error [WinError 10061] refused>",
    "Ollama inference failed: TimeoutError: timed out"])
def test_full_scan_with_ai_down_says_ai_did_not_run(running, cfg, failure):
    cid = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=cid, **FULL_INCOMPLETE)
    _failed_report(cfg, cid, failure)
    _, req, _, _ = running()
    row = req("GET", "/api/v1/files")[1]["files"][0]
    assert row["status"] == "ATTENTION"                       # fail-closed status kept
    assert row["status_text"].startswith("AI chưa chạy được")
    assert "không cảnh báo" in row["status_text"]
    detail = req("GET", f"/api/v1/files/{sid}")[1]
    assert detail["status_text"] == row["status_text"]
    assert detail["headline"].startswith("AI chưa chạy được") and "cần người xem lại" not in detail["headline"]


def test_validation_failure_keeps_attention_text(running, cfg):
    cid = make_case(cfg)
    make_scan(cfg, 1, case_id=cid, **FULL_INCOMPLETE)
    _failed_report(cfg, cid, "VALIDATION_REPAIR_EXHAUSTED")    # the AI ran; its output was rejected
    _, req, _, _ = running()
    assert req("GET", "/api/v1/files")[1]["files"][0]["status_text"] == "Cần chú ý"


def test_malicious_never_relabelled(running, cfg):
    cid = make_case(cfg)
    make_scan(cfg, 1, case_id=cid, **dict(FULL_INCOMPLETE, detector_verdict="malicious"))
    _failed_report(cfg, cid, "Ollama inference failed: URLError: refused")
    _, req, _, _ = running()
    assert req("GET", "/api/v1/files")[1]["files"][0]["status_text"] == "Cần chú ý"
