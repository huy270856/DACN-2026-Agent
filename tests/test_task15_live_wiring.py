"""TASK 15C part 2: live quarantine wired through D8 (mvp) and audited into Node C as `response-audit-live-v1`.

Real local scan (scan --fast, detector outside Git) of a COPY of Windows' PING.EXE; the only process started is that
benign copy. Approvals use StaticAuthenticator (unit test of the D8 plumbing, not a human click).
"""
import copy
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

import case_manager as cm
from dacn import mvp
from dacn.config import AppConfig
from orchestrator.trust import InMemoryKeyProvider, ResponseAuditSigner, StaticAuthenticator
from response.prevention import receipt as R

PING = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
pytestmark = pytest.mark.skipif(os.name != "nt" or not PING.exists(), reason="Windows host required")


@pytest.fixture(autouse=True)
def no_real_dialog(monkeypatch):
    import dacn.commands as C

    def boom(text):
        raise AssertionError("a test reached the REAL native dialog")
    monkeypatch.setattr(C, "native_confirm", boom)


@pytest.fixture
def env(tmp_path):
    cfg = AppConfig.from_home(tmp_path / "home")
    work = tmp_path / "work"
    work.mkdir()
    target = work / "fakeping.exe"
    shutil.copyfile(PING, target)
    try:
        rec = mvp.scan_file_fast(cfg, str(target))
    except Exception as exc:   # detector model lives outside Git
        pytest.skip(f"local detector unavailable: {exc}")
    return cfg, target, rec["case_id"]


def _case(cfg, cid):
    return cm.validate_case(cm.read_json(cm.case_path(cfg.cases_dir, cid)))


def _start(target):
    p = subprocess.Popen([str(target), "-t", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=subprocess.CREATE_NO_WINDOW)
    time.sleep(0.5)
    return p


def test_scan_case_lifecycle_refuses_legacy_response(env):
    cfg, _, cid = env
    assert _case(cfg, cid)["lifecycle_status"] == "READY_FOR_INVESTIGATION"


def test_quarantine_and_restore_end_to_end_with_node_c_receipts(env):
    cfg, target, cid = env
    proc = _start(target)
    try:
        r = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
        assert [p["pid"] for p in r["processes"]] == [proc.pid]
        assert str(proc.pid) in r["effect_summary"] and str(target) in r["effect_summary"]
        with pytest.raises(mvp.MvpError, match="QUARANTINE_NEEDS_LIVE_MODE"):
            mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"))
        with pytest.raises(mvp.MvpError, match="CONFIRM_CODE_MISMATCH"):
            mvp.approve(cfg, r["request_id"], confirm="00000000", authenticator=StaticAuthenticator("alice"), mode="live")
        rev0 = _case(cfg, cid)["revision"]
        out = mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                          mode="live")
        assert out["result"]["status"] == "QUARANTINED_VERIFIED" and out["audit"]["state"] == "IN_NODE_C"
        assert proc.wait(5) is not None and not target.exists()
        state = _case(cfg, cid)
        assert state["revision"] == rev0 + 1 and state["lifecycle_status"] == "READY_FOR_INVESTIGATION"
        h = state["response_history"][-1]
        assert h["receipt_id"] == out["receipt_id"] and h["status"] == "QUARANTINED_VERIFIED"
        assert h["approver"] == "alice" and h["receipt"]["processes_stopped"][0]["pid"] == proc.pid
        assert h["receipt"]["schema_version"] == "response-audit-live-v1" and "Live quarantine" in h["note"]
        with pytest.raises(mvp.MvpError, match="REQUEST_NOT_PENDING"):
            mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"), mode="live")
        back = mvp.rollback(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"))
        assert back["result"]["status"] == "RESTORED_VERIFIED" and back["audit"]["state"] == "IN_NODE_C"
        assert target.exists()
        state = _case(cfg, cid)
        assert state["response_history"][-1]["receipt"]["restores_receipt_id"] == out["receipt_id"]
        assert state["response_history"][-1]["receipt"]["action"] == "RESTORE_FILE"
        listed = {x["request_id"]: x for x in mvp.list_requests(cfg)}
        assert listed[r["request_id"]]["state"] == "RESTORED" and listed[r["request_id"]]["kind"] == "QUARANTINE"
    finally:
        if proc.poll() is None:
            proc.kill()


def test_new_process_after_request_is_refused_without_effect(env):
    cfg, target, cid = env
    r = mvp.request_quarantine(cfg, cid, requester="AGENT")
    assert r["processes"] == []
    proc = _start(target)
    try:
        out = mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                          mode="live")
        assert out["result"]["reason_code"] == "PROCESSES_CHANGED" and out["audit"]["state"] == "NO_EFFECT"
        assert proc.poll() is None and target.exists()
        assert not _case(cfg, cid)["response_history"]
    finally:
        proc.kill()


def test_agent_can_request_but_approval_is_the_authenticated_subject(env):
    cfg, _, cid = env
    r = mvp.request_quarantine(cfg, cid, requester="AGENT")
    stored = cm.read_json(Path(cfg.home) / "mvp" / "requests" / f"{r['request_id']}.json")
    assert stored["requester_subject"] == "agent:investigation-v5.2" and stored["event"] is None
    stored["approver"] = "agent"; stored["event"] = {"decision": "APPROVED"}   # forged approval fields are ignored
    cm.write_atomic(Path(cfg.home) / "mvp" / "requests" / f"{r['request_id']}.json", stored)
    out = mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("bob"), mode="live")
    assert out["approver"] == "bob"


def test_tampered_request_and_changed_file_are_refused(env):
    cfg, target, cid = env
    r = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
    p = Path(cfg.home) / "mvp" / "requests" / f"{r['request_id']}.json"
    stored = cm.read_json(p)
    stored["quarantine"]["target_path"] = str(target.with_name("other.exe"))
    cm.write_atomic(p, stored)
    with pytest.raises(mvp.MvpError, match="QUARANTINE_NOT_BOUND"):
        mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("a"), mode="live")
    r2 = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
    with open(target, "ab") as f:
        f.write(b"\0")
    out = mvp.approve(cfg, r2["request_id"], confirm=r2["confirm_code"], authenticator=StaticAuthenticator("a"), mode="live")
    assert out["result"]["reason_code"] == "TARGET_CHANGED" and target.exists()


# ------------------------------------------------------------------ Node C receipt contract
def _receipt(cfg, target, cid):
    r = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
    out = mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                      mode="live")
    return _case(cfg, cid)["response_history"][-1]["receipt"], out


def _commit(cfg, receipt):
    from orchestrator.case_bridge import CaseBridge
    return CaseBridge().commit_response_receipt(cm.case_path(cfg.cases_dir, receipt["case_id"]), receipt,
                                                signer=ResponseAuditSigner(InMemoryKeyProvider()))


def test_receipt_duplicate_not_appended_and_tampering_rejected(env):
    cfg, target, cid = env
    receipt, _ = _receipt(cfg, target, cid)
    n = len(_case(cfg, cid)["response_history"])
    assert _commit(cfg, receipt)["duplicate"] is True and len(_case(cfg, cid)["response_history"]) == n
    bad = []
    for mutate in (lambda x: x.update(case_id="CASE-" + "0" * 32),
                   lambda x: x["target_ref"]["observed"].update(path="C:\\other.exe"),
                   lambda x: x.update(approved_at_revision=x["approved_at_revision"] + 50),
                   lambda x: x["approval_event"].update(authenticated_subject="mallory"),
                   lambda x: x.update(target_sha256="0" * 64),
                   lambda x: x["approved_action"].update(effect_summary="something else"),
                   lambda x: x.update(status="RESTORED_VERIFIED"),
                   lambda x: x["approval_event"].update(decision="REJECTED")):
        r2 = copy.deepcopy(receipt)
        mutate(r2)
        r2["receipt_id"] = "RCP-" + os.urandom(16).hex()
        r2["action_id"] = receipt["action_id"]
        with pytest.raises(Exception):
            _commit(cfg, r2)
        bad.append(True)
    assert len(_case(cfg, cid)["response_history"]) == n and len(bad) == 8


def test_unsigned_live_receipt_is_refused_by_node_c(env):
    cfg, target, cid = env
    receipt, _ = _receipt(cfg, target, cid)
    r2 = dict(copy.deepcopy(receipt), receipt_id="RCP-" + os.urandom(16).hex(), action_id="QACT-" + os.urandom(16).hex())
    payload = {"schema_version": R.VERSION, "receipt": r2, "receipt_sha256": R.fingerprint(r2), "commit_revision":
               _case(cfg, cid)["revision"], "audit_only": True, "human_approved": True, "approver": "alice"}
    with pytest.raises(PermissionError):
        cm.apply_update(cm.case_path(cfg.cases_dir, cid), "response", payload)


def test_legacy_response_still_requires_investigation(env):
    cfg, _, cid = env
    with pytest.raises(PermissionError):   # legacy path unchanged: proof first, then lifecycle
        cm.apply_update(cm.case_path(cfg.cases_dir, cid), "response",
                        {"status": "APPROVED", "description": "x", "human_approved": True, "approver": "a"})


# ------------------------------------------------------------------ request store reads
def test_request_store_reader_never_sees_a_half_written_request(env):
    cfg, _, cid = env
    r = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
    rec = mvp._load(cfg, r["request_id"])
    stop, errors = threading.Event(), []

    def writer():
        while not stop.is_set():
            try:
                mvp._save(cfg, rec)
            except Exception as exc:   # noqa: BLE001  a dead writer must fail the test, not pass it
                errors.append("writer " + repr(exc))
                return
            time.sleep(0.002)

    t = threading.Thread(target=writer)
    t.start()
    try:
        end = time.monotonic() + 3
        while time.monotonic() < end:
            try:
                mvp.list_requests(cfg)
            except Exception as exc:   # noqa: BLE001
                errors.append(repr(exc))
                break
            time.sleep(0.002)
    finally:
        stop.set()
        t.join()
    assert not errors


def test_journal_reader_skips_only_a_torn_last_line(env):
    cfg, _, _ = env
    p = Path(cfg.home) / "mvp" / "journal.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('{"op": "a"}\n{"op": "b"}\n{"op": ', encoding="utf-8")
    assert [j["op"] for j in mvp._read_journal(cfg)] == ["a", "b"]
    p.write_text('{"op": "a"}\n{"op": \n{"op": "b"}\n', encoding="utf-8")
    with pytest.raises(ValueError):
        mvp._read_journal(cfg)


# ------------------------------------------------------------------ dashboard API (same POST path as the job API)
def test_dashboard_quarantine_flow_and_refusals(env):
    from dacn.web import api as A
    cfg, target, cid = env
    api = A.Api(cfg, ollama=lambda: {"ready": True})
    api.native_confirmer = lambda text: True   # never a real dialog in tests
    view = api.file(next(r["scan_id"] for r in api._records()[0] if r["case_id"] == cid))
    assert view["prevention"]["quarantine"]["can_request"] is True
    with pytest.raises(A.ApiError) as e:
        api.user_command("quarantine_request", {"case_id": "CASE-" + "0" * 32})
    assert e.value.status == 404
    with pytest.raises(A.ApiError) as e:
        api.user_command("quarantine_approve", {"request_id": "APR-x", "confirm": "zz", "extra": 1})
    assert e.value.status == 400
    proc = _start(target)
    try:
        q = api.user_command("quarantine_request", {"case_id": cid})["quarantine"]
        assert [p["pid"] for p in q["processes"]] == [proc.pid]
        with pytest.raises(A.ApiError) as e:   # second request while one is pending
            api.user_command("quarantine_request", {"case_id": cid})
        assert e.value.status == 409
        reqs, bad = api._requests()
        mine = [x for x in reqs if x["request_id"] == q["request_id"]][0]
        assert bad == 0 and mine["pending"] and mine["kind"] == "QUARANTINE" and mine["target"] == str(target)
        with pytest.raises(A.ApiError) as e:
            api.user_command("quarantine_approve", {"request_id": q["request_id"], "confirm": "00000000"})
        assert e.value.status == 409 and target.exists()
        out = api.user_command("quarantine_approve", {"request_id": q["request_id"], "confirm": q["confirm_code"]})
        assert out["quarantine"]["result"]["status"] == "QUARANTINED_VERIFIED" and not target.exists()
        assert proc.wait(5) is not None
        mine = [x for x in api._requests()[0] if x["request_id"] == q["request_id"]][0]
        assert mine["restorable"] and not mine["audit_pending"]
        back = api.user_command("quarantine_restore", {"request_id": q["request_id"], "confirm": q["confirm_code"]})
        assert back["quarantine"]["result"]["status"] == "RESTORED_VERIFIED" and target.exists()
    finally:
        if proc.poll() is None:
            proc.kill()


# ------------------------------------------------------------------ review M1: native confirmation on the dashboard
@pytest.mark.parametrize("answer", ["no", "timeout", "error"])
def test_dashboard_without_native_yes_has_no_effect(env, answer):
    from dacn.web import api as A
    cfg, target, cid = env
    api = A.Api(cfg, ollama=lambda: {"ready": True})
    seen = []

    def confirmer(text):
        seen.append(text)
        if answer == "error":
            raise RuntimeError("dialog failed")
        return False   # No, or MessageBoxTimeout expired
    api.native_confirmer = confirmer
    proc = _start(target)
    try:
        q = api.user_command("quarantine_request", {"case_id": cid})["quarantine"]
        with pytest.raises(A.ApiError) as e:   # a script with token + correct code still cannot pass
            api.user_command("quarantine_approve", {"request_id": q["request_id"], "confirm": q["confirm_code"]})
        assert e.value.status == 409 and "NATIVE_CONFIRMATION_DECLINED" in str(e.value.body)
        assert proc.poll() is None and target.exists() and not _case(cfg, cid)["response_history"]
        assert str(target) in seen[0] and f"PID {proc.pid}" in seen[0] and q["confirm_code"] in seen[0]
        assert mvp.list_requests(cfg)[0]["state"] == "PENDING"
        assert any(j.get("op") == "native_confirm" for j in mvp._read_journal(cfg))
    finally:
        proc.kill()


def test_dashboard_restore_also_needs_native_yes(env):
    from dacn.web import api as A
    cfg, target, cid = env
    api = A.Api(cfg, ollama=lambda: {"ready": True})
    api.native_confirmer = lambda text: True
    q = api.user_command("quarantine_request", {"case_id": cid})["quarantine"]
    api.user_command("quarantine_approve", {"request_id": q["request_id"], "confirm": q["confirm_code"]})
    assert not target.exists()
    api.native_confirmer = lambda text: False   # e.g. malware asking to restore itself
    with pytest.raises(A.ApiError):
        api.user_command("quarantine_restore", {"request_id": q["request_id"], "confirm": q["confirm_code"]})
    assert not target.exists() and len(_case(cfg, cid)["response_history"]) == 1
    api.native_confirmer = lambda text: "RESTORE" in text
    api.user_command("quarantine_restore", {"request_id": q["request_id"], "confirm": q["confirm_code"]})
    assert target.exists()


# ------------------------------------------------------------------ review M2: concurrent approvals
_RACE = """
import json, sys
from dacn import mvp
from dacn.config import AppConfig
from orchestrator.trust import StaticAuthenticator
cfg = AppConfig.from_home(sys.argv[1])
try:
    out = mvp.approve(cfg, sys.argv[2], confirm=sys.argv[3], authenticator=StaticAuthenticator("alice"), mode="live")
    print(json.dumps({"ok": out["result"]["status"]}))
except mvp.MvpError as exc:
    print(json.dumps({"refused": str(exc)}))
"""


def test_two_processes_approving_at_once_have_one_effect(env, tmp_path):
    import sys
    cfg, target, cid = env
    r = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
    script = tmp_path / "race.py"
    script.write_text(_RACE, encoding="utf-8")
    root = str(Path(__file__).resolve().parents[1])
    procs = [subprocess.Popen([sys.executable, str(script), str(cfg.home), r["request_id"], r["confirm_code"]], cwd=root,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              env=dict(os.environ, PYTHONPATH=root)) for _ in range(2)]
    outs = [json.loads(p.communicate(timeout=120)[0].strip().splitlines()[-1]) for p in procs]
    ok = [o for o in outs if "ok" in o]
    refused = [o for o in outs if "refused" in o]
    assert len(ok) == 1 and ok[0]["ok"] == "QUARANTINED_VERIFIED", outs
    assert len(refused) == 1 and refused[0]["refused"].split(":")[0].split(" ")[0] in ("REQUEST_BUSY", "REQUEST_NOT_PENDING"), outs
    assert len(_case(cfg, cid)["response_history"]) == 1
    assert mvp.list_requests(cfg)[0]["state"] == "APPROVED_USED"
