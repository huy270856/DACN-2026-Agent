"""TASK 09D MVP flow: scan -> Agent v5.2 (MOCK_LLM) -> policy -> D8 approval -> prevention MOCK -> rollback.
MOCK_LLM: plumbing/security mechanism only, not evidence of Agent behaviour. No live NTFS anywhere."""
import json
import shutil
from pathlib import Path

import pytest

from agent.planner import PlanResult
from dacn import mvp
from dacn.config import AppConfig
from orchestrator.trust import StaticAuthenticator
from tests.test_task09a2_v52 import MockV52

NOTEPAD = Path("C:/Windows/System32/notepad.exe")
pytestmark = pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows benign PE required")


class JAllSuspicious:
    """J MOCK: every group SUSPICIOUS citing its first visible handle (forces the BLOCK path deterministically)."""
    def __call__(self, seed):
        class P:
            def decide(self, ctx):
                h = ctx["schema"]["properties"]["refs"]["items"]["enum"][0]
                return PlanResult(json.dumps({"label": "SUSPICIOUS", "refs": [h], "note": "mock"}), 0.0, {})
        return P()


class MockBlockF(MockV52):
    def decide(self, ctx):
        r = super().decide(ctx)
        props = ctx["schema"].get("properties", {})
        if "proposed_action" in props:   # F2: no absence claims, no unresolved -> no verifier flags
            obj = json.loads(r.raw)
            obj.update(absence_claims=[], detector_relation={"value": "NOT_INFORMATIVE", "basis_sources": []})
            return PlanResult(json.dumps(obj), 0.0, {})
        return r


@pytest.fixture
def env(tmp_path):
    cfg = AppConfig.from_home(tmp_path / "home")
    lab = tmp_path / "lab"
    lab.mkdir()
    target = lab / "svchost.exe"
    shutil.copyfile(NOTEPAD, target)
    from investigation_v4 import application_v5 as v5
    inv = lambda config, file: v5.investigate(config, file=file, planner=MockBlockF(), j_planner_for_seed=JAllSuspicious())  # noqa: E731
    return cfg, lab, target, inv


def _journal(cfg):
    p = Path(cfg.home) / "mvp" / "journal.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def test_agent_block_path_needs_d8_then_mock_apply_and_rollback(env):
    cfg, lab, target, inv = env
    rec = mvp.scan_file(cfg, str(target), investigate=inv, lab_root=str(lab))
    assert rec["effective_action"] == "BLOCK_EXECUTION_PROPOSED", rec
    rid = rec["prevention_request"]
    assert rid.startswith("APR-")
    req = mvp.list_requests(cfg)[0]
    assert req["requester"] == "AGENT" and req["state"] == "PENDING"
    assert not (lab / ".task09b-mock.sqlite3").exists()            # no prevention before approval
    with pytest.raises(mvp.MvpError, match="CONFIRM_CODE_MISMATCH"):
        mvp.approve(cfg, rid, confirm="00000000", authenticator=StaticAuthenticator("alice"))
    assert not (lab / ".task09b-mock.sqlite3").exists()
    out = mvp.approve(cfg, rid, confirm=req["confirm_code"], authenticator=StaticAuthenticator("alice"))
    assert [r["status"] for r in out["results"]] == ["PLANNED", "MOCK_APPLIED", "MOCK_VERIFIED"]
    assert out["approver"] == "alice" and out["same_subject_approval"] is False
    with pytest.raises(mvp.MvpError, match="REQUEST_NOT_PENDING"):   # single use
        mvp.approve(cfg, rid, confirm=req["confirm_code"], authenticator=StaticAuthenticator("alice"))
    rb = mvp.rollback(cfg, rid, confirm=req["confirm_code"], authenticator=StaticAuthenticator("alice"))
    assert rb["result"]["status"] == "MOCK_ROLLED_BACK"
    ops = [j["op"] for j in _journal(cfg)]
    assert ops == ["request", "approve+execute", "rollback"]
    assert target.read_bytes() == NOTEPAD.read_bytes()             # target never modified / executed


def test_injected_approval_fields_are_ignored(env):
    cfg, lab, target, inv = env
    rid = mvp.scan_file(cfg, str(target), investigate=inv, lab_root=str(lab))["prevention_request"]
    p = Path(cfg.home) / "mvp" / "requests" / f"{rid}.json"
    rec = json.loads(p.read_text(encoding="utf-8"))
    rec.update(approver="mallory", human_approved=True)
    rec["request"]["approver"] = "mallory"
    p.write_text(json.dumps(rec), encoding="utf-8")
    out = mvp.approve(cfg, rid, confirm=rec["action_digest"][:8], authenticator=StaticAuthenticator("alice"))
    assert out["approver"] == "alice"                               # D8 authenticated subject only
    # A forged "already approved" state cannot execute anything: approve refuses, rollback finds no applied rule.
    rid2 = mvp.request_block(cfg, rec["block"]["case_id"], requester="USER", lab_root=str(lab), requester_subject="bob")["request_id"]
    p2 = Path(cfg.home) / "mvp" / "requests" / f"{rid2}.json"
    r2 = json.loads(p2.read_text(encoding="utf-8"))
    r2.update(state="APPROVED_USED", event={"decision": "APPROVED", "authenticated_subject": "agent"}, mode="mock")
    p2.write_text(json.dumps(r2), encoding="utf-8")
    with pytest.raises(mvp.MvpError, match="REQUEST_NOT_PENDING"):
        mvp.approve(cfg, rid2, confirm=r2["action_digest"][:8], authenticator=StaticAuthenticator("alice"))
    assert mvp.rollback(cfg, rid2, confirm=r2["action_digest"][:8], authenticator=StaticAuthenticator("alice"))["result"]["status"] == "REJECTED"


def test_tampered_action_and_expired_approval_rejected(env, monkeypatch):
    cfg, lab, target, inv = env
    case = mvp.scan_file(cfg, str(target), investigate=inv, lab_root=str(lab))["case_id"]
    rid = mvp.request_block(cfg, case, requester="USER", lab_root=str(lab), requester_subject="alice")["request_id"]
    p = Path(cfg.home) / "mvp" / "requests" / f"{rid}.json"
    rec = json.loads(p.read_text(encoding="utf-8"))
    rec["request"]["effect_summary"] = "something else"
    p.write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(mvp.MvpError, match="ACTION_DIGEST_MISMATCH"):
        mvp.approve(cfg, rid, confirm=rec["action_digest"][:8], authenticator=StaticAuthenticator("alice"))
    monkeypatch.setattr(mvp, "APPROVAL_TTL_S", 1)
    rid3 = mvp.request_block(cfg, case, requester="USER", lab_root=str(lab), requester_subject="alice")
    import time
    time.sleep(1.2)
    with pytest.raises(mvp.MvpError, match="D8_REJECTED"):
        mvp.approve(cfg, rid3["request_id"], confirm=rid3["confirm_code"], authenticator=StaticAuthenticator("alice"))
    req3 = json.loads((Path(cfg.home) / "mvp" / "requests" / f"{rid3['request_id']}.json").read_text(encoding="utf-8"))
    assert req3["state"] == "REJECTED_BY_D8" and req3["results"] == []


def test_user_request_same_subject_recorded_and_dry_run(env):
    cfg, lab, target, inv = env
    case = mvp.scan_file(cfg, str(target), investigate=inv, lab_root=str(lab))["case_id"]
    r = mvp.request_block(cfg, case, requester="USER", lab_root=str(lab), requester_subject="alice")
    out = mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                      mode="dry-run")
    assert out["same_subject_approval"] is True and [x["status"] for x in out["results"]] == ["PLANNED"]
    j = [x for x in _journal(cfg) if x["op"] == "approve+execute"][-1]
    assert j["same_subject_approval"] is True and "separation of duties" in j["limitation"] and j["requester"] == "USER"
    assert mvp.rollback(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"))["result"]["status"] == "NOTHING_APPLIED"


def test_outside_lab_and_live_fail_closed(env, tmp_path):
    cfg, lab, target, inv = env
    case = mvp.scan_file(cfg, str(NOTEPAD), investigate=inv, lab_root=str(lab))
    assert str(case.get("prevention_request", "")).startswith("NOT_CREATED: TARGET_OUTSIDE_LAB")
    with pytest.raises(mvp.MvpError, match="TARGET_OUTSIDE_LAB"):
        mvp.request_block(cfg, case["case_id"], requester="USER", lab_root=str(lab), requester_subject="alice")
    c2 = mvp.scan_file(cfg, str(target), investigate=inv, lab_root=str(lab))["case_id"]
    r = mvp.request_block(cfg, c2, requester="USER", lab_root=str(lab), requester_subject="alice")
    with pytest.raises(mvp.MvpError, match="LIVE_NTFS_DISABLED"):
        mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"), mode="live")
    with pytest.raises(mvp.MvpError, match="REQUESTER_UNSUPPORTED"):
        mvp.request_block(cfg, c2, requester="TOOL", lab_root=str(lab))


def test_rank_and_watch_adapter(env):
    cfg, lab, target, inv = env
    rows = [{"path": "b", "effective_action": "MONITOR", "risk_assessment": "LOW"},
            {"path": "a", "effective_action": "BLOCK_EXECUTION_PROPOSED", "risk_assessment": "HIGH"},
            {"path": "c", "effective_action": "MANUAL_REVIEW", "risk_assessment": None}]
    assert [r["path"] for r in mvp.rank(rows)] == ["a", "c", "b"]
    from monitoring.schemas import ScanCandidate, build_target_ref
    sink = mvp.InvestigateSink(cfg, investigate=inv, lab_root=str(lab))
    sink.submit_candidate(ScanCandidate(candidate_id="C1", source_event_id="E1", source="file_watcher", created_at_utc="t",
                                        target_kind="FILE", target_ref=build_target_ref("FILE", str(target)),
                                        pe_probe={"status": "VALID_PE"}, reason="test"))
    assert sink.results[0]["source"] == "WATCH" and sink.results[0]["case_id"]


def test_block_fields_bound_and_journal_single_use(env):
    cfg, lab, target, inv = env
    case = mvp.scan_file(cfg, str(target), investigate=inv, lab_root=str(lab))["case_id"]
    other = lab / "other.exe"
    shutil.copyfile(NOTEPAD, other)
    r = mvp.request_block(cfg, case, requester="USER", lab_root=str(lab), requester_subject="alice")
    p = Path(cfg.home) / "mvp" / "requests" / f"{r['request_id']}.json"
    rec = json.loads(p.read_text(encoding="utf-8"))
    rec["block"]["lab_relative_path"] = "other.exe"          # swap target outside the D8 digest
    p.write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(mvp.MvpError, match="BLOCK_NOT_BOUND"):
        mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"))
    r2 = mvp.request_block(cfg, case, requester="USER", lab_root=str(lab), requester_subject="alice")
    mvp.approve(cfg, r2["request_id"], confirm=r2["confirm_code"], authenticator=StaticAuthenticator("alice"))
    p2 = Path(cfg.home) / "mvp" / "requests" / f"{r2['request_id']}.json"
    rec2 = json.loads(p2.read_text(encoding="utf-8"))
    rec2["state"] = "PENDING"                                 # forged reset of the single-use state
    p2.write_text(json.dumps(rec2), encoding="utf-8")
    with pytest.raises(mvp.MvpError, match="REQUEST_ALREADY_USED"):
        mvp.approve(cfg, r2["request_id"], confirm=r2["confirm_code"], authenticator=StaticAuthenticator("alice"))
