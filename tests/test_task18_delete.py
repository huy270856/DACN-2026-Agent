"""TASK 18A: delete scan results (mvp.delete_scans + POST /api/v2/scans/delete)."""
import json
import os
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dacn import mvp
from dacn.config import AppConfig
from dacn.work_lock import WorkStore
from tests.test_task12_web import running  # noqa: F401  (fixture)


@pytest.fixture
def cfg(tmp_path):
    c = AppConfig.from_home(tmp_path / "home")
    c.ensure_dirs()
    return c


def _hex(n): return uuid.uuid4().hex[:n]


def make_scan(cfg, case_id=None, *, receipt_only_run=True):
    """One scan with its case, collection, two runs (one with a staged target.bin copy), report and cache entry."""
    case_id = case_id or "CASE-" + uuid.uuid4().hex
    sid = "SCAN-" + _hex(16)
    sdir = cfg.home / "mvp" / "scans"; sdir.mkdir(parents=True, exist_ok=True)
    (sdir / f"{sid}.json").write_text(json.dumps({"scan_id": sid, "case_id": case_id}), encoding="utf-8")
    cdir = cfg.cases_dir / case_id
    if not cdir.exists():
        col, run1, run2 = "COL-" + uuid.uuid4().hex, "RUN-" + uuid.uuid4().hex, "RUN-" + uuid.uuid4().hex
        cdir.mkdir(parents=True)
        (cdir / "case_state.json").write_text(json.dumps({"case_id": case_id, "collection_ids": [col],
            "tool_runs": [{"tool": "x", "collection_id": col}], "evidence": [{"source": {"tool_run_id": run1}}]}))
        (cfg.collections_dir / col).mkdir(parents=True)
        (cfg.collections_dir / col / "context.json").write_text("{}")
        for run in (run1, run2):
            (cfg.artifacts_dir / run).mkdir(parents=True)
            (cfg.artifacts_dir / run / "execution_receipt.json").write_text(json.dumps({"case_id": case_id}))
        (cfg.artifacts_dir / run1 / "target.bin").write_bytes(b"MZ copy")
        rep = cfg.home / "reports"; rep.mkdir(exist_ok=True)
        (rep / f"{case_id}-v5-{_hex(8)}.json").write_text("{}")
        (rep / f"{case_id}-v5-{_hex(8)}.md").write_text("x")
        cache = cfg.home / "mvp" / "scan_cache"; cache.mkdir(parents=True, exist_ok=True)
        (cache / f"{uuid.uuid4().hex}{uuid.uuid4().hex}.json").write_text(json.dumps({"record": {"case_id": case_id}}))
    return sid, case_id


def leftovers(cfg, case_id):
    # mvp/locks/<case>.lock is an empty OS-lock file (review M1), kept on purpose: unlinking it would race a waiter.
    found = [p for p in cfg.home.rglob("*") if case_id in p.name and p.parent.name != "locks"]
    for p in cfg.artifacts_dir.glob("RUN-*/execution_receipt.json"):
        if json.loads(p.read_text()).get("case_id") == case_id:
            found.append(p)
    for p in (cfg.home / "mvp" / "scan_cache").glob("*.json"):
        if case_id in p.read_text():
            found.append(p)
    return found


def journal(cfg):
    p = cfg.home / "mvp" / "journal.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def request(cfg, case_id, state="PENDING", minutes=10):
    d = cfg.home / "mvp" / "requests"; d.mkdir(parents=True, exist_ok=True)
    rid = "APR-" + uuid.uuid4().hex
    exp = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
    (d / f"{rid}.json").write_text(json.dumps({"kind": "QUARANTINE", "state": state, "quarantine": {"case_id": case_id},
                                               "request": {"request_id": rid, "expires_at": exp}}))
    return d / f"{rid}.json"


def test_delete_one_removes_everything_and_journals(cfg):
    sid, cid = make_scan(cfg)
    other, ocid = make_scan(cfg)
    (cfg.home / "run_ledger.jsonl").write_text("{}\n")
    out = mvp.delete_scans(cfg, [sid])
    assert out["deleted"] == [sid] and out["cases_removed"] == [cid] and not out["errors"] and not out["skipped"]
    assert leftovers(cfg, cid) == []
    assert leftovers(cfg, ocid), "the other scan must be untouched"
    assert (cfg.home / "run_ledger.jsonl").read_text() == "{}\n"
    j = journal(cfg)[-1]
    assert j["op"] == "SCANS_DELETED" and j["count"] == 1 and j["scan_ids"] == [sid]
    assert str(cfg.home) not in json.dumps(j)


def test_shared_case_removed_only_with_last_reference(cfg):
    a, cid = make_scan(cfg)
    b, _ = make_scan(cfg, cid)
    assert mvp.delete_scans(cfg, [a])["cases_removed"] == []
    assert (cfg.cases_dir / cid).exists()
    assert mvp.delete_scans(cfg, [b])["cases_removed"] == [cid]
    assert leftovers(cfg, cid) == []


@pytest.mark.parametrize("state,minutes", [("PENDING", 10), ("APPROVED_USED", 10), ("MANUAL_CHECK_REQUIRED", 10)])
def test_refuses_live_or_applied_quarantine(cfg, state, minutes):
    sid, cid = make_scan(cfg)
    req = request(cfg, cid, state, minutes)
    before = req.read_bytes()
    out = mvp.delete_scans(cfg, [sid])
    assert out["deleted"] == [] and out["skipped"][0]["reason"] == "QUARANTINE_ACTIVE"
    assert (cfg.cases_dir / cid).exists() and req.read_bytes() == before


def test_expired_pending_or_restored_request_does_not_block(cfg):
    sid, cid = make_scan(cfg)
    request(cfg, cid, "PENDING", -5); request(cfg, cid, "RESTORED")
    assert mvp.delete_scans(cfg, [sid])["deleted"] == [sid]


def test_unreadable_request_refuses_everything(cfg):
    sid, _ = make_scan(cfg)
    d = cfg.home / "mvp" / "requests"; d.mkdir(parents=True, exist_ok=True)
    (d / "APR-broken.json").write_text("{not json")
    assert mvp.delete_scans(cfg, [sid])["skipped"][0]["reason"] == "REQUESTS_UNREADABLE"


def test_refuses_locked_case_and_running_job(cfg):
    a, ca = make_scan(cfg)
    b, cb = make_scan(cfg)
    (cfg.cases_dir / ca / "case_state.json.lock").write_text("")
    out = mvp.delete_scans(cfg, [a, b], busy_cases={cb})
    assert {s["scan_id"]: s["reason"] for s in out["skipped"]} == {a: "CASE_LOCKED", b: "JOB_RUNNING"}
    assert out["deleted"] == []


def test_refuses_when_ai_job_active_in_store(cfg):
    sid, cid = make_scan(cfg)
    from dacn.user_jobs import UserJobs
    UserJobs(cfg, autostart=False)
    with WorkStore(cfg.home).tx() as db:
        db.execute("INSERT INTO user_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", ("UJOB-1", "idem-1", json.dumps(
            {"schema_version": "user-ai-command-v1", "case_id": cid}), "RUNNING", "RUNNING", "{}", "[]", None, 0,
            os.getpid(), 0.0, 0.0, 0.0))
    assert mvp.delete_scans(cfg, [sid])["skipped"][0]["reason"] == "JOB_RUNNING"


def test_all_skips_refused_and_reports(cfg):
    a, ca = make_scan(cfg)
    b, cb = make_scan(cfg)
    request(cfg, cb, "APPROVED_USED")
    out = mvp.delete_scans(cfg, all=True)
    assert out["deleted"] == [a] and [s["scan_id"] for s in out["skipped"]] == [b]
    assert (cfg.cases_dir / cb).exists() and not (cfg.cases_dir / ca).exists()


@pytest.mark.parametrize("bad", ["../x", "SCAN-../../etc", "C:\\Windows", "SCAN-ABCDEF0123456789", "", 5])
def test_bad_ids_refused(cfg, bad):
    with pytest.raises(mvp.MvpError, match="BAD_ID"):
        mvp.delete_scans(cfg, [bad])


def test_vault_requests_and_journal_untouched(cfg):
    sid, cid = make_scan(cfg)
    q = cfg.home / "quarantine"; q.mkdir(); (q / "QACT-x.quarantined").write_bytes(b"v")
    req = request(cfg, "CASE-" + "0" * 32, "RESTORED")
    mvp._journal(cfg, {"op": "seed"})
    j0 = (cfg.home / "mvp" / "journal.jsonl").read_text(encoding="utf-8")
    snap = {p: p.read_bytes() for p in (q / "QACT-x.quarantined", req)}
    mvp.delete_scans(cfg, [sid])
    assert all(p.read_bytes() == b for p, b in snap.items())
    assert (cfg.home / "mvp" / "journal.jsonl").read_text(encoding="utf-8").startswith(j0)


def test_run_owned_by_other_case_is_kept(cfg):
    sid, cid = make_scan(cfg)
    state = json.loads((cfg.cases_dir / cid / "case_state.json").read_text())
    foreign = "RUN-" + uuid.uuid4().hex
    (cfg.artifacts_dir / foreign).mkdir()
    (cfg.artifacts_dir / foreign / "execution_receipt.json").write_text(json.dumps({"case_id": "CASE-" + "1" * 32}))
    state["evidence"].append({"tool_run_id": foreign})
    (cfg.cases_dir / cid / "case_state.json").write_text(json.dumps(state))
    mvp.delete_scans(cfg, [sid])
    assert (cfg.artifacts_dir / foreign).exists()


@pytest.mark.skipif(os.name != "nt", reason="junction test is Windows only")
def test_junction_is_not_followed(cfg, tmp_path):
    sid, cid = make_scan(cfg)
    outside = tmp_path / "outside"; outside.mkdir(); (outside / "keep.txt").write_text("keep")
    state = json.loads((cfg.cases_dir / cid / "case_state.json").read_text())
    col = state["collection_ids"][0]
    import shutil; shutil.rmtree(cfg.collections_dir / col)
    subprocess.run(["cmd", "/c", "mklink", "/J", str(cfg.collections_dir / col), str(outside)], check=True, capture_output=True)
    out = mvp.delete_scans(cfg, [sid])
    assert out["errors"] and (outside / "keep.txt").read_text() == "keep"


def test_request_created_after_snapshot_is_rechecked_under_lock(cfg, monkeypatch):
    """Review M1: a quarantine request that appears between the snapshot and the delete must stop the delete."""
    sid, cid = make_scan(cfg)
    real = mvp._quarantine_busy_cases
    calls = {"n": 0}
    def racing(config):
        calls["n"] += 1
        if calls["n"] == 1:
            out = real(config)          # snapshot: nothing pending yet
            request(cfg, cid, "PENDING")  # ...a request sneaks in right after
            return out
        return real(config)
    monkeypatch.setattr(mvp, "_quarantine_busy_cases", racing)
    out = mvp.delete_scans(cfg, [sid])
    assert out["deleted"] == [] and out["skipped"][0]["reason"] == "QUARANTINE_ACTIVE"
    assert (cfg.cases_dir / cid).exists() and (cfg.home / "mvp" / "scans" / f"{sid}.json").exists()


def test_new_scan_pointing_at_case_keeps_case(cfg, monkeypatch):
    """Review M1: a cache-hit SCAN written for the case during the delete keeps the case data."""
    sid, cid = make_scan(cfg)
    real = mvp._job_rows
    def racing(config):
        rows = real(config)
        if not (cfg.home / "mvp" / "scans" / "SCAN-ffffffffffffffff.json").exists():
            (cfg.home / "mvp" / "scans" / "SCAN-ffffffffffffffff.json").write_text(json.dumps({"case_id": cid}))
        return rows
    monkeypatch.setattr(mvp, "_job_rows", racing)
    out = mvp.delete_scans(cfg, [sid])
    assert out["deleted"] == [sid] and out["cases_removed"] == []
    assert (cfg.cases_dir / cid / "case_state.json").exists()


def test_quarantine_request_waits_for_case_lock(cfg):
    """Review M1: request_quarantine cannot run while a delete holds the case lock."""
    cid = "CASE-" + uuid.uuid4().hex
    with mvp._case_op_lock(cfg, cid):
        with pytest.raises(mvp.MvpError, match="CASE_BUSY"):
            import threading
            err = []
            def other():
                try:
                    with mvp._case_op_lock(cfg, cid, wait_s=0.3):
                        pass
                except mvp.MvpError as e:
                    err.append(e)
            t = threading.Thread(target=other); t.start(); t.join()
            raise err[0]


def test_clear_finished_jobs_keeps_active(cfg):
    from dacn.user_jobs import UserJobs
    UserJobs(cfg, autostart=False)
    with WorkStore(cfg.home).tx() as db:
        for jid, st in (("UJOB-a", "COMPLETED"), ("UJOB-b", "RUNNING"), ("UJOB-c", "FAILED")):
            db.execute("INSERT INTO user_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (jid, jid, "{}", st, st, "{}", "[]",
                       None, 0, os.getpid(), 0.0, 0.0, 0.0))
    assert mvp.clear_finished_jobs(cfg) == 2
    with WorkStore(cfg.home).read() as db:
        assert [r["id"] for r in db.execute("SELECT id FROM user_jobs")] == ["UJOB-b"]


# ------------------------------------------------------------------ API
def _post(req, port, token, path, body, **over):
    from dacn.web import server as S
    h = {"Origin": f"http://127.0.0.1:{port}", S.TOKEN_HEADER: token, "Content-Type": "application/json", **over}
    return req("POST", path, {k: v for k, v in h.items() if v is not None}, json.dumps(body).encode())


def test_api_delete_guards_and_validation(running, tmp_path):
    from dacn.web import server as S
    api, req, token, port = running()
    cfg = api.config
    sid, cid = make_scan(cfg)
    assert _post(req, port, token, "/api/v2/scans/delete", {"scan_ids": [sid]}, **{S.TOKEN_HEADER: None})[0].status == 403
    assert _post(req, port, token, "/api/v2/scans/delete", {"scan_ids": [sid]}, Origin="http://evil.test")[0].status == 403
    assert req("GET", "/api/v2/scans/delete")[0].status in (403, 404, 405)
    assert (cfg.home / "mvp" / "scans" / f"{sid}.json").exists()
    for bad in ({"scan_ids": ["../../x"]}, {"scan_ids": []}, {"all": False}, {"scan_ids": [sid], "all": True},
                {"scan_ids": ["SCAN-" + "a" * 16] * 101}):
        r = _post(req, port, token, "/api/v2/scans/delete", bad)
        assert r[0].status == 400, bad
    r, body = _post(req, port, token, "/api/v2/scans/delete", {"scan_ids": [sid]})
    assert r.status == 202 and body["deleted"] == [sid]
    assert leftovers(cfg, cid) == []
    r, body = _post(req, port, token, "/api/v2/jobs/clear", {})
    assert r.status == 202 and body["jobs_removed"] == 0


def test_refuses_active_lab_block(cfg, monkeypatch):
    """Review M2: an active LAB_REAL block keeps its case (rollback needs it)."""
    sid, cid = make_scan(cfg)
    (cfg.home / "lab-control").mkdir(); (cfg.home / "lab-control" / "control.sqlite3").write_bytes(b"")
    import dacn.commands as C
    monkeypatch.setattr(C, "lab_snapshot", lambda config, c=None: {"actions": [{"active_block": c == cid}]})
    out = mvp.delete_scans(cfg, [sid])
    assert out["skipped"][0]["reason"] == "LAB_BLOCK_ACTIVE" and (cfg.cases_dir / cid).exists()
