"""Durable user-job/UI API controls with inert files and synthetic scan results."""
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import time

import psutil
import pytest

from dacn import commands
from dacn.config import AppConfig
from dacn.user_jobs import UserJobs
from dacn.work_lock import WorkStore
from dacn.web.jobs import JobBusy, JobManager
from tests.test_task12_web import cfg, running


def fake_scan(config, path, *, fast=False):
    from dacn import mvp
    import uuid
    rec = {"scan_id": "SCAN-" + uuid.uuid4().hex[:16], "path": path, "case_id": None,
           "scanned_at": mvp._now(), "scan_mode": "FAST_T0" if fast else "FULL_V5", "source": "MOCK_UNIT",
           "overall_status": "COMPLETED", "effective_action": "MONITOR", "detector_verdict": "benign", "t0_missing": []}
    mvp._write_new(mvp._dir(config, "scans") / (rec["scan_id"] + ".json"), rec)
    return rec


def _claim(args):
    home, owner = args
    store = WorkStore(home)
    ok = store.claim(owner)
    if ok:
        time.sleep(0.5)
        store.release(owner)
    return ok


def _submit(args):
    home, sid, key = args
    try:
        return UserJobs(AppConfig.from_home(home), autostart=False).submit(sid, "FAST", 1, key)["state"]
    except ValueError as exc:
        return str(exc)


def _redeem(args):
    home, token, cid = args
    store = WorkStore(home)
    return store.redeem_ticket(token, cid), store.redeem_ticket(token, cid)


@pytest.fixture
def product(tmp_path):
    target = tmp_path / "inert.exe"
    target.write_bytes(b"synthetic fixture; never executed")
    config = AppConfig.from_home(tmp_path / "home")
    jobs = UserJobs(config, picker=lambda kind: str(target), scanner=fake_scan, autostart=False)
    yield jobs, target
    jobs.shutdown()


def submit(jobs, kind="FILE", mode="FAST", key="fixture-idempotent-0001", limit=50):
    selected = jobs.pick(kind)["selection"]
    return jobs.submit(selected["selection_id"], mode, limit, key), selected


def test_selection_is_opaque_expires_and_rejects_changed_bytes(product):
    jobs, target = product
    selected = jobs.pick("FILE")["selection"]
    assert selected["selection_id"].startswith("SEL-") and str(target) not in selected["selection_id"]
    target.write_bytes(b"changed")
    with pytest.raises(ValueError, match="TARGET_CHANGED"):
        jobs.submit(selected["selection_id"], "FAST", 50, "fixture-idempotent-0001")
    selected = jobs.pick("FILE")["selection"]
    with jobs.store.tx() as db:
        db.execute("UPDATE selections SET expires=0 WHERE id=?", (selected["selection_id"],))
    with pytest.raises(ValueError, match="EXPIRED"):
        jobs.submit(selected["selection_id"], "FAST", 50, "fixture-idempotent-0001")
    with pytest.raises(ValueError, match="SELECTION_ID"):
        jobs.submit(str(target), "FAST", 50, "fixture-idempotent-0001")


def test_native_picker_cancel_and_permission_error_are_explicit(product):
    jobs, _ = product
    jobs.picker = lambda kind: None
    assert jobs.pick("FILE") == {"cancelled": True, "selection": None}
    def denied(kind): raise PermissionError("fixture denied")
    jobs.picker = denied
    with pytest.raises(PermissionError): jobs.pick("FOLDER")


def test_persist_before_dispatch_reload_and_domain_result(product):
    jobs, _ = product
    job, selected = submit(jobs)
    assert job["state"] == "QUEUED"
    restarted = UserJobs(jobs.config, scanner=fake_scan, autostart=False)
    assert restarted.get(job["job_id"])["state"] == "QUEUED"  # same creator still alive
    assert restarted.run_next()
    view = jobs.get(job["job_id"])
    assert view["state"] == "COMPLETED" and view["counts"]["processed"] == 1
    assert view["results"][0]["scan_id"]
    assert jobs.submit(selected["selection_id"], "FAST", 50, "fixture-idempotent-0001")["job_id"] == job["job_id"]
    with pytest.raises(ValueError, match="IDEMPOTENCY"):
        jobs.submit(selected["selection_id"], "FULL", 50, "fixture-idempotent-0001")


def test_folder_counts_limit_and_cancellation_between_files(product, tmp_path):
    jobs, _ = product
    folder = tmp_path / "folder"
    folder.mkdir()
    for i in range(4): (folder / (str(i) + ".exe")).write_bytes(b"fixture")
    (folder / "note.txt").write_text("fixture")
    (folder / "subfolder").mkdir()
    jobs.picker = lambda kind: str(folder)
    job, _ = submit(jobs, "FOLDER", limit=3)
    def cancel_after_one(config, path, *, fast):
        jobs.cancel(job["job_id"])
        return fake_scan(config, path, fast=fast)
    jobs.scanner = cancel_after_one
    jobs.run_next()
    view = jobs.get(job["job_id"])
    assert view["state"] == "CANCELLED"
    assert view["counts"] == {"discovered": 6, "eligible": 4, "skipped_unsupported": 2, "skipped_limit": 1,
                              "planned": 3, "processed": 1, "failed": 0, "pending": 2}


def test_failed_file_is_counted_and_persisted_not_hidden(product):
    jobs, _ = product
    job, _ = submit(jobs)
    def broken(*a, **kw): raise PermissionError("fixture denied")
    jobs.scanner = broken
    jobs.run_next()
    view = jobs.get(job["job_id"])
    assert view["state"] == "PARTIAL" and view["counts"]["failed"] == 1
    scan = view["results"][0]["scan_id"]
    assert json.loads((jobs.config.home / "mvp/scans" / (scan + ".json")).read_text())["overall_status"] == "SCAN_ERROR"


def test_dead_process_and_pid_reuse_interrupt_without_replay(product):
    jobs, _ = product
    job, _ = submit(jobs)
    with jobs.store.tx() as db:
        db.execute("UPDATE user_jobs SET state='RUNNING',started=0 WHERE id=?", (job["job_id"],))
        db.execute("INSERT INTO heavy VALUES (1,?,?,?,?)", (job["job_id"], os.getpid(), 0, time.time()+1000))
    recovered = UserJobs(jobs.config, scanner=lambda *a, **k: pytest.fail("must not replay"), autostart=False)
    assert recovered.get(job["job_id"])["state"] == "INTERRUPTED"
    assert recovered.run_next() is False
    assert recovered.store.claim("fresh-owner") is True
    recovered.store.release("fresh-owner")


def test_live_worker_lease_is_not_stolen_even_after_expiry(product):
    jobs, _ = product
    assert jobs.store.claim("live-other-worker")
    with jobs.store.tx() as db: db.execute("UPDATE heavy SET lease_until=0")
    reloaded = UserJobs(jobs.config, autostart=False)
    assert reloaded.store.claim("must-not-steal") is False
    jobs.store.release("live-other-worker")


def test_two_processes_cannot_claim_same_heavy_slot(product):
    jobs, _ = product
    with ProcessPoolExecutor(max_workers=2) as pool:
        claimed = list(pool.map(_claim, [(jobs.config.home, "a"), (jobs.config.home, "b")]))
    assert sorted(claimed) == [False, True]


def test_legacy_investigate_cannot_bypass_user_job_heavy_slot(product):
    jobs, _ = product
    assert jobs.store.claim("user-job-running")
    with pytest.raises(JobBusy): JobManager(jobs.config.home).start("CASE-" + "a" * 32)
    jobs.store.release("user-job-running")


def test_shared_scan_command_uses_existing_mvp_without_second_pipeline(product, monkeypatch):
    from dacn import mvp
    jobs, target = product
    seen = []
    monkeypatch.setattr(mvp, "scan_file_fast", lambda *a, **kw: seen.append("fast"))
    monkeypatch.setattr(mvp, "scan_file", lambda *a, **kw: seen.append("full"))
    commands.scan_one(jobs.config, str(target), fast=True)
    commands.scan_one(jobs.config, str(target), fast=False)
    assert seen == ["fast", "full"]


def test_v2_routes_guard_token_origin_schema_and_reload(running, cfg, tmp_path):
    api, req, token, port = running()
    target = tmp_path / "inert.exe"
    target.write_bytes(b"fixture")
    jobs = UserJobs(cfg, picker=lambda kind: str(target), scanner=fake_scan, autostart=False)
    api._user_jobs = jobs
    headers = {"Origin": f"http://127.0.0.1:{port}", "X-DACN-Token": token, "Content-Type": "application/json"}
    def post(path, body, **extra):
        return req("POST", path, {**headers, **extra}, json.dumps(body).encode())
    assert post("/api/v2/selections/pick", {"kind": "FILE"}, **{"X-DACN-Token": "bad"})[0].status == 403
    assert post("/api/v2/selections/pick", {"kind": "FILE"}, Origin="http://foreign.invalid")[0].status == 403
    assert post("/api/v2/selections/pick", {"kind": "FILE", "path": str(target)})[0].status == 400
    response, picked = post("/api/v2/selections/pick", {"kind": "FILE"})
    assert response.status == 202
    response, submitted = post("/api/v2/scans", {"selection_id": picked["selection"]["selection_id"], "mode": "FAST",
                                              "limit": 50, "idempotency_key": "fixture-web-request-0001"})
    assert response.status == 202 and submitted["job"]["state"] == "QUEUED"
    jobs.run_next()
    response, view = req("GET", "/api/v2/jobs/" + submitted["job"]["job_id"])
    assert response.status == 200 and view["job"]["state"] == "COMPLETED"
    assert req("GET", "/api/v1/files")[1]["files"][0]["name"] == target.name
    jobs.shutdown()


def test_queue_bound_is_atomic_across_processes_and_selections_are_bounded(product):
    from dacn.user_jobs import MAX_PENDING, MAX_SELECTIONS
    jobs, _ = product
    selected = jobs.pick("FILE")["selection"]
    for i in range(MAX_PENDING - 1):
        jobs.submit(selected["selection_id"], "FAST", 1, "fixture-queued-" + str(i).zfill(4))
    with ProcessPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_submit, [(jobs.config.home, selected["selection_id"], "concurrent-request-0001"),
                                         (jobs.config.home, selected["selection_id"], "concurrent-request-0002")]))
    assert sorted(results) == ["QUEUED", "QUEUE_FULL"]
    for _ in range(MAX_SELECTIONS + 2): jobs.pick("FILE")
    with jobs.store.tx() as db:
        assert db.execute("SELECT COUNT(*) FROM selections").fetchone()[0] == MAX_SELECTIONS


def test_legacy_child_delegation_is_one_time_bound_to_case_and_parent(product):
    jobs, _ = product
    store = jobs.store
    assert store.claim("legacy-controller")
    token = store.issue_ticket("legacy-controller", "CASE-" + "a" * 32)
    assert store.redeem_ticket(token, "CASE-" + "a" * 32) is False  # parent itself is not a child
    with ProcessPoolExecutor(max_workers=1) as pool:
        assert pool.submit(_redeem, (jobs.config.home, token, "CASE-" + "b" * 32)).result() == (False, False)
        assert pool.submit(_redeem, (jobs.config.home, token, "CASE-" + "a" * 32)).result() == (True, False)
    store.release("legacy-controller")


def test_cli_investigate_cannot_bypass_heavy_claim(product):
    from dacn.cli import main
    jobs, _ = product
    assert jobs.store.claim("already-running")
    assert main(["--home", str(jobs.config.home), "investigate", "--case-id", "CASE-" + "a" * 32]) == 8
    jobs.store.release("already-running")


def test_snapshot_growth_between_stat_and_open_is_rejected_with_bounded_read(product, monkeypatch):
    from dacn.selection import snapshot
    jobs, target = product
    original = Path.open
    reads = []
    class Bounded:
        def __init__(self, handle): self.handle = handle
        def __enter__(self): return self
        def __exit__(self, *args): self.handle.close()
        def fileno(self): return self.handle.fileno()
        def read(self, limit):
            reads.append(limit)
            return self.handle.read(limit)
    def growing(path, *args, **kwargs):
        if path == target and args and args[0] == "rb":
            with original(path, "wb") as handle: handle.truncate(9 * 1024 * 1024)
            return Bounded(original(path, *args, **kwargs))
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", growing)
    with pytest.raises(ValueError, match="TARGET_CHANGED"): snapshot(str(target), "FILE")
    assert reads == [16 * 1024 * 1024 + 1]   # TASK 24


def test_failed_full_job_preserves_full_scan_mode(product):
    jobs, _ = product
    job, _ = submit(jobs, mode="FULL")
    def broken(*a, **kw): raise PermissionError("fixture")
    jobs.scanner = broken
    jobs.run_next()
    sid = jobs.get(job["job_id"])["results"][0]["scan_id"]
    rec = json.loads((jobs.config.home / "mvp/scans" / (sid + ".json")).read_text())
    assert rec["scan_mode"] == "FULL_V5" and rec["overall_status"] == "SCAN_ERROR"


def test_watch_http_routes_keep_security_guards_and_persist_stop(running, cfg, tmp_path):
    from dacn.watch import WatchManager
    from tests.test_task13_watch_jobs import Producer
    api, req, token, port = running()
    root = tmp_path / "observe-only"; root.mkdir()
    jobs = UserJobs(cfg, picker=lambda _: str(root), scanner=fake_scan, autostart=False)
    api._user_jobs = jobs
    api._watches = WatchManager(jobs, factory=Producer)
    headers = {"Origin": f"http://127.0.0.1:{port}", "X-DACN-Token": token, "Content-Type": "application/json"}
    def post(path, body, **extra):
        return req("POST", path, {**headers, **extra}, json.dumps(body).encode())
    selected = jobs.pick("FOLDER")["selection"]["selection_id"]
    body = {"selection_id": selected, "mode": "FAST", "idempotency_key": "watch-http-fixture-0001"}
    path = "/api/v2/watches/start"
    assert post(path, body, **{"X-DACN-Token": "bad"})[0].status == 403
    assert post(path, body, Origin="http://foreign.invalid")[0].status == 403
    assert post(path, {**body, "path": str(root)})[0].status == 400
    response, started = post(path, body)
    assert response.status == 202 and started["watch"]["state"] == "RUNNING"
    wid = started["watch"]["watch_id"]
    assert post(path, body)[1]["watch"]["watch_id"] == wid
    assert req("GET", "/api/v2/watches")[1]["watches"][0]["watch_id"] == wid
    assert post("/api/v2/watches/stop", {"watch_id": wid})[1]["watch"]["state"] == "STOPPED"
    reloaded = WatchManager(jobs, factory=lambda *_: pytest.fail("stopped watch must not restart"))
    assert reloaded.get(wid)["state"] == "STOPPED"
    api.shutdown()
