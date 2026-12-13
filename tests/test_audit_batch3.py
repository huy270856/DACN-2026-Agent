"""Batch 3 deterministic concurrency checks; no PE execution or model inference."""
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import json
import sqlite3
import threading

import pytest
import case_manager as cm
from dacn.user_jobs import UserJobs
from dacn.work_lock import WorkStore
from dacn.watch import WatchManager
from dacn.web import api as A
from tests.test_task12_web import cfg, make_case, make_scan  # noqa: F401
from tests.test_task13_product import _redeem
from tests.test_task13_watch_jobs import Producer


def test_job_get_does_not_wait_for_uncommitted_writer(cfg):
    cid = make_case(cfg)
    jobs = UserJobs(cfg, autostart=False)
    item = jobs.submit_ai(cid, "batch3-reader-snapshot-01")
    finished = threading.Event()
    def read():
        value = jobs.get(item["job_id"])
        finished.set()
        return value
    try:
        with ThreadPoolExecutor(1) as pool:
            with jobs.store.tx() as db:
                db.execute("UPDATE user_jobs SET phase='UNCOMMITTED' WHERE id=?", (item["job_id"],))
                future = pool.submit(read)
                responsive = finished.wait(1)
            value = future.result(timeout=5)
        assert responsive, "pure GET waited for the writer instead of reading committed snapshot"
        assert value["phase"] == "QUEUED"
    finally:
        jobs.shutdown()


def test_cold_case_cache_reads_active_job_when_nodec_lock_is_free(cfg, monkeypatch):
    cid = make_case(cfg)
    api = A.Api(cfg)
    monkeypatch.setattr(api.jobs, "active_case", lambda: cid)
    assert api._case(cid)["case_id"] == cid


def test_read_connection_query_only_full_busy_and_wal_snapshot(cfg):
    store = WorkStore(cfg.home)
    with store.tx() as db:
        db.execute("CREATE TABLE snapshot_test (value INTEGER)")
        db.execute("INSERT INTO snapshot_test VALUES (1)")
    writer_done = threading.Event()
    def write():
        with store.tx() as db:
            db.execute("UPDATE snapshot_test SET value=2")
        writer_done.set()
    with ThreadPoolExecutor(1) as pool:
        with store.read() as db:
            assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
            assert db.execute("PRAGMA busy_timeout").fetchone()[0] == 10000
            assert db.execute("PRAGMA query_only").fetchone()[0] == 1
            assert db.execute("SELECT value FROM snapshot_test").fetchone()[0] == 1
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                db.execute("INSERT INTO snapshot_test VALUES (3)")
            future = pool.submit(write)
            assert writer_done.wait(2), "WAL writer must commit while a reader snapshot remains open"
            assert db.execute("SELECT value FROM snapshot_test").fetchone()[0] == 1
        future.result(timeout=5)
    with store.read() as db:
        assert db.execute("SELECT value FROM snapshot_test").fetchone()[0] == 2


def test_concurrent_store_init_and_claim_preserves_one_owner(cfg):
    barrier = threading.Barrier(6)
    def claim(i):
        barrier.wait(timeout=5)
        store = WorkStore(cfg.home)
        return store.claim(f"batch3-owner-{i}")
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(claim, range(6)))
    assert results.count(True) == 1 and results.count(False) == 5
    with WorkStore(cfg.home).read() as db:
        assert db.execute("SELECT COUNT(*) FROM heavy").fetchone()[0] == 1


def test_concurrent_ai_submit_dedup_and_write_rollback(cfg):
    cid = make_case(cfg)
    jobs = UserJobs(cfg, autostart=False)
    barrier = threading.Barrier(4)
    def submit(i):
        barrier.wait(timeout=5)
        return jobs.submit_ai(cid, f"batch3-submit-dedup-{i:04d}")["job_id"]
    try:
        with ThreadPoolExecutor(4) as pool:
            ids = list(pool.map(submit, range(4)))
        assert len(set(ids)) == 1 and len(jobs.all()) == 1
        with pytest.raises(RuntimeError, match="synthetic rollback"):
            with jobs.store.tx() as db:
                db.execute("UPDATE user_jobs SET phase='SHOULD_ROLL_BACK'")
                raise RuntimeError("synthetic rollback")
        assert jobs.get(ids[0])["phase"] == "QUEUED"
    finally:
        jobs.shutdown()


@pytest.mark.parametrize("durable_state", ["RUNNING", "STOPPING"])
def test_case_cold_busy_warm_cache_and_reload_after_lock(cfg, monkeypatch, durable_state):
    cid = make_case(cfg)
    jobs = UserJobs(cfg, autostart=False)
    item = jobs.submit_ai(cid, "batch3-case-lock-request1")
    with jobs.store.tx() as db:
        db.execute("UPDATE user_jobs SET state=? WHERE id=?", (durable_state, item["job_id"]))
    api = A.Api(cfg)
    api._user_jobs = jobs
    path = cm.case_path(cfg.cases_dir, cid)
    original = cm.read_json
    reads = []
    def observe(p):
        reads.append(p)
        return original(p)
    monkeypatch.setattr(cm, "read_json", observe)
    try:
        with cm.locked_case(path):
            with pytest.raises(ValueError, match="being updated"):
                api._case(cid)
        assert reads == []
        initial = api._case(cid)
        assert len(reads) == 1
        with cm.locked_case(path):
            changed = json.loads(path.read_text(encoding="utf-8"))
            changed["revision"] += 1
            cm.write_atomic(path, changed)
            assert api._case(cid) == initial
            assert len(reads) == 1
        # While the job remains active a validated warm snapshot is deliberately stable.
        assert api._case(cid) == initial
        with jobs.store.tx() as db:
            db.execute("UPDATE user_jobs SET state='FAILED' WHERE id=?", (item["job_id"],))
        assert api._case(cid)["revision"] == changed["revision"]
        assert len(reads) == 2
    finally:
        api.shutdown()


def test_case_validation_and_identity_are_checked_before_caching(cfg):
    cid = make_case(cfg)
    api = A.Api(cfg)
    path = cm.case_path(cfg.cases_dir, cid)
    original = path.read_bytes()
    for value in ("{broken", json.dumps({"case_id": cid}),
                  original.decode("utf-8").replace(cid, "CASE-" + "f" * 32)):
        path.write_text(value, encoding="utf-8")
        with pytest.raises(ValueError):
            api._case(cid)
        assert str(path) not in api._cache
    path.write_bytes(original)
    with pytest.raises(ValueError, match="bad case id"):
        api._case("../bad")
    assert api._case(cid)["case_id"] == cid


def test_case_reader_does_not_acquire_writer_lock_during_validation(cfg, monkeypatch):
    cid = make_case(cfg)
    api = A.Api(cfg)
    path = cm.case_path(cfg.cases_dir, cid)
    validate = cm.validate_case
    def check(state):
        # Validation runs on detached JSON after the read handle has closed.
        # GET must neither create a lock nor block an independent writer.
        with cm.locked_case(path, wait_seconds=0):
            pass
        return validate(state)
    monkeypatch.setattr(cm, "validate_case", check)
    assert api._case(cid)["case_id"] == cid
    # Return completes only after the reader handle/lock has closed.
    with cm.locked_case(path, wait_seconds=0):
        assert api._cache[str(path)][1]["case_id"] == cid


def test_concurrent_worker_ticket_redemption_is_one_time(cfg):
    store = WorkStore(cfg.home)
    assert store.claim("batch3-parent")
    cid = "CASE-" + "b" * 32
    token = store.issue_ticket("batch3-parent", cid)
    try:
        with ProcessPoolExecutor(2) as pool:
            results = list(pool.map(_redeem, [(cfg.home, token, cid)] * 2))
        assert sum(sum(pair) for pair in results) == 1
    finally:
        store.release("batch3-parent")


def test_cold_watch_get_snapshot_no_constructor_recovery_or_write(cfg, monkeypatch):
    folder = cfg.home / "selected"
    folder.mkdir(parents=True)
    jobs = UserJobs(cfg, picker=lambda _: str(folder), autostart=False)
    manager = WatchManager(jobs, factory=Producer)
    selected = jobs.pick("FOLDER")["selection"]["selection_id"]
    wid = manager.start(selected, "FAST", "batch3-watch-snapshot-01")["watch_id"]
    manager.stop(wid)
    expected = manager.get(wid)
    api = A.Api(cfg)
    api._user_jobs = jobs
    original_tx = jobs.store.tx
    finished = threading.Event()
    def read_views():
        result = api.watch_views()
        finished.set()
        return result
    try:
        with ThreadPoolExecutor(1) as pool:
            with original_tx() as db:
                db.execute("UPDATE watch_sessions SET error='UNCOMMITTED' WHERE id=?", (wid,))
                monkeypatch.setattr(jobs.store, "tx", lambda: pytest.fail("GET acquired writer transaction"))
                monkeypatch.setattr(WatchManager, "__init__", lambda *a, **kw: pytest.fail("GET constructed/recovered WatchManager"))
                future = pool.submit(read_views)
                responsive = finished.wait(1)
                assert manager.get(wid) == expected
                assert manager.all() == [expected]
                assert jobs.all() == []
                assert jobs.latest_for_case("CASE-" + "a" * 32) is None
            result = future.result(timeout=5)
        assert responsive and result == {"watches": [expected]}
        assert api._watches is None
    finally:
        monkeypatch.undo()
        api.shutdown()
