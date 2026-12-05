"""TASK 12D M-a: a file still being written is scanned after the writer finishes (watch only), never dropped."""
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from dacn import mvp
from dacn.config import AppConfig

NOTEPAD = Path("C:/Windows/System32/notepad.exe")
needs_pe = pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows benign PE required")


@pytest.fixture
def cfg(tmp_path):
    return AppConfig.from_home(tmp_path / "home")


def _records(cfg):
    return [json.loads(p.read_text(encoding="utf-8")) for p in (Path(cfg.home) / "mvp" / "scans").glob("SCAN-*.json")]


def _cand(path):
    return SimpleNamespace(target_kind="FILE", target_ref={"observed": {"path": str(path)}}, candidate_id="C1", latency_ms=1.0)


def _writer(path, hold_s):
    """Real writer: keeps the file open for hold_s seconds (None = until the event is set)."""
    path.write_bytes(NOTEPAD.read_bytes()[:4096])
    started, release = threading.Event(), threading.Event()

    def run():
        with open(path, "r+b") as f:
            started.set()
            if hold_s is None:
                release.wait(30)
            else:
                time.sleep(hold_s)
            f.write(NOTEPAD.read_bytes()[4096:4096 * 2])
    t = threading.Thread(target=run, daemon=True)
    t.start()
    started.wait(5)
    return t, release


class Spy:
    """Full-mode investigate stand-in: records whether Node B could open the file when the scan ran."""
    def __init__(self):
        self.calls = []

    def __call__(self, config, *, file):
        self.calls.append(mvp._busy(file))
        return {"case_id": None, "overall_status": "COMPLETED", "detector_verdict": "benign",
                "recommendation_action": "MONITOR"}


def _sink(cfg, **kw):
    s = mvp.InvestigateSink(cfg, lab_root=None, **kw)
    s.BUSY_WAIT_S, s.POLL_S = 3.0, 0.2
    return s


@needs_pe
@pytest.mark.parametrize("hold", [0.5, 1.5])
def test_full_mode_scans_once_after_writer_closes(cfg, tmp_path, hold):
    p = tmp_path / "copying.exe"
    t, _ = _writer(p, hold)
    spy = Spy()
    sink = _sink(cfg, investigate=spy)
    sink.submit_candidate(_cand(p))
    assert spy.calls == []          # not scanned while the writer holds it
    t.join(10)
    end = time.monotonic() + 10
    while not spy.calls and time.monotonic() < end:
        time.sleep(0.05)
    assert sink.close() == 0
    assert spy.calls == [False]     # scanned exactly once, after the writer closed
    rec, = _records(cfg)
    assert rec["overall_status"] == "COMPLETED" and rec["intake_wait"]["reason"] == "waited_for_writer"


@needs_pe
def test_fast_mode_scans_after_writer_closes(cfg, tmp_path):
    p = tmp_path / "copying.exe"
    p.write_bytes(NOTEPAD.read_bytes())
    sink = _sink(cfg, fast=True)
    with open(p, "r+b"):
        sink.submit_candidate(_cand(p))
        assert _records(cfg) == []
    end = time.monotonic() + 60
    while not _records(cfg) and time.monotonic() < end:
        time.sleep(0.1)
    sink.close()
    rec, = _records(cfg)
    assert rec["scan_mode"] == "FAST_T0" and rec["overall_status"] == "COMPLETED"


@needs_pe
@pytest.mark.parametrize("fast", [False, True])
def test_writer_never_closes_gives_one_error_record(cfg, tmp_path, fast):
    p = tmp_path / "stuck.exe"
    t, release = _writer(p, None)
    sink = _sink(cfg, fast=fast)   # real Node B intake in both modes
    sink.submit_candidate(_cand(p))
    time.sleep(sink.BUSY_WAIT_S + 1.5)
    assert sink.close() == 0
    release.set(); t.join(5)
    rec, = _records(cfg)
    assert rec["overall_status"] == "SCAN_ERROR" and "file_open_for_writing" in rec["error"]
    assert rec["intake_wait"]["reason"] == "still_open_for_writing" and rec["intake_wait"]["checks"] >= 2


@needs_pe
def test_watch_stop_while_waiting_records_error_and_counts_it(cfg, tmp_path):
    p = tmp_path / "stuck.exe"
    t, release = _writer(p, None)
    sink = _sink(cfg)   # real v5 intake: Node B refuses the busy file before any Agent call
    sink.BUSY_WAIT_S = 60
    sink.submit_candidate(_cand(p))
    time.sleep(0.5)
    assert sink.close() == 1 and sink.busy_at_stop == 1
    release.set(); t.join(5)
    rec, = _records(cfg)
    assert rec["overall_status"] == "SCAN_ERROR" and rec["intake_wait"]["reason"] == "watch_stopped"


def test_waiting_list_is_bounded(cfg, tmp_path):
    spy = Spy()
    sink = _sink(cfg, investigate=spy, busy_probe=lambda p: True)
    sink.MAX_WAITING = 2
    for i in range(3):
        sink.submit_candidate(_cand(tmp_path / f"f{i}.exe"))
    assert len(spy.calls) == 1      # the third is scanned now (and fails as busy), not dropped
    assert sink.close() == 2
    assert len(_records(cfg)) == 3


def test_one_shot_scan_does_not_retry(cfg, tmp_path):
    p = tmp_path / "busy.exe"
    p.write_bytes(b"MZ")
    with open(p, "r+b"):
        t0 = time.monotonic()
        rec = mvp.scan_file(cfg, str(p))
    assert time.monotonic() - t0 < 10 and rec["overall_status"] == "SCAN_ERROR" and "intake_wait" not in rec


def test_one_failing_scan_does_not_stop_the_others(cfg, tmp_path):
    busy = {str(tmp_path / f"f{i}.exe") for i in range(3)}
    seen = []

    def boom(r):
        seen.append(r["path"])
        if len(seen) == 1:
            raise RuntimeError("on_result failed")
    sink = _sink(cfg, investigate=Spy(), busy_probe=lambda p: p in busy, on_result=boom)
    for p in sorted(busy):
        sink.submit_candidate(_cand(p))
    busy.clear()   # all writers finish
    end = time.monotonic() + 10
    while len(seen) < 3 and time.monotonic() < end:
        time.sleep(0.05)
    sink.close()
    assert len(seen) == 3 and sink.errors == 1 and len(_records(cfg)) == 3


def test_close_scans_a_just_finished_file_normally(cfg, tmp_path):
    busy = {str(tmp_path / "a.exe")}
    spy = Spy()
    sink = _sink(cfg, investigate=spy, busy_probe=lambda p: p in busy)
    sink.BUSY_WAIT_S = 60
    sink.submit_candidate(_cand(tmp_path / "a.exe"))
    busy.clear()
    assert sink.close() == 0
    rec, = _records(cfg)
    assert rec["intake_wait"]["reason"] == "waited_for_writer"


def test_first_waiting_file_raising_gets_its_own_error_record(cfg, tmp_path, monkeypatch):
    busy = {str(tmp_path / f"f{i}.exe") for i in range(3)}
    real, calls = mvp._write_new, []

    def flaky(p, rec):
        calls.append(rec["path"])
        if len(calls) == 1:
            raise OSError("disk full")   # the normal record of the first file cannot be written
        return real(p, rec)
    monkeypatch.setattr(mvp, "_write_new", flaky)
    sink = _sink(cfg, investigate=Spy(), busy_probe=lambda p: p in busy)
    for p in sorted(busy):
        sink.submit_candidate(_cand(p))
    busy.clear()
    end = time.monotonic() + 10
    while len(_records(cfg)) < 3 and time.monotonic() < end:
        time.sleep(0.05)
    sink.close()
    recs = {r["path"]: r for r in _records(cfg)}
    assert len(recs) == 3 and sink.errors == 1
    assert recs[calls[0]]["overall_status"] == "SCAN_ERROR" and "disk full" in recs[calls[0]]["error"]


def test_retry_thread_error_midway_loses_no_file(cfg, tmp_path):
    busy = {str(tmp_path / f"f{i}.exe") for i in range(3)}
    n = [0]

    def probe(p):
        n[0] += 1
        if n[0] == 4:   # first probe inside the retry thread
            raise RuntimeError("unexpected")
        return p in busy
    sink = _sink(cfg, investigate=Spy(), busy_probe=probe)
    sink.BUSY_WAIT_S = 60
    for p in sorted(busy):
        sink.submit_candidate(_cand(p))
    time.sleep(1.0)
    stuck = sink.close()
    assert len(_records(cfg)) == 3 and stuck == 3 and sink.errors >= 1


def test_error_after_record_written_gives_no_second_record(cfg, tmp_path, monkeypatch):
    """The scan writes its record, then raises before the sink appends it (e.g. a later step fails)."""
    busy = {str(tmp_path / "a.exe")}
    real = mvp.scan_file

    def writes_then_raises(*a, **k):
        real(*a, **k)
        raise RuntimeError("after write, before append")
    monkeypatch.setattr(mvp, "scan_file", writes_then_raises)
    sink = _sink(cfg, investigate=Spy(), busy_probe=lambda p: p in busy)
    sink.submit_candidate(_cand(tmp_path / "a.exe"))
    busy.clear()
    end = time.monotonic() + 10
    while not _records(cfg) and time.monotonic() < end:
        time.sleep(0.05)
    time.sleep(0.5)
    sink.close()
    assert len(_records(cfg)) == 1 and sink.errors == 1


def test_probe_error_at_close_still_gives_a_record(cfg, tmp_path):
    state = {"n": 0, "fail": False}

    def probe(p):
        if state["fail"]:
            raise RuntimeError("probe broke")
        return True
    sink = _sink(cfg, busy_probe=probe)   # real intake: the file does not exist, so the scan records an error
    sink.BUSY_WAIT_S = 60
    sink.submit_candidate(_cand(tmp_path / "gone.exe"))
    state["fail"] = True
    assert sink.close() == 1 and len(_records(cfg)) == 1
