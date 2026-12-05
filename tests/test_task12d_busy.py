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
