"""TASK 15B: a Node C reader must survive a concurrent atomic writer on Windows.

`os.replace` on the writer side can make an in-flight `open()` on the reader side fail with a sharing
violation (PermissionError, winerror 5/32/33). critical_bug_audit bounded-retried the writer; the shared
reader `case_manager.read_json` had no retry, so a dashboard GET or a job could fail at random.
"""
import os
import threading
import time

import pytest

import case_manager as cm

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows sharing semantics")


def test_read_json_survives_concurrent_atomic_replace(tmp_path):
    path = tmp_path / "case_state.json"
    cm.write_atomic(path, {"revision": 0, "pad": "x" * 20000})
    stop, errors, reads = threading.Event(), [], [0]

    def writer():
        i = 0
        while not stop.is_set():
            i += 1
            try:
                cm.write_atomic(path, {"revision": i, "pad": "x" * 20000})
            except PermissionError:
                pass   # writer-side bounded retry may give up under this deliberate hammering

    t = threading.Thread(target=writer, daemon=True)
    t.start()
    deadline = time.monotonic() + 4
    try:
        while time.monotonic() < deadline:
            try:
                assert "revision" in cm.read_json(path)
                reads[0] += 1
            except PermissionError as exc:
                errors.append(exc)
                break
    finally:
        stop.set()
        t.join(5)
    assert not errors, f"reader failed after {reads[0]} reads: {errors[0]!r}"


def test_read_json_retry_is_bounded_and_keeps_other_errors(tmp_path, monkeypatch):
    missing = tmp_path / "nope.json"
    t0 = time.monotonic()
    with pytest.raises(FileNotFoundError):
        cm.read_json(missing)
    assert time.monotonic() - t0 < 0.5           # not a sharing violation: no retry
    calls = []

    def always_denied(self, *a, **k):
        calls.append(1)
        err = PermissionError(13, "denied")
        err.winerror = 32
        raise err
    monkeypatch.setattr(type(missing), "open", always_denied)
    t0 = time.monotonic()
    with pytest.raises(PermissionError):
        cm.read_json(missing)
    assert 1 < len(calls) and time.monotonic() - t0 < 2.0   # bounded, then the original error
