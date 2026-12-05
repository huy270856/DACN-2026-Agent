"""TASK 10: watch stop accounting - drain, pending_at_stop, dropped_queue_full, debounce flush."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest

from monitoring.cli import make_minimal_pe_bytes
from monitoring.pipeline import MonitoringPipeline
from monitoring.schemas import MonitorConfig, ObservationEvent, new_id, utc_now_iso


def _ev(path):
    return ObservationEvent(event_id=new_id("EVT"), source="file_watcher", event_type="FILE_CREATED",
                            timestamp_utc=utc_now_iso(), target_kind="FILE", target_path=path,
                            path_status="KNOWN", reason_code="TEST", monotonic_ns=time.monotonic_ns())


class SlowSink:
    def __init__(self, delay):
        self.delay, self.done, self.started = delay, [], threading.Event()
        self.lock = threading.Lock()

    def submit_candidate(self, c):
        self.started.set()
        time.sleep(self.delay)
        with self.lock:
            self.done.append(c)  # an item is only counted once fully processed


def _files(tmp, n):
    out = []
    for i in range(n):
        p = os.path.join(tmp, f"f{i}.exe")
        with open(p, "wb") as f:
            f.write(make_minimal_pe_bytes() + bytes([i]))  # distinct content
        out.append(p)
    return out


def _cfg(tmp, **kw):
    return MonitorConfig(watch_dirs=[tmp], enable_file_watcher=False, enable_process_monitor=False, **kw)


class TestWatchStop(unittest.TestCase):
    def test_drain_processes_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = SlowSink(0.02)
            pipe = MonitoringPipeline(_cfg(tmp, debounce_ms=0), sink=sink)
            pipe.start()
            for p in _files(tmp, 10):
                pipe.submit_event(_ev(p))
            m = pipe.stop(drain=True)
            self.assertEqual(len(sink.done), 10)
            self.assertEqual(m["candidates_delivered"], 10)
            self.assertEqual(m["pending_at_stop"], 0)
            self.assertEqual(m["dropped_queue_full"], 0)

    def test_drain_timeout_reports_pending_and_never_cuts_item(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = SlowSink(0.3)
            pipe = MonitoringPipeline(_cfg(tmp, debounce_ms=0), sink=sink)
            pipe.start()
            for p in _files(tmp, 6):
                pipe.submit_event(_ev(p))
            sink.started.wait(2)
            m = pipe.stop(drain=True, drain_timeout=0.05)
            self.assertGreaterEqual(len(sink.done), 1)            # current item finished, not cut
            self.assertEqual(m["candidates_delivered"], len(sink.done))
            self.assertEqual(m["candidates_delivered"] + m["pending_at_stop"], 6)
            self.assertGreater(m["pending_at_stop"], 0)

    def test_no_drain_counts_all_queued(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = SlowSink(0.2)
            pipe = MonitoringPipeline(_cfg(tmp, debounce_ms=0), sink=sink)
            pipe.start()
            for p in _files(tmp, 5):
                pipe.submit_event(_ev(p))
            sink.started.wait(2)
            m = pipe.stop(drain=False)
            self.assertEqual(m["candidates_delivered"] + m["pending_at_stop"], 5)

    def test_queue_full_is_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = SlowSink(0.2)
            pipe = MonitoringPipeline(_cfg(tmp, debounce_ms=0, queue_maxsize=2), sink=sink)
            pipe.start()
            files = _files(tmp, 8)
            pipe.submit_event(_ev(files[0]))
            sink.started.wait(2)                                   # consumer busy with item 0
            for p in files[1:]:
                pipe.submit_event(_ev(p))
            m = pipe.stop(drain=True)
            self.assertEqual(m["dropped_queue_full"], 5)           # 1 in sink + 2 queued + 5 dropped
            self.assertEqual(m["candidates_delivered"] + m["dropped_queue_full"] + m["pending_at_stop"], 8)

    def test_pending_debounce_is_flushed_not_cancelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            sink = SlowSink(0.0)
            pipe = MonitoringPipeline(_cfg(tmp, debounce_ms=10_000), sink=sink)
            pipe.start()
            for p in _files(tmp, 3):
                pipe.submit_event(_ev(p))
            m = pipe.stop(drain=True)
            self.assertEqual(m["debounce_flushed_at_stop"], 3)
            self.assertEqual(len(sink.done), 3)


if __name__ == "__main__":
    unittest.main()
