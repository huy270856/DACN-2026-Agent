"""TASK 10 stress: copy N benign System32 PEs into a watched folder (real Win32 watcher + real pipeline).

The sink is dacn.mvp.InvestigateSink with a STUB investigate (fixed delay) so the test measures watch
delivery/accounting, not Qwen. Files are only copied and read, never executed.
Usage: python evaluation/task10/stress_watch.py --n 20 --delay 0.5 --out <json>
"""
from __future__ import annotations

import argparse, json, os, shutil, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dacn.config import AppConfig  # noqa: E402
from dacn import mvp  # noqa: E402
from monitoring.pipeline import MonitoringPipeline  # noqa: E402
from monitoring.schemas import MonitorConfig  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--delay", type=float, default=0.5)
    ap.add_argument("--duration", type=float, default=3.0, help="watch time after the last copy")
    ap.add_argument("--drain-timeout", type=float, default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    src = sorted(p for p in Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32").glob("*.exe")
                 if 20_000 < p.stat().st_size < 2_000_000)[: a.n]
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as watch:
        cfg = AppConfig.from_home(home)

        def stub(config, file):
            time.sleep(a.delay)
            return {"case_id": None, "overall_status": "STUB", "detector_verdict": "STUB",
                    "agent_proposed_action": None, "recommendation_action": "MANUAL_REVIEW"}

        sink = mvp.InvestigateSink(cfg, investigate=stub)
        pipe = MonitoringPipeline(MonitorConfig(watch_dirs=[watch], enable_process_monitor=False), sink=sink)
        pipe.start()
        time.sleep(0.5)
        t0 = time.monotonic()
        for p in src:
            shutil.copyfile(p, Path(watch) / p.name)
        time.sleep(a.duration)
        m = pipe.stop(drain=True, drain_timeout=a.drain_timeout)
        seen = {Path(r["path"]).name for r in sink.results}
        res = {"n_copied": len(src), "n_processed": len(sink.results), "n_unique_processed": len(seen),
               "missing": sorted(p.name for p in src if p.name not in seen),
               "accounted": m["candidates_delivered"] + m["dropped_queue_full"] + m["pending_at_stop"],
               "wall_s": round(time.monotonic() - t0, 2), "stub_delay_s": a.delay,
               "drain_timeout": a.drain_timeout, "metrics": m}
    print(json.dumps(res, indent=2))
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
