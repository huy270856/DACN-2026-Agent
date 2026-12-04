"""TASK 12A: wall time of `scan --fast` on 20 benign Windows files (DEV timing, not a detection evaluation).

Selection is deterministic: System32 *.exe up to 8 MiB ordered by SHA-256 of the lower-case file name, first 20.
Each file runs in one CLI process (cold start included in `process_s`); `latency_s` is the scan record's own time.
Usage: python -m evaluation.task12.measure_fast --home <runtime outside Git> --out evaluation/task12/fast_timing.json
"""
import argparse
import hashlib
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

N = 20


def select():
    root = Path("C:/Windows/System32")
    files = [p for p in root.glob("*.exe") if p.is_file() and p.stat().st_size <= 8 * 1024 * 1024]
    return sorted(files, key=lambda p: hashlib.sha256(p.name.lower().encode()).hexdigest())[:N]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rows = []
    for p in select():
        t = time.monotonic()
        r = subprocess.run([sys.executable, "-m", "dacn", "--home", a.home, "scan", "--fast", "--file", str(p)],
                           capture_output=True, text=True, encoding="utf-8")
        wall = time.monotonic() - t
        rec = json.loads(r.stdout)
        rows.append({"file": p.name, "size": p.stat().st_size, "exit": r.returncode, "process_s": round(wall, 2),
                     **{k: rec[k] for k in ("latency_s", "overall_status", "triage_status", "effective_action", "t0_missing")}})
        print(rows[-1], flush=True)

    def stat(k):
        v = sorted(x[k] for x in rows)
        return {"median": statistics.median(v), "mean": round(statistics.mean(v), 2), "min": v[0], "max": v[-1]}
    out = {"kind": "DEV timing, benign files, 1 run, sequential", "n": len(rows), "latency_s": stat("latency_s"),
           "process_s": stat("process_s"), "rows": rows}
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(out["latency_s"], out["process_s"])


if __name__ == "__main__":
    main()
