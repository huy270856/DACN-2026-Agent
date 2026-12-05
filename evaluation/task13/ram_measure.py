"""TASK 13A-1 Bậc 1a: MEASUREMENT ONLY (no D6 change). Peak memory of the whole Job (all processes) per tool run.

For every D6 run the Job is queried just before cleanup (JobObjectExtendedLimitInformation: PeakJobMemoryUsed,
PeakProcessMemoryUsed; JobObjectBasicAccountingInformation: TotalProcesses). Files are only read, never executed.
DEV data: benign System32 PEs <= 8 MiB plus self-made abnormal files <= 8 MiB in a temp folder (never committed).
Usage: python -m evaluation.task13.ram_measure [out.json]
"""
import ctypes
import ctypes.wintypes as w
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path

from dacn.config import AppConfig
from investigation_v4 import application_v5 as v5
from orchestrator import execution_control as EC

LIMIT = 8 * 1024 * 1024
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
THREADS1 = "--threads1" in sys.argv   # step 1 experiment: native thread pools pinned to 1, analyzer env only
OUT = ARGS[0] if ARGS else str(Path(__file__).with_name("ram_measure.json"))
RUNS = []


class _Basic(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong), ("flags", w.DWORD),
                ("min_ws", ctypes.c_size_t), ("max_ws", ctypes.c_size_t), ("active_limit", w.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD)]


class _IO(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in ("r", "w", "o", "rb", "wb", "ob")]


class _Ext(ctypes.Structure):
    _fields_ = [("basic", _Basic), ("io", _IO), ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]


class _Acct(ctypes.Structure):
    _fields_ = [("user", ctypes.c_longlong), ("kernel", ctypes.c_longlong), ("pu", ctypes.c_longlong),
                ("pk", ctypes.c_longlong), ("faults", w.DWORD), ("total", w.DWORD), ("active", w.DWORD),
                ("terminated", w.DWORD)]


_CURRENT = {}
_real_cleanup = EC.WindowsJob.cleanup
_real_run = EC.ExecutionControl.run


def _cleanup(self, grace_seconds=3.0):
    ext, acct = _Ext(), _Acct()
    self.api.QueryInformationJobObject(self.handle, 9, ctypes.byref(ext), ctypes.sizeof(ext), None)
    self.api.QueryInformationJobObject(self.handle, 1, ctypes.byref(acct), ctypes.sizeof(acct), None)
    _CURRENT.update(peak_job=ext.peak_job, peak_process=ext.peak_process, processes=acct.total,
                    breakaway_flags=ext.basic.flags & (0x800 | 0x1000))   # BREAKAWAY_OK | SILENT_BREAKAWAY_OK
    return _real_cleanup(self, grace_seconds)


def _run(self, argv, workdir, **kw):
    _CURRENT.clear()
    t = time.monotonic()
    res = _real_run(self, argv, workdir, **kw)
    script = next((Path(a).name for a in argv if a.endswith(".py")), Path(argv[0]).name)
    RUNS.append({"file": dict(_CURRENT_FILE[0]), "adapter": script, "outcome": res.outcome, "error": res.error_code,
                 "seconds": round(time.monotonic() - t, 2), **_CURRENT})
    return res


_CURRENT_FILE = [None]


def dev_files(n=20):
    """Deterministic: System32 .exe/.dll <= 8 MiB, spread over sizes, plus the 4 largest."""
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    pes = sorted((p for p in sys32.iterdir() if p.suffix.lower() in (".exe", ".dll") and p.is_file()
                  and 4096 < p.stat().st_size <= LIMIT), key=lambda p: (p.stat().st_size, p.name))
    picks = [pes[int(i * (len(pes) - 1) / (n - 5))] for i in range(n - 4)] + pes[-4:]
    seen, out = set(), []
    for p in picks:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def abnormal_files(folder: Path, base: Path):
    """Self-made from a benign PE; only read by the analyzers, never executed."""
    raw = base.read_bytes()
    rnd = random.Random(13)
    made = {
        "overlay_pad_8mib.exe": raw + b"\0" * (LIMIT - len(raw)),
        "overlay_random_8mib.exe": raw + rnd.randbytes(LIMIT - len(raw)),
        "truncated_half.exe": raw[: len(raw) // 2],
        "header_only.exe": raw[:1024],
        "random_body_mz.exe": b"MZ" + rnd.randbytes(LIMIT - 2),
        "size_of_image_huge.exe": _patch_size_of_image(raw),
    }
    for name, data in made.items():
        (folder / name).write_bytes(data)
    return [folder / n for n in made]


def _patch_size_of_image(raw: bytes) -> bytes:
    b = bytearray(raw)
    pe = int.from_bytes(b[0x3C:0x40], "little")
    b[pe + 24 + 56: pe + 24 + 60] = (0x7FFF0000).to_bytes(4, "little")   # SizeOfImage far beyond EOF
    return bytes(b)


def main():
    if THREADS1:
        real_env = EC.clean_environment
        EC.clean_environment = lambda wd: {**real_env(wd), "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1",
                                           "MKL_NUM_THREADS": "1"}
    EC.WindowsJob.cleanup = _cleanup
    EC.ExecutionControl.run = _run
    tmp = Path(tempfile.mkdtemp(prefix="dacn13a1a_"))
    cfg = AppConfig.from_home(tmp / "home")
    files = [("DEV", p) for p in dev_files()] + [("ABNORMAL", p) for p in abnormal_files(tmp, dev_files()[-1])]
    for kind, p in files:
        _CURRENT_FILE[0] = {"kind": kind, "name": p.name if kind == "DEV" else p.name, "size": p.stat().st_size}
        try:
            r = v5.fast_triage(cfg, file=str(p))
            _CURRENT_FILE[0]["status"] = r.get("overall_status")
        except Exception as exc:   # recorded, the run goes on
            RUNS.append({"file": dict(_CURRENT_FILE[0]), "adapter": None, "error": f"{type(exc).__name__}: {exc}"})
    by = {}
    for r in RUNS:
        if r.get("peak_job") is None:
            continue
        by.setdefault(r["adapter"], []).append(r)
    summary = {a: {"runs": len(rs), "max_peak_job_mib": round(max(x["peak_job"] for x in rs) / 2**20, 1),
                   "max_peak_process_mib": round(max(x["peak_process"] for x in rs) / 2**20, 1),
                   "max_processes_in_job": max(x["processes"] for x in rs),
                   "breakaway_flags_seen": sorted({x["breakaway_flags"] for x in rs}),
                   "outcomes": sorted({f'{x["outcome"]}/{x["error"]}' for x in rs})} for a, rs in by.items()}
    out = {"kind": "DEV measurement, 1 run per file, sequential; not an evaluation", "python": sys.version.split()[0], "threads1": THREADS1,
           "n_dev": sum(k == "DEV" for k, _ in files), "n_abnormal": sum(k == "ABNORMAL" for k, _ in files),
           "summary_by_adapter": summary, "runs": RUNS}
    Path(OUT).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
