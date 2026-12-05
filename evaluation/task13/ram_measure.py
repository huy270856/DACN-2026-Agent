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
import struct
import sys
import tempfile
import time
from pathlib import Path

from dacn.config import AppConfig
from investigation_v4 import application_v5 as v5
from orchestrator import execution_control as EC

LIMIT = 8 * 1024 * 1024
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
THREADS1 = "--threads1" in sys.argv
WORST = "--worst" in sys.argv          # review M1: add the worst-case set <= 8 MiB
LIMIT_MIB = next((int(a.split("=")[1]) for a in sys.argv if a.startswith("--limit-mib=")), None)   # step 1 experiment: native thread pools pinned to 1, analyzer env only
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


def _hdr(b):
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    opt = pe + 24
    return pe, opt, opt + struct.unpack_from("<H", b, pe + 20)[0], struct.unpack_from("<H", b, pe + 6)[0]


def _append_in_last_section(raw: bytes, build):
    """Grow the last section with a payload built for its RVA; returns (bytes, payload_rva). PE32+ only."""
    b = bytearray(raw)
    pe, opt, sect, ns = _hdr(b)
    last = sect + 40 * (ns - 1)
    vs, va, srd, prd = struct.unpack_from("<IIII", b, last + 8)
    del b[prd + srd:]
    rva = va + srd
    payload = build(rva)
    payload += b"\0" * (-len(payload) % 0x200)
    b += payload
    new = srd + len(payload)
    struct.pack_into("<II", b, last + 8, new, va)
    struct.pack_into("<I", b, last + 16, new)
    struct.pack_into("<I", b, opt + 56, (va + new + 0xFFF) & ~0xFFF)   # SizeOfImage
    return b, rva


def _set_dir(b, index, rva, size):
    _, opt, _, _ = _hdr(b)
    struct.pack_into("<II", b, opt + 112 + 8 * index, rva, size)


def _imports(raw, dlls=100, per_dll=1000):
    """dlls descriptors sharing one ILT of per_dll distinct names: dlls*per_dll declared imports."""
    def build(rva):
        names = bytearray()
        name_rva = []
        base_names = rva + 20 * (dlls + 1) + 8 * (per_dll + 1)
        for i in range(per_dll):
            name_rva.append(base_names + len(names))
            names += struct.pack("<H", 0) + f"FunctionNumber{i:06d}".encode() + b"\0"
            names += b"\0" * (len(names) % 2)
        dll_base = base_names + len(names)
        dll_names = b"".join(f"library{i:05d}.dll".encode() + b"\0" for i in range(dlls))
        ilt = rva + 20 * (dlls + 1)
        desc = b"".join(struct.pack("<IIIII", ilt, 0, 0, dll_base + i * 17, ilt) for i in range(dlls)) + b"\0" * 20
        thunks = b"".join(struct.pack("<Q", r) for r in name_rva) + b"\0" * 8
        return desc + thunks + bytes(names) + dll_names
    b, rva = _append_in_last_section(raw, build)
    _set_dir(b, 1, rva, 20 * (dlls + 1))
    return bytes(b)


def _deep_resources(raw, depth=20000):
    """A chain of resource directories, each with one subdirectory entry, ending in one data entry."""
    def build(rva):
        out = bytearray()
        for i in range(depth):
            nxt = 24 * (i + 1)
            out += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1, 0x80000000 | nxt)
        out[-4:] = struct.pack("<I", 24 * depth)   # last entry points to a data entry
        out += struct.pack("<IIII", rva, 16, 0, 0)
        return bytes(out)
    b, rva = _append_in_last_section(raw, build)
    _set_dir(b, 2, rva, 24 * depth + 16)
    return bytes(b)


def _many_sections(raw, count=0xFFFF):
    """NumberOfSections at its field maximum; the table is filled with copies of the first header."""
    b = bytearray(raw)
    pe, _, sect, _ = _hdr(b)
    first = bytes(b[sect:sect + 40])
    table = first * count
    b += b"\0" * max(0, sect + len(table) - len(b))
    b[sect:sect + len(table)] = table
    struct.pack_into("<H", b, pe + 6, count)
    return bytes(b)


def _pad(raw, unit):
    n = LIMIT - len(raw)
    return raw + (unit * (n // len(unit) + 1))[:n]


def worst_files(folder: Path, base: Path):
    """Review M1 worst cases <= 8 MiB, self-made from a benign PE; only read by the analyzers, never executed."""
    raw = base.read_bytes()
    rnd = random.Random(1313)
    made = {
        "strings_short_8mib.exe": _pad(raw, b"abcde\0"),
        "strings_url_8mib.exe": _pad(raw, b"http://example.invalid/path/index.html\0"),
        "strings_ascii_random_8mib.exe": raw + bytes(rnd.choice(range(0x20, 0x7F)) for _ in range(LIMIT - len(raw))),
        "strings_one_long_8mib.exe": _pad(raw, b"A"),
        "many_sections_65535.exe": _many_sections(raw),
        "imports_100x1000.exe": _imports(raw),
        "resources_depth_3000.exe": _deep_resources(raw, 3000),    # deepest tried that LIEF parses (10000 crashes it)
        "resources_depth_20000.exe": _deep_resources(raw),
    }
    for name, data in made.items():
        assert len(data) <= LIMIT, name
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
    if LIMIT_MIB:
        EC.JOB_MEMORY_LIMIT_BYTES = LIMIT_MIB * 1024 * 1024   # measurement only: see the peak above the product limit
    EC.WindowsJob.cleanup = _cleanup
    EC.ExecutionControl.run = _run
    tmp = Path(tempfile.mkdtemp(prefix="dacn13a1a_"))
    cfg = AppConfig.from_home(tmp / "home")
    files = [("DEV", p) for p in dev_files()] + [("ABNORMAL", p) for p in abnormal_files(tmp, dev_files()[-1])]
    if WORST:
        files += [("WORST", p) for p in worst_files(tmp, Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                                                    "System32" / "notepad.exe")]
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
    out = {"kind": "DEV measurement, 1 run per file, sequential; not an evaluation", "python": sys.version.split()[0], "threads1": THREADS1, "worst": WORST,
           "job_memory_limit_mib": EC.JOB_MEMORY_LIMIT_BYTES // 2**20,
           "n_dev": sum(k == "DEV" for k, _ in files), "n_abnormal": sum(k == "ABNORMAL" for k, _ in files),
           "summary_by_adapter": summary, "runs": RUNS}
    Path(OUT).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
