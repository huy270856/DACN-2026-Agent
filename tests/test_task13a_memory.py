"""TASK 13A-1 Bậc 1a: execution-control-v1.1. One JOB_OBJECT_LIMIT_JOB_MEMORY limit for the whole process group of a
D6 run; on a hit D6 stops the whole tree and reports FAILED/MEMORY_LIMIT; native thread pools pinned to 1.
The fake tools are small Python scripts written by the test (no PE file is ever executed)."""
import json
import os
import sys
import textwrap
import time
from pathlib import Path

import psutil
import pytest

from orchestrator import execution_control as EC

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Job Objects")
PY = str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())
LIMIT = 200 * 1024 * 1024
HOG = 400 * 1024 * 1024


def _script(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return str(p)


def _hog_body(pid_file):
    # Catches the failed allocation and then waits: only D6 stopping the tree can end it.
    return f"""
        import os, time
        open(r"{pid_file}", "w").write(str(os.getpid()))
        try:
            block = bytearray({HOG})
            print("allocated")
        except MemoryError:
            print("refused")
        time.sleep(60)
        """


def _run(tmp_path, argv, timeout_ms=20000):
    work = tmp_path / "work"
    work.mkdir()
    return EC.ExecutionControl().run(argv, work, timeout_ms=timeout_ms, max_output_bytes=4096, max_artifact_bytes=4096)


def _gone(pid):
    try:
        return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True


def test_grandchild_hog_stops_the_whole_tree(tmp_path, monkeypatch):
    monkeypatch.setattr(EC, "JOB_MEMORY_LIMIT_BYTES", LIMIT, raising=False)
    pids = {n: tmp_path / f"{n}.pid" for n in ("tool", "child", "grandchild")}
    grand = _script(tmp_path, "grandchild.py", _hog_body(pids["grandchild"]))
    spawn = 'import os, subprocess, sys, time\nopen(r"{pid}", "w").write(str(os.getpid()))\n' \
            'subprocess.Popen([r"{py}", "-I", r"{nxt}"])\ntime.sleep(60)\n'
    child = _script(tmp_path, "child.py", spawn.format(pid=pids["child"], py=PY, nxt=grand))
    tool = _script(tmp_path, "tool.py", spawn.format(pid=pids["tool"], py=PY, nxt=child))
    t = time.monotonic()
    res = _run(tmp_path, [PY, "-I", tool])
    assert (res.outcome, res.error_code) == ("FAILED", "MEMORY_LIMIT")
    assert res.cleanup_status == "COMPLETE" and res.remaining_owned_resources == ()
    assert time.monotonic() - t < 15   # stopped on the limit, not by the 20 s timeout
    for name, f in pids.items():
        assert f.exists(), name
        assert _gone(int(f.read_text())), f"{name} survived: orphan process"


def test_main_process_hog_is_failed_even_if_it_exits_zero(tmp_path, monkeypatch):
    monkeypatch.setattr(EC, "JOB_MEMORY_LIMIT_BYTES", LIMIT, raising=False)
    tool = _script(tmp_path, "tool.py", f"""
        try:
            block = bytearray({HOG})
        except MemoryError:
            print("refused")
        """)
    res = _run(tmp_path, [PY, "-I", tool])
    assert (res.outcome, res.error_code) == ("FAILED", "MEMORY_LIMIT") and res.cleanup_status == "COMPLETE"


def test_control_allocation_under_the_limit_succeeds(tmp_path, monkeypatch):
    """Control (passes before and after): no false stop below the limit."""
    monkeypatch.setattr(EC, "JOB_MEMORY_LIMIT_BYTES", LIMIT, raising=False)
    tool = _script(tmp_path, "tool.py", "block = bytearray(50 * 1024 * 1024)\nprint('ok')\n")
    res = _run(tmp_path, [PY, "-I", tool])
    assert (res.outcome, res.error_code, res.exit_code) == ("SUCCESS", None, 0)


def test_job_has_the_limit_and_no_breakaway(tmp_path):
    job = EC.WindowsJob(EC.JOB_MEMORY_LIMIT_BYTES)
    try:
        import ctypes
        from evaluation.task13.ram_measure import _Ext
        ext = _Ext()
        assert job.api.QueryInformationJobObject(job.handle, 9, ctypes.byref(ext), ctypes.sizeof(ext), None)
        assert ext.basic.flags & 0x200 and ext.job_memory == EC.JOB_MEMORY_LIMIT_BYTES == 640 * 1024 * 1024
        assert ext.basic.flags & (0x800 | 0x1000) == 0   # BREAKAWAY_OK / SILENT_BREAKAWAY_OK never set
    finally:
        job.close()
    assert EC.EXECUTION_CONTROL_VERSION == "execution-control-v1.1"


def test_analyzer_environment_pins_native_threads(tmp_path):
    env = EC.clean_environment(tmp_path)
    assert {k: env.get(k) for k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS")} == \
        {"OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"}
    assert "PATH" not in env and "PYTHONPATH" not in env   # still a clean environment


# ---------------------------------------------------------------- end to end: real detector stopped by the limit
def test_detector_stopped_by_memory_shows_scan_error_never_no_alert(tmp_path, monkeypatch):
    from dacn import investigation as inv, mvp
    from dacn.config import AppConfig
    from dacn.web import views as V
    import case_manager as cm
    try:
        inv.load_model_manifest()
    except inv.DetectorUnavailableError:
        pytest.skip("model artifact not available")
    target = Path("C:/Windows/System32/notepad.exe")   # read only, never executed
    monkeypatch.setattr(EC, "JOB_MEMORY_LIMIT_BYTES", 100 * 1024 * 1024, raising=False)   # detector needs ~180 MiB
    cfg = AppConfig.from_home(tmp_path / "home")
    rec = mvp.scan_file_fast(cfg, str(target))
    assert rec["overall_status"] == "DETECTOR_FAILED" and "memory_limit" in str(rec.get("error")).lower()
    assert V.status_of(rec) == V.ERROR != V.NO_ALERT
    head, step = V.conclusion(rec, V.ERROR)
    assert "bộ nhớ" in head and "đừng coi là file không có vấn đề" in step
    state = cm.validate_case(cm.read_json(cm.case_path(cfg.cases_dir, rec["case_id"])))
    assert inv.read_prediction_evidence(state) is None   # D7/D9 committed no detector evidence
    runs = [r for r in state["tool_runs"] if r["tool"] != "context_collector"]
    assert runs and all(r.get("status") != "SUCCESS" for r in runs)


# Review L1: the completion-port message is not guaranteed. Simulate a lost message: a tool that grows step by step
# until the limit, then exits non-zero, must still be MEMORY_LIMIT (from PeakJobMemoryUsed), not a generic failure.
def test_lost_port_message_still_reports_memory_limit_from_the_peak(tmp_path, monkeypatch):
    monkeypatch.setattr(EC, "JOB_MEMORY_LIMIT_BYTES", LIMIT, raising=False)
    monkeypatch.setattr(EC.WindowsJob, "memory_limit_hit", lambda self: False, raising=False)
    tool = _script(tmp_path, "tool.py", """
        import sys
        keep = []
        try:
            while True:
                keep.append(bytearray(1024 * 1024))
        except MemoryError:
            sys.exit(3)
        """)
    res = _run(tmp_path, [PY, "-I", tool])
    assert (res.outcome, res.error_code) == ("FAILED", "MEMORY_LIMIT") and res.cleanup_status == "COMPLETE"


def test_control_ordinary_failure_far_below_the_limit_stays_provider_failed(tmp_path, monkeypatch):
    """Control: a non-zero exit with low memory is not relabelled."""
    monkeypatch.setattr(EC, "JOB_MEMORY_LIMIT_BYTES", LIMIT, raising=False)
    tool = _script(tmp_path, "tool.py", "import sys\nsys.exit(4)\n")
    res = _run(tmp_path, [PY, "-I", tool])
    assert (res.outcome, res.error_code) == ("FAILED", "PROVIDER_FAILED")
