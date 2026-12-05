"""TASK 13B (c), execution-control-v1.1: adapters run under the venv's python.exe with -I, inside the Job.

A throw-away venv (no pip) is created per module; a module that exists ONLY in that venv tells whether an adapter
really runs with the venv's packages. The driver runs under the venv's python, like `dacn` installed by setup.cmd.
No PE file is executed; the fake tools are small Python scripts written by the test."""
import json
import os
import subprocess
import sys
import textwrap
import venv
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Job Objects")
REPO = Path(__file__).resolve().parents[1]
BASE = str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())


@pytest.fixture(scope="module")
def venv_python(tmp_path_factory):
    root = tmp_path_factory.mktemp("v") / "venv"
    venv.EnvBuilder(with_pip=False).create(root)
    py = root / "Scripts" / "python.exe"
    site = Path(subprocess.check_output([str(py), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                                        text=True).strip())
    (site / "only_in_venv.py").write_text("WHERE = 'venv'\n", encoding="utf-8")
    return py


DRIVER = r'''
import ctypes, importlib.util, json, os, sys, threading, time
from pathlib import Path
# Load D6 by file path: the throw-away venv has no jsonschema, and the orchestrator package __init__ imports it.
spec = importlib.util.spec_from_file_location("ec", Path(sys.argv[1]) / "orchestrator" / "execution_control.py")
EC = sys.modules["ec"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(EC)
if os.environ.get("LEAK_ENV"):   # test 5: push PYTHON* variables INTO the adapter environment on purpose
    real_env = EC.clean_environment
    leak = json.loads(os.environ["LEAK_ENV"])
    EC.clean_environment = lambda wd: {**real_env(wd), **leak}
out = {"pids": [], "flags": None}
real_cleanup = EC.WindowsJob.cleanup

class PidList(ctypes.Structure):
    _fields_ = [("assigned", ctypes.c_ulong), ("returned", ctypes.c_ulong), ("ids", ctypes.c_size_t * 64)]

seen = set()
real_init = EC.WindowsJob.__init__

def init(self, *a, **k):   # sample the Job's process list while the run is live
    real_init(self, *a, **k)
    def sample():
        while getattr(self, "handle", None):
            lst = PidList()
            if self.api.QueryInformationJobObject(self.handle, 3, ctypes.byref(lst), ctypes.sizeof(lst), None):
                seen.update(int(lst.ids[i]) for i in range(lst.returned))
            time.sleep(0.02)
    threading.Thread(target=sample, daemon=True).start()

EC.WindowsJob.__init__ = init

def cleanup(self, grace_seconds=3.0):
    lst = PidList()
    if self.api.QueryInformationJobObject(self.handle, 3, ctypes.byref(lst), ctypes.sizeof(lst), None):
        seen.update(int(lst.ids[i]) for i in range(lst.returned))
    out["pids"] = sorted(seen)
    ext = self._extended()
    self.api.QueryInformationJobObject(self.handle, 9, ctypes.byref(ext), ctypes.sizeof(ext), None)
    out["flags"] = ext.basic.flags
    out["peak_job"] = ext.peak_job
    return real_cleanup(self, grace_seconds)

EC.WindowsJob.cleanup = cleanup
if len(sys.argv) > 4:
    EC.JOB_MEMORY_LIMIT_BYTES = int(sys.argv[4])
work = Path(sys.argv[2])
work.mkdir()
# Before execution-control-v1.1 every tool builder used the base interpreter: same fallback, so old code is testable.
interp = EC.adapter_interpreter() if hasattr(EC, "adapter_interpreter") else getattr(sys, "_base_executable", sys.executable)
argv = [str(interp), "-I", sys.argv[3]]
r = EC.ExecutionControl().run(argv, work, timeout_ms=int(os.environ.get("T_MS", "20000")), max_output_bytes=8192,
                              max_artifact_bytes=8192)
out.update(outcome=r.outcome, error=r.error_code, cleanup=r.cleanup_status, remaining=list(r.remaining_owned_resources),
           interpreter=argv[0], stdout=(work / "stdout.bin").read_text(errors="replace"))
print(json.dumps(out))
'''


def _drive(venv_python, tmp_path, tool_body, limit=None, env_extra=None):
    driver = tmp_path / "driver.py"
    driver.write_text(DRIVER, encoding="utf-8")
    tool = tmp_path / "tool.py"
    tool.write_text(textwrap.dedent(tool_body), encoding="utf-8")
    args = [str(venv_python), str(driver), str(REPO), str(tmp_path / "work"), str(tool)] + ([str(limit)] if limit else [])
    env = dict(os.environ, **(env_extra or {}))
    r = subprocess.run(args, capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


def _alive(pid):
    import psutil
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


# (1) the adapter sees a package that exists only in the venv
def test_adapter_uses_the_venv_packages(venv_python, tmp_path):
    out = _drive(venv_python, tmp_path, "import only_in_venv, sys\nprint(only_in_venv.WHERE, sys.prefix)\n")
    assert out["outcome"] == "SUCCESS", out
    assert out["stdout"].startswith("venv") and Path(out["interpreter"]) == venv_python


# (2) launcher and the real interpreter are both in the Job; no breakaway flag
def test_launcher_and_child_are_in_the_job(venv_python, tmp_path):
    out = _drive(venv_python, tmp_path, """
        import json, os, sys, time
        print(json.dumps({"me": os.getpid(), "parent": os.getppid(), "exe": sys.executable}))
        time.sleep(1)
        """)
    me = json.loads(out["stdout"])
    assert me["me"] in out["pids"] and me["parent"] in out["pids"], out   # parent = venv launcher
    assert me["me"] != me["parent"] and Path(me["exe"]) == venv_python   # really started through the venv launcher
    assert out["flags"] & (0x800 | 0x1000) == 0 and out["flags"] & 0x200


# (3) child and grandchild of a venv adapter: the whole tree is stopped, no orphan (also held before v1.1: control)
def test_tree_is_killed_under_the_venv_launcher(venv_python, tmp_path):
    pidfile = tmp_path / "pids.txt"
    grand = tmp_path / "grand.py"
    child = tmp_path / "child.py"
    nl = chr(10)
    record = f"import os, subprocess, sys, time{nl}open(r'{pidfile}', 'a').write(str(os.getpid()) + ' '){nl}"
    grand.write_text(record + "time.sleep(60)" + nl, encoding="utf-8")
    child.write_text(record + f"subprocess.Popen([sys.executable, '-I', r'{grand}']){nl}time.sleep(60){nl}", encoding="utf-8")
    out = _drive(venv_python, tmp_path, record + f"subprocess.Popen([sys.executable, '-I', r'{child}']){nl}time.sleep(60){nl}",
                 env_extra={"T_MS": "6000"})
    assert out["outcome"] == "TIMEOUT" and out["cleanup"] == "COMPLETE" and out["remaining"] == [], out
    pids = [int(x) for x in pidfile.read_text().split()]
    assert len(pids) == 3
    time.sleep(0.5)
    assert set(pids) <= set(out["pids"]) and not any(_alive(p) for p in out["pids"]), out


# (4) the memory limit counts the launcher too: a hog under the venv launcher is stopped as MEMORY_LIMIT (control)
def test_memory_limit_covers_the_venv_process_group(venv_python, tmp_path):
    out = _drive(venv_python, tmp_path, """
        import time
        try:
            block = bytearray(400 * 1024 * 1024)
        except MemoryError:
            pass
        time.sleep(30)
        """, limit=200 * 1024 * 1024)
    assert (out["outcome"], out["error"]) == ("FAILED", "MEMORY_LIMIT") and out["remaining"] == []
    assert len(out["pids"]) >= 3   # worker, venv launcher, interpreter (and conhost) share the one job-wide limit


# (5) -I stays: PYTHON* variables of the parent cannot steer the adapter
def test_python_variables_do_not_reach_the_adapter(venv_python, tmp_path):
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "only_in_venv.py").write_text("WHERE = 'PYTHONPATH'\n", encoding="utf-8")
    out = _drive(venv_python, tmp_path, "import only_in_venv, sys\nprint(only_in_venv.WHERE, sys.flags.isolated)\n",
                 env_extra={"LEAK_ENV": json.dumps({"PYTHONPATH": str(evil), "PYTHONHOME": str(evil),
                                                     "PYTHONSTARTUP": str(evil / "x.py")})})
    assert out["outcome"] == "SUCCESS" and out["stdout"].split() == ["venv", "1"], out


def test_every_production_adapter_command_uses_the_venv_interpreter_with_I():
    """Static guard: no production tool builder may go back to the base interpreter."""
    for f in ["dacn/application.py", "dacn/investigation.py", "investigation_v3/imports_tool.py",
              "investigation_v4/evidence_tools.py", "investigation_v4/imports_table_tool.py",
              "investigation_v4/structure_tool.py"]:
        src = (REPO / f).read_text(encoding="utf-8")
        assert "_base_executable" not in src and "_adapter_interpreter()" in src, f
    ec = (REPO / "orchestrator/execution_control.py").read_text(encoding="utf-8")
    assert "worker_python = getattr(sys, '_base_executable', sys.executable)" in ec   # worker stays base


import time  # noqa: E402  (used by test 3)


# Review 13B(c) M1: inside a venv, D5 pins the venv launcher, the base interpreter it starts AND pyvenv.cfg.
def test_interpreter_pins_inside_a_real_venv(venv_python, tmp_path):
    code = ("import importlib.util, json, sys; from pathlib import Path; "
            f"spec = importlib.util.spec_from_file_location('ec', r'{REPO / 'orchestrator' / 'execution_control.py'}'); "
            "EC = sys.modules['ec'] = importlib.util.module_from_spec(spec); spec.loader.exec_module(EC); "
            "print(json.dumps([str(p) for p in EC.interpreter_pins()]))")
    pins = json.loads(subprocess.check_output([str(venv_python), "-I", "-c", code], text=True))
    assert Path(pins[0]) == venv_python
    assert Path(pins[1]) == Path(BASE) and Path(pins[2]) == venv_python.parent.parent / "pyvenv.cfg"


def _fake_venv(tmp_path, monkeypatch):
    """The host interpreter plays the venv: sys.prefix points at a temp folder holding a copy of a pyvenv.cfg."""
    root = tmp_path / "fakevenv"
    root.mkdir()
    cfg = root / "pyvenv.cfg"
    cfg.write_text(f"home = {Path(BASE).parent}\ninclude-system-site-packages = false\nversion = 3.12.10\n",
                   encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(root))
    return cfg


@pytest.mark.parametrize("tamper", [False, True])
def test_changed_pyvenv_cfg_blocks_the_detector(tmp_path, monkeypatch, tamper):
    """After install, one changed byte in pyvenv.cfg must stop the run (PROVIDER_MISMATCH), never score."""
    from dacn import investigation as inv, mvp
    from dacn.config import AppConfig
    try:
        inv.load_model_manifest()
    except inv.DetectorUnavailableError:
        pytest.skip("model artifact not available")
    cfg = _fake_venv(tmp_path, monkeypatch)
    real_build = inv.build_detector_backend

    def build_then_tamper(*a, **k):
        out = real_build(*a, **k)
        if tamper:
            data = bytearray(cfg.read_bytes())
            data[-2] ^= 0x01
            cfg.write_bytes(bytes(data))
        return out
    monkeypatch.setattr(inv, "build_detector_backend", build_then_tamper)
    rec = mvp.scan_file_fast(AppConfig.from_home(tmp_path / "home"), "C:/Windows/System32/notepad.exe")
    if tamper:
        assert rec["overall_status"] == "DETECTOR_FAILED" and rec["error"] == "PROVIDER_MISMATCH", rec
        assert rec.get("detector_verdict") is None
    else:   # control: the same fake venv, untouched, still scans
        assert rec["overall_status"] == "COMPLETED", rec
