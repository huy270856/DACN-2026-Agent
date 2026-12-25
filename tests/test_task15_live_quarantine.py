"""TASK 15C part 1: prevention-live-v1 QUARANTINE_FILE engine, on temporary files only.

The only process ever started is a COPY of Windows' own ping.exe (benign, long running). No suspicious file
is executed. Not wired into dacn/mvp.py, the CLI or the dashboard yet.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from response.prevention import live as L

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows engine")
PING = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
CASE = "CASE-" + "a" * 32


def aid():
    return "QACT-" + uuid.uuid4().hex


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


@pytest.fixture
def env(tmp_path):
    home, work = tmp_path / "home", tmp_path / "work"
    work.mkdir()
    engine = L.LiveQuarantine(home, system_root=tmp_path / "fakewin")
    (tmp_path / "fakewin").mkdir()
    return engine, work, tmp_path


def req(target, digest=None, action_id=None):
    return L.QuarantineRequest(action_id or aid(), CASE, str(target), digest or sha(target), "DESKTOP\\owner")


def code(fn, *a):
    with pytest.raises(L.LiveError) as e:
        fn(*a)
    return e.value.code


# ------------------------------------------------------------------ target rules
def test_refuses_forbidden_targets(env, tmp_path):
    engine, work, root = env
    f = work / "a.exe"
    f.write_bytes(b"MZ" + b"\0" * 100)
    assert code(engine.check_target, "a.exe") == "TARGET_NOT_LOCAL_ABSOLUTE"
    assert code(engine.check_target, r"\\server\share\a.exe") == "TARGET_NOT_LOCAL_ABSOLUTE"
    assert code(engine.check_target, str(work / "missing.exe")) == "TARGET_MISSING"
    inside = engine.home / "cases" / "x.exe"
    inside.parent.mkdir(parents=True)
    inside.write_bytes(b"MZ")
    assert code(engine.check_target, str(inside)) == "TARGET_FORBIDDEN_LOCATION"        # DACN home
    sysf = root / "fakewin" / "x.exe"
    sysf.write_bytes(b"MZ")
    assert code(engine.check_target, str(sysf)) == "TARGET_FORBIDDEN_LOCATION"          # %SystemRoot%
    assert code(engine.check_target, sys.executable) in ("TARGET_FORBIDDEN_LOCATION", "REPARSE_POINT_REJECTED")
    assert code(engine.check_target, str(work)) == "TARGET_NOT_REGULAR_FILE"
    assert engine.check_target(str(f)) == f.resolve()


def test_refuses_path_through_junction(env):
    import _winapi
    engine, work, root = env
    real = root / "real"
    real.mkdir()
    (real / "a.exe").write_bytes(b"MZ")
    _winapi.CreateJunction(str(real), str(work / "j"))
    assert code(engine.check_target, str(work / "j" / "a.exe")) == "REPARSE_POINT_REJECTED"


def test_target_changed_is_refused_without_effect(env):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ1")
    r = req(f, digest=hashlib.sha256(b"other").hexdigest())
    assert code(engine.apply, r) == "TARGET_CHANGED"
    assert f.exists() and not list(engine.qdir.iterdir())


def test_invalid_request_and_protected_process(env, monkeypatch):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ")
    assert code(engine.apply, L.QuarantineRequest("bad", CASE, str(f), sha(f), "u")) == "INVALID_REQUEST"
    assert code(engine.apply, L.QuarantineRequest(aid(), CASE, str(f), sha(f), " ")) == "INVALID_REQUEST"
    monkeypatch.setattr(engine, "processes_for",
                        lambda t: {"matched": [{"pid": 4, "name": "System", "create_time": 0}], "unreadable_count": 0})
    assert code(engine.apply, req(f)) == "PROTECTED_PROCESS"
    monkeypatch.setattr(engine, "processes_for",
                        lambda t: {"matched": [{"pid": 999, "name": "lsass.exe", "create_time": 0}], "unreadable_count": 0})
    assert code(engine.plan, req(f)) == "PROTECTED_PROCESS"
    assert f.exists() and not list(engine.qdir.glob("*.intent.json"))


# ------------------------------------------------------- quarantine and restore
def test_quarantine_kills_process_denies_execute_and_restores(env):
    engine, work, _ = env
    fake = work / "fake.exe"
    shutil.copyfile(PING, fake)
    proc = subprocess.Popen([str(fake), "-t", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        time.sleep(0.5)
        r = req(fake)
        plan = engine.plan(r)
        assert [p["pid"] for p in plan["processes"]] == [proc.pid]
        out = engine.apply(r)
        assert proc.wait(5) is not None                               # the process is gone
        assert out["processes_stopped"][0]["pid"] == proc.pid
        assert out["processes_stopped"][0]["result"] in ("TERMINATED", "KILLED")
        assert out["verification"]["status"] == "QUARANTINED_VERIFIED"
        dest = Path(out["quarantine_path"])
        assert not fake.exists() and dest.exists() and sha(dest) != r.verified_digest      # TASK 20: stored encoded
        assert not dest.read_bytes().startswith(b"MZ") and L.decoded_sha256(dest, L._key_of(out)) == r.verified_digest
        with pytest.raises(OSError):                                   # Execute denied on the quarantined copy
            subprocess.Popen([str(dest), "-n", "1", "127.0.0.1"], creationflags=subprocess.CREATE_NO_WINDOW).wait(5)
        assert code(engine.apply, r) in ("ALREADY_USED", "TARGET_MISSING")   # one time
        back = engine.restore(r.action_id, "DESKTOP\\owner")
        assert back["verification"]["status"] == "RESTORED_VERIFIED"
        assert fake.exists() and sha(fake) == r.verified_digest
        again = subprocess.run([str(fake), "-n", "1", "127.0.0.1"], capture_output=True, timeout=15,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        assert again.returncode in (0, 1)                              # runs again after restore
    finally:
        if proc.poll() is None:
            proc.kill()


def test_restore_refuses_when_original_path_taken(env):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ-original")
    r = req(f)
    engine.apply(r)
    f.write_bytes(b"MZ-new-file")
    assert code(engine.restore, r.action_id, "u") == "ORIGINAL_PATH_OCCUPIED"
    assert f.read_bytes() == b"MZ-new-file"                            # never overwritten
    f.unlink()
    assert engine.restore(r.action_id, "u")["state"] == "RESTORED"
    assert code(engine.restore, r.action_id, "u") == "NOT_QUARANTINED"


def test_terminate_failure_leaves_file_in_place(env, monkeypatch):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ")
    monkeypatch.setattr(engine, "processes_for",
                        lambda t: {"matched": [{"pid": 12345, "name": "a.exe", "create_time": 1.0}], "unreadable_count": 0})

    def denied(*a, **k):
        raise engine.ps.AccessDenied(12345)
    monkeypatch.setattr(engine.ps, "Process", denied)
    r = req(f)
    assert code(engine.apply, r) == "TERMINATE_FAILED"
    assert f.exists() and not Path(engine.qdir / f"{r.action_id}.quarantined").exists()
    v = engine.verify(r.action_id)
    assert v["status"] == "MANUAL_CHECK_REQUIRED" and v["phase"] == "FAILED_TERMINATE"


def test_crash_between_intent_and_effect_is_manual_check(env):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ")
    r = req(f)
    intent, _, _ = engine._paths(r.action_id)
    intent.write_text('{"version": "prevention-live-v1", "phase": "INTENT", "original_path": %s}'
                      % __import__("json").dumps(str(f)), encoding="utf-8")
    assert engine.verify(r.action_id)["status"] == "MANUAL_CHECK_REQUIRED"
    assert code(engine.apply, r) == "ALREADY_USED"                    # cannot be re-applied blindly
    assert f.exists()


def test_acl_failure_is_not_reported_as_success(env):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ")
    engine.run = lambda *a, **k: subprocess.CompletedProcess(a, 5)
    r = req(f)
    assert code(engine.apply, r) == "ACL_FAILED"
    assert engine.verify(r.action_id)["status"] == "MANUAL_CHECK_REQUIRED"


def test_pid_reuse_is_never_killed(env, monkeypatch):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ")
    me = os.getpid()
    monkeypatch.setattr(engine, "processes_for", lambda t: {"matched": [
        {"pid": me, "name": "python.exe", "create_time": 1.0}], "unreadable_count": 0})   # wrong create_time
    out = engine._terminate(engine.processes_for(f)["matched"])
    assert out[0]["result"] == "ALREADY_EXITED"                       # this test process is still alive


# ------------------------------------------------------------- review fixes (M2-M4, Low)
def test_hardlinked_and_ads_targets_are_refused(env):
    engine, work, _ = env
    f = work / "a.exe"
    f.write_bytes(b"MZ")
    os.link(f, work / "b.exe")
    assert code(engine.check_target, str(f)) == "HARDLINKED_TARGET"
    (work / "b.exe").unlink()
    assert engine.check_target(str(f)) == f.resolve()
    assert code(engine.check_target, str(f) + ":evil") == "INVALID_TARGET"


def test_partial_terminate_keeps_the_stopped_list(env, monkeypatch):
    import psutil
    engine, work, _ = env
    fake = work / "fake.exe"
    shutil.copyfile(PING, fake)
    proc = subprocess.Popen([str(fake), "-t", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        time.sleep(0.5)
        real = psutil.Process(proc.pid)
        listed = [{"pid": proc.pid, "name": "fake.exe", "create_time": real.create_time()},
                  {"pid": 999999, "name": "fake.exe", "create_time": 1.0}]
        monkeypatch.setattr(engine, "processes_for", lambda t: {"matched": listed, "unreadable_count": 0})

        original = psutil.Process

        def factory(pid):
            if pid == 999999:
                raise psutil.AccessDenied(pid)
            return original(pid)
        from types import SimpleNamespace
        engine.ps = SimpleNamespace(Process=factory, TimeoutExpired=psutil.TimeoutExpired, NoSuchProcess=psutil.NoSuchProcess,
                                    AccessDenied=psutil.AccessDenied, process_iter=psutil.process_iter)
        r = req(fake)
        assert code(engine.apply, r) == "TERMINATE_FAILED"
        assert proc.wait(5) is not None and fake.exists()             # first one stopped, file NOT moved
        intent = __import__("json").loads(engine._paths(r.action_id)[0].read_text(encoding="utf-8"))
        assert intent["phase"] == "FAILED_TERMINATE" and [p["pid"] for p in intent["stopped"]] == [proc.pid]
    finally:
        if proc.poll() is None:
            proc.kill()


def _second_volume():
    for d in ("D:\\", "E:\\"):
        if os.path.isdir(d) and L._drive_type(Path(d)) == L.DRIVE_FIXED and \
                os.path.splitdrive(os.path.abspath(__file__))[0].upper() != d[:2].upper():
            return d
    return None


@pytest.fixture
def cross(tmp_path):
    vol = _second_volume()
    if not vol or os.path.splitdrive(str(tmp_path))[0].upper() == vol[:2].upper():
        pytest.skip("needs a second fixed volume")
    import tempfile
    qdir = Path(tempfile.mkdtemp(prefix="dacn15c-q-", dir=vol))
    work = tmp_path / "work"
    work.mkdir()
    engine = L.LiveQuarantine(tmp_path / "home", quarantine_dir=qdir, system_root=tmp_path / "fakewin")
    yield engine, work
    subprocess.run([engine.icacls, str(qdir), "/reset", "/T", "/Q"], capture_output=True)
    shutil.rmtree(qdir, ignore_errors=True)


def test_cross_volume_copy_verify_delete_and_restore(cross):
    engine, work = cross
    f = work / "a.exe"
    f.write_bytes(b"MZ-cross")
    r = req(f)
    out = engine.apply(r)
    assert out["move"] == "ENCODE_VERIFY_DELETE" and out["verification"]["status"] == "QUARANTINED_VERIFIED"   # TASK 20
    assert not f.exists()
    assert engine.restore(r.action_id, "u")["verification"]["status"] == "RESTORED_VERIFIED"
    assert f.read_bytes() == b"MZ-cross"


def test_cross_volume_copy_failure_is_audited_as_manual_check(cross, monkeypatch):
    engine, work = cross
    f = work / "a.exe"
    f.write_bytes(b"MZ-cross")
    # TASK 20: v2 always encodes into the vault; the cross-volume write failing is simulated in the verify step
    monkeypatch.setattr(L, "decoded_sha256", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    r = req(f)
    assert code(engine.apply, r) == "MOVE_FAILED"
    v = engine.verify(r.action_id)
    assert v["status"] == "MANUAL_CHECK_REQUIRED" and v["phase"] == "FAILED_MOVE"
    assert v["original_present"] is True and f.exists()
