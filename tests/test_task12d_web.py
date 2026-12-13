from tests.test_task12_web import valid_final
"""TASK 12D: review Low items of 12B/12C. Each test failed before its fix."""
import json
import subprocess
from pathlib import Path

import pytest

from dacn.web import api as A, views as V
from tests.test_task12_web import cfg, make_case, make_request, make_scan, running  # noqa: F401  (fixtures)

DEEP = "[" * 100000 + "]" * 100000


def _write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_deeply_nested_json_is_counted_unreadable(running, cfg):
    make_scan(cfg, 1)
    _write(Path(cfg.home) / "mvp" / "scans" / "SCAN-00000000000000ff.json", DEEP)
    cid = make_case(cfg)
    make_request(cfg, cid)
    _write(Path(cfg.home) / "mvp" / "requests" / "APR-deep.json", DEEP)
    _write(Path(cfg.home) / "mvp" / "journal.jsonl", DEEP + "\n")
    _, req, _, _ = running()
    r, body = req("GET", "/api/v1/files")
    assert r.status == 200 and len(body["files"]) == 1 and body["unreadable"] == 1
    for path in ("/api/v1/activity", "/api/v1/prevention"):
        r, body = req("GET", path)
        assert r.status == 200 and body["unreadable"] >= 1


def test_one_bad_report_or_evidence_only_breaks_that_part(running, cfg):
    cid = make_case(cfg, extra=[("signature", "not-a-dict"), ("static.pe_strings", ["x"])])
    sid = make_scan(cfg, 1, case_id=cid)
    rep = Path(cfg.home) / "reports"
    _write(rep / f"{cid}-v5-0000000a.json", json.dumps({"case_id": cid, "final": {}, "total_latency_s": 10 ** 400,
                                                        "effective_recommendation": {"action": "MONITOR"}}))
    _, req, _, _ = running()
    r, f = req("GET", f"/api/v1/files/{sid}")
    assert r.status == 200 and f["reports"][0].get("unreadable")
    r, a = req("GET", "/api/v1/activity")
    assert r.status == 200 and a["unreadable"] >= 1


@pytest.mark.parametrize("ch", ["\u180e", "\U000e0001", "\U000e0041", "\u115f", "\u3164", "\u2028", "\ue000"])
def test_clean_shows_every_invisible_or_format_character(ch):
    assert ch not in V.clean(f"a{ch}b") and "\\u" in V.clean(f"a{ch}b")


def test_clean_keeps_normal_vietnamese_and_spaces():
    assert V.clean("Tệp mới tải về.exe") == "Tệp mới tải về.exe"


PS = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")


def _ps_args(command_line: str):
    """Ask real Windows PowerShell 5.1 how it passes the copied command to a native program."""
    probe = command_line.replace("python -m dacn", "& $env:DACN_ECHO", 1)
    out = subprocess.run([str(PS), "-NoProfile", "-NonInteractive", "-Command", probe], capture_output=True, text=True,
                         encoding="utf-8", env={**__import__("os").environ, "DACN_ECHO": str(ECHO)}, timeout=60)
    return json.loads(out.stdout.strip().splitlines()[-1])


ECHO = Path(__file__).with_name("_argv_echo.cmd")


@pytest.mark.skipif(not PS.exists(), reason="Windows PowerShell 5.1 required")
@pytest.mark.parametrize("lab", ["C:/my lab/", "C:/lab x/sub/", "C:/it’s lab", "D:/"])
def test_copied_command_passes_lab_root_intact(running, cfg, lab):
    lab = lab.replace("/", "\\")
    cid = make_case(cfg, path=lab.rstrip("\\") + "\\a.exe")
    sid = make_scan(cfg, 1, case_id=cid, lab_root=lab, path=lab.rstrip("\\") + "\\a.exe")
    _, req, _, _ = running()
    cmd = req("GET", f"/api/v1/files/{sid}")[1]["prevention"]["request_command"]
    assert cmd
    args = _ps_args(cmd["command"])
    want = lab if lab.endswith(":\\") else lab.rstrip("\\")
    assert args[args.index("--lab-root") + 1] == want


def test_lab_root_with_double_quote_gives_no_command(running, cfg):
    cid = make_case(cfg, path='C:\\a"b\\a.exe')
    sid = make_scan(cfg, 1, case_id=cid, lab_root='C:\\a"b', path='C:\\a"b\\a.exe')
    _, req, _, _ = running()
    p = req("GET", f"/api/v1/files/{sid}")[1]["prevention"]
    assert p["request_command"] is None and p.get("no_command_reason")


@pytest.mark.parametrize("q", ["‘", "’", "‚", "‛"])
def test_typographic_quotes_are_doubled(q):
    assert A._ps(f"C:/a{q}b") == f"'C:/a{q}{q}b'"


def test_get_with_body_is_rejected(running):
    _, req, _, _ = running()
    r, body = req("GET", "/api/v1/files", body=b"GET /api/v1/files HTTP/1.1\r\nHost: x\r\n\r\n")
    assert r.status == 400


def test_job_slot_is_kept_until_the_child_is_confirmed_dead(tmp_path, monkeypatch):
    import sys
    import time
    from dacn.web import jobs as JB
    jm = JB.JobManager(tmp_path, command=lambda h, c: [sys.executable, "-c", "import time;time.sleep(60)"], timeout_s=0.5)
    real, held = JB._kill_tree, []

    def stubborn(proc, job=None, wait_s=20.0):
        if len(held) < 2:   # pretend the child did not die yet
            held.append(jm.active_case())
            return False
        return real(proc, job, wait_s)
    monkeypatch.setattr(jm, "kill", stubborn)
    monkeypatch.setattr(JB.time, "sleep", lambda s: None)
    job = jm.start("CASE-" + "0" * 32)
    end = time.monotonic() + 20
    while jm.get(job["job_id"])["state"] in ("RUNNING", "STOPPING") and time.monotonic() < end:
        pass   # time.sleep is stubbed in this test
    assert held == ["CASE-" + "0" * 32] * 2          # slot still taken while the kill was not confirmed
    assert jm.get(job["job_id"])["state"] == "TIMEOUT" and jm.active_case() is None


LEAK = r'''
import sys, time, tempfile
sys.path.insert(0, sys.argv[2])
from pathlib import Path
from dacn.web.jobs import JobManager
jm = JobManager(Path(tempfile.mkdtemp()), command=lambda h, c: [sys.executable, "-c", "import time;time.sleep(90) #" + sys.argv[1]])
jm.start("CASE-" + "0" * 32)
print("started", flush=True)
time.sleep(60)
'''


@pytest.mark.skipif(not PS.exists(), reason="Windows required")
def test_child_dies_when_dashboard_process_is_killed(tmp_path):
    import os
    import sys
    import time
    import uuid
    mark = "LEAK" + uuid.uuid4().hex[:8]
    script = tmp_path / "leak.py"
    script.write_text(LEAK, encoding="utf-8")
    parent = subprocess.Popen([sys.executable, str(script), mark, str(Path(__file__).resolve().parents[1])],
                              stdout=subprocess.PIPE, text=True)
    assert parent.stdout.readline().strip() == "started"
    time.sleep(1)
    parent.kill()   # abrupt: no finally, no shutdown (like closing the console window)
    parent.wait(10)
    time.sleep(2)
    q = (f"@(Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object {{ $_.CommandLine -like '*{mark}*' "
         f"-and $_.CommandLine -notlike '*leak.py*' }}) | ForEach-Object {{ $_.ProcessId }}")
    left = subprocess.run([str(PS), "-NoProfile", "-Command", q], capture_output=True, text=True, timeout=60).stdout.split()
    for pid in left:
        os.system(f"taskkill /F /PID {pid} >NUL 2>&1")
    assert left == []


def test_step_texts_count_flags_once_and_name_the_real_source():
    from dacn.web.views import report_view
    base = {"case_id": "CASE-x", "final": valid_final(), "trusted_collection": [], "turns": []}

    def steps(rec):
        return [s["text"] for s in report_view("r", "t", dict(base, effective_recommendation=rec))["steps"]][-2:]
    both = steps({"action": "MANUAL_REVIEW", "agent_proposed_action": "MANUAL_REVIEW",
                  "flag_classes": {"blocking": ["a"], "unknown_as_blocking": ["a"]}})
    assert "có 1 lỗi" in both[0]
    assert "AI" in both[1] and "đến từ lỗi ở bước kiểm lại" not in both[1]
    forced = steps({"action": "MANUAL_REVIEW", "agent_proposed_action": "MONITOR", "flag_classes": {"blocking": ["a"]}})
    assert "lỗi ở bước kiểm lại" in forced[1]


def test_error_reply_with_unread_body_is_never_reset(running, cfg):
    """TASK 12D flake: a 4xx reply closed the socket with the request body unread; on Windows that sends RST and the
    client could get ConnectionAbortedError instead of the JSON error. Repeated to catch the race."""
    _, req, token, port = running()
    h = {"Origin": f"http://127.0.0.1:{port}", "X-DACN-Token": token}
    for i in range(100):
        r, _ = req("GET", "/api/v1/files", body=b"x" * (200000 + i))
        assert r.status == 400
        r, _ = req("POST", "/api/v1/cases/CASE-" + "0" * 32 + "/investigate", h, b"y" * (200000 + i))
        assert r.status == 400
