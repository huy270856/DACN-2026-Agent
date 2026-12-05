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
