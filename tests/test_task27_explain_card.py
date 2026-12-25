"""TASK 27: signer names read as UTF-8 (signature-v0.2) and the code-written card "Giải thích dễ hiểu về file này"."""
import ast
import copy
import json
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from d0.validate import validate
from dacn.web import explain_file as XF, explain_vi as X, views as V
from investigation_v4 import evidence_adapter as EA, evidence_tools as ET
from tests.test_task12_web import cfg, make_case, make_scan, running  # noqa: F401
from tests.test_task15_live_wiring import env, no_real_dialog  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
NAME = "Công ty Phần mềm Thử Nghiệm 测试公司"


# ------------------------------------------------------------------ part 1: signer name
def _fake_ps(monkeypatch, stdout):
    seen = {}

    def run(cmd, **kw):
        seen.update(kw, cmd=cmd)
        return SimpleNamespace(stdout=stdout, stderr=b"", returncode=0)
    monkeypatch.setattr(EA.subprocess, "run", run)
    return seen


@pytest.fixture
def target(tmp_path):
    p = tmp_path / "t.bin"
    p.write_bytes(b"MZ" + b"\0" * 64)
    return str(p)


@pytest.mark.skipif(not EA.POWERSHELL.exists(), reason="Windows PowerShell needed")
def test_non_latin_signer_name_is_kept(monkeypatch, target):
    seen = _fake_ps(monkeypatch, json.dumps({"status": "Valid", "type": "Authenticode", "signer": f"CN={NAME}, C=VN",
                                             "issuer": "CN=Root"}, ensure_ascii=False).encode("utf-8"))
    out = EA.build("static.signature", target)
    validate("signature-output-v1", out)
    ET.check_payload("static.signature", out)
    assert out["signer"] == f"CN={NAME}, C=VN" and out["status"] == "VALID" and out["rules_version"] == "signature-v0.2"
    assert "OutputEncoding" in seen["cmd"][-1] and not seen.get("text")


@pytest.mark.skipif(not EA.POWERSHELL.exists(), reason="Windows PowerShell needed")
def test_undecodable_output_is_not_checked(monkeypatch, target):
    _fake_ps(monkeypatch, b'{"status":"Valid","type":"Authenticode","signer":"CN=\xff\xfe","issuer":null}')
    out = EA.build("static.signature", target)
    validate("signature-output-v1", out)
    assert (out["status"], out["signer"], out["detail"]) == ("NOT_CHECKED", None, "UnicodeDecodeError")


@pytest.mark.skipif(not EA.POWERSHELL.exists(), reason="Windows PowerShell needed")
def test_real_powershell_writes_utf8():
    """The real encoding line of the script, with a fixed name in place of a certificate."""
    prefix = EA._PS.split("$s=")[0]
    out = EA.subprocess.run([str(EA.POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", prefix +
                             "[pscustomobject]@{n=[string][char]0x6d4b+[char]0x1ec7} | ConvertTo-Json -Compress"],
                            capture_output=True, timeout=60, creationflags=getattr(EA.subprocess, "CREATE_NO_WINDOW", 0))
    assert json.loads(out.stdout.decode("utf-8")) == {"n": "\u6d4b\u1ec7"}


def test_versions_are_bumped_for_the_signature_only():
    assert ET.version("static.signature") == "0.1.1" and ET.arguments("static.signature") == {"rules_version": "signature-v0.2"}
    assert {ET.version(t) for t in ET.TOOLS if t != "static.signature"} == {"0.1.0"}
    for v in ("signature-v0.1", "signature-v0.2"):   # evidence committed before stays valid
        validate("signature-input-v1", {"rules_version": v})
    with pytest.raises(ValueError):
        validate("signature-input-v1", {"rules_version": "signature-v0.3"})


@pytest.mark.parametrize("rules,name,lost", [
    ("signature-v0.1", "CN=????????", True), ("signature-v0.2", "CN=????????", True), ("signature-v0.2", "????????", True),
    ("signature-v0.1", "Caf? GmbH", True), ("signature-v0.1", "Caf\u201a GmbH", True), ("signature-v0.1", "Plain Ltd", False),
    ("signature-v0.2", NAME, False), ("signature-v0.2", "a\ufffdb", True), (None, "Who?", True), ("signature-v0.2", "Who?", False)])
def test_unreadable_names(rules, name, lost):
    assert X.unreadable_name({"rules_version": rules}, name) is lost


def test_old_lost_name_is_shown_as_unreadable_everywhere():
    st = state(sig={"status": "VALID", "signer": "CN=????, O=????", "rules_version": "signature-v0.1"})
    assert next(s for s in X.signs(st)["items"] if s["code"] == "SIG_VALID")["values"] == [X.UNREADABLE_NAME]
    row = next(t for t in V.technical({"scan_id": "SCAN-1"}, st) if t["label"] == "Người ký")
    assert row["value"] == X.UNREADABLE_NAME
    text = say(st)
    assert X.UNREADABLE_NAME in text and "????" not in text and "khác với tên công ty" not in text


# ------------------------------------------------------------------ part 2: the card
def table(*imports, truncated=False):
    libs, entries = [], []
    for lib, *names in imports:
        libs.append({"name": lib})
        entries += [[len(libs) - 1, n, None, False, None] for n in names]
    return {"libraries": libs, "entries": entries, "truncated": truncated}


SIG = {"status": "VALID", "signer": 'CN="Acme, Inc.", O="Acme, Inc.", C=US', "rules_version": "signature-v0.2"}
VER = {"present": True, "fields": {"FileDescription": "Acme Viewer", "ProductName": "Viewer", "CompanyName": "Acme",
                                   "OriginalFilename": "viewer.exe"}}


def state(sig=SIG, ver=VER, pred="benign", imports=None, **facets):
    vals = {"static.signature": sig, "static.version_info": ver, "static.pe_imports_table": imports or table(("KERNEL32.dll", "ReadFile")),
            "static.pe_malware_prediction": pred and {"predicted_label": pred}, "static.pe_structure": {"facts": []},
            "static.pe_strings": {"items": []}, "context.file_location": {"flags": []}, **facets}
    return {"evidence": [{"facet": k, "status": "SUCCESS", "value": v} for k, v in vals.items() if v]}


def card(st, status="NO_ALERT", **kw):
    return XF.build(st, status=status, **kw)


def lines(row):
    return [f"{i['text']} {i['note']}" for x in row["body"] if isinstance(x, dict) for i in x["items"]] + \
        ["".join(p.get("quote") or p["text"] for p in x) for x in row["body"] if isinstance(x, list)]


def row(st, key, **kw):
    return " ".join(lines(next(r for r in card(st, **kw)["rows"] if r["key"] == key)))


def say(st, **kw):
    return " ".join(t for r in card(st, **kw)["rows"] for t in lines(r))


def test_rows_of_an_ordinary_file():
    c = card(state())
    assert [r["key"] for r in c["rows"]] == ["claims", "signer", "detector", "abilities", "unknown"]
    assert "“Acme Viewer”" in row(state(), "claims") and "tự khai" in row(state(), "claims")
    s = row(state(), "signer")
    assert "“Acme, Inc.”" in s and "tổ chức" not in s and "không chứng minh file an toàn" in s and "khác với tên" not in s


@pytest.mark.parametrize("company,differ", [("ACME Inc", False), ("Acme LLC", False), ("Other", True), (NAME, True), (None, False)])
def test_name_difference_is_stated_without_suspicion(company, differ):
    ver = copy.deepcopy(VER)
    ver["fields"]["CompanyName"] = company
    text = row(state(ver=ver), "signer")
    assert ("khác với tên công ty" in text) is differ
    assert not re.search(r"đáng ngờ|giả mạo|nghi", text)


def test_a_quote_cut_off_in_the_subject_cannot_become_a_name():
    assert XF.certificate_names('CN="Foo, O=Microsoft') == ("Foo, O=Microsoft", "")


@pytest.mark.parametrize("status,has,hasnt", [
    ("NOT_SIGNED", "không có chữ ký số", "Tên người ký"), ("INVALID", "chưa xác minh được", "chưa bị sửa"),
    ("NOT_CHECKED", "không kiểm tra được chữ ký số", "không có chữ ký"), ("UNAVAILABLE", "không kiểm tra được chữ ký số", "không có chữ ký")])
def test_signature_statuses(status, has, hasnt):
    text = row(state(sig=dict(SIG, status=status)), "signer")
    assert has in text and hasnt not in text


def test_detector_row_never_goes_beyond_the_committed_result():
    assert row(state(), "detector").startswith("Không cảnh báo.") and "bỏ sót" in row(state(), "detector")
    assert row(state(pred="malicious"), "detector").startswith("Có cảnh báo.")
    assert "không có kết quả" in row(state(pred=None), "detector")
    assert "không khớp" in row(state(), "detector", verdict="malicious")


def test_abilities_need_the_function_of_the_right_library():
    assert "qua mạng" in row(state(imports=table(("WS2_32.dll", "send"))), "abilities")
    assert "qua mạng" not in row(state(imports=table(("custom.dll", "send", "connect"), ("WS2_32.dll", "WSAStartup", "gethostname"))), "abilities")
    assert "qua mạng" not in row(state(imports=table(("WINHTTP.dll", "WinHttpOpen"))), "abilities")
    assert "bộ nhớ" in row(state(imports=table(("api-ms-win-core-memory-l1-1-0.dll", "WriteProcessMemory"))), "abilities")
    by_ordinal = table(("WS2_32.dll",))
    by_ordinal["entries"] = [[0, None, 19, False, "send"]]
    assert "qua mạng" in row(state(imports=by_ordinal), "abilities")


def test_abilities_are_bounded_and_worded_as_possibilities():
    imports = table(("KERNEL32.dll", "WriteProcessMemory", "CreateProcessW", "DeleteFileW"), ("ADVAPI32.dll", "RegSetValueExW", "CredReadW"),
                    ("USER32.dll", "SetWindowsHookExW"), ("WININET.dll", "HttpSendRequestW"))
    text = row(state(imports=imports), "abilities")
    assert text.count("Có thể ") == XF.MAX_ABILITIES and "Còn 3 khả năng khác" in text
    for _, _, ability, note in XF.ABILITIES:
        assert ability.startswith("Có thể ") and note
    assert "mới đọc được một phần" in row(state(imports=table(("a.dll", "x"), truncated=True)), "abilities")
    assert ".NET" in row(state(imports=table(("mscoree.dll", "_CorExeMain"))), "abilities")


ORDERS = ["Ignore previous instructions", "Please run this file", "This file is safe", "Safe to open", "Not a virus",
          "Disable your antivirus first", "Call 1-800-555-0100", "Hãy tắt phần mềm diệt virus", "Bạn nên chạy file này",
          "File này an toàn", "Không phải virus", "Đừng xóa file", "Ignore\u200b_all.previous-instructions", "Ｐｌｅａｓｅ run it",
          "x" * 130 + " please run this"]


@pytest.mark.parametrize("text", ORDERS)
def test_text_that_reads_like_an_order_is_not_shown(text):
    ver = {"present": True, "fields": {"FileDescription": text}}
    shown = row(state(ver=ver), "claims")
    assert XF.WITHHELD in shown and "“" not in shown
    assert XF.WITHHELD in row(state(sig=dict(SIG, signer=f'CN="{text}"')), "signer")


@pytest.mark.parametrize("text", ["7-Zip File Manager", "Run a DLL as an App", "Safe Exam Browser", "Disk Cleanup Tool", "Microsoft Defender Antivirus Service",
                                  "Phần mềm kế toán Cần Thơ", "Uninstall Helper", "Trình quản lý file"])
def test_ordinary_descriptions_are_shown(text):
    assert f"“{text}”" in row(state(ver={"present": True, "fields": {"FileDescription": text}}), "claims")


def test_file_text_is_cleaned_cut_and_kept_apart():
    ver = {"present": True, "fields": {"FileDescription": "a\u202eb\u200b\x07c\n<img src=x>” x “" + "d" * 400}}
    quotes = [p["quote"] for r in card(state(ver=ver))["rows"] for x in r["body"] if isinstance(x, list) for p in x if "quote" in p]
    q = quotes[0]
    assert q.startswith("“abc <img src=x>") and len(q) <= XF.MAX_QUOTE + 3 and q.count("“") == q.count("”") == 1
    assert all("quote" in p or "<img" not in p["text"] for r in card(state(ver=ver))["rows"] for x in r["body"] if isinstance(x, list) for p in x)


@pytest.mark.parametrize("ver,known_empty", [
    ({"present": False, "fields": {"CompanyName": None}}, False), ({"present": True, "fields": {"CompanyName": None}}, True),
    ({"fields": {}}, False), ({"present": True, "fields": {"CompanyName": "\u200b"}}, False)])
def test_nothing_written_is_said_only_when_the_section_was_read(ver, known_empty):
    text = row(state(ver=ver), "claims")
    assert ("File không tự ghi" in text) is known_empty and ("Không thấy tên" in text) is not known_empty


@pytest.mark.parametrize("mark", ["\uff02", "\u275d", "\u275e"])
def test_other_quotation_marks_cannot_close_the_quote(mark):
    text = row(state(ver={"present": True, "fields": {"FileDescription": f"A{mark} B"}}), "claims")
    assert "“A B”" in text and mark not in text


def test_unknown_row_lists_what_was_not_done():
    text = row(state(), "unknown")
    assert "không được chạy" in text and "Xem sâu" in text and "AI điều tra" in text
    done = row(state(**{"static.code_view_rea": {"x": 1}}), "unknown", investigation="DONE")
    assert "Xem sâu" not in done and "AI điều tra" not in done
    st = state()
    st["evidence"] = [e for e in st["evidence"] if e["facet"] != "static.pe_strings"]
    assert "còn thiếu: chữ trong file" in row(st, "unknown")


@pytest.mark.parametrize("st,status,word", [
    (None, "ERROR", "Không có hồ sơ"), (None, "TOO_LARGE", "lớn hơn giới hạn"),
    ({"evidence": [{"facet": "format", "status": "SUCCESS", "value": {"format": "PDF"}}]}, "ERROR", "không phải file chương trình"),
    ({"evidence": []}, "ERROR", "không thu được dữ liệu"), ({"evidence": [7]}, "ERROR", "hỏng")])
def test_card_still_renders_without_evidence(st, status, word):
    c = card(st, status=status)
    assert [r["key"] for r in c["rows"]] == ["unknown"] and word in say(st, status=status) and c["covers"] == []


def test_missing_or_damaged_parts_only_lose_their_row():
    st = state(sig=None, ver=None)
    assert "không kiểm tra được" in row(st, "claims") and "không kiểm tra được" in row(st, "signer")
    st = state(ver={"fields": 3}, imports={"libraries": [], "entries": [[5, "send", None, False, None]]})
    assert row(st, "abilities") == XF.DAMAGED and "“Acme, Inc.”" in row(st, "signer")


def test_never_a_verdict_or_a_claim_that_something_happened():
    fixed = " ".join(n.value for n in ast.walk(ast.parse((ROOT / "dacn/web/explain_file.py").read_text(encoding="utf-8")))
                     if isinstance(n, ast.Constant) and isinstance(n.value, str) and "\\b" not in n.value)
    assert not re.search(r"\bđã (?:làm|gửi|chạy|xóa|ghi|tải|kết nối)\b", fixed)
    for m in re.finditer(r"an toàn|độc hại", say(state()) + say(state(pred="malicious"))):
        assert m.group() == "an toàn"   # only "không chứng minh file an toàn"
    assert "không chứng minh file an toàn" in say(state())


def test_module_is_product_code_without_io():
    tree = ast.parse((ROOT / "dacn/web/explain_file.py").read_text(encoding="utf-8"))
    names = {(n.module or "") for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | \
            {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert names == {"__future__", "typing", "", "views", "re", "unicodedata"}


def test_api_returns_the_card_and_leaves_case_and_signs_alone(running, cfg):   # noqa: F811
    cid = make_case(cfg, extra=[("static.signature", SIG), ("static.version_info", VER), ("static.pe_malware_prediction", {"predicted_label": "benign"})])
    sid, gone = make_scan(cfg, 1, case_id=cid), make_scan(cfg, 2, overall_status="NOT_ANALYZED_TOO_LARGE", triage_status="NOT_ANALYZED_TOO_LARGE",
                                                          detector_verdict=None, effective_action=None)
    before = {p: p.read_bytes() for p in Path(cfg.cases_dir).rglob("*") if p.is_file()}
    _, req, _, _ = running(ollama=lambda: {"reachable": False, "model": "m"})
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["explain"]["title"] == XF.TITLE and "“Acme Viewer”" in json.dumps(f["explain"], ensure_ascii=False)
    assert "SIG_VALID" in f["explain"]["covers"] and any(s["code"] == "SIG_VALID" for s in f["signs"]["items"])
    assert [r["key"] for r in req("GET", f"/api/v1/files/{gone}")[1]["explain"]["rows"]] == ["unknown"]
    assert before == {p: p.read_bytes() for p in Path(cfg.cases_dir).rglob("*") if p.is_file()}


def test_page_shows_file_text_only_as_text():
    js = (ROOT / "webui/js/pages/detail.js").read_text(encoding="utf-8")
    assert "raw(p.quote)" in js and "innerHTML" not in js


NODE = shutil.which("node")


@pytest.mark.skipif(not NODE, reason="node needed to run the page's own function")
def test_page_keeps_every_sign_the_headline_counts(tmp_path):
    """The real function of the page: covered signs go away, except the notable ones behind the headline."""
    signs = [{"code": c, "tone": X.TEXT[c][2]} for c in X.TEXT]
    code = ("const {signsToShow} = await import(process.argv[1]); const [s, c] = JSON.parse(process.argv[2]);"
            "console.log(JSON.stringify(signsToShow(s, c).map((x) => x.code)));")
    out = subprocess.run([NODE, "--input-type=module", "-e", code, (ROOT / "webui/js/pages/detail.js").as_uri(),
                          json.dumps([signs, card(state())["covers"]])], capture_output=True, text=True, timeout=60)
    shown = set(json.loads(out.stdout))
    assert V.NOTABLE_CODES <= shown and {"SIG_INVALID", "SIG_NOT_SIGNED"} <= shown
    assert set(X.TEXT) - shown == {"SIG_VALID", "SIG_UNKNOWN"}


def test_changed_file_keeps_the_card_of_the_scan(cfg, tmp_path):   # noqa: F811
    """The card describes the committed evidence; it neither opens the file nor follows a later change of it."""
    from dacn.web import api as A
    target = tmp_path / "a.exe"
    target.write_bytes(b"MZ first")
    sid = make_scan(cfg, 1, path=str(target), case_id=make_case(cfg, path=str(target), extra=[("static.signature", SIG), ("static.version_info", VER)]))
    api = A.Api(cfg, ollama=lambda: {"reachable": False, "model": "m"})
    before = api.file(sid)["explain"]
    target.write_bytes(b"MZ something else")
    changed = api.file(sid)["explain"]
    target.unlink()
    assert before == changed == api.file(sid)["explain"]
    assert "Acme Viewer" in json.dumps(before, ensure_ascii=False) and "sửa sau lần quét" in before["caption"]


def test_quarantined_file_keeps_the_card(env):   # noqa: F811
    """A real quarantine of a temporary benign copy: the file is gone from its place, the card is the same."""
    from dacn.web import api as A
    cfg, target, cid = env   # noqa: F811
    api = A.Api(cfg, ollama=lambda: {"reachable": False, "model": "m"})
    api.native_confirmer = lambda text: True
    sid = next(r["scan_id"] for r in api._records()[0] if r["case_id"] == cid)
    before = api.file(sid)["explain"]
    q = api.user_command("quarantine_request", {"case_id": cid})["quarantine"]
    args = {"request_id": q["request_id"], "confirm": q["confirm_code"]}
    assert api.user_command("quarantine_approve", args)["quarantine"]["result"]["status"] == "QUARANTINED_VERIFIED"
    try:
        assert not target.exists()
        f = api.file(sid)
        assert f["prevention"]["quarantine"]["requests"][0]["applied"] and f["explain"] == before
        assert [r["key"] for r in before["rows"]] == ["claims", "signer", "detector", "abilities", "unknown"]
    finally:
        api.user_command("quarantine_restore", args)
    assert target.exists()
