"""TASK 28 step B: the file chat behind the dashboard API. Real scan, real case, real analyzers and real processes; the model is a fake
(MOCK_LLM: no evidence about how good a real model is).
"""
import ast
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import case_manager as cm
from dacn import investigation as inv, mvp
from dacn.config import AppConfig
from dacn.file_chat import case_tools as CT, jobs as JC, ledger as LG, log as L, session as SN, store as ST
from dacn.web import api as A, server as S

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="the executor is Windows only")
REPO, WARN = Path(__file__).resolve().parents[1], ST.WARNING_VERSION
Q = "Trong file có chữ python không?"
# A child like the real one, with a model that answers from prepared lines. The question chooses how it behaves.
CHILD = r'''
import json, subprocess, sys, time
sys.path.insert(0, {repo!r})
from pathlib import Path
from dacn.config import AppConfig
from dacn.file_chat import jobs as J
home, case_id, job_id, name = sys.argv[1:]
question = json.loads((Path(home) / "file_chat" / "cases" / case_id / "job.json").read_text(encoding="utf-8"))["question"]

class Model:
    name, digest = "fake:1b", "f" * 64
    def __init__(self, _):
        if "KHÔNG DỪNG" in question:                         # a process that hears nothing, with a child of its own
            p = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(120)"])
            (Path(home) / "pid.txt").write_text(str(p.pid))
            time.sleep(120)
        if "HỎNG" in question:
            sys.exit(9)
    def room(self, system, n):
        return 60000
    def ask(self, system, user, schema, n, timeout):
        if "CHẬM" in question:
            time.sleep(120)
        step = {{"have": [], "missing": "Chưa biết trong file có chữ gì.", "enough": "NO", "action": "strings", "value": "python"}}
        if "sentences" in schema.get("properties", {{}}):
            ids = schema["properties"]["sentences"]["items"]["properties"]["evidence"]["items"]["enum"]
            card = next(i for i in ids if i.startswith("O"))
            return {{"sentences": [{{"kind": "FACT", "text": "Trong file có những dòng chữ đọc được.", "evidence": [card]}}], "unknown": []}}, {{}}
        if "strings" not in [f["properties"]["action"]["const"] for f in schema["anyOf"]] or "[O1.1]" in user:
            step.update(enough="YES", action="answer", value="", missing="")
        return step, {{}}
sys.exit(J.answer(AppConfig.from_home(home), case_id, job_id, name, Model))
'''


@pytest.fixture(scope="module")
def scanned_home(tmp_path_factory):
    """One real fast scan of a benign program (the Python launcher, read and never run)"""
    if not Path(inv.detector_spec(inv.active_detector())["model_path"]).exists():
        pytest.skip("the detector model is outside Git")
    base = tmp_path_factory.mktemp("chat")
    target = base / "sample.exe"
    shutil.copyfile(sys._base_executable, target)
    config = AppConfig.from_home(base / "home")
    config.ensure_dirs()
    row = mvp.scan_file_fast(config, str(target))
    assert row["overall_status"] == "COMPLETED"
    return base, row


class Web:
    """The dashboard on a copy of the scanned home"""

    def __init__(self, tmp_path, scanned_home, **chat):
        base, self.row = scanned_home
        shutil.copytree(base / "home", tmp_path / "home")
        self.config, self.target, self.sid, self.cid = AppConfig.from_home(tmp_path / "home"), base / "sample.exe", self.row["scan_id"], self.row["case_id"]
        script = tmp_path / "child.py"
        script.write_text(CHILD.format(repo=str(REPO)), encoding="utf-8")
        self.command = lambda home, *a: [sys.executable, str(script), str(home), *a]
        self.chat, self.open = {"command": self.command, "grace_s": 20, **chat}, []
        self.start()

    def start(self):
        self.api = A.Api(self.config, ollama=lambda: {"reachable": False})
        self.api._file_chat = JC.FileChat(self.config, **self.chat)
        self.server = S.DashboardServer(self.api, 0)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def stop(self):
        self.api.shutdown()
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=60)
        data = None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        h = {} if body is None else {"Origin": f"http://127.0.0.1:{self.server.server_address[1]}", S.TOKEN_HEADER: self.server.token, "Content-Type": "application/json", **headers}
        c.request(method, path, data, {k: v for k, v in h.items() if v is not None})
        r = c.getresponse()
        out = r.status, json.loads(r.read())
        c.close()
        return out

    def post(self, what, **body):
        return self.call("POST", f"/api/v2/file-chat/{what}", body)

    def on(self):
        assert self.post("setting", enabled=True, accepted_warning=WARN)[0] == 202
        return self

    def ask(self, question=Q):
        return self.post("ask", scan_id=self.sid, question=question)

    def view(self):
        status, body = self.call("GET", f"/api/v2/files/{self.sid}/file-chat")
        assert status == 200, body
        return body

    def wait(self, seconds=60):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            v = self.view()
            if v["job"]["state"] not in ("RUNNING", "STOPPING"):
                return v
            time.sleep(0.1)
        raise AssertionError("the question did not end")

    def answered(self, question=Q):
        status, body = self.ask(question)
        assert status == 202, body
        return self.wait()

    @property
    def dir(self):
        return Path(self.config.home) / "file_chat" / "cases" / self.cid

    def case(self, **kw):
        return CT.ScanCase(self.config, self.cid, **kw)

    def evidence(self):
        return len(cm.read_json(self.config.cases_dir / self.cid / "case_state.json")["evidence"])


@pytest.fixture
def web(tmp_path, scanned_home):
    w = Web(tmp_path, scanned_home)
    yield w
    w.stop()


def code(reply):
    return reply[0], reply[1]["error"]["code"]


def alive(pid):
    return str(pid) in subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout


# ------------------------------------------------------------------ setting
def test_the_module_is_off_and_refuses_everything(web):
    s = web.call("GET", "/api/v2/file-chat/setting")[1]["research_chat"]
    assert s["enabled"] is False and s["warning"]["version"] == WARN and "có thể trả lời sai" in s["warning"]["text"]
    for reply in (web.ask(), web.post("cancel", scan_id=web.sid), web.post("feedback", scan_id=web.sid, turn_id="TURN-" + "0" * 16, rating="USEFUL", comment=""), web.call("GET", f"/api/v2/files/{web.sid}/file-chat")):
        assert code(reply) == (409, "CHAT_OFF") and "đang tắt" in reply[1]["error"]["message"]
    assert not (Path(web.config.home) / "file_chat").exists()


def test_it_is_turned_on_only_with_the_present_warning_and_a_damaged_setting_is_off(web):
    for said in (None, "", "yes", "file-chat-warning-v0"):
        assert code(web.post("setting", enabled=True, accepted_warning=said)) == (409, "WARNING_NOT_ACCEPTED")
    assert code(web.post("setting", enabled=1, accepted_warning=WARN)) == (400, "BAD_COMMAND") and code(web.post("setting", enabled=True)) == (400, "BAD_COMMAND")
    web.on()
    path = Path(web.config.home) / "file_chat" / "setting.json"
    good = json.loads(path.read_text(encoding="utf-8"))
    assert ST.setting(web.config.home)["enabled"] and good["accepted_at"]
    for bad in ({**good, "accepted_warning": "file-chat-warning-v0"}, {**good, "enabled": "yes"}, {**good, "version": "x"}, []):
        path.write_text(json.dumps(bad), encoding="utf-8")
        assert not ST.setting(web.config.home)["enabled"] and code(web.ask()) == (409, "CHAT_OFF")
    web.on()
    assert web.post("setting", enabled=False, accepted_warning=None)[1]["research_chat"]["enabled"] is False and code(web.ask()) == (409, "CHAT_OFF")


def test_turning_it_off_ends_an_open_question(web):
    web.on().ask("CHẬM quá không?")
    web.post("setting", enabled=False, accepted_warning=None)
    end = time.monotonic() + 40
    while web.api.file_chat_case() and time.monotonic() < end:
        time.sleep(0.1)
    assert web.api.file_chat_case() is None and ST.Chat(web.config.home, web.cid).job()["state"] == "CANCELLED"


# ------------------------------------------------------------------ the API takes a scan id and nothing else
def test_only_a_known_scan_id_is_accepted_and_never_a_path(web):
    web.on()
    for bad in (str(web.target), "..\\..\\x", web.cid, "", 5, None, ["x"]):
        assert code(web.post("ask", scan_id=bad, question=Q)) == (400, "BAD_SCAN_ID")
    assert code(web.post("ask", scan_id="SCAN-" + "9" * 16, question=Q)) == (404, "NOT_FOUND")
    for extra in ({"path": str(web.target)}, {"case_id": web.cid}, {"tool": "strings"}, {"model": "x"}):
        assert code(web.post("ask", scan_id=web.sid, question=Q, **extra)) == (400, "BAD_COMMAND")
    assert web.call("GET", "/api/v2/files/C%3A%5Cx/file-chat")[0] == 404 and not web.dir.exists()


def test_the_guards_of_the_dashboard_hold_for_the_chat(web):
    web.on()
    body, path = {"scan_id": web.sid, "question": Q}, "/api/v2/file-chat/ask"
    assert code(web.call("POST", path, body, **{S.TOKEN_HEADER: "wrong"})) == (403, "BAD_TOKEN") and code(web.call("POST", path, body, Origin="http://evil.example")) == (403, "BAD_ORIGIN")
    assert code(web.call("POST", path, {**body, "question": "a" * 4200})) == (400, "BAD_BODY") and code(web.call("POST", path, body, **{"Content-Type": "text/plain"})) == (400, "BAD_BODY")
    assert code(web.call("POST", path, b'{"scan_id": "a", "scan_id": "b", "question": "x"}')) == (400, "BAD_BODY")
    for bad in ("", "   ", "???", "a" * 1001, 5, None):
        assert code(web.ask(bad)) == (400, "BAD_QUESTION")
    assert not web.dir.exists()


# ------------------------------------------------------------------ a question from the click to the answer
def test_a_question_uses_the_case_of_the_scan_and_leaves_the_result_alone(web):
    before, cases = web.call("GET", f"/api/v1/files/{web.sid}")[1], sorted(p.name for p in web.config.cases_dir.iterdir())
    prediction = inv.read_prediction_evidence(web.case().state())
    record = (Path(web.config.home) / "mvp" / "scans" / f"{web.sid}.json").read_bytes()
    v = web.on().answered()
    t = v["turns"][0]
    assert (v["job"]["state"], v["job"]["code"], v["job"]["turn_id"]) == ("DONE", "ANSWERED", t["turn_id"]) and t["question"] == Q and t["answer"] and t["evidence"]
    assert [s["tool"] for s in t["steps"]] == ["strings", None] and all(s["by_code"] is False for s in t["steps"]) and [s["state"] for s in v["job"]["steps"]] == ["DONE", "RUNNING"]
    assert sorted(p.name for p in web.config.cases_dir.iterdir()) == cases                                        # no second case
    assert inv.read_prediction_evidence(web.case().state()) == prediction and (Path(web.config.home) / "mvp" / "scans" / f"{web.sid}.json").read_bytes() == record
    after = web.call("GET", f"/api/v1/files/{web.sid}")[1]
    assert [after[k] for k in ("status", "status_text", "signs")] == [before[k] for k in ("status", "status_text", "signs")]
    raw = "".join(p.read_text(encoding="utf-8") for p in web.dir.iterdir())
    assert not re.search(r'"(?:thinking|thought|reasoning|prompt|messages)"', raw) and str(web.target.parent) not in (web.dir / "log.jsonl").read_text(encoding="utf-8")
    assert not (web.dir / "stop.json").exists() and v["can_ask"] == {"allowed": True, "code": None, "text": None}


def test_the_conversation_is_the_same_after_a_restart_and_goes_on(web):
    first = web.on().answered()["turns"]
    n = web.evidence()
    web.stop()
    web.start()
    v = web.view()
    assert v["turns"] == first and v["left_out"] == 0 and web.evidence() == n
    again = web.answered("Còn chữ nào khác không?")
    assert [t["question"] for t in again["turns"]] == [Q, "Còn chữ nào khác không?"] and web.evidence() == n        # the stored evidence was enough


def test_only_one_question_at_a_time_and_a_scan_runs_beside_it(web, tmp_path):
    web.on().ask("CHẬM quá không?")
    assert code(web.ask()) == (409, "CHAT_RUNNING") and web.view()["can_ask"]["code"] == "CHAT_RUNNING"
    with pytest.raises(JC.ChatRefused) as e:
        web.api.file_chat().ask("CASE-" + "1" * 32, Q)
    assert e.value.code == "CHAT_BUSY"
    from dacn.work_lock import WorkStore
    work = WorkStore(web.config.home)
    assert work.claim("JOB-test")                                                                                # the scan claim is free
    work.release("JOB-test")
    other = tmp_path / "other.exe"
    shutil.copyfile(web.target, other)
    row = mvp.scan_file_fast(web.config, str(other))                                                             # Ollama is not there, and a question is open
    assert row["overall_status"] == "COMPLETED" and row["detector_verdict"] == web.row["detector_verdict"] and web.api.file_chat_case() == web.cid
    web.post("cancel", scan_id=web.sid)
    assert web.wait()["job"]["state"] == "CANCELLED"


def test_a_stop_ends_the_model_call_and_the_next_question_works(web):
    web.on().ask("CHẬM quá không?")
    time.sleep(3)
    t0 = time.monotonic()
    status, body = web.post("cancel", scan_id=web.sid)
    assert status == 202 and body["job"]["state"] == "STOPPING"
    v = web.wait()
    assert (v["job"]["state"], v["job"]["code"], v["job"]["message"]) == ("CANCELLED", "CANCELLED", JC.TEXT["CANCELLED"]) and time.monotonic() - t0 < 10 and not v["turns"]
    assert code(web.post("cancel", scan_id=web.sid)) == (409, "NOTHING_TO_CANCEL") and web.answered()["job"]["state"] == "DONE"


@pytest.mark.parametrize("how", ["CANCELLED", "TIMEOUT"])
def test_a_process_that_does_not_listen_is_ended_with_everything_it_started(tmp_path, scanned_home, how):
    w = Web(tmp_path, scanned_home, grace_s=0.5, **({"timeout_s": 6} if how == "TIMEOUT" else {}))
    try:
        w.on().ask("KHÔNG DỪNG được à?")
        pid, end = Path(w.config.home) / "pid.txt", time.monotonic() + 30
        while not pid.exists() and time.monotonic() < end:
            time.sleep(0.1)
        time.sleep(0.2)
        child = int(pid.read_text())
        assert alive(child)
        if how == "CANCELLED":
            w.post("cancel", scan_id=w.sid)
        v = w.wait()
        assert (v["job"]["state"], v["job"]["message"]) == (how, JC.TEXT[how]) and not alive(child)
        assert [json.loads(x)["error"] for x in (w.dir / "log.jsonl").read_text(encoding="utf-8").splitlines()] == [how]
        assert w.case().state()                                                                                  # the case is whole
    finally:
        w.stop()


def test_a_child_that_dies_and_a_dashboard_that_was_closed_are_told(web):
    v = web.on().answered("HỎNG rồi à?")
    assert (v["job"]["state"], v["job"]["code"]) == ("FAILED", "CHILD_FAILED")
    chat = ST.Chat(web.config.home, web.cid)
    chat.put_job({**chat.job(), "state": "RUNNING"})                                                              # what a closed dashboard leaves
    assert (web.view()["job"]["state"], web.view()["job"]["code"]) == ("FAILED", "INTERRUPTED") and web.view()["can_ask"]["allowed"]


def test_without_ollama_the_question_says_so_and_scanning_works(tmp_path, scanned_home, monkeypatch):
    monkeypatch.setenv("DACN_OLLAMA_HOST", "http://127.0.0.1:9")
    w = Web(tmp_path, scanned_home, command=JC.child_command)                                                    # the real child and the real client
    try:
        v = w.on().answered()
        assert (v["job"]["state"], v["job"]["code"], v["job"]["message"]) == ("FAILED", "OLLAMA_NOT_RUNNING", JC.TEXT["OLLAMA_NOT_RUNNING"]) and not v["turns"]
        assert mvp.scan_file_fast(w.config, str(w.target))["overall_status"] == "COMPLETED"
    finally:
        w.stop()


# ------------------------------------------------------------------ stored evidence only
def request(web, kind="BLOCK", state="PENDING", status="QUARANTINED_VERIFIED"):
    rid, when = "APR-" + "1" * 32, (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    row = {"request": {"request_id": rid, "expires_at": when, "requested_at": when, "action_id": "QACT-" + "2" * 32}, "action_digest": "ab12cd34" + "0" * 56, "requester": "USER", "state": state, "mode": "mock", "results": []}
    row |= {"block": {"case_id": web.cid, "lab_relative_path": "a.exe"}} if kind == "BLOCK" else {"kind": "QUARANTINE", "quarantine": {"case_id": web.cid, "target_path": str(web.target), "processes": []}, "results": [{"status": status}]}
    d = Path(web.config.home) / "mvp" / "requests"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{rid}.json").write_text(json.dumps(row), encoding="utf-8")


def record(web, **change):
    p = Path(web.config.home) / "mvp" / "scans" / f"{web.sid}.json"
    p.write_text(json.dumps({**json.loads(p.read_text(encoding="utf-8")), **change}), encoding="utf-8")


def close(web):
    p = web.config.cases_dir / web.cid / "case_state.json"
    p.write_text(json.dumps({**json.loads(p.read_text(encoding="utf-8")), "lifecycle_status": "CLOSED"}), encoding="utf-8")


REASONS = {"BLOCK_REQUEST_PENDING": request, "QUARANTINED": lambda w: request(w, "QUARANTINE", "APPROVED_USED"), "CASE_CLOSED": close, "CASE_CHANGED": lambda w: record(w, detector_verdict="malicious" if w.row["detector_verdict"] != "malicious" else "benign"),
           "REQUESTS_UNREADABLE": lambda w: (request(w), next((Path(w.config.home) / "mvp" / "requests").iterdir()).write_text("{", encoding="utf-8"))}


@pytest.mark.parametrize("why", REASONS)
def test_a_reason_of_the_product_leaves_only_stored_evidence(web, why):
    web.on().answered()
    REASONS[why](web)
    n = web.evidence()
    assert web.view()["can_ask"] == {"allowed": True, "code": why, "text": CT.STORED[why]}
    t = web.answered()["turns"][-1]
    assert t["stored_only"] == {"code": why, "text": CT.STORED[why]} and t["status"] == "ANSWERED" and web.evidence() == n


@pytest.mark.parametrize("why", ["FILE_CHANGED", "FILE_MISSING"])
def test_a_changed_or_missing_file_is_read_from_the_case_only(tmp_path, scanned_home, why):
    base, row = scanned_home
    own = tmp_path / "own.exe"
    shutil.copyfile(base / "sample.exe", own)
    config = AppConfig.from_home(tmp_path / "home")
    config.ensure_dirs()
    row = mvp.scan_file_fast(config, str(own))
    case = CT.ScanCase(config, row["case_id"])
    assert case.check_file() == ""
    first = case.use("strings", "python")
    own.write_bytes(own.read_bytes() + b"x") if why == "FILE_CHANGED" else own.unlink()
    case, n = CT.ScanCase(config, row["case_id"]), len(case.state()["evidence"])
    assert case.check_file() == why and "strings" in case.tools() and "deep_code" not in case.tools()
    assert case.use("strings", "python")["evidence_id"] == first["evidence_id"]
    with pytest.raises(CT.ToolProblem) as e:
        case.use("strings", "kernel")
    assert e.value.code == "STORED_ONLY" and "python" in str(e.value) and not (e.value.broken or e.value.failed) and len(case.state()["evidence"]) == n


# ------------------------------------------------------------------ one worker on a case
def test_the_chat_the_old_ai_and_the_deep_view_never_share_a_case(web, monkeypatch):
    web.on()
    monkeypatch.setattr(web.api, "code_view_case", lambda: web.cid)
    assert code(web.ask()) == (409, "CODE_VIEW_RUNNING") and web.view()["can_ask"]["code"] == "CODE_VIEW_RUNNING"
    monkeypatch.setattr(web.api, "code_view_case", lambda: None)
    monkeypatch.setattr(web.api.jobs, "active_case", lambda: web.cid)
    assert code(web.ask()) == (409, "AI_RUNNING")
    monkeypatch.setattr(web.api.jobs, "active_case", lambda: None)
    monkeypatch.setattr(web.api, "_ollama", lambda: {"reachable": True})
    web.ask("CHẬM quá không?")
    assert code(web.call("POST", "/api/v2/code-view", {"scan_id": web.sid})) == (409, "CHAT_RUNNING")
    assert code(web.call("POST", f"/api/v1/cases/{web.cid}/investigate", {})) == (409, "CHAT_RUNNING")
    assert code(web.call("POST", "/api/v2/investigations", {"case_id": web.cid, "idempotency_key": "k" * 32})) == (409, "CHAT_RUNNING")
    skipped = web.call("POST", "/api/v2/scans/delete", {"scan_ids": [web.sid]})[1]["skipped"][0]
    assert skipped["reason"] == "JOB_RUNNING" and "dừng câu hỏi" in skipped["reason_text"] and web.dir.exists()
    assert "Dừng câu hỏi" in web.call("POST", "/api/v2/code-view", {"scan_id": web.sid})[1]["error"]["message"]
    web.post("cancel", scan_id=web.sid)
    web.wait()


# ------------------------------------------------------------------ a request of the user goes before a question (F1)
def revision(web):
    return cm.read_json(web.config.cases_dir / web.cid / "case_state.json")["revision"]


def test_a_quarantine_request_ends_the_question_and_stays_valid(web):
    web.on().ask("CHẬM quá không?")
    status, body = web.call("POST", "/api/v2/quarantine/request", {"case_id": web.cid})
    assert status == 202, body
    v = web.view()
    assert (v["job"]["state"], v["job"]["code"], v["job"]["message"]) == ("CANCELLED", "FILE_REQUEST", JC.TEXT["FILE_REQUEST"]) and web.api.file_chat_case() is None
    bound = cm.read_json(Path(web.config.home) / "mvp" / "requests" / f"{body['quarantine']['request_id']}.json")["quarantine"]["case_revision"]
    assert v["can_ask"]["code"] == "BLOCK_REQUEST_PENDING" and bound == revision(web)
    web.answered()                                                                                               # nothing is stored yet, so nothing can be said
    assert revision(web) == bound and code(web.call("POST", "/api/v2/quarantine/request", {"case_id": web.cid})) == (409, "BUSY")


def test_a_request_that_cannot_be_made_does_not_end_a_question(web):
    web.on().ask("CHẬM quá không?")
    request(web)
    assert code(web.call("POST", "/api/v2/quarantine/request", {"case_id": web.cid})) == (409, "BUSY") and web.view()["job"]["state"] == "RUNNING"
    web.post("cancel", scan_id=web.sid)
    web.wait()


def test_no_question_starts_while_a_request_is_made_and_one_that_does_not_end_refuses_it(tmp_path, scanned_home):
    w = Web(tmp_path, scanned_home, grace_s=3)
    try:
        chat = w.on().api.file_chat()
        with chat.hold(w.cid):
            with pytest.raises(JC.ChatRefused) as e:
                chat.ask(w.cid, Q)
            assert e.value.code == "FILE_REQUEST" and not w.dir.exists()
        w.ask("KHÔNG DỪNG được à?")
        with pytest.raises(JC.ChatRefused) as e, chat.hold(w.cid, 0.2):
            pytest.fail("the question still runs")
        assert e.value.code == "STOP_TOO_SLOW" and w.wait()["job"]["code"] == "FILE_REQUEST" and w.answered()["job"]["state"] == "DONE"
    finally:
        w.stop()


def test_a_request_that_comes_in_the_middle_of_a_question_stops_the_tools(web):
    case = web.case()
    case.use("strings", "python")
    n, before = web.evidence(), revision(web)
    request(web)                                                                                                 # by another program, for example the command line
    for value in ("kernel", "python trang 2"):
        with pytest.raises(CT.ToolProblem) as e:
            case.use("strings", value)
        assert e.value.code == "STORED_ONLY"
    assert case.stored_only == "BLOCK_REQUEST_PENDING" and case.use("strings", "python")["how"] == "COMMITTED" and (web.evidence(), revision(web)) == (n, before)


def test_which_requests_count(web):
    home = web.config.home
    assert LG.waiting(home, web.cid) == ""
    for args, want in ((("BLOCK",), "BLOCK_REQUEST_PENDING"), (("QUARANTINE",), "BLOCK_REQUEST_PENDING"), (("QUARANTINE", "APPROVED_USED"), "QUARANTINED"), (("QUARANTINE", "DENIED"), ""), (("QUARANTINE", "APPROVED_USED", "RESTORED_VERIFIED"), ""), (("BLOCK", "APPROVED_USED"), "")):
        request(web, *args)
        assert LG.waiting(home, web.cid) == want and LG.waiting(home, "CASE-" + "7" * 32) == "", args
    p = next((Path(home) / "mvp" / "requests").iterdir())
    row = json.loads(p.read_text(encoding="utf-8"))
    p.write_text(json.dumps({**row, "state": "PENDING", "request": {**row["request"], "expires_at": "2020-01-01T00:00:00+00:00"}}), encoding="utf-8")
    assert LG.waiting(home, web.cid) == ""
    p.write_text("{", encoding="utf-8")
    assert LG.waiting(home, web.cid) == "REQUESTS_UNREADABLE"


# ------------------------------------------------------------------ the chat's share of the case (F3)
@pytest.mark.parametrize("limit", ["runs", "bytes"])
def test_after_its_share_of_the_case_the_chat_reads_stored_evidence_only(web, monkeypatch, limit):
    case = web.case()
    case.use("strings", "python")
    assert not case.full() and 60 * 100 < CT.MAX_CASE_BYTES < cm.MAX_JSON_BYTES / 3
    monkeypatch.setattr(CT, *(("MAX_RUNS", 1) if limit == "runs" else ("MAX_CASE_BYTES", 1000)))
    n = web.evidence()
    with pytest.raises(CT.ToolProblem) as e:
        case.use("strings", "kernel")
    assert e.value.code == "STORED_ONLY" and case.stored_only == "CHAT_LIMIT" and case.use("strings", "python") and web.evidence() == n
    assert web.on().view()["can_ask"] == {"allowed": True, "code": "CHAT_LIMIT", "text": CT.STORED["CHAT_LIMIT"]} and "quét lại" in CT.STORED["CHAT_LIMIT"]


def test_the_runs_of_the_product_itself_are_not_counted(web):
    runs = web.case().state()["tool_runs"]
    web.case().use("strings", "python")
    now = web.case().state()["tool_runs"]
    mine = lambda rows: [r for r in rows if str(r["tool"]).replace(".", "_") in CT.OWN]  # noqa: E731
    assert runs and not mine(runs) and len(mine(now)) == 1


# ------------------------------------------------------------------ what the page needs before a question (F4)
def test_the_view_tells_whether_the_ai_is_ready_and_whether_the_code_can_be_read(web, monkeypatch):
    chat = web.on().api.file_chat()

    def known(problem):
        def model(name, timeout):
            assert timeout <= 2
            if problem:
                raise JC.M.ModelProblem(problem, "x")
        chat._ready = (0.0, None)
        monkeypatch.setattr(JC.M, "LocalModel", model)
        return web.view()["model"]
    assert known("") == {"name": JC.M.DEFAULT, "ready": True, "code": None, "text": None}
    for problem, word in (("OLLAMA_NOT_RUNNING", "Hãy chạy Ollama"), ("MODEL_MISSING", "ollama pull"), ("MODEL_CHANGED", "khác phiên bản")):
        m = known(problem)
        assert (m["ready"], m["code"]) == (False, problem) and word in m["text"]
    v = web.view()
    assert v["detector"]["alerted"] is False and "KHÔNG cảnh báo" in v["detector"]["text"] and v["busy_with"] is None and v["can_deepen"] is False
    monkeypatch.setattr(CT.CV.RT, "load", lambda: {})
    assert web.view()["code"] == {"state": "POSSIBLE", "text": "", "can_retry": False}

    def missing():
        raise CT.CV.RT.NotAvailable("x")
    monkeypatch.setattr(CT.CV.RT, "load", missing)
    assert web.view()["code"]["state"] == "NOT_INSTALLED" and "Ghidra" in web.view()["code"]["text"]
    monkeypatch.setattr(CT.CV, "MAX_TARGET_BYTES", 10)
    assert web.view()["code"]["state"] == "TOO_LARGE" and "8 MiB" in web.view()["code"]["text"]


def test_the_user_can_have_the_code_analysis_tried_again(web):
    LG.CodeFailures(Path(web.config.home), web.case().sha, CT.PT.VERSIONS[CT.PT.CODE]).add("NO_RESULT", True)
    assert web.case().lost() == ["deep_code"] and web.on().view()["code"]["can_retry"] is True
    assert web.post("retry-code", scan_id=web.sid)[1]["code"]["state"] != "FAILED_BEFORE" and not web.case().lost()
    assert code(web.post("retry-code", scan_id=web.sid)) == (409, "NOTHING_TO_RETRY") and code(web.post("retry-code", scan_id=web.sid, path="x")) == (400, "BAD_COMMAND")


def test_a_question_that_ended_without_an_answer_still_shows_the_detector(web):
    v = web.on().answered("HỎNG rồi à?")
    assert v["job"]["state"] == "FAILED" and not v["turns"] and v["detector"]["text"]


def test_the_page_can_find_the_file_that_keeps_the_ai_busy(web, tmp_path):
    other = tmp_path / "other.exe"
    other.write_bytes(web.target.read_bytes() + b"x")
    row = mvp.scan_file_fast(web.config, str(other))
    web.on().ask("CHẬM quá không?")
    v = web.call("GET", f"/api/v2/files/{row['scan_id']}/file-chat")[1]
    assert v["can_ask"]["code"] == "CHAT_BUSY" and v["busy_with"] == {"scan_id": web.sid, "name": "sample.exe"} and web.view()["busy_with"] is None
    web.post("cancel", scan_id=web.sid)
    web.wait()


# ------------------------------------------------------------------ a deeper look
def test_a_deeper_look_asks_the_last_question_again(web):
    assert code(web.on().post("deeper", scan_id=web.sid)) == (409, "NOTHING_TO_DEEPEN")
    web.answered()
    assert web.view()["can_deepen"] is True and code(web.post("deeper", scan_id=web.sid, question="x")) == (400, "BAD_COMMAND")
    status, body = web.post("deeper", scan_id=web.sid)
    assert status == 202 and body["job"]["question"] == Q and body["job"]["deeper"] is True
    v = web.wait()
    assert [(t["question"], t["deeper"]) for t in v["turns"]] == [(Q, False), (Q, True)] and v["job"]["state"] == "DONE"


# ------------------------------------------------------------------ feedback, deletion
def test_feedback_is_kept_as_an_opinion(web):
    t = web.on().answered()["turns"][0]
    assert t["rating"] is None and web.post("feedback", scan_id=web.sid, turn_id=t["turn_id"], rating="WRONG", comment=f"sai ở {web.target}")[1] == {"feedback": {"turn_id": t["turn_id"], "rating": "WRONG"}}
    row = json.loads((web.dir / "log.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert row["kind"] == "feedback" and row["verified"] is False and row["training_label"] is False and str(web.target.parent) not in row["comment"] and web.view()["turns"][0]["rating"] == "WRONG"
    for good in ("CORRECT", "UNCLEAR"):                                                                          # the other buttons of the page
        assert web.post("feedback", scan_id=web.sid, turn_id=t["turn_id"], rating=good, comment="")[0] == 202 and web.view()["turns"][0]["rating"] == good
    for bad in ({"rating": "MALWARE"}, {"comment": "a" * 1001}):
        assert code(web.post("feedback", **{"scan_id": web.sid, "turn_id": t["turn_id"], "rating": "USEFUL", "comment": "", **bad})) == (400, "BAD_FEEDBACK")
    assert code(web.post("feedback", scan_id=web.sid, turn_id="TURN-" + "0" * 16, rating="USEFUL", comment="")) == (404, "NO_TURN")


def test_a_removed_scan_takes_its_chat_with_it(web):
    web.on().answered()
    LG.CodeFailures(Path(web.config.home), web.case().sha, "v").add("NO_RESULT", True)
    failed = Path(web.config.home) / "file_chat" / "code_failed"
    other = web.dir.parent / ("CASE-" + "3" * 32)
    other.mkdir()
    assert web.dir.exists() and list(failed.iterdir())
    done = web.call("POST", "/api/v2/scans/delete", {"scan_ids": [web.sid]})[1]
    assert done["deleted"] and not web.dir.exists() and not list(failed.iterdir()) and other.exists() and ST.setting(web.config.home)["enabled"]
    assert code(web.call("GET", f"/api/v2/files/{web.sid}/file-chat")) == (404, "NOT_FOUND")


def test_a_scan_deleted_during_its_question_leaves_no_chat(web):
    web.on().ask("CHẬM quá không?")
    end = time.monotonic() + 20
    while not (web.dir / "job.json").exists() and time.monotonic() < end:
        time.sleep(0.05)
    shutil.rmtree(web.config.cases_dir / web.cid)
    web.api.file_chat().cancel(web.cid)
    while web.api.file_chat_case() and time.monotonic() < end + 30:
        time.sleep(0.1)
    assert web.api.file_chat_case() is None and not web.dir.exists()


# ------------------------------------------------------------------ a stored chat cannot invent evidence
def test_an_edited_conversation_shows_nothing_that_the_case_does_not_prove(web):
    good = web.on().answered()
    path = web.dir / "session.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert set(data["observations"][0]) == {"id", "tool", "value", "evidence_id"}
    real, says = good["turns"][0], lambda d: json.dumps(web_view(web, d)["turns"], ensure_ascii=False)

    def web_view(web, d):
        path.write_text(json.dumps(d), encoding="utf-8")
        return web.view()
    edit = lambda f: (lambda d: (f(d), d)[1])(json.loads(json.dumps(data)))  # noqa: E731
    lie = "Trong file có dòng chữ «evil.example»."
    out = says(edit(lambda d: d["observations"][0].update(items={"O1.1": {"kind": "string", "value": "evil.example"}}, scope="evil.example")))
    assert "evil.example" not in out                                                                              # extra fields are not read
    for change in (lambda d: d["turns"][0]["rows"][0].update(text=lie), lambda d: d["turns"][0]["rows"][0].update(evidence=["O9.9"]), lambda d: d["turns"][0]["rows"][0].update(text="File này an toàn."),
                   lambda d: d["observations"][0].update(evidence_id="EV-" + "0" * 32), lambda d: d["observations"][0].update(value="kernel"), lambda d: d["observations"][0].update(tool="signature", value=""), lambda d: d.update(observations=[])):
        t = web_view(web, edit(change))["turns"][0]
        assert not t["answer"] and t["message"] == SN.MESSAGES["LOST"] and "evil.example" not in json.dumps(t)
    for change in (lambda d: d["turns"][0].update(status="CLEAN"), lambda d: d["turns"][0].update(message="File này an toàn."), lambda d: d["turns"][0].update(steps=5), lambda d: d["turns"][0].pop("rows"), lambda d: d.update(turns=["x"]), lambda d: d["turns"][0].update(seconds=float("nan")), lambda d: d["turns"][0].update(last=float("inf"))):
        v = web_view(web, edit(change))
        assert not v["turns"] and v["left_out"] == 1
    t = web_view(web, edit(lambda d: d["turns"][0].update(gap="File này là virus.", unknown=["X"], stop="X", stored_only="X")))["turns"][0]
    assert t["answer"] == real["answer"] and "virus" not in json.dumps(t) and t["stop"]["code"] == "OTHER" and t["stored_only"] is None
    for other in ({**data, "turns": 5, "observations": 5, "broken": 5}, {**data, "case_id": "CASE-" + "1" * 32}, {**data, "version": "file-chat-session-v1"}, [], "x"):
        assert web_view(web, other)["turns"] == []
    v = web.answered()                                                                                             # a chat that cannot be read is kept aside, not overwritten
    assert len(v["turns"]) == 1 and len(list(web.dir.glob("session-unread-*.json"))) == 1


# ------------------------------------------------------------------ reused evidence: hash, receipt, version
def _edit_case(web, change):
    p = web.config.cases_dir / web.cid / "case_state.json"
    s = json.loads(p.read_text(encoding="utf-8"))
    change(next(e for e in s["evidence"] if e["facet"] == CT.PT.STRINGS))
    p.write_text(json.dumps(s), encoding="utf-8")


def _edit_ledger(web, change):
    p = web.config.ledgers_dir / web.cid / "d0_audit_ledger.jsonl"
    rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]
    for r in rows:
        if r["canonical_tool_id"] == CT.PT.STRINGS:
            change(r)
    p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


BROKEN_PROOF = {
    "the value has another hash": lambda w: _edit_case(w, lambda e: e["value"].update(target_sha256="a" * 64)), "the evidence is about another file": lambda w: _edit_case(w, lambda e: e["target_ref"]["verified_digest"].update(value="a" * 64)),
    "the value was changed": lambda w: _edit_case(w, lambda e: e["value"]["items"][0].update(value="evil.example")), "another version": lambda w: _edit_case(w, lambda e: e["source"].update(version="0.1.1")),
    "the receipt names another file": lambda w: _edit_ledger(w, lambda r: r["execution_receipt"]["target_binding"]["observed_ref"]["verified_digest"].update(value="a" * 64)),
    "the receipt does not fit its hash": lambda w: _edit_ledger(w, lambda r: r["execution_receipt"].update(call_id="x")), "a receipt of another case": lambda w: _edit_ledger(w, lambda r: r.update(case_id="CASE-" + "1" * 32)),
    "never committed": lambda w: _edit_ledger(w, lambda r: r.update(phase="PENDING")), "no ledger": lambda w: (w.config.ledgers_dir / w.cid / "d0_audit_ledger.jsonl").unlink()}


@pytest.mark.parametrize("what", BROKEN_PROOF)
def test_evidence_without_a_whole_proof_is_not_used(web, what):
    first = web.case().use("strings", "python")
    assert web.case().use("strings", "python")["evidence_id"] == first["evidence_id"] and web.case().restore("strings", "python", first["evidence_id"])
    BROKEN_PROOF[what](web)
    case = web.case()
    with pytest.raises(CT.ToolProblem) as e:
        case.restore("strings", "python", first["evidence_id"])
    assert e.value.code in ("UNKNOWN_TOOL", "STORED_ONLY") and case._evidence(CT.PT.STRINGS) is None
    again = case.use("strings", "python")
    assert again["how"] == "RAN" and again["evidence_id"] != first["evidence_id"]


def test_the_version_covers_every_file_that_makes_the_result(tmp_path):
    names = {k: [p.name for p in v] for k, v in CT.PT.FILES.items()}
    assert {"code_adapter.py", "code_view_adapter.py", "code_rules.py", "low_integrity.py"} <= set(names[CT.PT.CODE]) and names[CT.PT.STRINGS] == ["strings_adapter.py", "evidence_adapter.py"]
    from investigation_v4 import rea_tools as RT
    files = [*CT.PT.FILES[CT.PT.CODE], RT.MANIFEST]
    assert CT.PT.version_of(*files) == CT.PT.VERSIONS[CT.PT.CODE]
    for n, f in enumerate(files):
        other = tmp_path / f.name
        other.write_bytes(f.read_bytes() + b" ")
        assert CT.PT.version_of(*files[:n], other, *files[n + 1:]) != CT.PT.VERSIONS[CT.PT.CODE], f


def test_every_local_module_of_the_adapters_is_in_the_version():
    """An adapter that imports one more file of this repository must name it, or old evidence would count as new."""
    for tool, files in CT.PT.FILES.items():
        have = {p.stem for p in files}
        for p in files:
            for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
                for name in [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []:
                    last = name.split(".")[-1]
                    if list(REPO.glob(f"{name.replace('.', '/')}.py")) or list((REPO / "investigation_v4").glob(f"{last}.py")):
                        assert last in have, (tool, p.name, name)


# ------------------------------------------------------------------ boundaries
def test_the_process_of_the_chat_cannot_reach_quarantine_delete_or_restore():
    """What the child really loads, with every tool backend built: nothing of the prevention code, and the product commands stay outside."""
    code_ = "import sys;import dacn.file_chat.jobs, dacn.investigation, investigation_v4.code_view_tool;print([m for m in sys.modules if m.split('.')[0] in ('response', 'evaluation') or m in ('dacn.mvp', 'dacn.commands', 'dacn.web')])"
    assert subprocess.run([sys.executable, "-c", code_], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip() == "[]"
    package = REPO / "dacn" / "file_chat"
    for p in package.rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        names = [x for n in ast.walk(ast.parse(text)) if isinstance(n, (ast.Import, ast.ImportFrom)) for x in ([a.name for a in n.names] + [getattr(n, "module", None) or ""])]
        assert not [x for x in names if x in ("mvp", "commands", "web", "work_lock") or x.startswith(("response", "dacn.mvp", "dacn.commands", "dacn.web", "dacn.work_lock"))], p
    assert set(CT.TOOLS) == {"imports", "strings", "structure", "signature", "version", "deep_code", "read_function"}


def test_the_backend_of_the_product_has_the_chat_tools_only_on_request(web):
    names = lambda reg: {s["tool_id"] for s in reg.list_tools()}  # noqa: E731
    plain, chat = inv.build_detector_backend(web.config)[0], inv.build_detector_backend(web.config, file_chat_tools=(CT.PT.STRINGS,))[0]
    assert not {CT.PT.STRINGS, CT.PT.CODE} & names(plain) and names(chat) - names(plain) == {CT.PT.STRINGS}
    with pytest.raises(ValueError):
        inv.build_detector_backend(web.config, source_format="EMBER_FEATURE_RECORD", file_chat_tools=(CT.PT.STRINGS,))
