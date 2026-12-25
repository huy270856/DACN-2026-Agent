"""TASK 12B (K2/K3): dashboard API, loopback guards, views, jobs. Deterministic; no SLM, no analyzer."""
import ast
import http.client
import json
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import case_state as cs
from dacn.config import AppConfig
from dacn.web import api as A, explain_vi as X, jobs as JB, report_html, server as S, views as V
from investigation_v4 import evidence_adapter as EA, structure_rules as SR

REPO = Path(__file__).resolve().parents[1]
WEB = REPO / "dacn" / "web"
XSS = "<img src=x onerror=alert(1)>\u202egpj.exe"
ONLINE = lambda: {"reachable": True, "model": "m"}   # noqa: E731


# ------------------------------------------------------------------ fixtures
def make_case(cfg, path="C:\\lab\\a.exe", facts=(), extra=()):
    import context_collector as nb
    src = Path(cfg.home) / "src.exe"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(b"MZ" + b"\0" * 200)
    st = cs.build_case_state(nb.collect_file_context(str(src), False, None))
    st["target"]["path"] = st["target_ref"]["observed"]["path"] = path
    st["evidence"] = [e for e in st["evidence"] if e["facet"] != "format"]

    def ev(facet, value):
        st["evidence"].append({"evidence_id": "EV-x", "facet": facet, "status": "SUCCESS", "value": value})
    ev("format", {"format": "PE"})
    ev("static.pe_structure", {"facts": [{"id": f"F{i}", "rule_id": r, "observed": o} for i, (r, o) in enumerate(facts, 1)]})
    for facet, value in extra:
        ev(facet, value)
    cs.save_case_state(st, cfg.cases_dir)
    return st["case_id"]


def make_scan(cfg, n=1, **kw):
    rec = {"scan_id": f"SCAN-{n:016x}", "source": "CLI", "path": "C:\\lab\\a.exe", "case_id": None,
           "scanned_at": f"2026-12-05T10:00:{n:02d}+00:00", "scan_mode": "FAST_T0", "policy": "triage-policy-v1",
           "overall_status": "COMPLETED", "detector_verdict": "benign", "triage_status": "NO_ALERT",
           "effective_action": "MONITOR", "t0_missing": [], **kw}
    d = Path(cfg.home) / "mvp" / "scans"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{rec['scan_id']}.json").write_text(json.dumps(rec), encoding="utf-8")
    return rec["scan_id"]


def make_request(cfg, case_id, state="PENDING", minutes=5, n=1, results=()):
    rid = f"APR-{n:032x}"
    d = Path(cfg.home) / "mvp" / "requests"
    d.mkdir(parents=True, exist_ok=True)
    exp = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()
    (d / f"{rid}.json").write_text(json.dumps({
        "request": {"request_id": rid, "expires_at": exp, "requested_at": exp}, "action_digest": "ab12cd34" + "0" * 56,
        "requester": "USER", "state": state, "mode": "mock", "results": list(results),
        "block": {"case_id": case_id, "lab_relative_path": "a.exe"}}), encoding="utf-8")
    return rid


def py(code):
    return lambda home, case_id: [sys.executable, "-c", code, str(home), case_id]


def valid_final(**overrides):
    return {"analysis": "Static review completed.", "analysis_f1": "Reviewed visible evidence.",
            "findings": [], "answer_status": "PARTIALLY_ANSWERED", "evidence_needed": [],
            "next_verification": [], "detector_relation": {"value": "NOT_INFORMATIVE", "basis_sources": []},
            "absence_claims": [], "unresolved": [], "risk_assessment": "LOW",
            "proposed_action": "MANUAL_REVIEW", **overrides}


REPORT = ("import sys,json,pathlib;h,c=sys.argv[1:];d=pathlib.Path(h,'reports');d.mkdir(exist_ok=True);"
          "s=json.loads(pathlib.Path(h,'cases',c,'case_state.json').read_text(encoding='utf-8'));"
          "(d/(c+'-v5-0000000a.json')).write_text(json.dumps({'case_id':c,'schema_version':'investigation-v5.2','status':'FINISHED',"
          "'final':" + repr(valid_final()) + ",'final_state':s,'final_revision':s['revision'],'effective_recommendation':{'action':'MANUAL_REVIEW'}}));sys.exit(%d)")
SLEEP = "import time;time.sleep(60)"


@pytest.fixture
def cfg(tmp_path):
    return AppConfig.from_home(tmp_path / "home")


@pytest.fixture
def running(cfg):
    """start(command, timeout, ollama) -> (api, request function, token, port)"""
    made = []

    def start(command=py(REPORT % 0), timeout=30.0, ollama=ONLINE):
        api = A.Api(cfg, JB.JobManager(cfg.home, command=command, timeout_s=timeout), ollama=ollama)
        srv = S.DashboardServer(api, 0)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        made.append((api, srv))
        port = srv.server_address[1]

        def req(method, path, headers=None, body=None, host=f"127.0.0.1:{port}"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            c.putrequest(method, path, skip_host=True)
            h = {"Host": host, **(headers or {})}
            if body is not None:
                h.setdefault("Content-Length", str(len(body)))
            for k, v in h.items():
                c.putheader(k, v)
            c.endheaders(body)
            r = c.getresponse()
            data = r.read()
            c.close()
            return r, (json.loads(data) if "json" in r.headers["Content-Type"] else data.decode("utf-8"))
        return api, req, srv.token, port
    yield start
    for api, srv in made:
        api.jobs.shutdown()
        srv.shutdown()
        srv.server_close()


def post(req, token, port, case_id, **over):
    h = {"Origin": f"http://127.0.0.1:{port}", S.TOKEN_HEADER: token, "Content-Type": "application/json", **over}
    return req("POST", f"/api/v1/cases/{case_id}/investigate", {k: v for k, v in h.items() if v is not None}, b"{}")


def wait(api, job_id, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        j = api.jobs.get(job_id)
        if j["state"] != "RUNNING":
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


# ------------------------------------------------------------------ architecture boundary
def _imports(path):
    out = set()
    for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            out |= {("." * n.level) + (n.module or "")} | {a.name for a in n.names}
    return out


def test_web_layer_imports_no_core_write_or_analyzer_code():
    # TASK13 v2 permits only normal-user command service/work serialization imports;
    # analyzers, Node C writers, signing and prevention remain outside web handlers.
    allowed = {"case_manager", "agent.config", "AgentConfig", "orchestrator.execution_control", "WindowsJob",
               "dacn.user_jobs", "UserJobs", "dacn.work_lock", "WorkStore", "dacn.watch", "WatchManager", "dacn.investigation_jobs",
               "dacn.investigation_reports", "read_bound_report", "dacn.commands", "open_lab_control", "lab_snapshot",
               # TASK 15C: live quarantine goes through dacn.commands (like the lab), never dacn.mvp / D8 in web code
               "QuarantineRefused", "quarantine_confirm", "quarantine_request", "quarantine_restore",
               # TASK 16: fixed false-alarm text for EMBER2024 verdicts, read-only, through dacn.commands
               "detector_note",
               # TASK 18A: delete scan results / clear finished jobs, through dacn.commands (never dacn.mvp in web code)
               "DeleteRefused", "delete_scans", "clear_finished_jobs",
               # TASK 20: permanent delete + quarantine retention, through dacn.commands (never dacn.mvp in web code)
               "quarantine_delete", "quarantine_retention", "set_quarantine_retention", "purge_expired_quarantine",
               "journal_retention_run",
            "code_view_run", "code_view_status", "code_view_committed",
               # TASK 28: the research chat, through dacn.commands (never dacn.file_chat in web code)
               "file_chat", "file_chat_refused"}
    local = {p.stem for p in WEB.glob("*.py")}
    for p in WEB.glob("*.py"):
        for name in _imports(p):
            top = name.lstrip(".").split(".")[0]
            assert (top in sys.stdlib_module_names or name in allowed or name.startswith(".") or top in local
                    or name[0].isupper() or name in _imports_from_local(p)), f"{p.name} imports {name}"
        names = {n.attr for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))) if isinstance(n, ast.Attribute)} | _imports(p)
        assert not names & {"apply_update", "approve", "rollback", "request_block", "write_atomic", "locked_case",
                            "run_tool_call", "ApprovalService", "record_decision", "write_text", "write_bytes", "mkdir",
                            "unlink"}, p.name
        used = {n.attr for n in ast.walk(ast.parse(p.read_text(encoding="utf-8")))
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "cm"}
        assert used <= {"read_json", "validate_case", "case_path"}
        assert "dacn.mvp" not in p.read_text(encoding="utf-8") and "shell=True" not in p.read_text(encoding="utf-8")


def _imports_from_local(p):
    return {a.name for n in ast.walk(ast.parse(p.read_text(encoding="utf-8")))
            if isinstance(n, ast.ImportFrom) and (n.level or n.module in sys.stdlib_module_names
                                                  or (n.module or "").split(".")[0] in sys.stdlib_module_names) for a in n.names}


def test_core_never_imports_web_layer():
    roots = ["agent", "dacn", "d0", "investigation_v3", "investigation_v4", "monitoring", "orchestrator", "response"]
    files = [p for r in roots for p in (REPO / r).rglob("*.py") if WEB not in p.parents] + list(REPO.glob("*.py"))
    users = [p.name for p in files if any("web" in n.split(".") for n in _imports(p))]
    assert users == ["cli.py"]
    tree = ast.parse((REPO / "dacn" / "cli.py").read_text(encoding="utf-8"))
    assert not any("web" in (getattr(n, "module", None) or "") for n in tree.body)   # lazy, inside the command only


def test_webui_is_offline_and_never_builds_markup_from_text():
    for p in (REPO / "webui").rglob("*"):
        if p.suffix in (".js", ".html", ".css"):
            t = p.read_text(encoding="utf-8").replace("http://www.w3.org/2000/svg", "")
            for bad in ("http://", "https://", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                        "@import", "style="):
                assert bad not in t, (p.name, bad)


# ------------------------------------------------------------------ explanations
def test_every_rule_and_context_code_has_text():
    assert set(SR.RULE_IDS) <= set(X.TEXT)
    assert {"SIG_VALID", "SIG_INVALID", "SIG_NOT_SIGNED", "SIG_UNKNOWN", "LOC_MASQUERADE", "MOTW_INTERNET"} <= set(X.TEXT)
    buckets = {EA.location_bucket(p) for p in ("C:\\Windows\\x", "C:\\Windows\\Temp\\x", "C:\\Program Files\\x",
                                               "C:\\Users\\u\\Downloads\\x")}
    assert {"LOC_" + b for b in buckets} <= set(X.TEXT)
    for tier, order, tone, *texts in X.TEXT.values():
        assert tier in X.TIERS and tone in (X.NOTABLE, X.WEAK, X.REASSURING) and all(t.endswith(".") for t in texts)
    assert len({(t[0], t[1]) for t in X.TEXT.values()}) == len(X.TEXT)      # total order -> deterministic


def test_signs_are_deterministic_bounded_and_keep_untrusted_text_apart():
    facts = [("SEC_NAME_UNUSUAL", {"section": "<b>"}), ("SEC_WX", {"section": ".x"}), ("SEC_WX", {"section": ".y"}),
             ("GEN_NO_SIGNATURE", {}), ("IMP_NONE", {}), ("GEN_TLS", {}), ("NEW_RULE", {}), ("SEC_HIGH_ENTROPY", {"section": ".z"})]
    ev = [{"facet": "static.pe_structure", "status": "SUCCESS", "value": {"facts": [
        {"rule_id": r, "observed": o} for r, o in facts]}},
        {"facet": "static.signature", "status": "SUCCESS", "value": {"status": "VALID", "signer": "CN=old"}},
        {"facet": "static.signature", "status": "SUCCESS", "value": {"status": "INVALID", "signer": "CN=x"}},
        {"facet": "context.file_location", "status": "SUCCESS", "value": {
            "location_bucket": "TEMP", "file_name": "svchost.exe", "flags": ["NAME_MASQUERADE"], "motw": {}}}]
    r = X.signs({"evidence": ev})
    assert [s["code"] for s in r["items"]] == ["LOC_MASQUERADE", "SIG_INVALID", "LOC_TEMP", "SEC_WX", "SEC_HIGH_ENTROPY"]
    assert [s["code"] for s in r["rest"]] == ["IMP_NONE", "SEC_NAME_UNUSUAL", "GEN_TLS"] and r["unexplained"] == ["NEW_RULE"]
    assert r["items"][3]["values"] == [".x", ".y"] and all(s["order_reason"] for s in r["items"])
    ev[0]["value"]["facts"].reverse()
    again = X.signs({"evidence": ev})
    assert [s["code"] for s in again["items"] + again["rest"]] == [s["code"] for s in r["items"] + r["rest"]]


# ------------------------------------------------------------------ status mapping
@pytest.mark.parametrize("rec,status", [
    ({"scan_mode": "FAST_T0", "detector_verdict": "benign", "effective_action": "MONITOR", "triage_status": "NO_ALERT"}, "NO_ALERT"),
    ({"scan_mode": "FAST_T0", "detector_verdict": "malicious", "effective_action": "MANUAL_REVIEW"}, "ATTENTION"),
    ({"scan_mode": "FAST_T0", "detector_verdict": "benign", "effective_action": "MONITOR", "triage_status": "ERROR"}, "ERROR"),
    ({"scan_mode": "FAST_T0", "detector_verdict": None, "effective_action": None}, "ERROR"),
    ({"detector_verdict": "benign", "effective_action": "ALLOW"}, "NO_ALERT"),                    # old v5.2 record
    ({"detector_verdict": "benign", "effective_action": "MANUAL_REVIEW"}, "ATTENTION"),
    ({"detector_verdict": "malicious", "effective_action": "MONITOR"}, "ATTENTION"),              # detector alert is kept
    ({"detector_verdict": "benign", "effective_action": "BLOCK_EXECUTION_PROPOSED"}, "ATTENTION"),
    ({"detector_verdict": "benign", "effective_action": "SOMETHING"}, "ERROR"), ({}, "ERROR")])
def test_status_table(rec, status):
    assert V.status_of(rec) == status
    head, step = V.conclusion(rec, status)
    assert "file an toàn." not in (head + step).replace("không chứng minh file an toàn.", "")


# ------------------------------------------------------------------ HTTP guards
def test_loopback_bind_and_headers(running):
    api, req, token, port = running()
    assert [s.server_address[0] for s in [S.DashboardServer(api, 0)]] == ["127.0.0.1"]
    with pytest.raises(OSError):
        S.DashboardServer(api, port)                                       # the port cannot be shared
    for path in ("/", "/js/app.js", "/api/v1/files"):
        r, _ = req("GET", path)
        assert r.status == 200 and "Access-Control-Allow-Origin" not in r.headers
        assert "default-src 'none'" in r.headers["Content-Security-Policy"] and "unsafe" not in r.headers["Content-Security-Policy"]
        assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Cache-Control"] == "no-store"


def test_foreign_host_and_origin_rejected(running):
    _, req, _, port = running()
    for host in ("evil.test", f"evil.test:{port}", "127.0.0.1", f"127.0.0.1:{port + 1}", "", f"127.0.0.1:{port}@evil"):
        for path in ("/", "/api/v1/session", "/api/v1/files"):
            assert req("GET", path, host=host)[0].status == 403, host
    assert req("GET", "/api/v1/session", {"Origin": "http://evil.test"})[0].status == 403
    assert req("GET", "/api/v1/session", {"Origin": "null"})[0].status == 403
    assert req("GET", "/api/v1/session", {"Sec-Fetch-Site": "cross-site"})[0].status == 403


def test_path_traversal_and_bad_ids(running, cfg):
    _, req, _, _ = running()
    (Path(cfg.home) / "secret.json").parent.mkdir(parents=True, exist_ok=True)
    (Path(cfg.home) / "secret.json").write_text('{"k": "TOPSECRET"}', encoding="utf-8")
    for p in ("/../README.md", "/..%2f..%2fREADME.md", "/js/../../dacn/cli.py", "/%2e%2e/CLAUDE.md", "/DESIGN_SYSTEM.md",
              "/api/v1/files/..%2f..%2fsecret", "/api/v1/files/../../secret.json", "/api/v1/files/SCAN-..",
              "/api/v1/files/SCAN-0000000000000001%00", "/api/v1/jobs/..", "//evil.test/x", "/C:/Windows/win.ini",
              "/api/v1/files/SCAN-00000000000000ff", "/api/v1/nothing"):
        r, body = req("GET", p)
        assert r.status in (400, 404) and "TOPSECRET" not in str(body) and "evil" not in str(body), p
    for m in ("PUT", "DELETE", "OPTIONS", "PATCH"):
        assert req(m, "/api/v1/files")[0].status == 501


def test_post_needs_token_origin_and_takes_no_parameters(running, cfg):
    case = make_case(cfg)
    make_scan(cfg, case_id=case)
    api, req, token, port = running()
    assert post(req, "wrong", port, case)[1]["error"]["code"] == "BAD_TOKEN"
    assert post(req, token, port, case, **{S.TOKEN_HEADER: None})[1]["error"]["code"] == "BAD_TOKEN"
    assert post(req, token, port, case, Origin=None)[1]["error"]["code"] == "BAD_ORIGIN"
    assert post(req, token, port, case, Origin="http://evil.test")[1]["error"]["code"] == "BAD_ORIGIN"
    h = {"Origin": f"http://127.0.0.1:{port}", S.TOKEN_HEADER: token}
    url = f"/api/v1/cases/{case}/investigate"
    for body in (b'{"model":"x"}', b'{"file":"C:\\\\x"}', b"x" * 100):
        assert req("POST", url, h, body)[1]["error"]["code"] == "BAD_BODY"
    assert req("POST", url + "?mode=v1", h, b"{}")[0].status == 400
    for bad in ("CASE-" + "0" * 32, "..", "CASE-x", "--file"):           # unknown to every scan record
        assert post(req, token, port, bad)[0].status == 404
    assert not api.jobs.all()


# ------------------------------------------------------------------ data robustness
def test_untrusted_text_stays_text_everywhere(running, cfg):
    case = make_case(cfg, path="C:\\lab\\" + XSS, facts=[("SEC_NAME_UNUSUAL", {"section": "</td><script>x"})])
    sid = make_scan(cfg, path="C:\\lab\\" + XSS, case_id=case)
    _, req, _, _ = running()
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["name"] == "<img src=x onerror=alert(1)>\\u202egpj.exe" and "\u202e" not in json.dumps(f, ensure_ascii=False)
    r, page = req("GET", f"/api/v1/files/{sid}/report")
    assert "<img" not in page and "<script" not in page and "&lt;img src=x" in page and "&lt;script&gt;" in page
    assert r.headers["Content-Disposition"] == f'attachment; filename="dacn-report-{sid}.html"'
    assert "script-src" not in r.headers["Content-Security-Policy"] and "sandbox" in r.headers["Content-Security-Policy"]


def test_model_text_is_escaped_and_labelled():
    r = V.report_view("CASE-" + "0" * 32 + "-v5-00000000", "t", {
        "case_id": "c", "final": {"findings": [{"statement": "<script>1</script>"}, {"statement": "No x"}, {"statement": "b"}]},
        "rendered_dropped_statements": ["No x"], "verification": {"finding_flags": [{"where": "findings[2]"}]},
        "effective_recommendation": {"action": "MONITOR", "agent_proposed_action": "ALLOW"}})
    assert [f["status"] for f in r["findings"]] == ["KEPT", "REJECTED", "BAD_SOURCE"] and r["changed_by_policy"]
    html = report_html._investigation(r)
    assert "<script>" not in html and "có thể sai" in html


def test_broken_data_is_reported_not_hidden(running, cfg):
    case = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=case)
    make_scan(cfg, 2, detector_verdict=None, effective_action=None, overall_status="SCAN_ERROR", triage_status="ERROR")
    (Path(cfg.home) / "mvp" / "scans" / "SCAN-00000000000000aa.json").write_text("{broken", encoding="utf-8")
    (Path(cfg.home) / "mvp" / "journal.jsonl").write_text("{broken\n[]\n", encoding="utf-8")
    (Path(cfg.cases_dir) / case / "case_state.json").write_text("{}", encoding="utf-8")
    _, req, token, port = running()
    files = req("GET", "/api/v1/files")[1]
    assert files["unreadable"] == 1 and files["counts"] == {"ATTENTION": 0, "NO_ALERT": 1, "ERROR": 1, "TOO_LARGE": 0}
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["case_error"] and not f["investigation"]["allowed"] and not f["signs"]["items"]
    assert post(req, token, port, case)[1]["error"]["code"] == "CASE_UNREADABLE"
    assert req("GET", "/api/v1/activity")[1]["unreadable"] == 3


def test_one_damaged_record_does_not_break_the_others(running, cfg):
    make_scan(cfg, 1)
    for n, bad in enumerate(({"effective_action": []}, {"triage_status": {}}, {"case_id": 1}, {"t0_missing": [{"tool_id": []}]}), 2):
        make_scan(cfg, n, **bad)
    _, req, _, _ = running()
    r, body = req("GET", "/api/v1/files")
    assert r.status == 200 and len(body["files"]) == 1 and body["unreadable"] == 4
    assert req("GET", "/api/v1/activity")[0].status == 200


def test_no_command_is_built_from_hidden_characters(running, cfg):
    sid = make_scan(cfg, case_id=make_case(cfg), lab_root="C:/lab/x" + chr(13) + "/..")
    _, req, _, _ = running()
    assert req("GET", f"/api/v1/files/{sid}")[1]["prevention"]["request_command"] is None


def test_old_full_record_and_empty_home(running, cfg):
    _, req, _, _ = running()
    assert req("GET", "/api/v1/files")[1]["files"] == [] and req("GET", "/api/v1/activity")[1]["events"] == []
    sid = make_scan(cfg, effective_action="MANUAL_REVIEW")
    p = Path(cfg.home) / "mvp" / "scans" / f"{sid}.json"
    rec = json.loads(p.read_text(encoding="utf-8"))
    for k in ("scan_mode", "policy", "triage_status", "t0_missing"):
        rec.pop(k)
    p.write_text(json.dumps(rec), encoding="utf-8")
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert (f["mode"], f["status"]) == ("FULL", "ATTENTION")


def test_dashboard_get_writes_nothing(running, cfg):
    case = make_case(cfg)
    sid = make_scan(cfg, case_id=case)
    make_request(cfg, case)
    _, req, _, _ = running()

    def snap():
        return {str(p): (p.stat().st_mtime_ns, p.stat().st_size) for p in Path(cfg.home).rglob("*")}
    before = snap()
    for p in ("files", f"files/{sid}", f"files/{sid}/report", "activity", "prevention", "health", "session"):
        assert req("GET", "/api/v1/" + p)[0].status == 200
    assert snap() == before


def test_prevention_is_command_only_and_quoted(running, cfg):
    case = make_case(cfg, path="C:\\it's lab\\a.exe")
    sid = make_scan(cfg, case_id=case, path="C:\\it's lab\\a.exe", lab_root="C:\\it's lab")
    _, req, _, _ = running()
    p = req("GET", f"/api/v1/files/{sid}")[1]["prevention"]
    assert p["simulated"] and p["request_command"]["command"].endswith(f"--case {case} --lab-root 'C:\\it''s lab'")
    rid = make_request(cfg, case)
    q = req("GET", f"/api/v1/files/{sid}")[1]["prevention"]
    assert q["request_command"] is None and f"approve --request {rid} --confirm ab12cd34 --mode mock" in q["requests"][0]["commands"][0]["command"]
    make_request(cfg, case, state="APPROVED_USED", results=[{"status": "MOCK_APPLIED"}])
    assert "rollback" in req("GET", "/api/v1/prevention")[1]["requests"][0]["commands"][0]["command"]
    other = make_scan(cfg, 2, case_id=make_case(cfg, path="C:\\other\\a.exe"), path="C:\\other\\a.exe")
    assert req("GET", f"/api/v1/files/{other}")[1]["prevention"]["outside_lab"] is True


# ------------------------------------------------------------------ K3 jobs
def test_job_command_is_fixed():
    cmd = JB.cli_command(Path("H"), "CASE-1")
    assert cmd == [sys.executable, "-m", "dacn", "--home", "H", "investigate", "--case-id", "CASE-1"]


def test_investigate_success_double_click_and_separate_result(running, cfg):
    case = make_case(cfg)
    sid = make_scan(cfg, case_id=case)
    api, req, token, port = running(py("import time;time.sleep(1);" + REPORT % 0))
    scan_file = Path(cfg.home) / "mvp" / "scans" / f"{sid}.json"
    before = scan_file.read_bytes()
    r, body = post(req, token, port, case)
    assert r.status == 202
    again, err = post(req, token, port, case)
    assert again.status == 409 and err["error"]["code"] == "JOB_RUNNING" and err["error"]["job"]["job_id"] == body["job"]["job_id"]
    assert wait(api, body["job"]["job_id"])["state"] == "DONE" and len(api.jobs.all()) == 1
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["status"] == "NO_ALERT" and f["reports"][0]["action"] == "MANUAL_REVIEW"     # shown apart, not overwritten
    assert scan_file.read_bytes() == before


@pytest.mark.parametrize("code,state", [(REPORT % 4, "INCOMPLETE"), ("import sys;sys.exit(5)", "FAILED"), ("pass", "FAILED")])
def test_job_outcomes(running, cfg, code, state):
    case = make_case(cfg)
    sid = make_scan(cfg, case_id=case)
    api, req, token, port = running(py(code))
    assert wait(api, post(req, token, port, case)[1]["job"]["job_id"])["state"] == state
    assert req("GET", f"/api/v1/files/{sid}")[1]["status"] == "NO_ALERT"
    if state == "FAILED":
        assert any(e["kind"] == "INVESTIGATION" for e in req("GET", "/api/v1/activity")[1]["events"])


def _alive(pid):
    import subprocess
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
    return str(pid) in out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process tree")
def test_timeout_and_shutdown_kill_the_whole_tree(running, cfg, tmp_path):
    case = make_case(cfg)
    make_scan(cfg, case_id=case)
    pid = tmp_path / "pid"
    tree = (f"import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c',{SLEEP!r}]);"
            f"open({str(pid)!r},'w').write(str(p.pid));time.sleep(60)")
    api, req, token, port = running(py(tree), timeout=3.0)
    j = wait(api, post(req, token, port, case)[1]["job"]["job_id"])
    assert j["state"] == "TIMEOUT" and not _alive(int(pid.read_text()))
    assert api.jobs.active_case() is None
    pid.unlink()
    api.jobs.timeout_s = 60
    job = post(req, token, port, case)[1]["job"]["job_id"]
    while not pid.exists() or not pid.read_text():
        time.sleep(0.05)
    api.jobs.shutdown()
    assert api.jobs.get(job)["state"] == "STOPPED" and not _alive(int(pid.read_text()))


def test_refuses_when_block_request_pending_or_unreadable(running, cfg):
    case = make_case(cfg)
    sid = make_scan(cfg, case_id=case)
    rid = make_request(cfg, case)
    api, req, token, port = running()
    assert post(req, token, port, case)[1]["error"]["code"] == "BLOCK_REQUEST_PENDING"
    assert "chờ duyệt" in req("GET", f"/api/v1/files/{sid}")[1]["investigation"]["reason"]
    (Path(cfg.home) / "mvp" / "requests" / f"{rid}.json").write_text("{", encoding="utf-8")
    assert post(req, token, port, case)[1]["error"]["code"] == "REQUESTS_UNREADABLE"
    make_request(cfg, case, minutes=-1)                                    # expired: allowed
    r, body = post(req, token, port, case)
    assert r.status == 202
    wait(api, body["job"]["job_id"])


def test_refuses_when_ollama_is_off(running, cfg):
    case = make_case(cfg)
    make_scan(cfg, case_id=case)
    api, req, token, port = running(ollama=lambda: {"reachable": False, "model": "m"})
    r, body = post(req, token, port, case)
    assert r.status == 503 and body["error"]["code"] == "OLLAMA_OFFLINE" and not api.jobs.all()


def test_case_file_is_not_opened_while_its_job_runs(running, cfg, monkeypatch):
    case = make_case(cfg)
    sid = make_scan(cfg, case_id=case)
    api, req, token, port = running(py(SLEEP))
    assert post(req, token, port, case)[0].status == 202
    monkeypatch.setattr(A.cm, "read_json", lambda p: pytest.fail("case must not be opened during its job"))
    p = Path(cfg.cases_dir) / case / "case_state.json"
    p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")    # the CLI updated it
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["investigation"]["job"]["state"] == "RUNNING" and not f["case_error"]


def test_step_texts_follow_real_recommendation_fields():
    from dacn.web.views import report_view
    base = {"case_id": "CASE-x", "final": valid_final(), "trusted_collection": [], "turns": []}
    def steps(rec):
        return [s["text"] for s in report_view("r", "t", dict(base, effective_recommendation=rec))["steps"]][-2:]
    kept = steps({"action": "MANUAL_REVIEW", "agent_proposed_action": "MANUAL_REVIEW", "grounded_suspicious_groups": ["STRINGS"],
                  "flag_classes": {"blocking": [], "advisory": ["free_text_absence_rejected"]}})
    assert kept[0].startswith("Không có lỗi nào bắt buộc") and "1 lưu ý" in kept[0]
    assert "đến từ AI và được quy tắc hệ thống giữ nguyên" in kept[1] and "chữ nằm trong file" in kept[1]
    blocked = steps({"action": "MANUAL_REVIEW", "agent_proposed_action": "MONITOR", "flag_classes": {"blocking": ["x"]}})
    assert "bắt buộc phải có người xem lại" in blocked[0] and "lỗi ở bước kiểm lại" in blocked[1]
    changed = steps({"action": "MANUAL_REVIEW", "agent_proposed_action": "MONITOR", "flag_classes": {}})
    assert "Quy tắc hệ thống đổi đề xuất của AI" in changed[1]
    assert steps({"action": "MONITOR", "agent_proposed_action": "MONITOR"})[1] == "Chỉ cần theo dõi."


def test_replay_case_is_opt_in_read_only_and_pinned(running, cfg, tmp_path):
    from dacn.web import replay as RP
    view = RP.load()
    assert view and view["replay"] and view["status"] == "ATTENTION" and view["case_id"] is None
    assert view["prevention"] is None and view["investigation"] is None and RP.LABEL in view["notes"]
    assert any("không phải xác suất" in t["label"] for t in view["technical"])
    for name in RP.FILES:   # a changed frozen artifact is never shown
        (tmp_path / name).write_bytes((RP._DIR / name).read_bytes())
    assert RP.load(tmp_path) is not None
    (tmp_path / "sample_0017_AGENT.json").write_bytes(b"{}")
    assert RP.load(tmp_path) is None
    _, req, _, _ = running()
    assert all(not f.get("replay") for f in req("GET", "/api/v1/files")[1]["files"])
    assert req("GET", f"/api/v1/files/{RP.REPLAY_ID}")[0].status == 404


def test_replay_case_has_no_actions_when_enabled(cfg):
    from dacn.web import replay as RP
    api = A.Api(cfg, replay=RP.load())
    assert any(f["id"] == RP.REPLAY_ID for f in api.files()["files"])
    f = api.file(RP.REPLAY_ID)
    assert f["replay"] and f["reports"] == [] and f["prevention"] is None
    with pytest.raises(A.ApiError):
        api.investigate("CASE-" + "0" * 32)


def test_task22_code_view_api_states_and_refusals(running, cfg):
    sid = make_scan(cfg, 1, case_id="CASE-" + "a" * 32)
    lone = make_scan(cfg, 2)
    api, req, token, port = running()
    r, body = req("GET", f"/api/v2/files/{sid}/code-view")
    assert r.status == 200 and body["status"]["state"] == "NONE" and body["view"] is None
    assert req("GET", f"/api/v2/files/{lone}/code-view")[0].status == 404       # no case, nothing to read
    assert req("GET", "/api/v2/files/SCAN-xyz/code-view")[0].status == 404       # route never matches bad ids
    h = {"Origin": f"http://127.0.0.1:{port}", S.TOKEN_HEADER: token, "Content-Type": "application/json"}
    send = lambda b, hh=h: req("POST", "/api/v2/code-view", hh, json.dumps(b).encode())
    assert send({"scan_id": "../x"})[0].status == 400
    assert send({"scan_id": sid, "address": "0x401000"})[0].status == 400        # no extra field reaches the tool
    assert send({"scan_id": sid}, {**h, S.TOKEN_HEADER: "bad"})[0].status == 403
    r, body = send({"scan_id": sid})                                              # case file missing -> refused
    assert r.status == 409 and body["error"]["code"] == "CASE_UNREADABLE"
    assert api.code_view_case() is None
