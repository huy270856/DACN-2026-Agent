from tests.test_task12_web import valid_final
"""Batch 1 regression tests for BUG-01, BUG-02, BUG-03 (UI wording, error transport/display, state sync)."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import threading
import time

import pytest

import case_manager as cm
from dacn.investigation_jobs import JobManager
from dacn.user_jobs import UserJobs
from dacn.web import api as A, explain_vi as X, report_html, views as V
from tests.test_task12_web import SLEEP, cfg, make_case, make_scan, post, py, running, wait  # noqa: F401


def _write_bound_report(cfg, case_id, stem_suffix="00000001", **fields):
    state = cm.validate_case(cm.read_json(cm.case_path(cfg.cases_dir, case_id)))
    report = {
        "schema_version": "investigation-v5.2",
        "case_id": case_id,
        "status": "FINISHED",
        "final": valid_final(),
        "final_state": state,
        "final_revision": state["revision"],
        "failure": None,
        "turns": [],
        "trusted_collection": [],
        "effective_recommendation": {"action": "MANUAL_REVIEW", "agent_proposed_action": None},
        "total_latency_s": 12.3,
        **fields,
    }
    p = Path(cfg.home) / "reports" / f"{case_id}-v5-{stem_suffix}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
    return p


def test_incomplete_timeout_report_is_failed_everywhere(running, cfg):
    cid = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=cid)
    raw_failure = "Ollama inference failed: TimeoutError: timed out"
    rp = _write_bound_report(
        cfg,
        cid,
        status="INVESTIGATION_INCOMPLETE",
        final=None,
        failure=raw_failure,
        effective_recommendation={
            "action": "MANUAL_REVIEW",
            "agent_proposed_action": None,
            "flag_classes": {"blocking": ["no_valid_final", "j_group_not_judged"], "advisory": []},
        },
    )
    before_bytes = rp.read_bytes()

    _, req, _, _ = running()
    files = req("GET", "/api/v1/files")[1]
    row = files["files"][0]
    assert row["status"] == "NO_ALERT"
    assert row["investigated"] is False
    assert row["investigation_state"] == "FAILED"

    detail = req("GET", f"/api/v1/files/{sid}")[1]
    assert detail["investigated"] is False
    assert detail["investigation_state"] == "FAILED"
    rep = detail["reports"][0]
    assert rep["completed"] is False
    assert rep["investigation_state"] == "FAILED"
    assert rep["failure"] == raw_failure
    assert rep["failure_kind"] == "TIMEOUT"
    step_texts = " ".join(s["text"] for s in rep["steps"])
    assert "Bài viết của AI có 2 lỗi" not in step_texts
    assert "Bài viết của AI có" not in step_texts

    r_html, page = req("GET", f"/api/v1/files/{sid}/report")
    assert r_html.status == 200
    assert raw_failure in page
    assert "Bài viết của AI có 2 lỗi" not in page

    act = req("GET", "/api/v1/activity")[1]
    inv_events = [e for e in act["events"] if e["kind"] == "INVESTIGATION"]
    assert inv_events
    assert all("AI điều tra xong" not in e["text"] for e in inv_events)
    assert any(raw_failure in e["text"] and e["status"] == "FAILED" for e in inv_events)

    assert rp.read_bytes() == before_bytes


def test_job_manager_run_reads_report_failure_and_distinguishes_causes(running, cfg):
    cid = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=cid)

    def script(status, final_obj, failure, blocking, exit_code, suffix):
        return (
            "import sys,json,pathlib;h,c=sys.argv[1:];d=pathlib.Path(h,'reports');d.mkdir(exist_ok=True);"
            "s=json.loads(pathlib.Path(h,'cases',c,'case_state.json').read_text(encoding='utf-8'));"
            f"rep={{'case_id':c,'schema_version':'investigation-v5.2','status':{status!r},"
            f"'final':{final_obj!r},'final_state':s,'final_revision':s['revision'],"
            f"'failure':{failure!r},'effective_recommendation':{{'action':'MANUAL_REVIEW','flag_classes':{{'blocking':{blocking!r},'advisory':[]}}}}}};"
            f"(d/(c+'-v5-{suffix}.json')).write_text(json.dumps(rep),encoding='utf-8');sys.exit({exit_code})"
        )

    cases = [
        ("INVESTIGATION_INCOMPLETE", None, "Ollama inference failed: TimeoutError: timed out", ["no_valid_final", "j_group_not_judged"], 4, "00000001", "TIMEOUT", "FAILED", False),
        ("INVESTIGATION_INCOMPLETE", None, "Ollama returned empty content (thinking_chars=120)", ["no_valid_final"], 4, "00000002", "FAILED", "FAILED", False),
        ("INVESTIGATION_INCOMPLETE", None, "VALIDATION_REPAIR_EXHAUSTED", ["no_valid_final"], 4, "00000003", "FAILED", "FAILED", False),
        ("FINISHED_FLAGGED", valid_final(findings=[{"kind":"OBSERVED","statement":"x","refs":["F1"]}]), None, ["absence_claims_rejected"], 4, "00000004", "INCOMPLETE", "FLAGGED", False),
        ("FINISHED", valid_final(findings=[{"kind":"OBSERVED","statement":"x","refs":["F1"]}]), None, [], 0, "00000005", "DONE", "DONE", True),
    ]
    for status, final_obj, failure, blocking, code, suffix, want_job, want_inv, want_bool in cases:
        api, req, token, port = running(py(script(status, final_obj, failure, blocking, code, suffix)))
        r, body = post(req, token, port, cid)
        assert r.status == 202
        j = wait(api, body["job"]["job_id"])
        assert j["state"] == want_job
        if failure:
            assert failure in (j["detail"] or "")
        row = req("GET", "/api/v1/files")[1]["files"][0]
        assert row["investigation_state"] == want_inv
        assert row["investigated"] is want_bool
        assert req("GET", f"/api/v1/files/{sid}")[1]["investigation_state"] == want_inv


def test_distinguish_timeout_ollama_validation_runtime_and_cancelled_ujob(cfg):
    # Direct report_view classification & untrusted escaping
    r_timeout = V.report_view("CASE-x-v5-1", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE", "final": None,
        "failure": "SHARED_BUDGET_EXHAUSTED",
        "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["no_valid_final"]}},
    })
    assert r_timeout["failure_kind"] == "TIMEOUT" and r_timeout["investigation_state"] == "FAILED"
    assert "Bài viết của AI có" not in " ".join(s["text"] for s in r_timeout["steps"])

    r_ollama = V.report_view("CASE-x-v5-2", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE", "final": None,
        "failure": "Ollama inference failed: URLError: <urlopen error [WinError 10061] connection refused> <script>\u202e",
        "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["no_valid_final"]}},
    })
    assert r_ollama["failure_kind"] == "OLLAMA" and r_ollama["investigation_state"] == "FAILED"
    assert "\u202e" not in r_ollama["failure"] and "\\u202e" in r_ollama["failure"]
    html = report_html._investigation(r_ollama)
    assert "<script>" not in html and "&lt;script&gt;" in html

    r_val_turn = V.report_view("CASE-x-v5-3", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE", "final": None, "failure": None,
        "turns": [{"iteration": 1, "validation_error": "MODEL_OUTPUT_TRUNCATED"}],
        "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["no_valid_final"]}},
    })
    assert r_val_turn["failure_kind"] == "VALIDATION" and r_val_turn["investigation_state"] == "FAILED"
    assert r_val_turn["failure"] == "MODEL_OUTPUT_TRUNCATED"

    r_flagged = V.report_view("CASE-x-v5-4", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "FINISHED_FLAGGED", "final": valid_final(findings=[{"kind":"OBSERVED","statement":"ok","refs":["F1"]}]),
        "failure": None,
        "effective_recommendation": {"action": "MANUAL_REVIEW", "agent_proposed_action": "MONITOR",
                                     "flag_classes": {"blocking": ["absence_claims_rejected"]}},
    })
    assert r_flagged["failure_kind"] == "VALIDATION" and r_flagged["investigation_state"] == "FLAGGED"
    assert "Bài viết của AI có 1 lỗi" in r_flagged["steps"][4]["text"]

    r_runtime = V.report_view("CASE-x-v5-5", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE", "final": None,
        "failure": "CONCURRENT_CASE_OR_TARGET_CHANGE",
        "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["no_valid_final"]}},
    })
    assert r_runtime["failure_kind"] == "RUNTIME" and r_runtime["investigation_state"] == "FAILED"

    assert r_timeout["steps"][3]["text"] != r_ollama["steps"][3]["text"]
    assert r_ollama["steps"][3]["text"] != r_val_turn["steps"][3]["text"]
    assert r_val_turn["steps"][3]["text"] != r_runtime["steps"][3]["text"]

    # Durable UJOB- states: NONE -> QUEUED -> RUNNING -> STOPPING -> CANCELLED vs TIMEOUT/OLLAMA/VALIDATION
    cid = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=cid)
    cid_none = make_case(cfg, path="C:\\lab\\b.exe")
    sid_none = make_scan(cfg, 2, path="C:\\lab\\b.exe", case_id=cid_none)
    jobs = UserJobs(cfg, autostart=False)
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    api._user_jobs = jobs

    try:
        files_none = {f["id"]: f for f in api.files()["files"]}
        assert files_none[sid_none]["investigation_state"] == "NONE" and files_none[sid_none]["investigated"] is False

        uj_cancel = jobs.submit_ai(cid, "batch1-cancel-00000001", scan_id=sid)
        files_q = {f["id"]: f for f in api.files()["files"]}
        assert files_q[sid]["investigation_state"] == "QUEUED"
        assert files_q[sid]["investigated"] is False

        with jobs.store.tx() as db:
            db.execute("UPDATE user_jobs SET state='RUNNING',phase='AI_RUNNING' WHERE id=?", (uj_cancel["job_id"],))
        assert api.file(sid)["investigation_state"] == "RUNNING"

        jobs.cancel(uj_cancel["job_id"])
        assert api.file(sid)["investigation_state"] == "STOPPING"
        with jobs.store.tx() as db:
            db.execute("UPDATE user_jobs SET state='CANCELLED',phase='CANCELLED' WHERE id=?", (uj_cancel["job_id"],))

        assert api.file(sid)["investigation_state"] == "CANCELLED"
        assert api.file(sid)["investigated"] is False
        assert api.file(sid)["investigation"]["job"]["state"] == "STOPPED"
        assert any(e["kind"] == "INVESTIGATION" and e["status"] == "CANCELLED" for e in api.activity()["events"])

        # Synthetic UJOB failures for OLLAMA and VALIDATION
        for idx, (err_txt, want_kind, want_msg_part) in enumerate([
            ("Ollama returned empty content", "OLLAMA", "Ollama"),
            ("VALIDATION_REPAIR_EXHAUSTED", "VALIDATION", "định dạng"),
        ], start=1):
            view = A.Api._user_ai_view({
                "job_id": f"UJOB-{idx:032x}", "case_id": cid, "state": "FAILED", "phase": "FAILED",
                "error": err_txt, "results": [], "report_id": None, "elapsed_s": 1.0,
            })
            assert view["state"] == "FAILED"
            assert view["failure_kind"] == want_kind
            assert want_msg_part in view["message"]
            assert view["detail"] == err_txt

        # HTML report fallback when a job failed before writing a report file on disk
        html_no_rep = report_html.render({
            "name": "b.exe", "scanned_at": "2026-12-06T00:00:00+00:00",
            "status_text": "Chưa thấy cảnh báo", "headline": "h", "next_step": "n",
            "investigation_state": "FAILED", "investigation_state_text": "Điều tra thất bại",
            "notes": [], "case_error": None, "signs": {"items": [], "rest": [], "disclaimer": ""},
            "reports": [], "investigation": {"job": {"state": "FAILED", "message": "Lỗi Ollama", "detail": "<script>x</script>"}},
            "prevention": {"requests": []}, "technical": [],
        })
        assert "Điều tra thất bại" in html_no_rep and "<script>" not in html_no_rep and "&lt;script&gt;x&lt;/script&gt;" in html_no_rep

        # Now a second UJOB that runs a TIMEOUT report via JobManager.run_claimed
        timeout_script = (
            "import sys,json,pathlib;h,c=sys.argv[1:];d=pathlib.Path(h,'reports');d.mkdir(exist_ok=True);"
            "s=json.loads(pathlib.Path(h,'cases',c,'case_state.json').read_text(encoding='utf-8'));"
            "(d/(c+'-v5-00000099.json')).write_text(json.dumps({'case_id':c,'schema_version':'investigation-v5.2',"
            "'status':'INVESTIGATION_INCOMPLETE','final':None,'final_state':s,'final_revision':s['revision'],"
            "'failure':'Ollama inference failed: TimeoutError: timed out',"
            "'effective_recommendation':{'action':'MANUAL_REVIEW','flag_classes':{'blocking':['no_valid_final','j_group_not_judged']}}}));sys.exit(4)"
        )
        jobs.ai_runner = lambda c, case_id, store, owner, cancelled: JobManager(
            c.home, command=py(timeout_script), timeout_s=10
        ).run_claimed(case_id, store, owner, cancelled)
        jobs.submit_ai(cid, "batch1-timeout-0000002", scan_id=sid)
        assert jobs.run_next()
        f_view2 = api.file(sid)
        assert f_view2["investigation_state"] == "FAILED"
        assert f_view2["investigated"] is False
        assert f_view2["investigation"]["job"]["state"] == "TIMEOUT"
        assert "TimeoutError: timed out" in (f_view2["investigation"]["job"]["detail"] or "")
    finally:
        api.shutdown()


@pytest.mark.parametrize("job_state", ["FAILED", "TIMEOUT", "STOPPED"])
def test_old_success_does_not_hide_new_job_detail_in_html(cfg, job_state):
    cid = make_case(cfg)
    sid = make_scan(cfg, case_id=cid)
    old = _write_bound_report(cfg, cid)
    os.utime(old, (1000, 1000))
    reason = "new failure <script>untrusted</script>\u202e"
    jobs = UserJobs(cfg, ai_runner=lambda *_: {
        "state": job_state, "message": "Lượt điều tra mới không hoàn tất",
        "detail": reason, "report_id": None,
    }, autostart=False)
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    api._user_jobs = jobs
    try:
        jobs.submit_ai(cid, "batch1-new-job-html-01", scan_id=sid)
        assert jobs.run_next()
        detail = api.file(sid)
        assert detail["investigation_state"] == ("CANCELLED" if job_state == "STOPPED" else "FAILED")
        assert not detail["investigated"]
        assert detail["reports"][0]["investigation_state"] == "DONE"
        html = report_html.render(detail)
        assert "Lượt điều tra mới không hoàn tất" in html or detail["investigation"]["job"]["message"] in html
        assert "new failure &lt;script&gt;untrusted&lt;/script&gt;\\u202e" in html
        assert "<script>" not in html and "\u202e" not in html
        assert old.exists()
    finally:
        api.shutdown()


@pytest.mark.parametrize("damage", ["corrupt", "binding"])
def test_latest_invalid_report_cannot_restore_old_success(cfg, damage):
    cid = make_case(cfg)
    sid = make_scan(cfg, case_id=cid)
    old = _write_bound_report(cfg, cid)
    os.utime(old, (1000, 1000))
    latest = _write_bound_report(cfg, cid, stem_suffix="00000002")
    if damage == "corrupt":
        latest.write_text("{broken", encoding="utf-8")
    else:
        obj = json.loads(latest.read_text(encoding="utf-8"))
        obj["final_revision"] += 1
        latest.write_text(json.dumps(obj), encoding="utf-8")
    before = {p: p.read_bytes() for p in (old, latest)}
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    try:
        row = api.files()["files"][0]
        detail = api.file(sid)
        assert row["investigation_state"] == detail["investigation_state"] == "FAILED"
        assert row["investigated"] is detail["investigated"] is False
        assert detail["reports"][0]["unreadable"]
        assert "không đọc được" in report_html.render(detail)
        assert before == {p: p.read_bytes() for p in (old, latest)}
    finally:
        api.shutdown()


def test_launch_failure_keeps_bounded_sanitized_actual_cause(cfg):
    cid = make_case(cfg)
    sid = make_scan(cfg, case_id=cid)
    def denied(*_):
        raise OSError("synthetic launch denied: missing interpreter <script>\u202e" + "x" * 1000)
    manager = JobManager(cfg.home, command=denied)
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    api.jobs = manager
    try:
        started = manager.start(cid)
        job = wait(api, started["job_id"])
        assert job["state"] == "FAILED"
        assert job["detail"].startswith("OSError: synthetic launch denied: missing interpreter")
        assert len(job["detail"]) <= 500
        assert "\u202e" not in job["detail"] and "\\u202e" in job["detail"]
        traces = list((cfg.home / "investigation-job-logs").glob(job["job_id"] + "-*.stderr.log"))
        assert len(traces) == 1
        trace = traces[0].read_text(encoding="utf-8")
        assert "Traceback (most recent call last)" in trace
        assert "synthetic launch denied: missing interpreter <script>\u202e" + "x" * 1000 in trace
        html = report_html.render(api.file(sid))
        assert "missing interpreter" in html and "<script>" not in html
    finally:
        api.shutdown()


def test_failed_runtime_preserves_full_stderr_and_bounded_display(cfg):
    cid = make_case(cfg)
    sid = make_scan(cfg, case_id=cid)
    original = "BEGIN-TRACE\n" + "a" * 7000 + "\nEND-TRACE <script>\u202e"
    command = py(f"import sys;sys.stderr.buffer.write({original.encode('utf-8')!r});sys.exit(5)")
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    api.jobs = JobManager(cfg.home, command=command)
    try:
        job = wait(api, api.jobs.start(cid)["job_id"])
        assert job["state"] == "FAILED"
        traces = list((cfg.home / "investigation-job-logs").glob(job["job_id"] + "-*.stderr.log"))
        assert len(traces) == 1 and traces[0].read_bytes() == original.encode("utf-8")
        assert "END-TRACE" in job["detail"] and "BEGIN-TRACE" not in job["detail"]
        assert len(job["detail"]) <= 520
        html = report_html.render(api.file(sid))
        assert "END-TRACE" in html and "<script>" not in html and "\u202e" not in html
    finally:
        api.shutdown()


def test_no_alert_with_notable_signs_never_says_do_nothing(running, cfg):
    rec = {"scan_mode": "FAST_T0", "detector_verdict": "benign", "effective_action": "MONITOR", "triage_status": "NO_ALERT"}
    notable_codes = [c for c, v in X.TEXT.items() if v[2] == X.NOTABLE]
    assert {"SEC_WX", "IMP_FEW", "SIG_NOT_SIGNED"} <= set(notable_codes)
    for code in notable_codes:
        head, step = V.conclusion(rec, V.NO_ALERT, [code])
        assert "Bạn chưa cần làm gì" not in (head + step), code
        assert "không chứng minh file an toàn" in step
        assert "file an toàn." not in (head + step).replace("không chứng minh file an toàn.", "")

    # End-to-end with >5 signs so both items and rest exist, and verdict stays NO_ALERT
    cid = make_case(
        cfg,
        facts=[
            ("SEC_WX", {"section": ".upx0"}),
            ("SEC_HIGH_ENTROPY", {"section": ".upx1"}),
            ("STR_EMBEDDED_MZ", {}),
            ("IMP_FEW", {}),
        ],
        extra=[
            ("static.signature", {"status": "NOT_SIGNED", "signer": None}),
            ("context.file_location", {"location_bucket": "TEMP", "file_name": "tool.exe", "flags": ["MOTW_INTERNET"], "motw": {"host_url": "https://example.invalid"}}),
        ],
    )
    sid = make_scan(cfg, 1, case_id=cid)
    _, req, _, _ = running()
    f = req("GET", f"/api/v1/files/{sid}")[1]
    assert f["status"] == "NO_ALERT" and f["status_text"] == "Chưa thấy cảnh báo"
    assert len(f["signs"]["items"]) == 5 and len(f["signs"]["rest"]) >= 1
    assert "Bạn chưa cần làm gì" not in (f["headline"] + f["next_step"])

    # Also verify a NOTABLE code residing only in `rest` triggers cautious wording
    cid2 = make_case(cfg)
    sid2 = make_scan(cfg, 2, case_id=cid2)
    api, req2, _, _ = running()
    orig_signs = X.signs
    try:
        X.signs = lambda st: {
            "items": [{"code": "GEN_TLS", "tone": X.WEAK, "seen": "a", "meaning": "b", "common": "c", "order_reason": "d", "values": []}],
            "rest": [{"code": "SEC_WX", "tone": X.NOTABLE, "seen": "a", "meaning": "b", "common": "c", "order_reason": "d", "values": []}],
            "unexplained": [],
        }
        f2 = req2("GET", f"/api/v1/files/{sid2}")[1]
        assert f2["status"] == "NO_ALERT"
        assert "Bạn chưa cần làm gì" not in (f2["headline"] + f2["next_step"])
    finally:
        X.signs = orig_signs


def test_webui_batch1_sync_guards():
    repo = Path(__file__).resolve().parents[1]
    scan_js = (repo / "webui" / "js" / "pages" / "scan.js").read_text(encoding="utf-8")
    assert 'r.status !== "COMPLETED"' not in scan_js
    assert '"DONE"' in scan_js and '"COMPLETED"' in scan_js

    files_js = (repo / "webui" / "js" / "pages" / "files.js").read_text(encoding="utf-8")
    assert "investigation_state" in files_js
    for st in ("QUEUED", "RUNNING", "STOPPING", "DONE", "FLAGGED", "FAILED", "CANCELLED"):
        assert st in files_js

    detail_js = (repo / "webui" / "js" / "pages" / "detail.js").read_text(encoding="utf-8")
    assert "r.failure" in detail_js and "investigation_state" in detail_js

    activity_js = (repo / "webui" / "js" / "pages" / "activity.js").read_text(encoding="utf-8")
    assert "INVESTIGATION" in activity_js and "e.status" in activity_js


def test_review_core1_validation_error_markers_and_turn_fallback():
    for err in ("V4_SCHEMA: missing field", "V4_JSON: Expecting value", "arbitrary schema failure"):
        rep = V.report_view("CASE-x-v5-1", "2026-12-06T00:00:00+00:00", {
            "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE", "final": None, "failure": None,
            "turns": [{"iteration": 1, "validation_error": err}],
            "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["no_valid_final"]}},
        })
        assert rep["investigation_state"] == "FAILED"
        assert rep["failure_kind"] == "VALIDATION", err
        assert rep["failure"] == err

    # Earlier turn validation_error must not override a later runtime failure
    rep_rt = V.report_view("CASE-x-v5-2", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE", "final": None,
        "failure": "CONCURRENT_CASE_OR_TARGET_CHANGE",
        "turns": [{"iteration": 1, "validation_error": "V4_SCHEMA: bad"}],
        "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["no_valid_final"]}},
    })
    assert rep_rt["failure_kind"] == "RUNTIME" and rep_rt["investigation_state"] == "FAILED"


def test_review_core2_incomplete_status_with_nonempty_final_stays_failed():
    rep = V.report_view("CASE-x-v5-3", "2026-12-06T00:00:00+00:00", {
        "case_id": "CASE-x", "status": "INVESTIGATION_INCOMPLETE",
        "final": {"findings": [{"statement": "stale draft"}]}, "failure": None,
        "effective_recommendation": {"action": "MANUAL_REVIEW", "flag_classes": {"blocking": ["x"]}},
    })
    assert rep["investigation_state"] == "FAILED"
    assert rep["completed"] is False
    assert "Bài viết của AI có" not in rep["steps"][4]["text"]


def test_review_core3_cancelled_and_timeout_ujob_without_stderr_detail(cfg):
    cid = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=cid)
    entered = threading.Event()

    def cancel_runner(config, case_id, store, owner, cancelled):
        def wait_then_sleep(home, c):
            entered.set()
            return py(SLEEP)(home, c)
        return JobManager(config.home, command=wait_then_sleep, timeout_s=30).run_claimed(
            case_id, store, owner, cancelled
        )

    jobs = UserJobs(cfg, ai_runner=cancel_runner, autostart=False)
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    api._user_jobs = jobs
    try:
        uj = jobs.submit_ai(cid, "core3-cancel-ujob-0001", scan_id=sid)
        with ThreadPoolExecutor(1) as pool:
            fut = pool.submit(jobs.run_next)
            assert entered.wait(5)
            time.sleep(0.2)
            jobs.cancel(uj["job_id"])
            assert fut.result(timeout=15)
        raw_uj = jobs.get(uj["job_id"])
        assert raw_uj["state"] == "CANCELLED"
        assert raw_uj["error"] is None
        f_view = api.file(sid)
        assert f_view["investigation_state"] == "CANCELLED"
        assert f_view["investigation"]["job"]["state"] == "STOPPED"
        assert f_view["investigation"]["job"]["detail"] is None
        assert "dashboard tắt" not in f_view["investigation"]["job"]["message"]
        inv_ev = [e for e in api.activity()["events"] if e["kind"] == "INVESTIGATION"]
        assert inv_ev and all("dashboard tắt" not in e["text"] for e in inv_ev)

        # Timeout UJOB without stderr detail must not repeat message into error/detail
        jobs.ai_runner = lambda c, case_id, store, owner, cancelled: JobManager(
            c.home, command=py(SLEEP), timeout_s=0.2
        ).run_claimed(case_id, store, owner, cancelled)
        uj_to = jobs.submit_ai(cid, "core3-timeout-ujob-0002", scan_id=sid)
        assert jobs.run_next()
        raw_to = jobs.get(uj_to["job_id"])
        assert raw_to["state"] == "FAILED" and raw_to["phase"] == "TIMEOUT" and raw_to["error"] is None
        f_to = api.file(sid)
        assert f_to["investigation"]["job"]["state"] == "TIMEOUT"
        assert f_to["investigation"]["job"]["detail"] is None
    finally:
        api.shutdown()


def test_review_core4_deleted_newer_failed_report_and_newer_cli_report(cfg):
    # (4a) R1 (DONE) exists, newer job J2 wrote R2 (FAILED) then R2 was removed/corrupted
    cid = make_case(cfg)
    sid = make_scan(cfg, 1, case_id=cid)
    r1 = _write_bound_report(cfg, cid, stem_suffix="00000001", status="FINISHED", final=valid_final())
    os.utime(r1, (1000.0, 1000.0))

    jobs = UserJobs(cfg, ai_runner=lambda *_: {
        "state": "FAILED", "message": "Lỗi chạy", "detail": "Ollama inference failed: TimeoutError: timed out",
        "report_id": f"{cid}-v5-00000002",
    }, autostart=False)
    api = A.Api(cfg, ollama=lambda: {"reachable": True, "model": "MOCK"})
    api._user_jobs = jobs
    try:
        uj = jobs.submit_ai(cid, "core4a-missing-r2-0001", scan_id=sid)
        assert jobs.run_next()
        # R2 is not on disk (or unreadable), _latest_reports falls back to R1 (mtime=1000 < job updated)
        assert api.files()["files"][0]["investigation_state"] == "FAILED"
        assert api.files()["files"][0]["investigated"] is False
        assert api.file(sid)["investigation_state"] == "FAILED"

        # (4b) UJOB-1 failed (rid=None), then later CLI created R3 (DONE, mtime > job updated)
        cid2 = make_case(cfg, path="C:\\lab\\c2.exe")
        sid2 = make_scan(cfg, 2, path="C:\\lab\\c2.exe", case_id=cid2)
        jobs.ai_runner = lambda *_: {"state": "FAILED", "message": "Lỗi cũ", "detail": "Connection refused", "report_id": None}
        uj_old = jobs.submit_ai(cid2, "core4b-old-ujob-0001", scan_id=sid2)
        assert jobs.run_next()
        t_job = jobs.get(uj_old["job_id"])["updated"]
        r3 = _write_bound_report(cfg, cid2, stem_suffix="00000003", status="FINISHED", final=valid_final())
        os.utime(r3, (t_job + 5.0, t_job + 5.0))

        files_map = {f["id"]: f for f in api.files()["files"]}
        assert files_map[sid2]["investigation_state"] == "DONE"
        assert files_map[sid2]["investigated"] is True
        f2 = api.file(sid2)
        assert f2["investigation_state"] == "DONE" and f2["investigated"] is True
        assert f2["investigation"]["job"] is None
    finally:
        api.shutdown()
