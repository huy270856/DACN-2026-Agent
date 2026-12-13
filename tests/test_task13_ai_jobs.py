from tests.test_task12_web import valid_final
"""Durable AI queue and real CLI-runner plumbing with synthetic reports only.

No model inference, target execution, native approval or Windows control.
"""
import json
import copy
import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import case_manager as cm
from dacn.user_jobs import UserJobs
from dacn.investigation_jobs import JobManager
from dacn.web.api import Api
from tests.test_task12_web import cfg, make_case, make_scan, py, REPORT, SLEEP


def setup(cfg, runner=None):
    cid=make_case(cfg); sid=make_scan(cfg,case_id=cid)
    jobs=UserJobs(cfg,ai_runner=runner,autostart=False) if runner else UserJobs(cfg,autostart=False)
    return jobs,cid,sid


def test_ai_queue_persist_dedup_and_reload_without_dispatch(cfg):
    jobs,cid,sid=setup(cfg,lambda *_:pytest.fail("not dispatched yet"))
    first=jobs.submit_ai(cid,"ai-durable-request-0001",scan_id=sid)
    assert first["state"]=="QUEUED" and first["kind"]=="INVESTIGATE"
    assert jobs.submit_ai(cid,"ai-durable-request-0002")["job_id"]==first["job_id"]
    reloaded=UserJobs(cfg,autostart=False)
    assert reloaded.get(first["job_id"])["state"]=="QUEUED"
    api=Api(cfg,ollama=lambda:{"reachable":True,"model":"MOCK"});api._user_jobs=jobs
    assert api.health()["running_job"]["job_id"]==first["job_id"]
    assert api.user_command("ai",{"case_id":cid,"idempotency_key":"ai-durable-request-0003"})["job"]["job_id"]==first["job_id"]
    jobs.cancel(first["job_id"])
    assert jobs.run_next() is False and jobs.get(first["job_id"])["state"]=="CANCELLED"
    api.shutdown()


@pytest.mark.parametrize("reported,expected",[("DONE","COMPLETED"),("INCOMPLETE","PARTIAL"),("FAILED","FAILED"),("TIMEOUT","FAILED")])
def test_ai_domain_outcome_is_persisted_and_old_reports_remain(cfg,reported,expected):
    jobs,cid,sid=setup(cfg,lambda *_:{"state":reported,"message":"synthetic outcome","report_id":None})
    old=cfg.home/"reports"/"old.json";old.parent.mkdir();old.write_text("old immutable fixture")
    job=jobs.submit_ai(cid,"ai-domain-outcome-0001",scan_id=sid)
    assert jobs.run_next()
    assert jobs.get(job["job_id"])["state"]==expected
    assert old.read_text()=="old immutable fixture"
    assert jobs.store.claim("next-manual");jobs.store.release("next-manual")


def test_ai_queued_case_revision_change_refused_before_runner(cfg):
    jobs,cid,_=setup(cfg,lambda *_:pytest.fail("stale case must not run"))
    job=jobs.submit_ai(cid,"ai-stale-snapshot-0001")
    path=cfg.cases_dir/cid/"case_state.json";state=cm.read_json(path);state["revision"]+=1
    cm.write_atomic(path,state)
    jobs.run_next()
    view=jobs.get(job["job_id"])
    assert view["state"]=="FAILED" and "CASE_CHANGED_WHILE_QUEUED" in view["error"]


def test_ai_cancel_running_waits_for_runner_and_preserves_heavy_claim(cfg):
    entered=threading.Event();release=threading.Event()
    def runner(config,cid,store,owner,cancelled):
        entered.set();assert release.wait(3);assert cancelled()
        assert not store.claim("cannot-overlap")
        return {"state":"STOPPED","message":"synthetic cancellation","report_id":None}
    jobs,cid,_=setup(cfg,runner);job=jobs.submit_ai(cid,"ai-cancel-running-0001")
    with ThreadPoolExecutor(1) as pool:
        pending=pool.submit(jobs.run_next);assert entered.wait(2)
        assert jobs.cancel(job["job_id"])["state"]=="STOPPING"
        release.set();assert pending.result(timeout=3)
    assert jobs.get(job["job_id"])["state"]=="CANCELLED"
    assert jobs.store.claim("next-after-cancel");jobs.store.release("next-after-cancel")


@pytest.mark.parametrize("mutation,expected",[("", "COMPLETED"),("r['status']='FINISHED_FLAGGED';", "PARTIAL"),
    ("r['case_id']='CASE-'+'b'*32;", "FAILED"),("r['final_state']['target_ref']['verified_digest']={'algorithm':'sha256','value':'f'*64};", "FAILED")])
def test_shared_cli_runner_checks_report_domain_not_exit_zero(cfg,mutation,expected):
    code=REPORT % 0
    if mutation:
        code=code.replace("sys.exit(0)","p=d/(c+'-v5-0000000a.json');r=json.loads(p.read_text());"+mutation+"p.write_text(json.dumps(r));sys.exit(0)")
    def runner(config,cid,store,owner,cancelled):
        return JobManager(config.home,command=py(code),timeout_s=3).run_claimed(cid,store,owner,cancelled)
    jobs,cid,_=setup(cfg,runner);job=jobs.submit_ai(cid,"ai-cli-report-request-0001")
    jobs.run_next();result=jobs.get(job["job_id"])
    assert result["state"]==expected
    assert bool(result["report_id"])==(expected!="FAILED")


def test_shared_cli_runner_timeout_is_failed_and_does_not_delete_previous_report(cfg):
    def runner(config,cid,store,owner,cancelled):
        return JobManager(config.home,command=py(SLEEP),timeout_s=.2).run_claimed(cid,store,owner,cancelled)
    jobs,cid,_=setup(cfg,runner)
    old=cfg.home/"reports"/(cid+"-v5-0000000b.json");old.parent.mkdir();old.write_text("prior report")
    job=jobs.submit_ai(cid,"ai-timeout-request-0001");jobs.run_next()
    assert jobs.get(job["job_id"])["state"]=="FAILED" and old.read_text()=="prior report"


@pytest.mark.parametrize("change",["missing","unavailable","malformed","wrong_algorithm","mismatch","invalid_case"])
def test_runner_and_api_reject_unverified_report_identity_and_keep_valid_history(cfg,change):
    jobs,cid,sid=setup(cfg)
    current=cm.read_json(cfg.cases_dir/cid/"case_state.json")
    report={"schema_version":"investigation-v5.2","case_id":cid,"status":"FINISHED","final":valid_final(),
            "final_state":copy.deepcopy(current),"final_revision":current["revision"],"effective_recommendation":{"action":"MANUAL_REVIEW"}}
    reports=cfg.home/"reports";reports.mkdir()
    valid=reports/(cid+"-v5-00000001.json");valid.write_text(json.dumps(report),encoding="utf-8");os.utime(valid,(1,1))
    bad=copy.deepcopy(report);ref=bad["final_state"]["target_ref"]
    if change=="missing":ref["verified_digest"]=None
    elif change=="unavailable":ref["identity_strength"]="UNAVAILABLE"
    elif change=="malformed":ref["verified_digest"]["value"]="not-sha"
    elif change=="wrong_algorithm":ref["verified_digest"]["algorithm"]="sha1"
    elif change=="mismatch":ref["verified_digest"]["value"]="f"*64
    else:bad["final_state"]["tool_runs"]=None
    bad_path=reports/(cid+"-v5-00000002.json");raw=json.dumps(bad);bad_path.write_text(raw,encoding="utf-8")
    runner=JobManager(cfg.home)
    with pytest.raises(ValueError):runner._report_outcome(cid,bad_path.stem)
    api=Api(cfg);view=api.file(sid)
    assert view["reports"][0]=={"id":bad_path.stem,"unreadable":True}
    assert next(r for r in view["reports"] if not r.get("unreadable"))["id"]==valid.stem
    assert bad_path.read_text(encoding="utf-8")==raw and valid.exists()
    api.shutdown()


def test_partial_identity_with_matching_verified_sha_is_accepted(cfg):
    from dacn.investigation_reports import read_bound_report
    _,cid,_=setup(cfg);state=cm.read_json(cfg.cases_dir/cid/"case_state.json")
    partial=copy.deepcopy(state);partial["target_ref"]["identity_strength"]="PARTIAL"
    p=cfg.home/"partial-report.json"
    p.write_text(json.dumps({"schema_version":"investigation-v5.2","case_id":cid,"final_state":partial,"final_revision":state["revision"]}),encoding="utf-8")
    assert read_bound_report(p,state)["final_state"]["target_ref"]["identity_strength"]=="PARTIAL"


def test_case_ai_history_survives_more_than_global_job_window(cfg):
    jobs,cid,_=setup(cfg);job=jobs.submit_ai(cid,"ai-before-history-0001");jobs.cancel(job["job_id"])
    with jobs.store.tx() as db:
        original=db.execute("SELECT * FROM user_jobs WHERE id=?",(job["job_id"],)).fetchone()
        payload=json.loads(original["payload"]);payload["case_id"]="CASE-"+"f"*32
        for i in range(105):
            values=list(original);values[0]="UJOB-"+format(i,"032x");values[1]="history-fixture-"+str(i);values[2]=json.dumps(payload);values[-2]=original["created"]+i+1
            db.execute("INSERT INTO user_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",values)
    assert len(jobs.all())==100
    assert jobs.latest_for_case(cid)["job_id"]==job["job_id"]
    reloaded=UserJobs(cfg,autostart=False)
    assert reloaded.latest_for_case(cid)["state"]=="CANCELLED"
