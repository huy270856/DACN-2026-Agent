"""Watch queue/lifecycle integration; fake observation producer and scanner.

Only inert text fixtures. No inference, PE execution or Windows control action.
"""
import threading
import os
import time
from pathlib import Path
from types import SimpleNamespace
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from dacn.config import AppConfig
from dacn.user_jobs import UserJobs
from dacn.watch import WatchManager


class Producer:
    def __init__(self,payload,sink):
        self.sink,self.starts,self.stops=sink,0,0
        self.metrics=SimpleNamespace(to_dict=lambda:{"events_emitted":3,"events_coalesced":1,"dropped_queue_full":0})
    def start(self):self.starts+=1
    def stop(self,**kwargs):self.stops+=1;return self.metrics.to_dict()


@pytest.fixture
def system(tmp_path):
    root=tmp_path/"selected";root.mkdir()
    files=[root/f"inert-{i}.exe" for i in range(5)]
    for file in files:file.write_text("inert test, not PE")
    seen=[]
    def scanner(config,path,**options):
        seen.append(Path(path).name)
        return {"scan_id":"SCAN-"+uuid.uuid4().hex[:16],"overall_status":"COMPLETED"}
    jobs=UserJobs(AppConfig.from_home(tmp_path/"home"),picker=lambda _:str(root),scanner=scanner,autostart=False)
    manager=WatchManager(jobs,factory=Producer)
    chosen=jobs.pick("FOLDER")["selection"]["selection_id"]
    yield manager,jobs,chosen,files,seen
    manager.shutdown();jobs.shutdown()


def begin(system):
    manager,jobs,chosen,files,seen=system
    return manager.start(chosen,"FAST","watch-fixture-start-0001")


def emit(manager,watch,file):
    manager._runtime[watch["watch_id"]][1].submit_candidate(SimpleNamespace(target_kind="FILE",candidate_id="CAND-"+uuid.uuid4().hex,
        target_ref={"observed":{"path":str(file)}}))


def test_watch_has_no_lifetime_heavy_lease_and_manual_job_gets_next_slot(system):
    manager,jobs,_,files,seen=system;watch=begin(system)
    assert jobs.store.claim("manual-proof");jobs.store.release("manual-proof")
    for file in files[:3]:emit(manager,watch,file)
    running=manager.get(watch["watch_id"])
    assert running["metrics"]["jobs_submitted"]==2 and running["metrics"]["dropped_queue_full"]==1
    assert running["metrics"]["observation"]["dropped_queue_full"]==0
    jobs.picker=lambda _:str(files[3]);selected=jobs.pick("FILE")["selection"]["selection_id"]
    manual=jobs.submit(selected,"FAST",1,"manual-during-watch-0001")
    assert jobs.run_next() and seen==[files[3].name]
    assert jobs.get(manual["job_id"])["state"]=="COMPLETED"
    stopped=manager.stop(watch["watch_id"])
    assert stopped["state"]=="STOPPED" and stopped["pending_jobs"]==2
    assert stopped["metrics"]["dropped_queue_full"]==1 and stopped["metrics"]["observation"]["dropped_queue_full"]==0
    before=len(jobs.all());emit(manager,watch,files[4]);assert len(jobs.all())==before
    assert manager.get(watch["watch_id"])["metrics"]["dropped_after_stop"]==1


def test_restart_marks_dead_watch_interrupted_without_starting_producer(system):
    manager,jobs,_,_,_=system;watch=begin(system)
    with jobs.store.tx() as db:db.execute("UPDATE watch_sessions SET pid=99999999,started=1 WHERE id=?",(watch["watch_id"],))
    recovered=WatchManager(jobs,factory=lambda *_:pytest.fail("must not auto restart"))
    assert recovered.get(watch["watch_id"])["state"]=="INTERRUPTED"


def test_stop_during_slow_factory_never_starts_or_forgets_producer(system):
    manager,jobs,selected,_,_=system
    entered,release=threading.Event(),threading.Event();created=[]
    def slow(payload,sink):
        entered.set();release.wait(5);p=Producer(payload,sink);created.append(p);return p
    manager.factory=slow
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(manager.start,selected,"FAST","watch-slow-start-0001")
        assert entered.wait(2)
        wid=manager.all()[0]["watch_id"];start=time.monotonic()
        stopped=manager.stop(wid)
        assert stopped["state"]=="STOPPING" and time.monotonic()-start<2
        manager.stop(wid);release.set();future.result(timeout=3)
    deadline=time.monotonic()+2
    while manager.get(wid)["state"]=="STOPPING" and time.monotonic()<deadline:time.sleep(.01)
    assert manager.get(wid)["state"]=="STOPPED" and created[0].starts==0 and created[0].stops==1
    manager.stop(wid);assert created[0].stops==1


def test_partial_start_failure_is_cleaned_up_once_and_stays_failed(system):
    manager,_,chosen,_,_=system;created=[]
    class Denied(Producer):
        def start(self):super().start();raise PermissionError("fixture denied")
    def factory(payload,sink):p=Denied(payload,sink);created.append(p);return p
    manager.factory=factory;watch=manager.start(chosen,"FAST","watch-denied-fixture-0001")
    deadline=time.monotonic()+2
    while created[0].stops==0 and time.monotonic()<deadline:time.sleep(.01)
    assert manager.get(watch["watch_id"])["state"]=="FAILED" and created[0].stops==1
    manager.stop(watch["watch_id"]);assert created[0].stops==1


def test_api_initializes_one_watch_manager_for_concurrent_requests(system):
    from dacn.web.api import Api
    _,jobs,_,_,_=system;api=Api(jobs.config);api._user_jobs=jobs
    with ThreadPoolExecutor(4) as pool:instances=list(pool.map(lambda _:api.watches(),range(8)))
    assert all(item is instances[0] for item in instances)


def test_shutdown_while_factory_pending_never_starts_after_close(system):
    manager,_,chosen,_,_=system;entered,release=threading.Event(),threading.Event();created=[]
    def slow(payload,sink):
        entered.set();release.wait(5);p=Producer(payload,sink);created.append(p);return p
    manager.factory=slow
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(manager.start,chosen,"FAST","watch-shutdown-start-0001")
        assert entered.wait(2);manager.shutdown();release.set();future.result(timeout=3)
    deadline=time.monotonic()+2
    while created[0].stops==0 and time.monotonic()<deadline:time.sleep(.01)
    assert created[0].starts==0 and created[0].stops==1
    with pytest.raises(ValueError,match="CLOSED"):manager.start(chosen,"FAST","watch-after-close-0001")


def test_async_watcher_error_is_failed_and_visible(system):
    manager,_,_,_,_=system;watch=begin(system)
    manager._runtime[watch["watch_id"]][1].error("fixture read-directory denied")
    view=manager.get(watch["watch_id"])
    assert view["state"]=="FAILED" and view["metrics"]["watcher_errors"]==1 and "denied" in view["error"]


@pytest.mark.skipif(os.name!="nt",reason="actual ReadDirectoryChangesW requires Windows")
def test_actual_windows_observation_enqueues_inert_file_without_running_it(system):
    from dacn.watch import pipeline
    from monitoring.cli import make_minimal_pe_bytes
    manager,jobs,chosen,files,seen=system;manager.factory=pipeline
    watch=manager.start(chosen,"FAST","watch-win32-inert-0001")
    assert watch["state"]=="RUNNING"
    # The only bytes created are the repository's inert minimal PE fixture.
    # Scanner is the fake normal-user sink; no detector, model or executable launch.
    time.sleep(.1)
    target=files[0].parent/"new-inert.exe";target.write_bytes(make_minimal_pe_bytes())
    deadline=time.monotonic()+6
    while not jobs.all() and time.monotonic()<deadline:time.sleep(.05)
    queued=jobs.all()
    assert queued and queued[0]["source"]=="WATCH" and queued[0]["name"]==target.name
    assert seen==[]
    assert jobs.run_next() and seen==[target.name]
    stopped=manager.stop(watch["watch_id"])
    deadline=time.monotonic()+3
    while stopped["state"]=="STOPPING" and time.monotonic()<deadline:
        time.sleep(.05);stopped=manager.get(watch["watch_id"])
    assert stopped["state"]=="STOPPED" and stopped["metrics"]["jobs_submitted"]>=1
