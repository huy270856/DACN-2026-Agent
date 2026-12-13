"""Durable observation sessions; each accepted file is an ordinary UserJob.

No heavy lease for the watch lifetime, no OS response authority, no auto restart.
"""
import json
import os
from pathlib import Path
import re
import threading
import time
import uuid

import psutil

from . import selection
from .work_lock import alive

WID=re.compile(r"WATCH-[a-f0-9]{32}\Z")


def snapshot_view(db, row, jobs, runtime=None):
    """Format one persisted snapshot; runtime observations are optional display data."""
    payload=json.loads(row["payload"])
    rows=[jobs._view(r) for r in db.execute("SELECT * FROM user_jobs WHERE json_extract(payload,'$.watch_id')=? ORDER BY created DESC LIMIT 100",(row["id"],))]
    metrics=json.loads(row["metrics"])
    if runtime:metrics["observation"]=runtime[0].metrics.to_dict()
    return {"watch_id":row["id"],"state":row["state"],"name":Path(payload["target"]["path"]).name,"display_path":payload["target"]["path"],
            "mode":payload["mode"],"recursive":False,"metrics":metrics,"error":row["error"],"jobs":rows,
            "pending_jobs":sum(j["state"] in ("QUEUED","RUNNING","STOPPING") for j in rows),"updated":row["updated"]}


def pipeline(config,sink):
    from monitoring.pipeline import MonitoringPipeline
    from monitoring.schemas import MonitorConfig
    from monitoring.win32_file_watcher import Win32FileWatcher
    root=config["target"]["path"]
    return MonitoringPipeline(MonitorConfig(watch_dirs=[root],enable_process_monitor=False,
                                           compute_observation_hash_for_dedup=False,queue_maxsize=16),sink=sink,
                              file_watcher_factory=lambda:Win32FileWatcher([root],[],on_event=sink.event,
                                  on_overflow=sink.overflow,on_error=sink.error,recursive=False))


class WatchManager:
    @staticmethod
    def snapshots(jobs):
        """Read persisted views without constructing/recovering a manager."""
        with jobs.store.read() as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='watch_sessions'").fetchone():
                return []
            return [snapshot_view(db, row, jobs) for row in db.execute(
                "SELECT * FROM watch_sessions ORDER BY created DESC LIMIT 20")]

    def __init__(self,jobs,*,factory=pipeline,lab_root=None):
        self.jobs,self.store,self.factory=jobs,jobs.store,factory
        self.lab_root=lab_root
        self._closed=False
        self._runtime={};self._lock=threading.RLock();self._stopping=set();self._start_done={};self._cleanup_started=set()
        with self.store.tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS watch_sessions (id TEXT PRIMARY KEY, idem TEXT UNIQUE NOT NULL,payload TEXT NOT NULL, "
                       "state TEXT NOT NULL,metrics TEXT NOT NULL,error TEXT,pid INTEGER NOT NULL,started REAL NOT NULL,created REAL NOT NULL,updated REAL NOT NULL)")
            for row in db.execute("SELECT * FROM watch_sessions WHERE state IN ('STARTING','RUNNING','STOPPING')").fetchall():
                if not alive(row["pid"],row["started"]):
                    db.execute("UPDATE watch_sessions SET state='INTERRUPTED',error='WATCH_OWNER_EXITED',updated=? WHERE id=?",(time.time(),row["id"]))

    def start(self,selection_id,mode,idempotency_key):
        if mode not in ("FAST","FULL") or not isinstance(idempotency_key,str) or not re.fullmatch(r"[A-Za-z0-9-]{16,100}",idempotency_key):
            raise ValueError("INVALID_WATCH_OPTIONS")
        with self._lock,self.store.tx() as db:
            if self._closed:raise ValueError("WATCH_MANAGER_CLOSED")
            old=db.execute("SELECT * FROM watch_sessions WHERE idem=?",(idempotency_key,)).fetchone()
            if old:
                body=json.loads(old["payload"])
                if (body["selection_id"],body["mode"])!=(selection_id,mode):raise ValueError("IDEMPOTENCY_KEY_CONFLICT")
                return self._view(db,old)
            if db.execute("SELECT 1 FROM watch_sessions WHERE state IN ('STARTING','RUNNING','STOPPING')").fetchone():raise ValueError("WATCH_ALREADY_ACTIVE")
            picked=db.execute("SELECT * FROM selections WHERE id=?",(selection_id,)).fetchone()
            if not picked or picked["expires"]<=time.time():raise ValueError("SELECTION_EXPIRED_OR_UNKNOWN")
            target=json.loads(picked["payload"])
            if target["kind"]!="FOLDER":raise ValueError("WATCH_REQUIRES_FOLDER_SELECTION")
            selection.revalidate(target)
            wid,now="WATCH-"+uuid.uuid4().hex,time.time()
            payload={"schema_version":"user-watch-session-v1","selection_id":selection_id,"target":target,"mode":mode,"recursive":False,"lab_root":self.lab_root}
            metrics={"jobs_submitted":0,"dropped_queue_full":0,"dropped_after_stop":0,"enqueue_failures":0}
            self._start_done[wid]=threading.Event()
            db.execute("INSERT INTO watch_sessions VALUES (?,?,?,?,?,?,?,?,?,?)",(wid,idempotency_key,json.dumps(payload),"STARTING",json.dumps(metrics),None,
                       os.getpid(),psutil.Process().create_time(),now,now))
        sink=_Sink(self,wid,payload)
        try:
            observed=self.factory(payload,sink);sink.pipeline=observed
            with self._lock:
                self._runtime[wid]=(observed,sink)
                permitted=not self._closed and self.get(wid)["state"]=="STARTING"
            if permitted:
                observed.start()
                with self.store.tx() as db:db.execute("UPDATE watch_sessions SET state='RUNNING',updated=? WHERE id=? AND state='STARTING'",(time.time(),wid))
        except Exception as error:
            with self.store.tx() as db:db.execute("UPDATE watch_sessions SET state='FAILED',error=?,updated=? WHERE id=?",(type(error).__name__+": "+str(error),time.time(),wid))
        finally:
            self._start_done[wid].set()
            if self.get(wid)["state"] in ("STOPPING","FAILED"):
                threading.Thread(target=self._finish_stop,args=(wid,),daemon=True,name="dacn-watch-cleanup").start()
        return self.get(wid)

    def increment(self,wid,field):
        with self.store.tx() as db:
            row=db.execute("SELECT metrics FROM watch_sessions WHERE id=?",(wid,)).fetchone()
            metrics=json.loads(row["metrics"]);metrics[field]=metrics.get(field,0)+1
            db.execute("UPDATE watch_sessions SET metrics=?,updated=? WHERE id=?",(json.dumps(metrics),time.time(),wid))

    def _view(self,db,row):
        return snapshot_view(db,row,self.jobs,self._runtime.get(row["id"]))

    def get(self,wid):
        if not isinstance(wid,str) or not WID.fullmatch(wid):raise ValueError("INVALID_WATCH_ID")
        with self.store.read() as db:
            row=db.execute("SELECT * FROM watch_sessions WHERE id=?",(wid,)).fetchone()
            if not row:raise ValueError("UNKNOWN_WATCH_SESSION")
            return self._view(db,row)

    def all(self):
        with self.store.read() as db:return [self._view(db,r) for r in db.execute("SELECT * FROM watch_sessions ORDER BY created DESC LIMIT 20")]

    def stop(self,wid):
        current=self.get(wid)
        if current["state"] not in ("STARTING","RUNNING","STOPPING"):return current
        with self._lock:
            if wid in self._stopping:return self.get(wid)
            self._stopping.add(wid)
        with self.store.tx() as db:db.execute("UPDATE watch_sessions SET state='STOPPING',updated=? WHERE id=? AND state IN ('STARTING','RUNNING')",(time.time(),wid))
        worker=threading.Thread(target=self._finish_stop,args=(wid,),daemon=True,name="dacn-watch-stop");worker.start();worker.join(timeout=1)
        return self.get(wid)

    def _finish_stop(self,wid):
        ready=self._start_done.get(wid)
        if ready is not None and not ready.wait(5):return  # start-finally schedules bounded cleanup if it finishes later
        with self._lock:
            if wid in self._cleanup_started:return
            self._cleanup_started.add(wid);runtime=self._runtime.get(wid)
        try:
            final=runtime[0].stop(drain=False,drain_timeout=.2) if runtime else {}
            with self.store.tx() as db:
                row=db.execute("SELECT metrics,state FROM watch_sessions WHERE id=?",(wid,)).fetchone()
                metrics=json.loads(row["metrics"]);metrics["observation"]=final
                state="FAILED" if row["state"]=="FAILED" else "STOPPED"
                db.execute("UPDATE watch_sessions SET state=?,metrics=?,updated=? WHERE id=?",(state,json.dumps(metrics),time.time(),wid))
        except Exception as error:
            with self.store.tx() as db:db.execute("UPDATE watch_sessions SET state='FAILED',error=? WHERE id=?",(type(error).__name__,wid))

    def shutdown(self):
        with self._lock:self._closed=True;owned=list(self._start_done)
        for wid in owned:
            if self.get(wid)["state"] in ("STARTING","RUNNING"):self.stop(wid)

    def producer_error(self,wid,message):
        self.increment(wid,"watcher_errors")
        with self.store.tx() as db:
            db.execute("UPDATE watch_sessions SET state='FAILED',error=?,updated=? WHERE id=? AND state IN ('STARTING','RUNNING')",(str(message)[:500],time.time(),wid))
        threading.Thread(target=self._finish_stop,args=(wid,),daemon=True,name="dacn-watch-error-cleanup").start()


class _Sink:
    def __init__(self,manager,wid,payload):self.manager,self.wid,self.payload,self.pipeline=manager,wid,payload,None
    def event(self,event):
        if self.pipeline:self.pipeline.submit_event(event)
    def overflow(self,*_):
        if self.pipeline:self.pipeline._on_watcher_overflow("")
    def error(self,message):self.manager.producer_error(self.wid,message)
    def submit_candidate(self,candidate):
        try:
            root=Path(selection.revalidate(self.payload["target"]))
            path=Path(candidate.target_ref["observed"]["path"])
            if candidate.target_kind!="FILE" or path.parent!=root or path.suffix.lower() not in (".exe",".dll"):raise ValueError("WATCH_SCOPE_CHANGED")
            queued=self.manager.jobs.enqueue_watch(self.wid,candidate.candidate_id,selection.snapshot(path,"FILE"),self.payload["mode"],lab_root=self.payload.get("lab_root"))
            if not queued.get("duplicate"):self.manager.increment(self.wid,"jobs_submitted")
        except ValueError as error:
            self.manager.increment(self.wid,"dropped_queue_full" if str(error)=="WATCH_QUEUE_FULL" else "dropped_after_stop" if str(error)=="WATCH_NOT_RUNNING" else "enqueue_failures")
        except OSError:self.manager.increment(self.wid,"enqueue_failures")
