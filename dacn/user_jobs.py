"""Normal-user durable scan commands. This store grants NO response/OS authority."""
import json
import hashlib
import os
from pathlib import Path
import re
import threading
import time
import uuid

import psutil

from . import commands, selection
from .work_lock import WorkStore, alive

SID = re.compile(r"SEL-[0-9a-f]{32}\Z")
JID = re.compile(r"UJOB-[0-9a-f]{32}\Z")
TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "INTERRUPTED"}
MAX_PENDING, MAX_SELECTIONS = 20, 64
COUNTS = {"discovered": 0, "eligible": 0, "skipped_unsupported": 0, "skipped_limit": 0,
          "planned": 0, "processed": 0, "failed": 0, "pending": 0}


class UserJobs:
    def __init__(self, config, *, picker=selection.native_pick, scanner=commands.scan_one, ai_runner=commands.investigate_case, autostart=True):
        self.config, self.picker, self.scanner = config, picker, scanner
        self.ai_runner=ai_runner
        self.store = WorkStore(config.home)
        self._pick_lock, self._thread_lock = threading.Lock(), threading.Lock()
        self._thread, self._stop = None, threading.Event()
        self.autostart = autostart
        with self.store.tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS selections (id TEXT PRIMARY KEY, payload TEXT NOT NULL, expires REAL NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS user_jobs (id TEXT PRIMARY KEY, idem TEXT UNIQUE NOT NULL, payload TEXT NOT NULL, "
                       "state TEXT NOT NULL, phase TEXT NOT NULL, counts TEXT NOT NULL, results TEXT NOT NULL, error TEXT, "
                       "cancel INTEGER NOT NULL, pid INTEGER NOT NULL, started REAL NOT NULL, created REAL NOT NULL, updated REAL NOT NULL)")
            for row in db.execute("SELECT id,pid,started FROM user_jobs WHERE state IN ('QUEUED','RUNNING','STOPPING')").fetchall():
                if not alive(row["pid"], row["started"]):
                    db.execute("UPDATE user_jobs SET state='INTERRUPTED',phase='INTERRUPTED',error='WORKER_EXITED',updated=? WHERE id=?",
                               (time.time(), row["id"]))

    def pick(self, kind):
        if kind not in ("FILE", "FOLDER"):
            raise ValueError("INVALID_SELECTION_KIND")
        if not self._pick_lock.acquire(blocking=False):
            raise ValueError("PICKER_ALREADY_OPEN")
        try:
            path = self.picker(kind)
            if path is None:
                return {"cancelled": True, "selection": None}
            value, sid, expires = selection.snapshot(path, kind), "SEL-" + uuid.uuid4().hex, time.time() + 600
            with self.store.tx() as db:
                db.execute("DELETE FROM selections WHERE expires<?", (time.time(),))
                db.execute("DELETE FROM selections WHERE id IN (SELECT id FROM selections ORDER BY expires DESC LIMIT -1 OFFSET ?)",
                           (MAX_SELECTIONS - 1,))
                db.execute("INSERT INTO selections VALUES (?,?,?)", (sid, json.dumps(value), expires))
            return {"cancelled": False, "selection": {"selection_id": sid, "kind": kind,
                    "name": Path(path).name, "display_path": str(path), "expires": expires}}
        finally:
            self._pick_lock.release()

    def submit(self, selection_id, mode, limit, idempotency_key):
        if not isinstance(selection_id, str) or not SID.fullmatch(selection_id):
            raise ValueError("INVALID_SELECTION_ID")
        if mode not in ("FAST", "FULL") or type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("INVALID_SCAN_OPTIONS")
        if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9-]{16,100}", idempotency_key):
            raise ValueError("INVALID_IDEMPOTENCY_KEY")
        with self.store.tx() as db:
            old = db.execute("SELECT * FROM user_jobs WHERE idem=?", (idempotency_key,)).fetchone()
            if old:
                previous = json.loads(old["payload"])
                if (previous["selection_id"], previous["mode"], previous["limit"]) != (selection_id, mode, limit):
                    raise ValueError("IDEMPOTENCY_KEY_CONFLICT")
                jid = old["id"]
            else:
                if db.execute("SELECT COUNT(*) FROM user_jobs WHERE state IN ('QUEUED','RUNNING','STOPPING')").fetchone()[0] >= MAX_PENDING:
                    raise ValueError("QUEUE_FULL")
                selected = db.execute("SELECT * FROM selections WHERE id=?", (selection_id,)).fetchone()
                if not selected or selected["expires"] <= time.time():
                    raise ValueError("SELECTION_EXPIRED_OR_UNKNOWN")
                target = json.loads(selected["payload"])
                selection.revalidate(target)
                payload = {"schema_version": "user-scan-command-v1", "selection_id": selection_id,
                           "target": target, "mode": mode, "limit": limit}
                jid, now = "UJOB-" + uuid.uuid4().hex, time.time()
                db.execute("INSERT INTO user_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                    jid, idempotency_key, json.dumps(payload), "QUEUED", "QUEUED", json.dumps(COUNTS), "[]", None,
                    0, os.getpid(), psutil.Process().create_time(), now, now))
        if self.autostart:
            self.kick()
        return self.get(jid)

    def enqueue_watch(self, watch_id, candidate_id, target, mode, *, lab_root=None):
        """Persist one observed file before dispatch; leave room for manual work."""
        if mode not in ("FAST","FULL") or target.get("kind") != "FILE":
            raise ValueError("INVALID_WATCH_COMMAND")
        payload={"schema_version":"user-scan-command-v1","selection_id":None,"target":target,
                 "mode":mode,"limit":1,"source":"WATCH","watch_id":watch_id,"lab_root":lab_root}
        idem="watch-"+hashlib.sha256((watch_id+":"+candidate_id).encode()).hexdigest()
        with self.store.tx() as db:
            session=db.execute("SELECT state FROM watch_sessions WHERE id=?",(watch_id,)).fetchone()
            if not session or session["state"] not in ("STARTING","RUNNING"): raise ValueError("WATCH_NOT_RUNNING")
            old=db.execute("SELECT id FROM user_jobs WHERE idem=?",(idem,)).fetchone()
            if old: return dict(self._view(db.execute("SELECT * FROM user_jobs WHERE id=?",(old["id"],)).fetchone()),duplicate=True)
            pending=db.execute("SELECT payload FROM user_jobs WHERE state IN ('QUEUED','RUNNING','STOPPING')").fetchall()
            if len(pending)>=MAX_PENDING or sum(json.loads(r["payload"]).get("source")=="WATCH" for r in pending)>=2:
                raise ValueError("WATCH_QUEUE_FULL")
            jid,now="UJOB-"+uuid.uuid4().hex,time.time()
            db.execute("INSERT INTO user_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",(jid,idem,json.dumps(payload),"QUEUED","QUEUED",json.dumps(COUNTS),"[]",None,
                       0,os.getpid(),psutil.Process().create_time(),now,now))
        if self.autostart:self.kick()
        return dict(self.get(jid),duplicate=False)

    def submit_ai(self,case_id,idempotency_key,*,scan_id=None):
        import case_manager as cm
        if not isinstance(case_id,str) or not re.fullmatch(r"CASE-[a-f0-9]{32}",case_id):raise ValueError("INVALID_CASE_ID")
        if not isinstance(idempotency_key,str) or not re.fullmatch(r"[A-Za-z0-9-]{16,100}",idempotency_key):raise ValueError("INVALID_IDEMPOTENCY_KEY")
        state=cm.validate_case(cm.read_json(self.config.cases_dir/case_id/"case_state.json"))
        if state["lifecycle_status"]=="CLOSED":raise ValueError("CASE_CLOSED")
        payload={"schema_version":"user-ai-command-v1","selection_id":None,"target":{"path":case_id,"kind":"INVESTIGATE"},
                 "mode":"AI","limit":1,"source":"MANUAL","case_id":case_id,"scan_id":scan_id,"expected_revision":state["revision"],
                 "expected_target_ref":state["target_ref"],"name":Path(state["target_ref"]["observed"]["path"]).name}
        with self.store.tx() as db:
            old=db.execute("SELECT * FROM user_jobs WHERE idem=?",(idempotency_key,)).fetchone()
            if old:
                if json.loads(old["payload"]).get("case_id")!=case_id:raise ValueError("IDEMPOTENCY_KEY_CONFLICT")
                return self._view(old)
            pending=db.execute("SELECT * FROM user_jobs WHERE state IN ('QUEUED','RUNNING','STOPPING')").fetchall()
            if len(pending)>=MAX_PENDING:raise ValueError("QUEUE_FULL")
            for row in pending:
                if json.loads(row["payload"]).get("case_id")==case_id:return self._view(row)
            jid,now="UJOB-"+uuid.uuid4().hex,time.time()
            db.execute("INSERT INTO user_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",(jid,idempotency_key,json.dumps(payload),"QUEUED","QUEUED",json.dumps(COUNTS),"[]",None,
                       0,os.getpid(),psutil.Process().create_time(),now,now))
        if self.autostart:self.kick()
        return self.get(jid)

    @staticmethod
    def _view(row):
        payload = json.loads(row["payload"])
        return {"job_id": row["id"], "state": row["state"], "phase": row["phase"],
                "name": payload.get("name") or Path(payload["target"]["path"]).name, "kind": payload["target"]["kind"], "mode": payload["mode"],
                "case_id":payload.get("case_id"),"report_id":next((r.get("report_id") for r in json.loads(row["results"]) if r.get("report_id")),None),
                "elapsed_s":max(0,(row["updated"] if row["state"] in TERMINAL else time.time())-payload.get("running_since",time.time())),
                "counts": json.loads(row["counts"]), "results": json.loads(row["results"]), "error": row["error"],
                "source": payload.get("source","MANUAL"), "watch_id": payload.get("watch_id"),
                "cancel_requested": bool(row["cancel"]), "created": row["created"], "updated": row["updated"]}

    def get(self, jid):
        if not isinstance(jid, str) or not JID.fullmatch(jid):
            raise ValueError("INVALID_USER_JOB_ID")
        with self.store.read() as db:
            row = db.execute("SELECT * FROM user_jobs WHERE id=?", (jid,)).fetchone()
            if row is None:
                raise ValueError("UNKNOWN_USER_JOB")
            return self._view(row)

    def all(self):
        with self.store.read() as db:
            return [self._view(row) for row in db.execute("SELECT * FROM user_jobs ORDER BY created DESC LIMIT 100")]

    def cancel(self, jid):
        self.get(jid)
        with self.store.tx() as db:
            db.execute("UPDATE user_jobs SET cancel=1,state=CASE WHEN state='QUEUED' THEN 'CANCELLED' ELSE 'STOPPING' END, "
                       "phase=CASE WHEN state='QUEUED' THEN 'CANCELLED' ELSE 'WAITING_FOR_SAFE_BOUNDARY' END,updated=? "
                       "WHERE id=? AND state IN ('QUEUED','RUNNING','STOPPING')", (time.time(), jid))
        return self.get(jid)

    def _cancelled(self, jid):
        return self._stop.is_set() or self.get(jid)["cancel_requested"]

    def _update(self, jid, state, phase, counts, results, error=None):
        with self.store.tx() as db:
            cancelled = db.execute("SELECT cancel FROM user_jobs WHERE id=?", (jid,)).fetchone()[0]
            if cancelled and state == "RUNNING": state = "STOPPING"
            db.execute("UPDATE user_jobs SET state=?,phase=?,counts=?,results=?,error=?,updated=? WHERE id=?",
                       (state, phase, json.dumps(counts), json.dumps(results), error, time.time(), jid))
            db.execute("UPDATE heavy SET lease_until=? WHERE owner=?", (time.time()+30, jid))

    def run_next(self):
        with self.store.tx() as db:
            # At most two watch jobs may be pending. Manual work gets the next
            # slot after the current file, rather than an unbounded watch backlog.
            row = db.execute("SELECT * FROM user_jobs WHERE state='QUEUED' ORDER BY "
                             "CASE json_extract(payload,'$.source') WHEN 'WATCH' THEN 1 ELSE 0 END,created LIMIT 1").fetchone()
            if row is None or not self.store.claim_db(db, row["id"]):
                return False
            jid, payload = row["id"], json.loads(row["payload"])
            payload["running_since"]=time.time()
            db.execute("UPDATE user_jobs SET payload=? WHERE id=?",(json.dumps(payload),jid))
            db.execute("UPDATE user_jobs SET state='RUNNING',phase='PREPARING',pid=?,started=?,updated=? WHERE id=?",
                       (os.getpid(), psutil.Process().create_time(), time.time(), jid))
        counts, results = dict(COUNTS), []
        try:
            if payload["target"]["kind"]=="INVESTIGATE":
                self._run_ai(jid,payload)
                return True
            path = selection.revalidate(payload["target"])
            if payload["target"]["kind"] == "FOLDER":
                manifest, counts = commands.folder_manifest(path, payload["limit"])
            else:
                manifest = [payload["target"]]
                counts.update(discovered=1, eligible=1, planned=1, pending=1)
            self._update(jid, "RUNNING", "SCANNING", counts, results)
            for target in manifest:
                if self._cancelled(jid): break
                try:
                    path = selection.revalidate(target)
                    options={"lab_root":payload["lab_root"]} if payload.get("lab_root") else {}
                    row = self.scanner(self.config, path, fast=payload["mode"] == "FAST",**options)
                except Exception as exc:
                    row = commands.record_scan_error(self.config, target["path"], type(exc).__name__ + ": " + str(exc),
                                                     fast=payload["mode"] == "FAST")
                counts["processed"] += 1
                counts["failed"] += row.get("overall_status") not in ("COMPLETED", "NOT_ANALYZED_TOO_LARGE")
                counts["pending"] -= 1
                results.append({"scan_id": row.get("scan_id"), "case_id": row.get("case_id"),
                                "name": Path(target["path"]).name, "status": row.get("overall_status")})
                self._update(jid, "RUNNING", "SCANNING", counts, results)
            state = ("CANCELLED" if self._cancelled(jid) else "PARTIAL" if counts["failed"] else "COMPLETED")
            self._update(jid, state, state, counts, results)
        except Exception as exc:
            self._update(jid, "FAILED", "FAILED", counts, results, type(exc).__name__ + ": " + str(exc))
        finally:
            self.store.release(jid)
        return True

    def _run_ai(self,jid,payload):
        import case_manager as cm
        counts=dict(COUNTS);counts.update(discovered=1,eligible=1,planned=1,pending=1)
        self._update(jid,"RUNNING","AI_RUNNING",counts,[])
        try:
            state=cm.validate_case(cm.read_json(self.config.cases_dir/payload["case_id"]/"case_state.json"))
            if state["revision"]!=payload["expected_revision"] or state["target_ref"]!=payload["expected_target_ref"] or state["lifecycle_status"]=="CLOSED":
                raise ValueError("CASE_CHANGED_WHILE_QUEUED")
            result=self.ai_runner(self.config,payload["case_id"],self.store,jid,lambda:self._cancelled(jid))
            outcome={"DONE":"COMPLETED","INCOMPLETE":"PARTIAL","STOPPED":"CANCELLED"}.get(result["state"],"FAILED")
            counts.update(processed=1,pending=0,failed=int(outcome in ("PARTIAL","FAILED")))
            rows=[{"scan_id":payload.get("scan_id"),"case_id":payload["case_id"],"name":payload["name"],
                   "status":result["state"],"report_id":result.get("report_id"),
                   "detail":result.get("detail"),"message":result.get("message")}]
            err = None if outcome in ("COMPLETED", "CANCELLED") else (
                result.get("detail") or (None if result.get("state") == "TIMEOUT" else result.get("message"))
            )
            self._update(jid,outcome,result["state"],counts,rows,err)
        except Exception as error:
            counts.update(processed=1,pending=0,failed=1)
            self._update(jid,"FAILED","FAILED",counts,[],type(error).__name__+": "+str(error))

    def latest_for_case(self,case_id):
        with self.store.read() as db:
            row=db.execute("SELECT * FROM user_jobs WHERE json_extract(payload,'$.case_id')=? "
                           "AND json_extract(payload,'$.target.kind')='INVESTIGATE' ORDER BY created DESC LIMIT 1",(case_id,)).fetchone()
            return self._view(row) if row else None

    def kick(self):
        with self._thread_lock:
            if self._thread and self._thread.is_alive(): return
            def work():
                while not self._stop.is_set():
                    if not self.run_next():
                        self._stop.wait(0.25)
            self._thread = threading.Thread(target=work, daemon=True, name="dacn-user-jobs")
            self._thread.start()

    def shutdown(self):
        self._stop.set()
        with self.store.tx() as db:
            db.execute("UPDATE user_jobs SET state='CANCELLED',phase='CANCELLED',cancel=1 WHERE state='QUEUED' AND pid=? AND started=?",
                       (os.getpid(), psutil.Process().create_time()))
        if self._thread:
            self._thread.join(timeout=5)
