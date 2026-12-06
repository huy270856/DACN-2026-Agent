"""TASK 12 K2: existing data (scan records, Node C, v5.2 reports, requests, journal) -> JSON views. Read-only.

Contract: docs/DASHBOARD_API_V1.md. Every id from the browser is matched against a fixed pattern AND an existing
record; no browser value is ever used as a path. Text that comes from files or the SLM goes through `views.clean`;
the UI renders it with textContent only."""
from __future__ import annotations

import json
import ntpath
import re
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import case_manager as cm
from . import explain_vi as X
from .jobs import JobBusy, JobManager
from .views import (ERROR, STATUS_VI, as_dict as _d, as_list as _l, clean, conclusion, mode_of, report_view, status_of,
                    technical)

API_VERSION = "dashboard-api-v1"
SCAN_ID = re.compile(r"SCAN-[0-9a-f]{16}")
CASE_ID = re.compile(r"CASE-[0-9a-f]{32}")
JOB_ID = re.compile(r"JOB-[0-9a-f]{16}")
REQ_ID = re.compile(r"APR-[A-Za-z0-9-]{1,80}")
REPORT_STEM = re.compile(r"(CASE-[0-9a-f]{32})-v5-[0-9a-f]{8}")
CONFIRM = re.compile(r"[0-9a-f]{8}")
MAX_SMALL_JSON = 1024 * 1024
TOO_LARGE_BYTES = 8 * 1024 * 1024   # TASK 13A-1: same budget as investigation_v4 (the core is not imported here)
_TEXT_FIELDS = ("detector_verdict", "effective_action", "triage_status", "scan_mode", "case_id", "lab_root")
MAX_REPORTS, MAX_EVENTS = 10, 500
BROKEN = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError)
TOOL_VI = {"static.pe_structure": "cấu trúc file", "static.pe_imports_table": "danh sách chức năng khai báo",
           "static.pe_strings": "chữ trong file", "static.signature": "chữ ký số",
           "static.version_info": "thông tin phiên bản", "context.file_location": "vị trí file và dấu tải từ Internet"}
REQ_STATE_VI = {"PENDING": "Đang chờ duyệt", "EXPIRED": "Yêu cầu đã hết hạn", "ROLLED_BACK": "Đã hoàn tác",
                "REJECTED_BY_D8": "Bị từ chối khi duyệt"}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, **extra):
        super().__init__(code)
        self.status, self.body = status, {"error": {"code": code, "message": message, **extra}}


def _small_json(path: Path) -> Dict[str, Any]:
    if path.stat().st_size > MAX_SMALL_JSON:
        raise ValueError("record too large")
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("record is not an object")
    return obj


def _ps(v: Any) -> str:
    """PowerShell single-quoted literal (PowerShell also treats typographic quotes as single quotes)."""
    return "'" + re.sub("(['‘’‚‛])", r"\1\1", str(v)) + "'"


def ollama_state() -> Dict[str, Any]:
    """TCP connect only (an `ollama` command could start the desktop app). Loopback only."""
    from agent.config import AgentConfig
    cfg = AgentConfig.from_env()
    u, ok = urlsplit(cfg.ollama_host), False
    if u.hostname in ("127.0.0.1", "localhost", "::1"):
        try:
            socket.create_connection((u.hostname, u.port or 11434), timeout=1.0).close()
            ok = True
        except OSError:
            pass
    return {"reachable": ok, "model": clean(cfg.model)}


class Api:
    def __init__(self, config, jobs: Optional[JobManager] = None, *, ollama=ollama_state, replay=None):
        self.replay = replay   # TASK 12C: opt-in illustrative case (dict from replay.load) or None
        self.config, self.home = config, Path(config.home)
        self.jobs = jobs or JobManager(self.home)
        self._ollama = ollama
        self._cache: Dict[str, Any] = {}
        # On Windows an open reader makes Node C's atomic replace fail, so a case is never read while its job runs.
        self._case_io = threading.RLock()
        self._user_jobs = None
        self._watches = None
        self._watch_lock = threading.Lock()
        self._user_jobs_lock = threading.Lock()
        self._lab_control=None
        self._lab_lock=threading.Lock()
        if (self.home / "jobs" / "user-jobs.sqlite3").is_file():
            self.user_jobs()   # startup recovery, never implicit GET initialization

    def user_jobs(self):
        # Lazy: v1 read-only dashboard GETs never initialize the user command store.
        with self._user_jobs_lock:
            if self._user_jobs is None:
                from dacn.user_jobs import UserJobs
                self._user_jobs = UserJobs(self.config)
            return self._user_jobs

    def user_command(self, operation, body):
        allowed = {"pick": {"kind"}, "scan": {"selection_id", "mode", "limit", "idempotency_key"}, "cancel": {"job_id"},
                   "watch_start":{"selection_id","mode","idempotency_key"},"watch_stop":{"watch_id"},
                   "ai":{"case_id","idempotency_key"}}
        allowed.update({"lab_request":{"case_id","action","idempotency_key","restores_receipt_id"},
                        "lab_perform":{"action_id"},"lab_recovery":{"action_id"},"lab_deliver":{"receipt_id"}})
        if not isinstance(body, dict) or operation not in allowed or set(body) != allowed[operation]:
            raise ApiError(400, "BAD_COMMAND", "Tham số thao tác không hợp lệ.")
        try:
            if operation.startswith("lab_"):
                lab=self.lab_control()
                if operation=="lab_request":
                    cid=body['case_id']
                    if not isinstance(cid,str) or not CASE_ID.fullmatch(cid) or not any(r.get('case_id')==cid for r in self._records()[0]):raise ApiError(404,'NOT_FOUND','Không tìm thấy hồ sơ này.')
                    return {'lab':lab.request(cid,body['action'],idempotency_key=body['idempotency_key'],restores_receipt_id=body['restores_receipt_id'])}
                if operation=="lab_perform":
                    receipt=lab.perform(body['action_id'])
                    try:audit=lab.deliver(receipt['receipt_id'])
                    except (ValueError,OSError,RuntimeError):audit={'state':'PENDING_AUDIT'}
                    return {'receipt':{'receipt_id':receipt['receipt_id'],'mode':receipt['mode'],'status':receipt['status']},'audit':audit}
                if operation=="lab_deliver":return {'audit':lab.deliver(body['receipt_id'])}
                return {'recovery':lab.recovery(body['action_id'])}
            jobs = self.user_jobs()
            if operation == "pick": return jobs.pick(body["kind"])
            if operation == "scan":
                return {"job": jobs.submit(body["selection_id"], body["mode"], body["limit"], body["idempotency_key"])}
            if operation == "watch_start":return {"watch":self.watches().start(body["selection_id"],body["mode"],body["idempotency_key"])}
            if operation == "watch_stop":return {"watch":self.watches().stop(body["watch_id"])}
            if operation == "ai":
                cid=body["case_id"]
                if not isinstance(cid,str) or not CASE_ID.fullmatch(cid):raise ApiError(404,"NOT_FOUND","Không tìm thấy hồ sơ này.")
                record=next((r for r in self._records()[0] if r.get("case_id")==cid),None)
                if record is None:raise ApiError(404,"NOT_FOUND","Không tìm thấy hồ sơ này.")
                active=jobs.latest_for_case(cid)
                if active and active["state"] in ("QUEUED","RUNNING","STOPPING"):return {"job":self._user_ai_view(active)}
                if self.jobs.active_case()==cid:raise self._busy(self.jobs.latest_for(cid),cid)
                state=self._case(cid);ref=self._refusal(cid,state)
                if ref:raise ApiError(*ref)
                if not self._ollama()["reachable"]:raise ApiError(503,"OLLAMA_OFFLINE","AI trên máy chưa chạy. Hãy chạy Ollama rồi thử lại.")
                return {"job":self._user_ai_view(jobs.submit_ai(cid,body["idempotency_key"],scan_id=record["scan_id"]))}
            return {"job": jobs.cancel(body["job_id"])}
        except (ValueError, OSError, RuntimeError) as exc:
            raise ApiError(409, "COMMAND_REFUSED", "Không thực hiện được thao tác: " + clean(str(exc), 240)) from exc

    def lab_control(self):
        with self._lab_lock:
            if self._lab_control is None:
                from dacn.commands import open_lab_control
                self._lab_control=open_lab_control(self.config)
            return self._lab_control

    def lab_view(self,cid=None):
        if self._lab_control is not None:return {'mode':'LAB_REAL','configured':True,'validation':'VM_EFFECT_NOT_RUN','actions':self._lab_control.views(cid)}
        from dacn.commands import lab_snapshot
        return lab_snapshot(self.config,cid)

    def watches(self):
        with self._watch_lock:
            if self._watches is None:
                from dacn.watch import WatchManager
                self._watches=WatchManager(self.user_jobs())
            return self._watches

    def watch_views(self):
        if self._watches is None and self._user_jobs is not None:
            with self._user_jobs.store.tx() as db:exists=db.execute("SELECT 1 FROM sqlite_master WHERE name='watch_sessions'").fetchone()
            if exists:self.watches()
        return {"watches":self._watches.all() if self._watches is not None else []}

    def user_job_views(self, job_id=None):
        # No store creation on GET before the first user POST.
        if self._user_jobs is None:
            return {"jobs": []} if job_id is None else {"job": None}
        try:
            return {"jobs": self._user_jobs.all()} if job_id is None else {"job": self._user_jobs.get(job_id)}
        except ValueError as exc:
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy tác vụ.") from exc

    def shutdown(self):
        if self._watches is not None:self._watches.shutdown()
        if self._user_jobs is not None:
            self._user_jobs.shutdown()
        self.jobs.shutdown()

    # ------------------------------------------------------------------ raw readers
    def _cached(self, path: Path, load):
        st = path.stat()
        sig, key = (st.st_mtime_ns, st.st_size), str(path)
        hit = self._cache.get(key)
        if hit and hit[0] == sig:
            return hit[1]
        val = load(path)
        self._cache[key] = (sig, val)
        return val

    def _records(self):
        """(valid scan records newest first, unreadable count)."""
        out, bad = [], 0
        for p in (self.home / "mvp" / "scans").glob("SCAN-*.json"):
            try:
                r = self._cached(p, _small_json)
                if not SCAN_ID.fullmatch(p.stem) or r.get("scan_id") != p.stem or not isinstance(r.get("path"), str):
                    raise ValueError("bad scan record")
                if any(not isinstance(r.get(k), (str, type(None))) for k in _TEXT_FIELDS) or any(
                        not isinstance(_d(m).get("tool_id"), str) for m in _l(r.get("t0_missing"))):
                    raise ValueError("bad field type")   # one damaged record must not break the whole list
                out.append(r)
            except BROKEN:
                bad += 1
        return sorted(out, key=lambda r: (str(r.get("scanned_at")), r["scan_id"]), reverse=True), bad

    def _case(self, case_id: Any) -> Dict[str, Any]:
        """Validated Node C state via case_manager. While the case is being written, only a cached copy is used."""
        if not isinstance(case_id, str) or not CASE_ID.fullmatch(case_id):
            raise ValueError("bad case id")
        path = cm.case_path(self.config.cases_dir, case_id)
        with self._case_io:
            durable = self._user_jobs.latest_for_case(case_id) if self._user_jobs is not None else None
            updating = durable and durable["state"] in ("RUNNING", "STOPPING")
            if updating or self.jobs.active_case() == case_id or Path(str(path) + ".lock").exists():
                hit = self._cache.get(str(path))
                if not hit:
                    raise ValueError("case is being updated")
                return hit[1]
            state = self._cached(path, lambda p: cm.validate_case(cm.read_json(p)))
        if state["case_id"] != case_id:
            raise ValueError("case id mismatch")
        return state

    def _report_paths(self, case_id: Optional[str] = None) -> List[Path]:
        ps = [p for p in (self.home / "reports").glob("CASE-*-v5-*.json")
              if REPORT_STEM.fullmatch(p.stem) and (case_id is None or p.stem.startswith(case_id + "-"))]
        return sorted(ps, key=lambda p: p.stat().st_mtime, reverse=True)

    def _report(self, path: Path) -> Dict[str, Any]:
        from dacn.investigation_reports import read_bound_report
        cid=REPORT_STEM.fullmatch(path.stem).group(1)
        r=read_bound_report(path,self._case(cid))
        return report_view(path.stem,datetime.fromtimestamp(path.stat().st_mtime,timezone.utc).isoformat(),r)

    def _requests(self):
        """(request views, unreadable count). Unreadable requests make K3 refuse (fail-closed)."""
        out, bad = [], 0
        for p in sorted((self.home / "mvp" / "requests").glob("APR-*.json")):
            try:
                r = _small_json(p)
                req, state = r["request"], r["state"]
                rid, exp, case_id = req["request_id"], req["expires_at"], r["block"]["case_id"]
                code = str(r["action_digest"])[:8]
                if not (rid == p.stem and REQ_ID.fullmatch(rid) and CONFIRM.fullmatch(code) and CASE_ID.fullmatch(case_id)):
                    raise ValueError("bad request record")
                live = state == "PENDING" and datetime.fromisoformat(exp) > datetime.now(timezone.utc)
                if state == "PENDING" and not live:
                    state = "EXPIRED"
                applied = state == "APPROVED_USED" and any(_d(x).get("status") == "MOCK_APPLIED" for x in _l(r.get("results")))
                text = REQ_STATE_VI.get(state, "Không rõ")
                if state == "APPROVED_USED":
                    text = "Đang chặn (mô phỏng)" if applied else "Đã duyệt, chưa áp dụng chặn"
                q = {"request_id": rid, "case_id": case_id, "state": clean(state), "state_text": text, "pending": live,
                     "applied": applied, "requester": clean(r.get("requester")), "expires_at": clean(exp),
                     "created_at": clean(req.get("requested_at")), "target": clean(r["block"].get("lab_relative_path"))}
                tail = f"--request {rid} --confirm {code}"
                q["commands"] = [{"label": "Duyệt chặn (mô phỏng)",
                                  "command": f"{self._cli()} prevention approve {tail} --mode mock"}] if live else \
                    [{"label": "Hoàn tác (mô phỏng)", "command": f"{self._cli()} prevention rollback {tail}"}] if applied else []
                out.append(q)
            except BROKEN:
                bad += 1
        return out, bad

    def _cli(self) -> str:
        return f"python -m dacn --home {_ps(self.home)}"

    # ------------------------------------------------------------------ views
    def _file_row(self, r: Dict[str, Any], investigated: set) -> Dict[str, Any]:
        status, case_id = status_of(r), str(r.get("case_id"))
        return {"id": r["scan_id"], "name": clean(ntpath.basename(r["path"]) or r["path"], 120), "status": status,
                "status_text": STATUS_VI[status], "scanned_at": clean(r.get("scanned_at")), "mode": mode_of(r),
                "source": clean(r.get("source")), "case_id": case_id if CASE_ID.fullmatch(case_id) else None,
                "partial": bool(r.get("t0_missing")), "investigated": case_id in investigated}

    def _investigated(self) -> set:
        valid=set()
        for p in self._report_paths():
            try:self._report(p);valid.add(REPORT_STEM.fullmatch(p.stem).group(1))
            except BROKEN:pass
        return valid

    def files(self) -> Dict[str, Any]:
        recs, bad = self._records()
        inv = self._investigated()
        rows = [self._file_row(r, inv) for r in recs]
        if self.replay:
            rows.append({k: self.replay[k] for k in ("id", "name", "status", "status_text", "scanned_at", "mode", "source",
                                                     "case_id", "partial", "investigated", "replay")})
        return {"api_version": API_VERSION, "files": rows, "unreadable": bad,
                "scan_command": {"label": "Quét nhanh một file (thay bằng đường dẫn file của bạn)",
                                 "command": f"{self._cli()} scan --fast --file 'C:\\duong-dan\\file.exe'"},
                "counts": {s: sum(x["status"] == s for x in rows) for s in STATUS_VI}}

    def file(self, file_id: str) -> Dict[str, Any]:
        if self.replay and file_id == self.replay["id"]:
            return {"api_version": API_VERSION, **self.replay}
        r = next((x for x in self._records()[0] if x["scan_id"] == file_id), None) if SCAN_ID.fullmatch(file_id) else None
        if r is None:
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy lần quét này.")
        row = self._file_row(r, self._investigated())
        state, case_error = None, None
        if row["case_id"]:
            try:
                state = self._case(row["case_id"])
                if ntpath.basename(state["target"]["path"]).lower() != ntpath.basename(r["path"]).lower():
                    raise ValueError("scan record and case describe different files")
            except BROKEN:
                state, case_error = None, "Không đọc được hồ sơ của file này, nên thiếu phần giải thích."
        sg = {"items": [], "rest": [], "unexplained": []}
        if state:
            try:
                sg = X.signs(state)
            except BROKEN:   # one damaged evidence entry only loses the explanation, not the page
                case_error = "Một phần hồ sơ của file này bị hỏng, nên thiếu phần giải thích."
        head, step = conclusion(r, row["status"], [s["code"] for s in sg["items"]])
        for it in sg["items"] + sg["rest"]:
            it["values"] = [clean(v, 160) for v in it["values"]]
        sg["unexplained"] = [clean(v, 60) for v in sg["unexplained"]]
        missing = [_d(m).get("tool_id") for m in _l(r.get("t0_missing"))]
        return {"api_version": API_VERSION, **row, "headline": head, "next_step": step,
                "notes": [f"Lần quét này chưa kiểm được: {TOOL_VI.get(t) or clean(t, 60)}." for t in missing],
                "case_error": case_error, "signs": {**sg, "disclaimer": X.DISCLAIMER},
                "prevention": self._prevention_for(r, row, state), "investigation": self._investigation_for(row, state),
                "reports": self._reports_for(row["case_id"]), "technical": technical(r, state),'lab_control':self.lab_view(row['case_id'])}

    def _reports_for(self, case_id: Optional[str]) -> List[Dict[str, Any]]:
        out = []
        for p in self._report_paths(case_id)[:MAX_REPORTS] if case_id else []:
            try:
                out.append(self._report(p))
            except BROKEN:
                out.append({"id": p.stem, "unreadable": True})
        return out

    def _prevention_for(self, r, row, state) -> Dict[str, Any]:
        reqs, bad = self._requests()
        mine = [q for q in reqs if q["case_id"] == row["case_id"]]
        out = {"simulated": True, "requests": mine, "request_command": None, "outside_lab": False, "unreadable": bad}
        if not state or any(q["pending"] or q["applied"] for q in mine):
            return out
        lab = r["lab_root"] if isinstance(r.get("lab_root"), str) else str(self.home / "mvp-lab")

        def norm(p):   # lexical only: the target itself is never touched
            return ntpath.normcase(ntpath.abspath(p))
        if clean(lab, 4000) != lab:   # control / hidden characters never reach a command the user pastes
            out["no_command_reason"] = "Đường dẫn thư mục thử nghiệm có ký tự lạ, nên không tạo lệnh để chép."
            return out
        if '"' in lab:   # PowerShell 5.1 re-quotes native arguments and would split this one
            out["no_command_reason"] = "Đường dẫn thư mục thử nghiệm có dấu nháy kép, nên không tạo lệnh để chép."
            return out
        if len(lab) > 3 or not lab.endswith(":\\"):
            lab = lab.rstrip("\\/")   # a trailing \ would escape PowerShell's closing quote
        if norm(state["target"]["path"]).startswith(norm(lab).rstrip("\\") + "\\"):
            out["request_command"] = {"label": "Yêu cầu chặn file này (mô phỏng)", "command":
                                      f"{self._cli()} prevention request --case {row['case_id']} --lab-root {_ps(lab)}"}
        else:
            out["outside_lab"] = True
        return out

    def _refusal(self, case_id: str, state) -> Optional[tuple]:
        if state is None:
            return 409, "CASE_UNREADABLE", "Không đọc được hồ sơ của file này nên không điều tra được."
        if state.get("lifecycle_status") == "CLOSED":
            return 409, "CASE_CLOSED", "Hồ sơ của file này đã đóng."
        if state.get("target_type") != "FILE" or _d(X.latest(state, "format")).get("format") != "PE":
            return 409, "NOT_A_PE_FILE", "Chỉ điều tra được file chương trình Windows (PE)."
        size = _d(_d(state.get("target_ref")).get("snapshot")).get("size_bytes")
        if not isinstance(size, int) or isinstance(size, bool) or size > TOO_LARGE_BYTES:   # TASK 13A-1 (1c)
            return (409, "FILE_TOO_LARGE", "AI chỉ điều tra file tối đa 8 MiB, vì các bước kiểm tra mà AI dựa vào chưa "
                    "được kiểm chứng trên file lớn hơn.")
        reqs, bad = self._requests()
        if any(q["pending"] and q["case_id"] == case_id for q in reqs):
            return (409, "BLOCK_REQUEST_PENDING", "File này đang có yêu cầu chặn chờ duyệt. Điều tra sẽ cập nhật hồ sơ và "
                    "làm yêu cầu đó mất hiệu lực. Hãy duyệt yêu cầu, hoặc chờ nó hết hạn rồi điều tra.")
        if bad:
            return (409, "REQUESTS_UNREADABLE", "Có yêu cầu chặn không đọc được, nên không chắc file này có yêu cầu đang "
                    "chờ hay không.")
        return None

    def _investigation_for(self, row, state) -> Dict[str, Any]:
        if not row["case_id"]:
            return {"allowed": False, "reason": "Lần quét này không tạo được hồ sơ nên chưa thể điều tra.", "job": None}
        ref, job = self._refusal(row["case_id"], state), self.jobs.latest_for(row["case_id"])
        if self._user_jobs is not None:
            durable=self._user_jobs.latest_for_case(row["case_id"])
            if durable:job=self._user_ai_view(durable)
        return {"allowed": ref is None, "reason": ref[2] if ref else None, "job": self._job_view(job) if job else None}

    @staticmethod
    def _user_ai_view(job):
        state={"COMPLETED":"DONE","PARTIAL":"INCOMPLETE","CANCELLED":"STOPPED"}.get(job["state"],job["state"])
        message={"QUEUED":"AI đang chờ lượt; tác vụ được lưu trên máy.","RUNNING":"AI đang điều tra.","STOPPING":"Đang dừng AI và chờ tiến trình thoát.",
                 "DONE":"AI đã điều tra xong.","INCOMPLETE":"AI có báo cáo cần người xem lại.","STOPPED":"Đã dừng điều tra.",
                 "INTERRUPTED":"Điều tra bị gián đoạn; không tự chạy lại.","FAILED":"Không điều tra được hồ sơ này."}.get(state,state)
        return {"job_id":job["job_id"],"case_id":job["case_id"],"state":state,"message":message,"detail":job["error"],
                "report_id":job.get("report_id"),"elapsed_s":job["elapsed_s"],"timeout_s":900,"started_at":None,"ended_at":None}

    @staticmethod
    def _job_view(job):
        return dict(job, detail=clean(job["detail"], 600))

    def investigate(self, case_id: str) -> Dict[str, Any]:
        """K3, the only write action: start the existing CLI for a case that a scan record already points to."""
        if not CASE_ID.fullmatch(case_id) or not any(r.get("case_id") == case_id for r in self._records()[0]):
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy hồ sơ này.")
        with self._case_io:
            running = self._running()
            if running:
                raise self._busy(running, case_id)
            try:
                state = self._case(case_id)
            except BROKEN:
                state = None
            ref = self._refusal(case_id, state)
            if ref:
                raise ApiError(*ref)
            if not self._ollama()["reachable"]:
                raise ApiError(503, "OLLAMA_OFFLINE", "AI trên máy chưa chạy. Hãy chạy Ollama (lệnh: ollama serve) rồi "
                               "thử lại.")
            try:
                return {"api_version": API_VERSION, "job": self._job_view(self.jobs.start(case_id))}
            except JobBusy as exc:
                raise self._busy(exc.job, case_id) from exc

    def _running(self):
        if self._user_jobs is not None:
            queued=next((j for j in self._user_jobs.all() if j["kind"]=="INVESTIGATE" and j["state"] in ("RUNNING","STOPPING","QUEUED")),None)
            if queued:return self._user_ai_view(queued)
        return next((j for j in reversed(self.jobs.all()) if j["state"] in ("RUNNING", "STOPPING")), None)

    def _busy(self, job, case_id) -> ApiError:
        return ApiError(409, "JOB_RUNNING", "AI đang điều tra file này rồi." if job["case_id"] == case_id else
                        "AI đang điều tra một file khác. Hãy chờ xong rồi thử lại.", job=self._job_view(job))

    def job(self, job_id: str) -> Dict[str, Any]:
        if isinstance(job_id,str) and re.fullmatch(r"UJOB-[a-f0-9]{32}",job_id) and self._user_jobs is not None:
            return {"api_version":API_VERSION,"job":self._user_ai_view(self._user_jobs.get(job_id))}
        j = self.jobs.get(job_id) if JOB_ID.fullmatch(job_id) else None
        if j is None:
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy lượt điều tra này. Có thể dashboard đã khởi động lại.")
        return {"api_version": API_VERSION, "job": self._job_view(j)}

    def prevention(self) -> Dict[str, Any]:
        reqs, bad = self._requests()
        return {"api_version": API_VERSION, "simulated": True, "requests": reqs, "unreadable": bad}

    def activity(self) -> Dict[str, Any]:
        recs, bad = self._records()
        rows = [self._file_row(r, set()) for r in recs]
        by_case: Dict[str, Dict[str, Any]] = {}
        for x in rows:
            by_case.setdefault(x["case_id"], x)
        ev = [{"at": x["scanned_at"], "kind": "SCAN", "text": f"Quét file: {x['status_text']}", "file_id": x["id"],
               "file_name": x["name"], "status": x["status"]} for x in rows]

        def add(at, kind, text, case_id, status=None):
            f = _d(by_case.get(case_id)) if case_id else {}
            ev.append({"at": clean(at), "kind": kind, "text": text, "file_id": f.get("id"), "file_name": f.get("name"),
                       "status": status})
        for p in self._report_paths():
            try:
                v = self._report(p)
                add(v["created_at"], "INVESTIGATION", f"AI điều tra xong: {v['action_text']}", v["case_id"])
            except BROKEN:
                bad += 1
        for j in self.jobs.all():
            if j["state"] in ("FAILED", "TIMEOUT", "STOPPED"):
                add(j["ended_at"], "INVESTIGATION", j["message"], j["case_id"], ERROR)
        bad += self._journal_events({q["request_id"]: q["case_id"] for q in self._requests()[0]}, add)
        ev.sort(key=lambda e: str(e["at"]), reverse=True)
        return {"api_version": API_VERSION, "events": ev[:MAX_EVENTS], "total": len(ev), "unreadable": bad}

    def _journal_events(self, req_case, add) -> int:
        try:
            lines = (self.home / "mvp" / "journal.jsonl").read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return 0
        except (OSError, ValueError):
            return 1
        bad = 0
        for line in filter(str.strip, lines):
            try:
                j = json.loads(line)
                op, case_id = j.get("op"), j.get("case_id") or req_case.get(str(j.get("request_id")))
            except BROKEN:
                bad += 1
                continue
            if op == "request":
                text = f"Có yêu cầu chặn từ {'AI' if j.get('requester') == 'AGENT' else 'người dùng'}, chờ duyệt"
            elif op == "approve+execute":
                text = "Đã duyệt và chặn (mô phỏng)" if "MOCK_APPLIED" in _l(j.get("statuses")) else \
                    "Đã duyệt, chưa áp dụng chặn"
            elif op == "approve":
                text = "Yêu cầu chặn bị từ chối khi duyệt"
            elif op == "rollback":
                text = "Đã hoàn tác chặn (mô phỏng)" if j.get("status") in ("MOCK_ROLLED_BACK", "NOTHING_APPLIED") else \
                    "Hoàn tác không thành công"
            else:
                continue
            add(j.get("at"), "PREVENTION", text, case_id if isinstance(case_id, str) else None)
        return bad

    def health(self) -> Dict[str, Any]:
        running = self._running()
        return {"api_version": API_VERSION, "ok": True, "home": clean(self.home, 1000), "home_exists": self.home.is_dir(),
                "ollama": self._ollama(), "unreadable": self._records()[1],
                "running_job": self._job_view(running) if running else None, "prevention_mode": "MOCK"}
