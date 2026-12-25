"""TASK 12 K2: existing data (scan records, Node C, v5.2 reports, requests, journal) -> JSON views. Read-only.

Contract: docs/DASHBOARD_API_V1.md. Every id from the browser is matched against a fixed pattern AND an existing
record; no browser value is ever used as a path. Text that comes from files or the SLM goes through `views.clean`;
the UI renders it with textContent only."""
from __future__ import annotations

import json
import math
import ntpath
import os
import re
import socket
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import case_manager as cm
import dacn.investigation_reports as _ir
from . import explain_file as XF, explain_vi as X
from .jobs import JobBusy, JobManager
from .views import (AI_DOWN_TEXT, ATTENTION, ERROR, INV_STATE_VI, NO_ALERT, STATUS_VI, ai_did_not_run, ai_down_conclusion, as_dict as _d, as_list as _l, clean, conclusion, mode_of,
                    report_view, status_of, technical)

API_VERSION = "dashboard-api-v1"
SCAN_ID = re.compile(r"SCAN-[0-9a-f]{16}")
CASE_ID = re.compile(r"CASE-[0-9a-f]{32}")
JOB_ID = re.compile(r"JOB-[0-9a-f]{16}")
REQ_ID = re.compile(r"APR-[A-Za-z0-9-]{1,80}")
REPORT_STEM = re.compile(r"(CASE-[0-9a-f]{32})-v5-[0-9a-f]{8}")
CONFIRM = re.compile(r"[0-9a-f]{8}")
MAX_SMALL_JSON = 1024 * 1024
TOO_LARGE_BYTES = 16 * 1024 * 1024   # TASK 24: same budget as investigation_v4 for the default detector (core not imported)
CODE_VIEW_MAX_BYTES = 8 * 1024 * 1024   # TASK 24: "Xem sâu" keeps its own 8 MiB (= code_view_tool.MAX_TARGET_BYTES)
LARGE_NOTE_BYTES = 8 * 1024 * 1024   # TASK 24: analysed files above this get a plain note (measured separately)
LARGE_NOTE_VI = ("File lớn hơn 8 MiB: bộ phát hiện mới được đo riêng trên ít file cỡ này, nên kết quả kém chắc chắn "
                 "hơn so với file nhỏ.")
_TEXT_FIELDS = ("detector_verdict", "effective_action", "triage_status", "scan_mode", "case_id", "lab_root")
MAX_REPORTS, MAX_EVENTS = 10, 500
_UNSET = object()
BROKEN = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError)
TOOL_VI = {"static.pe_structure": "cấu trúc file", "static.pe_imports_table": "danh sách chức năng khai báo",
           "static.pe_strings": "chữ trong file", "static.signature": "chữ ký số",
           "static.version_info": "thông tin phiên bản", "context.file_location": "vị trí file và dấu tải từ Internet"}
REQ_STATE_VI = {"PENDING": "Đang chờ duyệt", "EXPIRED": "Yêu cầu đã hết hạn", "ROLLED_BACK": "Đã hoàn tác",
                "REJECTED_BY_D8": "Bị từ chối khi duyệt", "RESTORED": "Đã khôi phục file",
                "FAILED": "Không cách ly được, file vẫn ở chỗ cũ",
                "MANUAL_CHECK_REQUIRED": "Cần kiểm tra bằng tay (trạng thái file không chắc chắn)",
                "PURGED": "Đã xóa vĩnh viễn khỏi kho cách ly"}
# TASK 22 code view ("Xem sâu")
CODE_VIEW_STATES = ("NONE", "RUNNING", "DONE", "NOT_AVAILABLE", "TIMEOUT", "TOO_LARGE", "UNSUPPORTED", "FAILED")
CODE_VIEW_STATE_VI = {"NONE": "Chưa xem sâu file này.", "RUNNING": "Đang đọc mã (thường 1 đến 4 phút)…",
                      "DONE": "Đã đọc xong mã.", "NOT_AVAILABLE": "Máy này chưa cài công cụ đọc mã (REA/Ghidra).",
                      "TIMEOUT": "Quá 240 giây nên đã dừng. File có thể quá lớn hoặc quá phức tạp để đọc trong giới hạn.",
                      "TOO_LARGE": "Chỉ xem sâu được file tối đa 8 MiB.",
                      "UNSUPPORTED": "Công cụ đọc mã không hỗ trợ loại file này.",
                      "FAILED": "Không đọc được mã của file này."}
# TASK 22D: plain text for a refused code view whose source file cannot be opened (the fail-closed refusal itself is
# unchanged; the reason code stays in the stored status row and is returned as status.reason_code).
CODE_VIEW_TARGET_GONE_VI = ("File gốc không còn ở vị trí lúc quét (đã bị xóa hoặc di chuyển). "
                            "Hãy quét lại file rồi bấm Xem sâu.")
CODE_VIEW_TARGET_UNREADABLE_VI = ("Không mở được file gốc (có thể đang bị chương trình khác khóa hoặc không đủ quyền). "
                                  "Hãy thử lại sau.")
CODE_GROUP_VI = {"NETWORK": "Mạng", "REGISTRY_WRITE": "Ghi registry", "PROCESS_OPEN": "Mở tiến trình khác",
                 "PROCESS_MEMORY_WRITE": "Ghi bộ nhớ tiến trình khác", "REMOTE_THREAD": "Tạo luồng trong tiến trình khác",
                 "PROCESS_CREATE": "Chạy chương trình", "FILE_WRITE": "Ghi/xóa file", "DYNAMIC_RESOLVE": "Nạp hàm lúc chạy",
                 "SERVICE": "Dịch vụ Windows", "KEYBOARD_HOOK": "Theo dõi bàn phím", "MEMORY_EXEC": "Cấp/đổi quyền bộ nhớ",
                 "CRYPTO": "Mã hóa", "URL": "Địa chỉ web", "IP": "Địa chỉ IP", "RUN_KEY": "Khóa tự chạy (Run)",
                 "SYSTEM_PATH": "Thư mục hệ thống"}


# TASK 22E: plain reason for a FAILED code view, matched on the stored code (first match wins). Display only.
CODE_VIEW_REASON_VI = (
    ("TARGET_CHANGED", "file đã bị sửa sau lần quét, hãy quét lại file"),
    ("resource_constraint", "máy không đủ bộ nhớ hoặc tài nguyên cho công cụ đọc mã"),
    ("BUDGET_EXCEEDED", "vượt giới hạn bộ nhớ hoặc dung lượng cho phép"),
    ("CLEANUP_INCOMPLETE", "không dọn được thư mục làm việc tạm"),
    ("dashboard đã tắt", "dashboard đã tắt khi đang xem sâu"),
    ("CANCELLED", "đã bị hủy"),
    ("POLICY_DENIED", "chính sách an toàn không cho phép chạy"),
    ("PROVIDER_MISMATCH", "công cụ đọc mã trên máy khác với bản đã kiểm"),
    ("TOOL_DISABLED", "công cụ đọc mã đang bị tắt"),
    ("SCHEMA_INVALID", "kết quả của công cụ đọc mã không hợp lệ"),
    ("BAD_OUTPUT", "kết quả của công cụ đọc mã không hợp lệ"),
    ("CASE_REVISION_STALE", "hồ sơ quét vừa thay đổi, hãy thử lại"),
)
CODE_VIEW_REASON_OTHER_VI = "công cụ đọc mã (REA/Ghidra) gặp lỗi khi chạy"


def _code_view_plain_error(status: Dict[str, Any], source_path: Any) -> Dict[str, Any]:
    """FAILED code views in plain Vietnamese; the stored code moves to status.reason_code (the stored row is
    unchanged). Display only: nothing is retried or allowed.
    TASK 22D: the source file could not be opened (TARGET_IDENTITY_UNAVAILABLE).
    TASK 22E: any other failure -> "Lần Xem sâu trước bị lỗi (<plain reason>). ...". """
    if status.get("state") != "FAILED":
        return status
    code = status.get("error") or ""
    status["reason_code"], status["error"] = code or None, None
    if "TARGET_IDENTITY_UNAVAILABLE" in code:
        try:
            gone = not os.path.isfile(str(source_path or ""))
        except BROKEN:
            gone = True
        status["text"] = CODE_VIEW_TARGET_GONE_VI if gone else CODE_VIEW_TARGET_UNREADABLE_VI
        return status
    reason = next((vi for key, vi in CODE_VIEW_REASON_VI if key in code), CODE_VIEW_REASON_OTHER_VI)
    status["text"] = f"Lần Xem sâu trước bị lỗi ({reason}). Bấm “Xem sâu lại” để chạy lại."
    return status


def _code_view_dto(v) -> Dict[str, Any]:
    """Committed code-view-output-v1 -> what the page shows. File-derived text is clipped and shown as text only."""
    v = _d(v)
    group = lambda g: CODE_GROUP_VI.get(g, clean(g, 40))
    funcs = []
    for f in _l(v.get("functions"))[:8]:
        f = _d(f)
        code = _d(f.get("code"))
        funcs.append({"id": clean(f.get("id"), 4), "name": clean(f.get("name"), 130), "address": clean(f.get("address"), 64),
                      "size_bytes": f.get("size_bytes") if isinstance(f.get("size_bytes"), int) and f.get("size_bytes") > 0 else None,
                      "apis": [{"name": clean(_d(a).get("name"), 200), "group": group(_d(a).get("group"))} for a in _l(f.get("apis"))[:60]],
                      "strings": [{"value": clean(_d(s).get("value"), 210), "groups": [group(g) for g in _l(_d(s).get("groups"))[:4]]}
                                  for s in _l(f.get("strings"))[:30]],
                      "other_calls": [clean(x, 130) for x in _l(f.get("other_calls"))[:30]],
                      "callers": [clean(x, 130) for x in _l(f.get("callers"))[:30]],
                      "code_kind": "PSEUDO_C" if code.get("kind") == "PSEUDO_C" else "IL_CALLS",
                      "code": "\n".join(clean(line.replace("\t", "    "), 300) or "" for line in str(code.get("text") or "")[:8000].splitlines()[:400]), "truncated": code.get("truncated") is True,
                      "signals": f.get("signals") if isinstance(f.get("signals"), int) else 0})
    chains = [{"function_id": clean(_d(c).get("function_id"), 4), "text": clean(_d(c).get("text_vi"), 300),
               "scope": "Trong cùng hàm" if _d(c).get("scope") == "FUNCTION" else "Qua hàm mà nó gọi",
               "evidence": [clean(x, 130) for x in _l(_d(c).get("evidence"))[:8]]} for c in _l(v.get("chains"))[:24]]
    timings = _d(v.get("timings"))
    return {"status": clean(v.get("status"), 20), "target_kind": "NET" if v.get("target_kind") == "MANAGED" else "NATIVE",
            "functions": funcs, "chains": chains, "partial": v.get("partial") is True,
            "candidates_total": v.get("candidates_total") if isinstance(v.get("candidates_total"), int) else 0,
            # TASK 22E: v2 only; None for v1 records and unreadable section tables (then no "no machine code" text)
            "code_sections": v.get("code_sections") if type(v.get("code_sections")) is int and v.get("code_sections") >= 0 else None,
            "total_s": timings.get("total_s") if isinstance(timings.get("total_s"), (int, float)) else None,
            "rea_version": clean(_d(v.get("provider")).get("rea_version"), 40),
            "ghidra_version": clean(_d(v.get("provider")).get("ghidra_version"), 40)}


RETENTION_INTERVAL_S = 3600   # TASK 20: auto purge at dashboard start, then hourly while it runs (no service)
QACT_RE = re.compile(r"QACT-[0-9a-f]{32}")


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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise OSError("Ollama redirects are forbidden")


def ollama_state() -> Dict[str, Any]:
    """Query local loopback Ollama /api/tags (no inference, no proxy, no redirect)."""
    from agent.config import AgentConfig
    try:
        cfg = AgentConfig.from_env()
        u = urlsplit(cfg.ollama_host)
        port = u.port
        if not cfg.is_local_loopback() or (port is not None and not 1 <= port <= 65535):
            raise ValueError("Ollama host must be a valid local loopback address")
    except (ValueError, TypeError) as exc:
        return {
            "reachable": False,
            "model_ready": False,
            "model": clean(os.environ.get("DACN_AGENT_MODEL") or None),
            "config_error": clean(str(exc), 240),
        }
    reachable, model_ready = False, False
    req = urllib.request.Request(cfg.ollama_host.rstrip("/") + "/api/tags", method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=1.0) as resp:
            reachable = True
            raw = resp.read(MAX_SMALL_JSON + 1)
            if len(raw) <= MAX_SMALL_JSON:
                data = json.loads(raw.decode("utf-8"))
                models = data.get("models") if isinstance(data, dict) else None
                if isinstance(models, list):
                    model_ready = any(
                        isinstance(m, dict) and (m.get("name") == cfg.model or m.get("model") == cfg.model)
                        for m in models
                    )
    except urllib.error.HTTPError:
        reachable = True
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        pass
    return {"reachable": reachable, "model_ready": model_ready, "model": clean(cfg.model)}


class Api:
    def __init__(self, config, jobs: Optional[JobManager] = None, *, ollama=ollama_state, replay=None):
        self.replay = replay   # TASK 12C: opt-in illustrative case (dict from replay.load) or None
        self.config, self.home = config, Path(config.home)
        self.native_confirmer = None   # None = real native dialog (dacn.commands.native_confirm); tests inject a fake
        self.jobs = jobs or JobManager(self.home)
        self._ollama = ollama
        self._cache: Dict[str, Any] = {}
        # On Windows an open reader makes Node C's atomic replace fail, so a case is never read while its job runs.
        self._case_io = threading.RLock()
        self._code_view_lock = threading.Lock()   # TASK 22: one code view at a time
        self._code_view_thread, self._code_view_cid = None, None
        self._file_chat, self._file_chat_lock = None, threading.Lock()   # TASK 28: research chat, off by default
        self._user_jobs = None
        self._watches = None
        self._watch_lock = threading.Lock()
        self._user_jobs_lock = threading.Lock()
        self._lab_control=None
        self._lab_lock=threading.Lock()
        self._retention_stop = threading.Event()
        self._retention_thread = None
        self._retention_last_skipped = None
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
        allowed.update({"quarantine_request": {"case_id"}, "quarantine_approve": {"request_id", "confirm"},
                        "quarantine_restore": {"request_id", "confirm"}, "quarantine_delete": {"request_id"},
                        "quarantine_retention": {"days"}, "code_view": {"scan_id"},
                        "chat_setting": {"enabled", "accepted_warning"}, "chat_ask": {"scan_id", "question"},
                        "chat_deeper": {"scan_id"}, "chat_retry_code": {"scan_id"}, "chat_cancel": {"scan_id"}, "chat_feedback": {"scan_id", "turn_id", "rating", "comment"}})
        allowed.update({"lab_request":{"case_id","action","idempotency_key","restores_receipt_id"},
                        "lab_perform":{"action_id"},"lab_recovery":{"action_id"},"lab_deliver":{"receipt_id"}})
        if operation in ("scans_delete", "jobs_clear"):
            return self._delete_command(operation, body)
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
            if operation.startswith("quarantine_"):
                return self._quarantine_command(operation, body)
            if operation == "code_view":
                return {"code_view": self.code_view_start(body["scan_id"])}
            if operation.startswith("chat_"):
                return self._chat_command(operation, body)
            if operation in ("scan", "watch_start") and body.get("mode") == "FULL":
                # TASK 15B E-04: refuse AI work up front (like the AI button) instead of queuing a job
                # whose AI step must fail; FAST work never depends on Ollama.
                self._require_ollama()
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
                if self.code_view_case()==cid:raise ApiError(409,"CODE_VIEW_RUNNING","File này đang được xem sâu. Hãy chờ xong rồi nhờ AI điều tra.")
                state=self._case(cid);ref=self._refusal(cid,state)
                if ref:raise ApiError(*ref)
                self._require_ollama()
                with self._case_io:   # TASK 28: the chat checks and starts under the same lock
                    self._not_in_chat(cid)
                    return {"job":self._user_ai_view(jobs.submit_ai(cid,body["idempotency_key"],scan_id=record["scan_id"]))}
            return {"job": jobs.cancel(body["job_id"])}
        except (ValueError, OSError, RuntimeError) as exc:
            raise ApiError(409, "COMMAND_REFUSED", "Không thực hiện được thao tác: " + clean(str(exc), 240)) from exc

    DELETE_IDS_PER_REQUEST = 100   # also keeps the JSON body under the 4 KiB command limit

    def _delete_command(self, operation, body):
        """TASK 18A: delete scan results / clear finished jobs. Ids are validated here (400), refusals come per item."""
        from dacn.commands import DeleteRefused, clear_finished_jobs, delete_scans
        if operation == "jobs_clear":
            if body != {}:
                raise ApiError(400, "BAD_COMMAND", "Tham số thao tác không hợp lệ.")
            return {"jobs_removed": clear_finished_jobs(self.config)}
        if not isinstance(body, dict) or set(body) not in ({"scan_ids"}, {"all"}):
            raise ApiError(400, "BAD_COMMAND", "Tham số thao tác không hợp lệ.")
        ids = body.get("scan_ids")
        if "all" in body:
            if body["all"] is not True:
                raise ApiError(400, "BAD_COMMAND", "Tham số thao tác không hợp lệ.")
        elif (not isinstance(ids, list) or not 1 <= len(ids) <= self.DELETE_IDS_PER_REQUEST
              or not all(isinstance(x, str) and SCAN_ID.fullmatch(x) for x in ids)):
            raise ApiError(400, "BAD_SCAN_ID", "Mã kết quả không hợp lệ.")
        active = {c for c in (self.jobs.active_case(), self.code_view_case(), self.file_chat_case()) if c}
        try:
            return delete_scans(self.config, ids, all="all" in body, busy_cases=active)
        except DeleteRefused as exc:
            if str(exc) == "BAD_ID":
                raise ApiError(400, "BAD_SCAN_ID", "Mã kết quả không hợp lệ.") from exc
            raise ApiError(409, "COMMAND_REFUSED", "Không xóa được: " + clean(str(exc), 240)) from exc
        except (OSError, ValueError, RuntimeError) as exc:
            raise ApiError(409, "COMMAND_REFUSED", "Không xóa được: " + clean(str(exc), 240)) from exc

    def _quarantine_command(self, operation, body):
        """TASK 15C. The dashboard user clicks and types the confirm code; D8 records the OS account running this
        server (LocalOsAuthenticator) as approver. An Agent never reaches this path. Effects live in dacn.commands."""
        from dacn.commands import QuarantineRefused, quarantine_confirm, quarantine_request, quarantine_restore
        if operation == "quarantine_retention":   # TASK 20: validated here (400) and again in mvp.set_retention
            from dacn.commands import set_quarantine_retention
            days = body["days"]
            if type(days) is not int or not 1 <= days <= 365:
                raise ApiError(400, "BAD_RETENTION", "Số ngày giữ file cách ly phải là số nguyên từ 1 đến 365.")
            try:
                return {"retention": set_quarantine_retention(self.config, days)}
            except QuarantineRefused as exc:
                raise ApiError(409, "QUARANTINE_REFUSED", "Không lưu được: " + clean(str(exc), 240)) from exc
        if operation == "quarantine_delete":   # TASK 20 "Xóa vĩnh viễn": the dashboard modal is the confirmation
            from dacn.commands import quarantine_delete
            rid = body["request_id"]
            if not isinstance(rid, str) or not REQ_ID.fullmatch(rid):
                raise ApiError(400, "BAD_COMMAND", "Mã yêu cầu không hợp lệ.")
            if not (self.home / "mvp" / "requests" / f"{rid}.json").is_file():
                raise ApiError(404, "NOT_FOUND", "Không tìm thấy yêu cầu cách ly này.")
            try:
                return {"quarantine": quarantine_delete(self.config, rid)}
            except QuarantineRefused as exc:
                raise ApiError(409, "QUARANTINE_REFUSED", "Không xóa được: " + clean(str(exc), 240)) from exc
        if operation == "quarantine_request":
            cid = body["case_id"]
            if not isinstance(cid, str) or not CASE_ID.fullmatch(cid) or not any(r.get("case_id") == cid for r in self._records()[0]):
                raise ApiError(404, "NOT_FOUND", "Không tìm thấy hồ sơ này.")
            def free():
                if (self.jobs.active_case() == cid or self.code_view_case() == cid
                        or any(q["pending"] and q["case_id"] == cid for q in self._requests()[0])):
                    raise ApiError(409, "BUSY", "File này đang có tác vụ hoặc yêu cầu khác chờ xử lý.")

            def create():
                # TASK 28: the user's request goes before a question of the research chat, which is ended first. A request is bound to the
                # revision of the case, so whatever may write to the case checks and starts under these locks.
                with self.file_chat().hold(cid), self._code_view_lock, self._case_io:
                    free()
                    return quarantine_request(self.config, cid)
            free()                                           # a request that cannot be made does not end a question
            try:
                return {"quarantine": self._chat(create)}
            except QuarantineRefused as exc:
                raise ApiError(409, "QUARANTINE_REFUSED", "Không tạo được yêu cầu cách ly: " + clean(str(exc), 240)) from exc
        rid, code = body["request_id"], body["confirm"]
        if not isinstance(rid, str) or not REQ_ID.fullmatch(rid) or not isinstance(code, str) or not CONFIRM.fullmatch(code):
            raise ApiError(400, "BAD_COMMAND", "Mã yêu cầu hoặc mã xác nhận không hợp lệ.")
        try:
            if operation == "quarantine_approve":
                return {"quarantine": quarantine_confirm(self.config, rid, code, confirmer=self.native_confirmer)}
            return {"quarantine": quarantine_restore(self.config, rid, code, confirmer=self.native_confirmer)}
        except QuarantineRefused as exc:
            raise ApiError(409, "QUARANTINE_REFUSED", "Không thực hiện được: " + clean(str(exc), 240)) from exc

    # ------------------------------------------------------------- TASK 20 retention
    def _retention(self) -> Dict[str, Any]:
        """{"days", "default"} or {"days": None, "error"} when the stored setting is unreadable (auto purge skips)."""
        from dacn.commands import QuarantineRefused, quarantine_retention
        try:
            return dict(quarantine_retention(self.config), error=None)
        except QuarantineRefused:
            return {"days": None, "default": False, "error": "Không đọc được cài đặt số ngày giữ; chưa tự xóa file nào."}

    def run_retention(self, now: Optional[datetime] = None) -> Dict[str, Any]:
        """One auto purge pass. Purges are journalled by mvp; skipped items are reported (journal when the set changes,
        so an hourly pass does not repeat the same line)."""
        from dacn.commands import journal_retention_run, purge_expired_quarantine
        out = purge_expired_quarantine(self.config, now=now)
        sig = json.dumps([out["skipped"], [e.get("request_id") for e in out["errors"]]], sort_keys=True)
        if (out["skipped"] or out["errors"]) and sig != self._retention_last_skipped:
            try:
                journal_retention_run(self.config, out)
            except OSError:
                pass
            for x in out["skipped"]:
                print(f"dacn retention: skipped {x['request_id']} ({x['reason']})", file=sys.stderr)
        self._retention_last_skipped = sig
        return out

    def start_retention(self, interval_s: float = RETENTION_INTERVAL_S) -> None:
        def loop():
            while True:
                try:
                    self.run_retention()
                except Exception as exc:   # noqa: BLE001  never kill the dashboard; retried next pass
                    print(f"dacn retention error: {type(exc).__name__}: {exc}", file=sys.stderr)
                if self._retention_stop.wait(interval_s):
                    return
        if self._retention_thread is None:
            self._retention_thread = threading.Thread(target=loop, name="dacn-retention", daemon=True)
            self._retention_thread.start()

    @staticmethod
    def _auto_delete(qat: Any, days: Optional[int], now: datetime) -> Dict[str, Any]:
        try:
            t = datetime.fromisoformat(qat) if isinstance(qat, str) else None
        except ValueError:
            t = None
        if t is not None and t.tzinfo is None:
            t = None
        if days is None:
            return {"auto_delete_in_days": None, "auto_delete_text": "Chưa tự xóa (cài đặt số ngày giữ bị lỗi)"}
        if t is None:
            return {"auto_delete_in_days": None, "auto_delete_text": "Không rõ ngày cách ly nên sẽ không tự xóa"}
        if t > now:
            return {"auto_delete_in_days": None, "auto_delete_text": "Ngày cách ly ở tương lai nên sẽ không tự xóa"}
        left = math.ceil((t + timedelta(days=days) - now) / timedelta(days=1))
        if left <= 0:
            return {"auto_delete_in_days": 0, "auto_delete_text": "Tự xóa hôm nay"}
        return {"auto_delete_in_days": left, "auto_delete_text": f"Tự xóa sau {left} ngày"}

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
            from dacn.watch import WatchManager
            return {"watches": WatchManager.snapshots(self._user_jobs)}
        return {"watches":self._watches.all() if self._watches is not None else []}

    def user_job_views(self, job_id=None):
        # No store creation on GET before the first user POST.
        if self._user_jobs is None:
            return {"jobs": []} if job_id is None else {"job": None}
        try:
            return {"jobs": self._user_jobs.all()} if job_id is None else {"job": self._user_jobs.get(job_id)}
        except ValueError as exc:
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy tác vụ.") from exc

    # ------------------------------------------------------------- TASK 22 code view ("Xem sâu")
    def code_view_case(self) -> Optional[str]:
        """Case whose code view runs now in this server (one at a time), or None."""
        th = getattr(self, "_code_view_thread", None)
        return getattr(self, "_code_view_cid", None) if th is not None and th.is_alive() else None

    def _scan_case(self, scan_id: Any) -> tuple:
        if not isinstance(scan_id, str) or not SCAN_ID.fullmatch(scan_id):
            raise ApiError(400, "BAD_SCAN_ID", "Mã kết quả không hợp lệ.")
        r = next((x for x in self._records()[0] if x["scan_id"] == scan_id), None)
        cid = r.get("case_id") if r else None
        if r is None or not isinstance(cid, str) or not CASE_ID.fullmatch(cid):
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy lần quét này hoặc nó không có hồ sơ.")
        return r, cid

    def code_view_start(self, scan_id: Any) -> Dict[str, Any]:
        """Start the code view of one scanned file in the background. Never during an AI job or a pending request
        on the same file, because the view adds evidence to its case (new revision)."""
        from dacn.commands import code_view_run
        _, cid = self._scan_case(scan_id)
        with self._code_view_lock:
            running = self.code_view_case()
            if running == cid:
                return self.code_view(scan_id)["status"]
            if running:
                raise ApiError(409, "CODE_VIEW_BUSY", "Đang xem sâu một file khác. Mỗi lần chỉ xem sâu một file.")
            durable = self._user_jobs.latest_for_case(cid) if self._user_jobs is not None else None
            if self.jobs.active_case() == cid or (durable and durable["state"] in ("QUEUED", "RUNNING", "STOPPING")):
                raise ApiError(409, "AI_RUNNING", "AI đang điều tra file này. Hãy chờ xong rồi xem sâu.")
            self._not_in_chat(cid)
            try:
                state = self._case(cid)
            except BROKEN:
                state = None
            ref = self._refusal(cid, state)
            if ref:
                code, msg = ref[1], ref[2]
                if code == "FILE_TOO_LARGE":
                    msg = "Chỉ xem sâu được file tối đa 8 MiB."
                elif code == "BLOCK_REQUEST_PENDING":
                    msg = "File này đang có yêu cầu chờ duyệt. Hãy xử lý yêu cầu đó trước khi xem sâu."
                raise ApiError(409, code, msg.replace("điều tra", "xem sâu"))
            size = _d(_d(_d(state).get("target_ref")).get("snapshot")).get("size_bytes") if state else None
            if type(size) is not int or size > CODE_VIEW_MAX_BYTES:   # TASK 24: analysis is 16 MiB, code view 8 MiB
                raise ApiError(409, "FILE_TOO_LARGE", "Chỉ xem sâu được file tối đa 8 MiB.")
            self._code_view_cid = cid
            self._code_view_thread = threading.Thread(target=code_view_run, args=(self.config, cid),
                                                      name="dacn-code-view", daemon=True)
            self._code_view_thread.start()
        return {"state": "RUNNING", "started_at": None, "error": None, "duration_s": None}

    def code_view(self, scan_id: Any) -> Dict[str, Any]:
        from dacn.commands import code_view_committed, code_view_status
        r, cid = self._scan_case(scan_id)
        row = code_view_status(self.config, cid) or {"state": "NONE"}
        status = {k: row.get(k) for k in ("state", "started_at", "finished_at", "duration_s")}
        status["error"] = clean(row.get("error") or "", 240) or None
        if status["state"] == "RUNNING" and self.code_view_case() != cid:
            status.update(state="FAILED", error="Bị gián đoạn: dashboard đã tắt khi đang xem sâu.")
        if status["state"] not in CODE_VIEW_STATES:
            status["state"] = "FAILED"
        status["text"] = CODE_VIEW_STATE_VI[status["state"]]
        _code_view_plain_error(status, r.get("path"))
        view = None
        if status["state"] != "RUNNING":
            try:
                found = code_view_committed(self._case(cid))
            except BROKEN:
                found = None
            view = _code_view_dto(found["value"]) if found else None
        return {"api_version": API_VERSION, "scan_id": scan_id, "name": ntpath.basename(str(r.get("path") or "")),
                "status": status, "view": view}

    def shutdown(self):
        self._retention_stop.set()
        if self._watches is not None:self._watches.shutdown()
        if self._user_jobs is not None:
            self._user_jobs.shutdown()
        if self._file_chat is not None:
            self._file_chat.shutdown()
        self.jobs.shutdown()

    # ------------------------------------------------------------------ TASK 28: research chat about one scanned file
    def file_chat(self):
        with self._file_chat_lock:
            if self._file_chat is None:
                from dacn.commands import file_chat
                self._file_chat = file_chat(self.config)
            return self._file_chat

    def file_chat_case(self) -> Optional[str]:
        """Case with a question that runs now, or None."""
        return self._file_chat.running_case() if self._file_chat is not None else None

    def _not_in_chat(self, case_id: str) -> None:
        if self.file_chat_case() == case_id:
            raise ApiError(409, "CHAT_RUNNING", "AI đang trả lời một câu hỏi về file này. Hãy chờ xong, hoặc bấm «Dừng câu hỏi» ở phần Trợ lý AI của file.")

    def _chat(self, fn, *args):
        from dacn.commands import file_chat_refused
        try:
            return fn(*args)
        except file_chat_refused() as exc:
            status = {"NO_TURN": 404, "BAD_QUESTION": 400, "BAD_FEEDBACK": 400}.get(exc.code, 409)
            raise ApiError(status, exc.code, clean(str(exc), 400)) from exc

    def file_chat_setting(self) -> Dict[str, Any]:
        return {"api_version": API_VERSION, "research_chat": self.file_chat().setting()}

    def _chat_command(self, operation, body):
        chat = self.file_chat()
        if operation == "chat_setting":
            if type(body["enabled"]) is not bool or not isinstance(body["accepted_warning"], (str, type(None))):
                raise ApiError(400, "BAD_COMMAND", "Tham số thao tác không hợp lệ.")
            return {"research_chat": self._chat(chat.set_setting, body["enabled"], body["accepted_warning"])}
        self._chat(chat.need_on)   # everything else is refused while the module is off, before any record is read
        r, cid = self._scan_case(body["scan_id"])
        if operation == "chat_cancel":
            return {"job": self._chat(chat.cancel, cid)}
        if operation == "chat_retry_code":
            return {"code": self._chat(chat.retry_code, cid)}
        if operation == "chat_feedback":
            if any(not isinstance(body[k], str) for k in ("turn_id", "rating", "comment")):
                raise ApiError(400, "BAD_COMMAND", "Tham số thao tác không hợp lệ.")
            return {"feedback": self._chat(chat.feedback, cid, body["turn_id"], body["rating"], body["comment"])}
        deeper = operation == "chat_deeper"
        question = self._chat(chat.last_question, cid) if deeper else body["question"]
        with self._code_view_lock, self._case_io:   # the other two readers of a case check and start under these locks
            stored = self._chat_ready(r, cid)
            return {"job": self._chat(chat.ask, cid, question, stored, deeper)}

    def _chat_ready(self, r, cid: str) -> str:
        """Raises when no question can be asked now. -> "" or the reason why only stored evidence may be used."""
        if self.code_view_case() == cid:
            raise ApiError(409, "CODE_VIEW_RUNNING", "File này đang được xem sâu. Hãy chờ xong rồi hỏi.")
        durable = self._user_jobs.latest_for_case(cid) if self._user_jobs is not None else None
        if self.jobs.active_case() == cid or (durable and durable["state"] in ("QUEUED", "RUNNING", "STOPPING")):
            raise ApiError(409, "AI_RUNNING", "AI đang điều tra file này. Hãy chờ xong rồi hỏi.")
        try:
            state = self._case(cid)
        except BROKEN:
            state = None
        ref = self._refusal(cid, state)
        if any(q.get("kind") == "QUARANTINE" and q["applied"] and q["case_id"] == cid for q in self._requests()[0]):
            return "QUARANTINED"
        if ref and ref[1] in ("CASE_CLOSED", "BLOCK_REQUEST_PENDING", "REQUESTS_UNREADABLE"):
            return ref[1]
        if ref:
            raise ApiError(ref[0], ref[1], {"NOT_A_PE_FILE": "Chỉ hỏi được về file chương trình Windows (PE).",
                                            "FILE_TOO_LARGE": "Chỉ hỏi được về file tối đa 16 MiB."}.get(ref[1], "Không đọc được hồ sơ của file này nên không hỏi được."))
        verdict = _d(X.latest(state, "static.pe_malware_prediction")).get("predicted_label")
        path = _d(_d(state.get("target_ref")).get("observed")).get("path")
        same = os.path.normcase(str(path)) == os.path.normcase(str(r.get("path"))) and str(verdict).lower() == str(r.get("detector_verdict") or verdict).lower()
        return "" if same else "CASE_CHANGED"

    def file_chat_view(self, scan_id: Any) -> Dict[str, Any]:
        """The conversation about one scan, with the progress of a question that runs, and whether another one can be asked."""
        chat = self.file_chat()
        self._chat(chat.need_on)
        r, cid = self._scan_case(scan_id)
        out, busy, can = self._chat(chat.conversation, cid), chat.running_case(), {"allowed": True, "code": None, "text": None}
        try:
            if busy:
                raise ApiError(409, "CHAT_RUNNING" if busy == cid else "CHAT_BUSY", "AI đang trả lời một câu hỏi " + ("về file này." if busy == cid else "về một file khác."))
            code = self._chat_ready(r, cid) or self._chat(chat.limit, cid)
            can.update(code=code or None, text=chat.stored_text(code))
        except ApiError as exc:
            can = {"allowed": False, "code": exc.body["error"]["code"], "text": exc.body["error"]["message"]}
        other = next((x for x in self._records()[0] if x.get("case_id") == busy), None) if busy and busy != cid else None      # where the page can stop it
        out["busy_with"] = {"scan_id": other["scan_id"], "name": ntpath.basename(other["path"])} if other else None
        return {"api_version": API_VERSION, "scan_id": scan_id, "name": ntpath.basename(str(r.get("path") or "")), "can_ask": can, **out}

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
            hit = self._cache.get(str(path))
            if hit and (updating or case_id in (self.jobs.active_case(), self.file_chat_case())):
                return hit[1]
            def load(p):
                state = cm.validate_case(cm.read_json(p))
                if state["case_id"] != case_id:
                    raise ValueError("case id mismatch")
                return state
            if path.with_suffix(path.suffix + '.lock').exists():
                if hit:
                    return hit[1]
                raise ValueError("case is being updated")
            # Node C writes atomic generations and bounds sharing-violation
            # retries if a writer starts after this advisory lock check.
            return self._cached(path, load)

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
        retention, now = None, datetime.now(timezone.utc)
        for p in sorted((self.home / "mvp" / "requests").glob("APR-*.json")):
            try:
                r = _small_json(p)
                if r.get("kind") == "QUARANTINE":
                    retention = retention or self._retention()
                    out.append(self._quarantine_view(p, r, retention["days"], now))
                    continue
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

    def _quarantine_view(self, p: Path, r, retention_days: Optional[int] = None,
                         now: Optional[datetime] = None) -> Dict[str, Any]:
        """TASK 15C live quarantine request (read only). Unreadable / malformed -> BROKEN (K3 fail-closed)."""
        req, q, state = r["request"], r["quarantine"], r["state"]
        rid, exp, case_id, code = req["request_id"], req["expires_at"], q["case_id"], str(r["action_digest"])[:8]
        if not (rid == p.stem and REQ_ID.fullmatch(rid) and CONFIRM.fullmatch(code) and CASE_ID.fullmatch(case_id)
                and QACT_RE.fullmatch(req["action_id"])):
            raise ValueError("bad request record")
        live = state == "PENDING" and datetime.fromisoformat(exp) > datetime.now(timezone.utc)
        if state == "PENDING" and not live:
            state = "EXPIRED"
        results = [_d(x) for x in _l(r.get("results"))]
        applied = state == "APPROVED_USED" and bool(results) and results[-1].get("status") == "QUARANTINED_VERIFIED"
        audits = [_d(_d(x).get("audit")).get("state") for x in _l(r.get("receipts"))]
        text = "Đã cách ly (file đã chuyển vào thư mục cách ly và bị chặn chạy)" if applied else \
            REQ_STATE_VI.get(state, "Không rõ")
        last = results[-1] if results else {}
        procs = [{"pid": x["pid"], "name": clean(x.get("name"), 120)} for x in (_d(y) for y in _l(q.get("processes")))
                 if type(x.get("pid")) is int]
        tail = f"--request {rid} --confirm {code}"
        extra: Dict[str, Any] = {"deletable": applied, "quarantined_at": None, "auto_delete_in_days": None,
                                 "auto_delete_text": None, "deleted_at": None, "deleted_by_policy": False}
        if applied:   # TASK 20: age from the vault metadata quarantined_at (never a file mtime)
            try:
                qat = _small_json(self.home / "quarantine" / f"{req['action_id']}.json").get("quarantined_at")
            except BROKEN:
                qat = None
            extra["quarantined_at"] = clean(qat)
            extra.update(self._auto_delete(qat, retention_days, now or datetime.now(timezone.utc)))
        if state == "PURGED":
            pg = _d(r.get("purged"))
            extra.update(deleted_at=clean(pg.get("deleted_at")), quarantined_at=clean(pg.get("quarantined_at")),
                         deleted_by_policy=pg.get("requester") == "retention-policy")
            text = "Tự xóa vĩnh viễn do hết hạn giữ" if extra["deleted_by_policy"] else REQ_STATE_VI["PURGED"]
        return {**extra, "request_id": rid, "kind": "QUARANTINE", "case_id": case_id, "state": clean(state), "state_text": text,
                "pending": live, "applied": applied, "restorable": applied, "requester": clean(r.get("requester")),
                "expires_at": clean(exp), "created_at": clean(req.get("requested_at")),
                "target": clean(q.get("target_path"), 4000), "processes": procs, "confirm_code": code,
                "result_reason": clean(last.get("message") or last.get("reason_code")),
                "audit_pending": any(a != "IN_NODE_C" for a in audits),
                "commands": [{"label": "Duyệt cách ly (thay đổi thật trên Windows)",
                              "command": f"{self._cli()} prevention approve {tail} --mode live"}] if live else
                [{"label": "Khôi phục file", "command": f"{self._cli()} prevention rollback {tail}"}] if applied else []}

    def _cli(self) -> str:
        return f"python -m dacn --home {_ps(self.home)}"

    # ------------------------------------------------------------------ views
    def _latest_reports(self, case_id: Optional[str] = None) -> Dict[str, tuple]:
        out: Dict[str, tuple] = {}
        for p in self._report_paths(case_id):
            cid = REPORT_STEM.fullmatch(p.stem).group(1)
            if cid in out:
                continue
            try:
                out[cid] = (self._report(p), p.stat().st_mtime)
            except BROKEN:
                # The latest attempt remains authoritative even if unreadable;
                # falling back to an older success would conceal its failure.
                out[cid] = ({"id": p.stem, "investigation_state": "FAILED", "unreadable": True}, p.stat().st_mtime)
        return out

    @staticmethod
    def _job_ts(job: Dict[str, Any], durable: bool) -> float:
        if durable:
            return float(job.get("updated") or job.get("created") or 0.0)
        for key in ("ended_at", "started_at"):
            val = job.get(key)
            if isinstance(val, str) and val:
                try:
                    return datetime.fromisoformat(val).timestamp()
                except ValueError:
                    pass
        return 0.0

    def _latest_job_for_case(self, case_id: str) -> tuple:
        mem = self.jobs.latest_for(case_id)
        dur = self._user_jobs.latest_for_case(case_id) if self._user_jobs is not None else None
        if mem and mem["state"] in ("RUNNING", "STOPPING"):
            return mem, False, mem
        if dur and dur["state"] in ("QUEUED", "RUNNING", "STOPPING"):
            return dur, True, self._user_ai_view(dur)
        if mem and dur:
            if self._job_ts(mem, False) > self._job_ts(dur, True):
                return mem, False, mem
            return dur, True, self._user_ai_view(dur)
        if dur:
            return dur, True, self._user_ai_view(dur)
        if mem:
            return mem, False, mem
        return None, False, None

    def _resolve_investigation_state(self, case_id: str, latest_report: Optional[tuple]) -> str:
        raw_job, is_durable, job_view = self._latest_job_for_case(case_id)
        rep, rep_mtime = latest_report if latest_report else (None, 0.0)
        if job_view:
            jst = job_view["state"]
            if jst in ("QUEUED", "RUNNING", "STOPPING"):
                return jst
            rid = job_view.get("report_id")
            if rep is not None and rid == rep["id"]:
                if rep["investigation_state"] == "FAILED":
                    return "FAILED"
                if rep["investigation_state"] == "FLAGGED" or jst == "INCOMPLETE":
                    return "FLAGGED"
                return "DONE"
            if rep is None or ((rid is None or rid != rep["id"]) and self._job_ts(raw_job, is_durable) >= rep_mtime):
                if jst == "STOPPED":
                    return "CANCELLED"
                if jst in ("FAILED", "TIMEOUT", "INTERRUPTED", "INCOMPLETE"):
                    return "FAILED"
                if jst == "DONE" and rep is None:
                    return "DONE"
        if rep is not None:
            return rep["investigation_state"]
        return "NONE"

    def _investigation_states(self, recs=None, case_id: Optional[str] = None) -> Dict[str, str]:
        reports = self._latest_reports(case_id)
        cids = set(reports)
        if case_id and CASE_ID.fullmatch(case_id):
            cids.add(case_id)
        elif recs is not None:
            cids.update(str(r.get("case_id")) for r in recs if isinstance(r.get("case_id"), str) and CASE_ID.fullmatch(r["case_id"]))
        return {cid: self._resolve_investigation_state(cid, reports.get(cid)) for cid in cids}

    def _file_row(self, r: Dict[str, Any], inv_states: Dict[str, str], kinds=None) -> Dict[str, Any]:
        status, case_id = status_of(r), str(r.get("case_id"))
        valid_cid = case_id if CASE_ID.fullmatch(case_id) else None
        inv_state = inv_states.get(valid_cid, "NONE") if valid_cid else "NONE"
        ai_down = bool(valid_cid) and ai_did_not_run(r, status, (kinds or {}).get(valid_cid))
        return {"id": r["scan_id"], "name": clean(ntpath.basename(r["path"]) or r["path"], 120), "status": status,
                "status_text": AI_DOWN_TEXT if ai_down else STATUS_VI[status], "ai_did_not_run": ai_down, "scanned_at": clean(r.get("scanned_at")), "mode": mode_of(r),
                "source": clean(r.get("source")), "case_id": valid_cid,
                "partial": bool(r.get("t0_missing")), "investigated": inv_state == "DONE",
                "investigation_state": inv_state, "investigation_state_text": INV_STATE_VI[inv_state]}

    def _investigated(self) -> set:
        return {cid for cid, st in self._investigation_states().items() if st == "DONE"}

    def files(self) -> Dict[str, Any]:
        recs, bad = self._records()
        inv = self._investigation_states(recs)
        kinds = {cid: v[0].get("failure_kind") for cid, v in self._latest_reports().items()}
        rows = [self._file_row(r, inv, kinds) for r in recs]
        if self.replay:
            rows.append({**{k: self.replay[k] for k in ("id", "name", "status", "status_text", "scanned_at", "mode", "source",
                                                         "case_id", "partial", "investigated", "replay")},
                         "investigation_state": "NONE", "investigation_state_text": INV_STATE_VI["NONE"], "ai_did_not_run": False})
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
        cid = r.get("case_id") if isinstance(r.get("case_id"), str) and CASE_ID.fullmatch(r["case_id"]) else None
        reports = self._latest_reports(cid) if cid else {}
        inv_states = {cid: self._resolve_investigation_state(cid, reports.get(cid))} if cid else {}
        kinds = {c: v[0].get("failure_kind") for c, v in reports.items()}
        row = self._file_row(r, inv_states, kinds)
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
        head, step = conclusion(r, row["status"], [s["code"] for s in sg["items"] + sg["rest"]])
        if row["ai_did_not_run"]:
            head, step = ai_down_conclusion()
        for it in sg["items"] + sg["rest"]:
            it["values"] = [clean(v, 160) for v in it["values"]]
        sg["unexplained"] = [clean(v, 60) for v in sg["unexplained"]]
        missing = [_d(m).get("tool_id") for m in _l(r.get("t0_missing"))]
        notes = [f"Lần quét này chưa kiểm được: {TOOL_VI.get(t) or clean(t, 60)}." for t in missing]
        size = _d(_d(_d(state).get("target_ref")).get("snapshot")).get("size_bytes") if state else None
        if type(size) is int and size > LARGE_NOTE_BYTES and row["status"] in (ATTENTION, NO_ALERT):
            notes.insert(0, LARGE_NOTE_VI)   # TASK 24: detector results on 8-16 MiB files were measured separately
        return {"api_version": API_VERSION, **row, "headline": head, "next_step": step,
                "notes": notes,
                "explain": XF.build(state, status=row["status"], verdict=r.get("detector_verdict"),
                                    investigation=row["investigation_state"]),
                "case_error": case_error, "signs": {**sg, "disclaimer": X.DISCLAIMER},
                "prevention": self._prevention_for(r, row, state), "investigation": self._investigation_for(row, state, reports.get(row["case_id"])),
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
        quarantine = [q for q in mine if q.get("kind") == "QUARANTINE"]
        mine = [q for q in mine if q.get("kind") != "QUARANTINE"]
        busy_q = any(q["pending"] or q["applied"] or q["state"] == "MANUAL_CHECK_REQUIRED" for q in quarantine)
        out = {"simulated": True, "requests": mine, "request_command": None, "outside_lab": False, "unreadable": bad,
               "quarantine": {"requests": quarantine, "can_request": bool(state) and not busy_q and not bad
                              and _d(state.get("target_ref") if state else None).get("kind") == "FILE",
                              "retention": self._retention()}}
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
            return (409, "FILE_TOO_LARGE", "AI chỉ điều tra file tối đa 16 MiB, vì các bước kiểm tra mà AI dựa vào chưa "
                    "được kiểm chứng trên file lớn hơn.")
        reqs, bad = self._requests()
        if any(q["pending"] and q["case_id"] == case_id for q in reqs):
            return (409, "BLOCK_REQUEST_PENDING", "File này đang có yêu cầu chặn chờ duyệt. Điều tra sẽ cập nhật hồ sơ và "
                    "làm yêu cầu đó mất hiệu lực. Hãy duyệt yêu cầu, hoặc chờ nó hết hạn rồi điều tra.")
        if bad:
            return (409, "REQUESTS_UNREADABLE", "Có yêu cầu chặn không đọc được, nên không chắc file này có yêu cầu đang "
                    "chờ hay không.")
        return None

    def _investigation_for(self, row, state, latest_report: Any = _UNSET) -> Dict[str, Any]:
        if not row["case_id"]:
            return {"allowed": False, "reason": "Lần quét này không tạo được hồ sơ nên chưa thể điều tra.",
                    "state": "NONE", "state_text": INV_STATE_VI["NONE"], "job": None}
        ref = self._refusal(row["case_id"], state)
        raw_job, is_durable, job = self._latest_job_for_case(row["case_id"])
        if job and job["state"] not in ("QUEUED", "RUNNING", "STOPPING"):
            if latest_report is _UNSET:
                latest_report = self._latest_reports(row["case_id"]).get(row["case_id"])
            rep, rep_mtime = latest_report if latest_report else (None, 0.0)
            if rep is not None and job.get("report_id") != rep["id"] and rep_mtime > self._job_ts(raw_job, is_durable):
                job = None
        return {"allowed": ref is None, "reason": ref[2] if ref else None,
                "state": row["investigation_state"], "state_text": row["investigation_state_text"],
                "job": self._job_view(job) if job else None}

    @staticmethod
    def _user_ai_view(job):
        raw_state, phase = job["state"], job.get("phase")
        results = job.get("results") or []
        res0 = results[0] if results and isinstance(results[0], dict) else {}
        has_res_detail = "detail" in res0
        detail = res0.get("detail") if has_res_detail else job.get("error")
        state = {"COMPLETED": "DONE", "PARTIAL": "INCOMPLETE", "CANCELLED": "STOPPED"}.get(raw_state, raw_state)
        kind = _ir.classify_failure(detail) if detail else None
        if state == "FAILED" and (phase == "TIMEOUT" or kind == "TIMEOUT"):
            state, kind = "TIMEOUT", "TIMEOUT"
        if state == "QUEUED":
            message = "AI đang chờ lượt; tác vụ được lưu trên máy."
        elif state == "RUNNING":
            message = "AI đang điều tra."
        elif state == "STOPPING":
            message = "Đang dừng AI và chờ tiến trình thoát."
        elif state == "DONE":
            message = "AI đã điều tra xong."
        elif state == "INCOMPLETE":
            message = "AI có báo cáo cần người xem lại."
        elif state == "STOPPED":
            message = "Đã hủy lượt điều tra theo yêu cầu. Kết quả quét không bị ảnh hưởng."
            if not has_res_detail and (detail == message or "vì dashboard tắt" in str(detail or "")):
                detail = None
        elif state == "INTERRUPTED":
            message = "Điều tra bị gián đoạn; không tự chạy lại."
        elif state == "TIMEOUT":
            message = "Điều tra quá thời gian cho phép (AI phản hồi quá lâu). Kết quả quét không bị ảnh hưởng."
            if not has_res_detail and detail in (
                message,
                "Điều tra quá thời gian cho phép nên đã bị dừng. Kết quả quét không bị ảnh hưởng.",
            ):
                detail = None
        elif state == "FAILED":
            message = {
                "OLLAMA": "AI (Ollama) gặp lỗi khi điều tra. Kết quả quét không bị ảnh hưởng.",
                "VALIDATION": "Phản hồi của AI không đúng định dạng hoặc bị cắt ngắn nên không dùng làm kết luận. Kết quả quét không bị ảnh hưởng.",
            }.get(kind, "AI chưa hoàn tất điều tra do lỗi trong quá trình chạy. Kết quả quét không bị ảnh hưởng.")
        else:
            message = str(state)
        if detail == message:
            detail = None
        return {"job_id": job["job_id"], "case_id": job["case_id"], "state": state, "message": message,
                "detail": clean(detail, 600), "failure_kind": kind if state in ("FAILED", "TIMEOUT") else None,
                "report_id": job.get("report_id"), "elapsed_s": job["elapsed_s"],
                "timeout_s": 900, "started_at": None, "ended_at": None}

    @staticmethod
    def _job_view(job):
        out = dict(job, detail=clean(job["detail"], 600))
        if "failure_kind" not in out and out.get("state") in ("FAILED", "TIMEOUT"):
            out["failure_kind"] = "TIMEOUT" if out["state"] == "TIMEOUT" else (
                _ir.classify_failure(out["detail"]) if out.get("detail") else "RUNTIME"
            )
        return out

    def _require_ollama(self) -> None:
        st = self._ollama()
        if not st.get("reachable"):
            msg = "AI trên máy chưa chạy. Hãy chạy Ollama (lệnh: ollama serve) rồi thử lại."
            if st.get("config_error"):
                msg = f"Cấu hình AI không hợp lệ: {clean(st['config_error'], 200)}"
            raise ApiError(503, "OLLAMA_OFFLINE", msg)
        if not st.get("model_ready", True):
            model = clean(st.get("model") or "qwen3.5:4b", 80)
            raise ApiError(
                503,
                "OLLAMA_MODEL_MISSING",
                f"Ollama đang chạy nhưng chưa có model {model}. Hãy chạy: ollama pull {model}",
            )

    def investigate(self, case_id: str) -> Dict[str, Any]:
        """K3, the only write action: start the existing CLI for a case that a scan record already points to."""
        if not CASE_ID.fullmatch(case_id) or not any(r.get("case_id") == case_id for r in self._records()[0]):
            raise ApiError(404, "NOT_FOUND", "Không tìm thấy hồ sơ này.")
        with self._case_io:
            running = self._running()
            if running:
                raise self._busy(running, case_id)
            self._not_in_chat(case_id)
            if self.code_view_case() == case_id:   # TASK 22 review M2
                raise ApiError(409, "CODE_VIEW_RUNNING", "File này đang được xem sâu. Hãy chờ xong rồi nhờ AI điều tra.")
            try:
                state = self._case(case_id)
            except BROKEN:
                state = None
            ref = self._refusal(case_id, state)
            if ref:
                raise ApiError(*ref)
            self._require_ollama()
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
        rows = [self._file_row(r, {}) for r in recs]
        by_case: Dict[str, Dict[str, Any]] = {}
        for x in rows:
            by_case.setdefault(x["case_id"], x)
        ev = [{"at": x["scanned_at"], "kind": "SCAN", "text": f"Quét file: {x['status_text']}", "file_id": x["id"],
               "file_name": x["name"], "status": x["status"]} for x in rows]

        def add(at, kind, text, case_id, status=None):
            f = _d(by_case.get(case_id)) if case_id else {}
            ev.append({"at": clean(at), "kind": kind, "text": text, "file_id": f.get("id"), "file_name": f.get("name"),
                       "status": status})
        seen_reports = set()
        for p in self._report_paths():
            try:
                v = self._report(p)
                seen_reports.add(v["id"])
                st = v["investigation_state"]
                if st == "DONE":
                    text = f"AI điều tra xong: {v['action_text']}"
                elif st == "FLAGGED":
                    text = f"AI điều tra có điểm cần xem lại: {v['action_text']}"
                else:
                    summary = v.get("failure_summary") or "lỗi khi chạy"
                    reason = f": {v['failure']}" if v.get("failure") else ""
                    text = clean(f"AI điều tra thất bại ({summary}){reason}", 600)
                add(v["created_at"], "INVESTIGATION", text, v["case_id"], st)
            except BROKEN:
                bad += 1
        for j in self.jobs.all():
            if j["state"] in ("FAILED", "TIMEOUT", "STOPPED") and (not j.get("report_id") or j["report_id"] not in seen_reports):
                st = "CANCELLED" if j["state"] == "STOPPED" else "FAILED"
                detail_txt = clean(j["detail"], 300) if j.get("detail") else None
                text = j["message"] + (f": {detail_txt}" if detail_txt and detail_txt not in j["message"] else "")
                add(j["ended_at"], "INVESTIGATION", clean(text, 600), j["case_id"], st)
        if self._user_jobs is not None:
            for uj in self._user_jobs.all():
                if uj.get("kind") == "INVESTIGATE" and uj["state"] in ("CANCELLED", "FAILED", "INTERRUPTED") and (
                    not uj.get("report_id") or uj["report_id"] not in seen_reports
                ):
                    vj = self._user_ai_view(uj)
                    st = "CANCELLED" if uj["state"] == "CANCELLED" else "FAILED"
                    at = datetime.fromtimestamp(uj["updated"], timezone.utc).isoformat()
                    text = vj["message"] + (f": {vj['detail']}" if vj.get("detail") and vj["detail"] not in vj["message"] else "")
                    add(at, "INVESTIGATION", clean(text, 600), uj["case_id"], st)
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
            elif op == "purge":   # TASK 20
                if j.get("status") == "REFUSED":
                    text = "Không xóa được file cách ly"
                elif j.get("requester") == "retention-policy":
                    text = "Tự xóa vĩnh viễn file cách ly (hết hạn giữ)"
                else:
                    text = "Đã xóa vĩnh viễn file cách ly"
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
