"""Shared investigation runner: run the EXISTING CLI `python -m dacn --home <home> investigate --case-id <id>` for a checked case.

The browser can only choose a case id. Command, home, model, policy and timeout are fixed here. One job at a time;
the process tree is killed on timeout or shutdown. Job state lives in memory only and never touches scan records."""
from __future__ import annotations

import os
import json
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
JOB_TIMEOUT_S = 900.0     # v5.2 Agent wall clock is 480 s; the rest covers T0
KEEP_JOBS = 50
_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


def _exception_detail(exc) -> str:
    text = type(exc).__name__ + ": " + str(exc)
    return "".join(f"\\u{ord(c):04x}" if unicodedata.category(c).startswith("C") else c for c in text[:500])[:500]


class JobBusy(Exception):
    def __init__(self, job):
        super().__init__("another investigation is running")
        self.job = job


def cli_command(home: Path, case_id: str) -> List[str]:
    return [sys.executable, "-m", "dacn", "--home", str(home), "investigate", "--case-id", case_id]


def _start(argv, err):
    """Start the CLI child inside a Windows Job Object with KILL_ON_JOB_CLOSE (TASK 12D).

    The child is created suspended and only resumed after it joined the job, so no descendant can escape. When the
    dashboard process ends in any way (even the console X), Windows closes the job handle and kills the whole tree.
    Reuses the repository's D6 job helper; returns (process, job or None off Windows)."""
    job = None
    flags = _FLAGS
    if os.name == "nt":
        from orchestrator.execution_control import WindowsJob
        job = WindowsJob()
        flags |= 0x00000004   # CREATE_SUSPENDED
    try:
        proc = subprocess.Popen(argv, cwd=str(REPO), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err,
                                creationflags=flags, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    except Exception:
        if job:
            job.close()
        raise
    if job:
        try:
            job.assign(proc)
            _resume(proc)
        except Exception:
            proc.kill()
            job.close()
            raise
    return proc, job


def _resume(proc) -> None:
    import ctypes
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.NtResumeProcess.argtypes = (ctypes.c_void_p,)
    if ntdll.NtResumeProcess(int(proc._handle)) != 0:
        raise OSError("NtResumeProcess failed")


def _kill_tree(proc: subprocess.Popen, job=None, wait_s: float = 20.0) -> bool:
    """Kill the child tree. Returns True only when the child is confirmed gone (TASK 12D: never assume)."""
    if proc.poll() is None:
        try:
            if job is not None:
                job.api.TerminateJobObject(job.handle, 1)   # the whole tree, including a venv launcher's child
            else:
                proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=wait_s)
    except subprocess.TimeoutExpired:
        return False
    if job is not None:
        end = time.monotonic() + wait_s
        while job.active_count() and time.monotonic() < end:
            time.sleep(0.05)
        return job.active_count() == 0
    return True


class JobManager:
    def __init__(self, home: Path, *, command: Callable[[Path, str], List[str]] = cli_command,
                 timeout_s: float = JOB_TIMEOUT_S):
        self.home, self._command, self.timeout_s = Path(home), command, timeout_s
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._active: Optional[str] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ---- read
    def active_case(self) -> Optional[str]:
        with self._lock:
            return self._jobs[self._active]["case_id"] if self._active else None

    def _public(self, j: Dict[str, Any]) -> Dict[str, Any]:
        end = j["ended_mono"] if j["ended_mono"] is not None else time.monotonic()
        return {k: j[k] for k in ("job_id", "case_id", "state", "started_at", "ended_at", "message", "detail",
                                  "report_id")} | {"elapsed_s": round(end - j["started_mono"], 1),
                                                   "timeout_s": self.timeout_s}

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            j = self._jobs.get(job_id)
            return self._public(j) if j else None

    def all(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [self._public(j) for j in self._jobs.values()]

    def latest_for(self, case_id: str) -> Optional[Dict[str, Any]]:
        return next((j for j in reversed(self.all()) if j["case_id"] == case_id), None)

    # ---- run
    def _reports(self, case_id: str) -> set:
        return {p.stem for p in (self.home / "reports").glob(f"{case_id}-v5-*.json")}

    def start(self, case_id: str) -> Dict[str, Any]:
        """`case_id` was validated by the API against Node C before this call."""
        with self._lock:
            if self._stop.is_set():
                raise RuntimeError("job manager is stopped")
            if self._active:
                raise JobBusy(self._public(self._jobs[self._active]))
            j = {"job_id": "JOB-" + uuid.uuid4().hex[:16], "case_id": case_id, "state": "RUNNING",
                 "started_at": datetime.now(timezone.utc).isoformat(), "started_mono": time.monotonic(),
                 "ended_at": None, "ended_mono": None, "message": "AI đang điều tra.", "detail": None, "report_id": None}
            from dacn.work_lock import WorkStore
            work = WorkStore(self.home)
            if not work.claim(j["job_id"]):
                raise JobBusy({"job_id": "WORKER-BUSY", "case_id": None, "state": "RUNNING", "started_at": None,
                               "ended_at": None, "message": "Một tác vụ quét hoặc điều tra khác đang chạy.",
                               "detail": None, "report_id": None, "elapsed_s": 0, "timeout_s": self.timeout_s})
            j["work_store"] = work
            self._jobs[j["job_id"]] = j
            while len(self._jobs) > KEEP_JOBS:
                self._jobs.pop(next(iter(self._jobs)))
            self._active = j["job_id"]
            self._thread = threading.Thread(target=self._run, args=(j,), name="dacn-investigate", daemon=True)
            self._thread.start()
            return self._public(j)

    def _finish(self, j, state, message, detail=None, report_id=None) -> None:
        with self._lock:
            j.update(state=state, message=message, detail=detail, report_id=report_id, ended_mono=time.monotonic(),
                     ended_at=datetime.now(timezone.utc).isoformat())
            self._active = None
        if not j.get("retain_work_claim"):
            j["work_store"].release(j["job_id"])

    def run_claimed(self,case_id,work_store,owner,cancelled):
        """Same CLI/Windows Job runner, called by the durable application queue.

        The parent already owns the global heavy claim. Child delegation still
        uses the bound one-use SQL ticket; no environment bypass is introduced.
        """
        class Cancellation:
            def is_set(self):return bool(cancelled())
            def wait(self,seconds):
                end=time.monotonic()+seconds
                while time.monotonic()<end:
                    if self.is_set():return True
                    time.sleep(min(.05,max(0,end-time.monotonic())))
                return self.is_set()
        self._stop=Cancellation()
        j={"job_id":owner,"case_id":case_id,"state":"RUNNING","started_at":datetime.now(timezone.utc).isoformat(),
           "started_mono":time.monotonic(),"ended_at":None,"ended_mono":None,"message":"AI đang điều tra.","detail":None,
           "report_id":None,"work_store":work_store,"retain_work_claim":True}
        self._run(j)
        return self._public(j)

    def _read_report(self, case_id, stem):
        path = self.home / "reports" / (stem + ".json")
        import case_manager as cm
        from .investigation_reports import read_bound_report
        current = cm.validate_case(cm.read_json(self.home / "cases" / case_id / "case_state.json"))
        return read_bound_report(path, current)

    def _report_outcome(self, case_id, stem):
        from .investigation_reports import report_outcome
        return report_outcome(self._read_report(case_id, stem))["state"] == "DONE"

    def _run(self, j) -> None:
        proc, job, case_id = None, None, j["case_id"]
        trace_path = None
        try:
            before = self._reports(case_id)
            trace_dir = self.home / "investigation-job-logs"
            trace_dir.mkdir(parents=True, exist_ok=True)
            # Preserve the original stderr stream locally; views still receive only
            # the existing bounded tail. Exclusive creation never overwrites traces.
            with tempfile.NamedTemporaryFile(prefix=j["job_id"] + "-", suffix=".stderr.log",
                                             dir=trace_dir, delete=False) as err:
                trace_path = Path(err.name)
                argv = self._command(self.home, case_id)
                if self._command is cli_command:
                    argv += ["--worker-ticket", j["work_store"].issue_ticket(j["job_id"], case_id)]
                proc, job = _start(argv, err)
                why = None
                deadline = j["started_mono"] + self.timeout_s
                while proc.poll() is None:
                    if self._stop.is_set() or time.monotonic() >= deadline:
                        why = "STOPPED" if self._stop.is_set() else "TIMEOUT"
                        self._wait_unlocked(case_id)   # do not kill in the middle of a Node C commit
                        self._kill_confirmed(j, proc, job)
                        break
                    self._stop.wait(0.2)
                size = err.seek(0, os.SEEK_END)
                err.seek(max(0, size - 2000))
                detail = err.read().decode("utf-8", "replace").strip()[-500:] or None
            if why:
                if why == "TIMEOUT":
                    text = "Điều tra quá thời gian cho phép nên đã bị dừng."
                elif j.get("retain_work_claim"):
                    text = "Đã hủy lượt điều tra theo yêu cầu."
                else:
                    text = "Đã dừng điều tra vì dashboard tắt."
                text += " Kết quả quét không bị ảnh hưởng."
                if self._lock_file(case_id).exists():
                    text += " Hồ sơ của file đang bị khóa, cần kiểm tra thủ công."
                return self._finish(j, why, text, detail)
            new = sorted(self._reports(case_id) - before, key=lambda s: (self.home / "reports" / f"{s}.json").stat().st_mtime)
            code = proc.returncode
            if new:
                try:
                    report = self._read_report(case_id, new[-1])
                except (ValueError, OSError, KeyError, TypeError) as error:
                    return self._finish(j, "FAILED", "Báo cáo AI không khớp hồ sơ hoặc không đọc được.",
                                        type(error).__name__ + ": " + str(error))
                from .investigation_reports import report_outcome
                info = report_outcome(report)
                if info["state"] == "DONE" and code == 0:
                    return self._finish(j, "DONE", "AI đã điều tra xong.", None, new[-1])
                if info["state"] in ("DONE", "FLAGGED"):
                    return self._finish(j, "INCOMPLETE", "AI đã lưu báo cáo nhưng có điểm cần người xem lại.",
                                        detail, new[-1])
                failure_detail = (info["failure"] or detail or "")[:500] or None
                job_state = "TIMEOUT" if info["failure_kind"] == "TIMEOUT" else "FAILED"
                return self._finish(j, job_state, info["job_message"], failure_detail, new[-1])
            from .investigation_reports import classify_failure
            kind = classify_failure(detail) if detail else None
            msg = {
                "TIMEOUT": "Điều tra quá thời gian cho phép (AI phản hồi quá lâu). Kết quả quét không bị ảnh hưởng.",
                "OLLAMA": "AI (Ollama) gặp lỗi khi điều tra. Kết quả quét không bị ảnh hưởng.",
                "VALIDATION": "Phản hồi của AI không đúng định dạng hoặc bị cắt ngắn nên không dùng làm kết luận. Kết quả quét không bị ảnh hưởng.",
            }.get(kind, "Không điều tra được file này. Kết quả quét không bị ảnh hưởng.")
            job_state = "TIMEOUT" if kind == "TIMEOUT" else "FAILED"
            self._finish(j, job_state, msg, f"exit code {code}" + (f": {detail}" if detail else ""))
        except Exception as exc:   # a broken job must not affect anything else
            failure_trace = traceback.format_exc()
            if trace_path is not None:
                try:
                    with trace_path.open("ab") as trace:
                        trace.write(("\n" + failure_trace).encode("utf-8", "replace"))
                except OSError:
                    pass   # trace persistence must not replace the original failure
            try:
                if proc is not None:
                    self._kill_confirmed(j, proc, job)
            except Exception:
                pass
            self._finish(j, "FAILED", "Không chạy được tiến trình điều tra.", _exception_detail(exc))
        finally:
            if job is not None:
                job.close()

    def _kill_confirmed(self, j, proc, job) -> None:
        """TASK 12D: the slot is not released until the child tree is confirmed dead; the user sees why."""
        while not self.kill(proc, job):
            with self._lock:
                j.update(state="STOPPING", message="Đang dừng tiến trình điều tra nhưng nó chưa tắt. Chưa thể bắt "
                         "đầu điều tra khác. Nếu kéo dài, hãy tắt dashboard.")
            time.sleep(5)

    kill = staticmethod(_kill_tree)

    def _lock_file(self, case_id: str) -> Path:
        return self.home / "cases" / case_id / "case_state.json.lock"

    def _wait_unlocked(self, case_id: str, seconds: float = 5.0) -> None:
        end = time.monotonic() + seconds
        while self._lock_file(case_id).exists() and time.monotonic() < end:
            time.sleep(0.02)

    def shutdown(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=60)
