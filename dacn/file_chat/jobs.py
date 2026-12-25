"""One question of the research chat = one process (`file-chat-jobs-v2`).

    parent   FileChat, used by the dashboard through dacn/commands.py: setting, ask, cancel, hold, conversation, retry_code, feedback
    child    python -m dacn.file_chat.jobs <home> <case id> <job id> <model>

The child runs in a Windows Job Object like the old AI jobs, so nothing of it outlives the question or the dashboard. It works beside a
scan: it never takes the scan claim (dacn/work_lock.py). It reads the file, the case and the local model; the package cannot reach the
quarantine code. Only the parent decides when a question ends; it asks first, so that a commit to the case is never cut.
"""
import shutil
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from dacn import investigation_jobs as J

from . import log as L, model as M, render as R, store as S, text as X
from .agent import MAX_SECONDS, Agent
from .case_tools import STORED, CaseProblem, ScanCase

TIMEOUT_S = MAX_SECONDS + 90                                 # the agent keeps its own limit; the rest is for loading the model and the case
MODEL_CHECK_S, MODEL_KNOWN_S = 2, 5                          # for one look whether Ollama is ready; how long its answer counts
GRACE_S = 25                                                 # after a stop: time for D5 to end its analyzer and remove what it staged
MAX_QUESTION, MAX_COMMENT = 1000, 1000
TEXT = {
    "CHAT_OFF": "Phần hỏi đáp nghiên cứu đang tắt. Hãy bật trong cài đặt nếu muốn dùng.", "WARNING_NOT_ACCEPTED": "Cần đọc và đồng ý với cảnh báo trước khi bật.",
    "BAD_QUESTION": f"Câu hỏi phải có chữ và dài tối đa {MAX_QUESTION} ký tự.", "CHAT_RUNNING": "File này đang có một câu hỏi chưa xong. Hãy chờ hoặc dừng câu đó.",
    "CHAT_BUSY": "AI đang trả lời câu hỏi về một file khác. Mỗi lần chỉ trả lời một câu.", "NOTHING_TO_CANCEL": "Không có câu hỏi nào đang chạy cho file này.", "NO_TURN": "Không tìm thấy câu trả lời này.",
    "BAD_FEEDBACK": f"Đánh giá không hợp lệ hoặc ghi chú dài quá {MAX_COMMENT} ký tự.", "SHUTTING_DOWN": "Dashboard đang tắt.",
    "OLLAMA_NOT_RUNNING": "Chưa kết nối được với AI trên máy này. Hãy chạy Ollama rồi hỏi lại. Quét file vẫn dùng được bình thường.",
    "MODEL_MISSING": f"Ollama đang chạy nhưng máy này chưa có model {M.DEFAULT} mà trợ lý cần. Hãy mở cửa sổ lệnh, chạy: ollama pull {M.DEFAULT} rồi hỏi lại.",
    "MODEL_CHANGED": f"Model {M.DEFAULT} trên máy này khác phiên bản mà ứng dụng đã kiểm tra, nên trợ lý không dùng nó. Hãy báo người phụ trách ứng dụng. Quét file vẫn dùng được bình thường.",
    "MODEL_NO_MEMORY": "Máy không đủ bộ nhớ trống để chạy AI. Hãy đóng bớt chương trình đang mở rồi hỏi lại.", "FILE_REQUEST": "Câu hỏi đã dừng vì bạn yêu cầu cách ly file này. Yêu cầu cách ly luôn được làm trước.",
    "STOP_TOO_SLOW": "AI chưa dừng kịp câu hỏi về file này nên chưa tạo yêu cầu cách ly. Hãy bấm lại sau vài giây.", "NOTHING_TO_DEEPEN": "Chưa có câu trả lời nào của AI để xem kỹ hơn. Hãy hỏi một câu trước.",
    "NOTHING_TO_RETRY": "File này không bị đánh dấu là đọc mã lỗi, nên không cần thử lại.",
    "CANCELLED": "Đã dừng câu hỏi theo yêu cầu.", "TIMEOUT": "Câu hỏi quá thời gian cho phép nên đã bị dừng. Hãy hỏi lại, hoặc hỏi ngắn và cụ thể hơn.", "INTERRUPTED": "Câu hỏi bị gián đoạn vì dashboard đã tắt. Hãy hỏi lại.", "CHILD_FAILED": "Tiến trình trả lời câu hỏi bị lỗi. Quét file không bị ảnh hưởng."}

CODE_TEXT = {
    "TOO_LARGE": "File này lớn hơn 8 MiB nên AI không đọc được mã bên trong. AI vẫn xem được chữ ký, phần tự giới thiệu, các chức năng khai báo và chữ trong file.",
    "NOT_INSTALLED": "Máy này chưa cài bộ đọc mã (Ghidra) nên AI không đọc được mã bên trong file. AI vẫn xem được chữ ký, phần tự giới thiệu, các chức năng khai báo và chữ trong file. Cách cài nằm trong hướng dẫn cài đặt của ứng dụng.",
    "FAILED_BEFORE": "Lần trước bộ đọc mã không đọc được file này, nên AI đang bỏ qua phần mã bên trong. AI vẫn trả lời được từ những phần khác của file."}


class ChatRefused(Exception):
    def __init__(self, code, text=None):
        super().__init__(text or TEXT[code])
        self.code = code


# ------------------------------------------------------------------ child
class StoppableModel:
    """The local model, given up at once when the user stops. The open request ends with this process, and Ollama then stops writing."""

    def __init__(self, model, stop):
        self.model, self.stop, self.name, self.digest, self.room = model, stop, model.name, model.digest, model.room

    def ask(self, *args):
        box, done = {}, threading.Event()

        def work():
            try:
                box["out"] = self.model.ask(*args)
            except Exception as exc:                         # handed to the caller below
                box["error"] = exc
            done.set()
        threading.Thread(target=work, daemon=True).start()
        while not done.wait(0.1):
            if self.stop.is_set():
                raise M.ModelProblem("CANCELLED", TEXT["CANCELLED"])
        if "error" in box:
            raise box["error"]
        return box["out"]


def answer(config, case_id, job_id, model_name, make_model=M.LocalModel):
    """One question in this process. Everything it has to say goes to the files of the chat."""
    chat, stop = S.Chat(config.home, case_id), threading.Event()
    job = chat.job()
    if not job or job.get("job_id") != job_id or job["state"] != S.RUNNING or not S.setting(config.home)["enabled"]:
        return 2

    def watch():
        while not chat.stop_reason():
            time.sleep(0.2)
        stop.set()
    threading.Thread(target=watch, daemon=True).start()

    def end(state, code, message="", turn_id=None):
        job.update(state=state, code=code, message=message, turn_id=turn_id, ended_at=S.now())
        chat.put_job(job)
    try:
        case = ScanCase(config, case_id, stored_only=job["stored_only"], cancel=stop)
        if not case.check_file() and case.full():
            case.stored_only = "CHAT_LIMIT"
        was_read, session = chat.readable(), chat.session(case)
        agent = Agent(case, StoppableModel(make_model(model_name), stop), session, log=chat.log)

        def on_step(s):
            job["steps"] = [x for x in job["steps"] if x["n"] != s["n"]] + [s]
            chat.put_job(job)
        r = agent.ask(job["question"], deeper=job["deeper"], on_step=on_step, cancel=stop.is_set)
        chat.save(session, was_read)
        if r["status"] == "CANCELLED":
            why = chat.stop_reason() or "CANCELLED"
            end(S.stopped_as(why), why, TEXT[why])
        elif r["status"] == "ERROR":
            end("FAILED", r["stop"]["code"], TEXT.get(r["stop"]["code"], r["message"]))
        elif r["status"] == "ASK_USER":
            end("DONE", "ASK_USER", r["message"])
        else:
            end("DONE", r["status"], "", r["turn_id"])
    except (CaseProblem, M.ModelProblem) as exc:
        chat.log.write("job", {"case_id": case_id, "job_id": job_id, "question": job["question"], "error": exc.code})
        end("FAILED", exc.code, TEXT.get(exc.code, str(exc)))
    except Exception as exc:                                 # the type only: a message may hold a path
        chat.log.write("job", {"case_id": case_id, "job_id": job_id, "question": job["question"], "error": f"INTERNAL_{type(exc).__name__}"})
        end("FAILED", "INTERNAL_ERROR", R.DEFECT)
    return 0


def child_command(home, case_id, job_id, model):
    return [sys.executable, "-m", "dacn.file_chat.jobs", str(home), case_id, job_id, model]


# ------------------------------------------------------------------ parent
class FileChat:
    def __init__(self, config, *, command=child_command, timeout_s=TIMEOUT_S, grace_s=GRACE_S, model=M.DEFAULT):
        self.config, self.home, self.command, self.timeout_s, self.grace_s, self.model = config, Path(config.home), command, timeout_s, grace_s, model
        self._lock, self._job, self._thread, self._stop, self._closed, self._seen = threading.Lock(), None, None, threading.Event(), False, {}
        self._why, self._held, self._ready = "CANCELLED", [], (0.0, None)

    # ---- setting
    def setting(self):
        return S.setting(self.home)

    def set_setting(self, enabled, accepted_warning=None):
        try:
            out = S.set_setting(self.home, enabled, accepted_warning)
        except ValueError as exc:
            raise ChatRefused("WARNING_NOT_ACCEPTED") from exc
        if not enabled:
            self._why = "CANCELLED"
            self._stop.set()                                 # off means off, also for a question that is still open
        return out

    def need_on(self):
        if not self.setting()["enabled"]:
            raise ChatRefused("CHAT_OFF")

    @staticmethod
    def stored_text(code):
        """Why only stored evidence is used, for the user"""
        return STORED.get(code)

    # ---- one question at a time
    def running_case(self):
        with self._lock:
            return self._job["case_id"] if self._job else None

    def last_question(self, case_id):
        """The last question that the AI answered, to look further at it. It comes from the stored chat, not from the browser."""
        last = next((t for t in reversed(self._read(case_id)[1]) if t["stop"]["code"] != "BY_CODE"), None)
        if last is None:
            raise ChatRefused("NOTHING_TO_DEEPEN")
        return last["question"]

    def limit(self, case_id):
        """CHAT_LIMIT when the chat has used up its share of the case, else empty"""
        return "CHAT_LIMIT" if self._read(case_id)[3].full() else ""

    @contextmanager
    def hold(self, case_id, seconds=GRACE_S + 10):
        """What the user asks for about the file itself goes before a question: a running one is ended, and none starts inside the block."""
        with self._lock:
            self._held.append(case_id)
            thread = self._thread if self._job and self._job["case_id"] == case_id else None
            if thread and not self._stop.is_set():
                self._why = "FILE_REQUEST"
                self._stop.set()
        try:
            if thread:
                thread.join(seconds)
                if thread.is_alive():
                    raise ChatRefused("STOP_TOO_SLOW")
            yield
        finally:
            with self._lock:
                self._held.remove(case_id)

    def ask(self, case_id, question, stored_only="", deeper=False):
        """`case_id` and the reason to use stored evidence only come from the API, which read them from the records of this home."""
        self.need_on()
        question = X.clean(question) if isinstance(question, str) else ""
        if len(question) > MAX_QUESTION or not any(c.isalpha() for c in question):
            raise ChatRefused("BAD_QUESTION")
        with self._lock:
            if self._closed:
                raise ChatRefused("SHUTTING_DOWN")
            if self._job:
                raise ChatRefused("CHAT_RUNNING" if self._job["case_id"] == case_id else "CHAT_BUSY")
            if case_id in self._held:
                raise ChatRefused("FILE_REQUEST", "Đang tạo yêu cầu cách ly cho file này. Hãy hỏi lại sau vài giây.")
            chat = S.Chat(self.home, case_id)
            job = {"job_id": "CJOB-" + uuid.uuid4().hex[:16], "case_id": case_id, "question": question, "deeper": deeper, "stored_only": stored_only, "state": S.RUNNING, "code": "", "message": "", "turn_id": None, "steps": [], "started_at": S.now(), "ended_at": None}
            chat.clear_stop()
            chat.put_job(job)
            self._stop.clear()
            self._why = "CANCELLED"
            self._job = job
            self._thread = threading.Thread(target=self._run, args=(chat, job), name="dacn-file-chat", daemon=True)
            self._thread.start()
        return self._public(job, True)

    def _run(self, chat, job):
        proc = tree = None
        why, code = "", None
        try:
            proc, tree = J._start(self.command(self.home, job["case_id"], job["job_id"], self.model), subprocess.DEVNULL)
            deadline, asked = time.monotonic() + self.timeout_s, None
            while proc.poll() is None:
                if not why and (self._stop.is_set() or time.monotonic() >= deadline):
                    why, asked = self._why if self._stop.is_set() else "TIMEOUT", time.monotonic()
                    chat.stop(why)
                if asked is not None and time.monotonic() >= asked + self.grace_s:
                    self._wait_unlocked(job["case_id"])      # never in the middle of a commit to the case
                    break
                time.sleep(0.1)
            code = proc.poll()
        except Exception as exc:
            code = type(exc).__name__
        finally:
            while proc is not None and not self.kill(proc, tree):        # the next question waits until this tree is really gone
                time.sleep(1)
            if tree is not None:
                tree.close()
            try:
                last = chat.job() or job
                if last.get("job_id") != job["job_id"] or last["state"] == S.RUNNING:       # the child did not come to its own end
                    end = why or "CHILD_FAILED"
                    chat.put_job({**job, "steps": last.get("steps", []), "state": S.stopped_as(why) if why else "FAILED", "code": end, "message": TEXT[end], "ended_at": S.now()})
                    chat.log.write("job", {"case_id": job["case_id"], "job_id": job["job_id"], "question": job["question"], "error": end, "exit": code})
                chat.clear_stop()
                if not (self.config.cases_dir / job["case_id"]).exists():       # the scan was deleted meanwhile, so nothing of its chat stays
                    shutil.rmtree(chat.dir, ignore_errors=True)
            finally:
                with self._lock:
                    self._job = None

    kill = staticmethod(J._kill_tree)

    def _wait_unlocked(self, case_id, seconds=5.0):
        lock, end = self.config.cases_dir / case_id / "case_state.json.lock", time.monotonic() + seconds
        while lock.exists() and time.monotonic() < end:
            time.sleep(0.02)

    def cancel(self, case_id):
        self.need_on()
        with self._lock:
            if not self._job or self._job["case_id"] != case_id:
                raise ChatRefused("NOTHING_TO_CANCEL")
            if not self._stop.is_set():
                self._why = "CANCELLED"
            self._stop.set()
            job = self._job
        return self._public(S.Chat(self.home, case_id).job() or job, True)

    def shutdown(self):
        with self._lock:
            self._closed = True
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.grace_s + 60)

    # ---- the conversation
    def _public(self, j, alive):
        state, code, message = j["state"], j.get("code", ""), j.get("message", "")
        if alive:                                            # until the process is gone, also when its answer is already written
            state, code, message = "STOPPING" if self._stop.is_set() else S.RUNNING, "", ""
        elif state == S.RUNNING:
            state, code, message = "FAILED", "INTERRUPTED", TEXT["INTERRUPTED"]
        return {"job_id": j["job_id"], "question": j["question"], "deeper": j.get("deeper") is True, "state": state, "code": code, "message": message, "turn_id": j.get("turn_id"), "steps": j["steps"], "started_at": j["started_at"], "ended_at": j.get("ended_at"), "timeout_s": self.timeout_s}

    def _read(self, case_id):
        """-> (chat folder, results of the stored questions, number of parts left out, the case). Made again only when a file changed."""
        chat = S.Chat(self.home, case_id)
        try:
            st = (self.config.cases_dir / case_id / "case_state.json").stat()
            key = (case_id, st.st_mtime_ns, st.st_size, chat.signature())
            seen = self._seen
            if seen.get("key") != key:
                case = ScanCase(self.config, case_id)
                session = chat.session(case)
                seen = self._seen = {"key": key, "turns": session.results, "dropped": session.dropped, "case": case}
        except OSError as exc:
            raise ChatRefused("NO_CASE", "Không mở được hồ sơ quét của file này.") from exc
        except CaseProblem as exc:
            raise ChatRefused(exc.code, str(exc)) from exc
        return chat, seen["turns"], seen["dropped"], seen["case"]

    def conversation(self, case_id):
        self.need_on()
        alive = self.running_case() == case_id               # asked first: an answer that comes now is then shown at the next look, never lost
        job = S.Chat(self.home, case_id).job()
        chat, turns, dropped, case = self._read(case_id)
        ratings = chat.ratings()
        return {"turns": [{**t, "rating": ratings.get(t["turn_id"])} for t in turns], "left_out": dropped, "job": self._public(job, alive) if job else None,
                "detector": {"alerted": case.alerted, "text": R.detector_line(case.alerted)}, "code": self._code(case), "model": self._model(), "can_deepen": any(t["stop"]["code"] != "BY_CODE" for t in turns)}

    @staticmethod
    def _code(case):
        """Whether the AI can read the code of this file, and what the user can do when it cannot"""
        state = case.code_state()
        return {"state": state, "text": CODE_TEXT.get(state, ""), "can_retry": state == "FAILED_BEFORE"}

    def _model(self):
        """Whether the local AI could answer now. Not asked while it works: its answer is then known, and it may be slow."""
        at, known = self._ready
        if known is None or not (self.running_case() or time.monotonic() - at < MODEL_KNOWN_S):
            try:
                M.LocalModel(self.model, timeout=MODEL_CHECK_S)
                known = {"ready": True, "code": None, "text": None}
            except M.ModelProblem as exc:
                known = {"ready": False, "code": exc.code, "text": TEXT.get(exc.code, str(exc))}
            self._ready = time.monotonic(), known
        return {"name": self.model, **known}

    def retry_code(self, case_id):
        """The user lets the AI try the code analysis again that failed for this file"""
        self.need_on()
        case = self._read(case_id)[3]
        if case.code_state() != "FAILED_BEFORE":
            raise ChatRefused("NOTHING_TO_RETRY")
        case.failures.clear()
        return self._code(case)

    def feedback(self, case_id, turn_id, rating, comment=""):
        self.need_on()
        if rating not in L.FEEDBACK or not isinstance(comment, str) or len(comment) > MAX_COMMENT:
            raise ChatRefused("BAD_FEEDBACK")
        chat, turns, _, _ = self._read(case_id)
        if turn_id not in [t["turn_id"] for t in turns]:
            raise ChatRefused("NO_TURN")
        chat.log.feedback(case_id, turn_id, rating, X.clean(comment))
        return {"turn_id": turn_id, "rating": rating}


if __name__ == "__main__":
    from dacn.config import AppConfig
    sys.exit(answer(AppConfig.from_home(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]))
