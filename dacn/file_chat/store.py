"""Where the research chat keeps its data (`file-chat-store-v1`): <home>/file_chat.

    setting.json                    on or off, and which warning was accepted
    cases/<case id>/session.json    the conversation, without evidence   job.json  the last question and its progress   log.jsonl  the log
    code_failed/<sha256>.json       see ledger.py

A case folder is removed together with the scan (dacn/mvp.py).
"""
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import case_manager as cm

from . import log as L
from .session import Session

SETTING_VERSION, JOB_VERSION, WARNING_VERSION = "file-chat-setting-v1", "file-chat-job-v2", "file-chat-warning-v1"
# Shown before the module is turned on. A changed text needs a new version, and then a new yes of the user.
WARNING = ("Đây là phần nghiên cứu, đang thử nghiệm. AI chạy trên máy này và có thể trả lời sai hoặc thiếu. Câu trả lời của AI không phải kết quả quét và không làm thay đổi kết quả quét. "
           "Mỗi câu hỏi có thể mất vài phút và dùng nhiều bộ nhớ. Nội dung trò chuyện được lưu trên máy này và bị xóa cùng với lần quét.")
STOPS = ("CANCELLED", "TIMEOUT", "FILE_REQUEST")             # why the parent ended a question; FILE_REQUEST: the user asked for quarantine
RUNNING, STATES = "RUNNING", ("RUNNING", "DONE", "FAILED", "CANCELLED", "TIMEOUT")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def stopped_as(reason):
    """The state of a question that was ended for this reason"""
    return "TIMEOUT" if reason == "TIMEOUT" else "CANCELLED"


def setting(home):
    """Off unless the file says on, in this version and for the present warning. A damaged file is off."""
    try:
        s = cm.read_json(Path(home) / "file_chat" / "setting.json")
        on = s["version"] == SETTING_VERSION and s["enabled"] is True and s["accepted_warning"] == WARNING_VERSION
    except (OSError, ValueError, KeyError, TypeError):
        s, on = {}, False
    return {"enabled": on, "accepted_at": s.get("accepted_at") if on else None, "warning": {"version": WARNING_VERSION, "text": WARNING}}


def set_setting(home, enabled, accepted=None):
    if enabled and accepted != WARNING_VERSION:
        raise ValueError("the warning was not accepted")
    path = Path(home) / "file_chat" / "setting.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    cm.write_atomic(path, {"version": SETTING_VERSION, "enabled": bool(enabled), "accepted_warning": WARNING_VERSION if enabled else None, "accepted_at": now() if enabled else None})
    return setting(home)


class Chat:
    """The folder of one case"""

    def __init__(self, home, case_id):
        if not cm.CASE_RE.fullmatch(str(case_id)):
            raise ValueError("bad case id")
        self.case_id, self.dir = case_id, Path(home) / "file_chat" / "cases" / case_id
        self.log = L.Log(self.dir / "log.jsonl")

    def signature(self):
        """Changes whenever the stored conversation changes"""
        try:
            st = (self.dir / "session.json").stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None

    def _write(self, name, obj):
        self.dir.mkdir(parents=True, exist_ok=True)
        cm.write_atomic(self.dir / name, obj)

    def session(self, case):
        """The conversation of this case. One that cannot be read counts as none; `save` keeps its file aside."""
        try:
            return Session.load(cm.read_json(self.dir / "session.json"), case)
        except (OSError, ValueError):
            return Session(case.case_id)

    def save(self, session, was_read):
        path = self.dir / "session.json"
        if path.exists() and not was_read:
            os.replace(path, self.dir / f"session-unread-{time.time_ns()}.json")
        self._write("session.json", session.dump())

    def readable(self):
        """Whether the stored conversation is one of this version"""
        try:
            data = cm.read_json(self.dir / "session.json")
            return isinstance(data, dict) and (data.get("version"), data.get("case_id")) == (Session.VERSION, self.case_id)
        except (OSError, ValueError):
            return False

    def job(self):
        try:
            j = cm.read_json(self.dir / "job.json")
            return j if isinstance(j, dict) and j.get("version") == JOB_VERSION and j.get("state") in STATES else None
        except (OSError, ValueError):
            return None

    def put_job(self, job):
        self._write("job.json", {"version": JOB_VERSION, **job})

    # The parent asks for the end with a file, because the child has no console and must finish a commit by itself.
    def stop(self, reason):
        self._write("stop.json", {"reason": reason})

    def stop_reason(self):
        try:
            why = cm.read_json(self.dir / "stop.json")["reason"]
            return why if why in STOPS else "CANCELLED"
        except (OSError, ValueError, KeyError, TypeError):
            return "CANCELLED" if (self.dir / "stop.json").exists() else None

    def clear_stop(self):
        (self.dir / "stop.json").unlink(missing_ok=True)

    def ratings(self):
        """turn id -> the last rating of the user"""
        out = {}
        try:
            lines = self.log.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return out
        for line in lines:
            if '"kind": "feedback"' in line:
                try:
                    r = json.loads(line)
                    if r["rating"] in L.FEEDBACK:
                        out[r["turn_id"]] = r["rating"]
                except (ValueError, KeyError, TypeError):
                    continue
        return out
