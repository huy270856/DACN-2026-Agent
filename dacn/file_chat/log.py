"""The structured log of the research AI (`file-chat-log-v2`), one JSON row per question or feedback.

It holds what was asked, which tools ran, which evidence was shown and cited, what the check dropped, timings and versions.
It holds no prompt, no model reasoning and no raw model output. Full paths, account names and e-mail addresses are removed.
Feedback of a user is an opinion, not a training label: it is stored as not verified.
"""
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

VERSION = "file-chat-log-v2"
# What the user pressed. v2 adds CORRECT ("Đúng") and UNCLEAR ("Khó hiểu") for the page; "đúng" is no USEFUL, so the old values stay as they are.
FEEDBACK = ("USEFUL", "PARTLY", "NOT_USEFUL", "WRONG", "CORRECT", "UNCLEAR")
_PATH = re.compile(r"(?:\\\\[?.]\\)?(?:\b[a-z]:|\\\\[\w.$-]+)(?:[\\/]+[^\\/:*?\"<>|«»\r\n]+)+[\\/]?", re.I)
_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_NEVER = {"thinking", "thought", "reasoning", "messages", "prompt", "raw_output"}


def _names():
    """Account and computer name of this machine"""
    found = {os.environ.get(k, "") for k in ("USERNAME", "USER", "COMPUTERNAME", "USERDOMAIN")} | {Path.home().name}
    return [n for n in found if len(n) >= 3]


def scrub(value):
    """The same value without full paths, account names, e-mail addresses and fields that could hold reasoning"""
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items() if k not in _NEVER}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    if not isinstance(value, str):
        return value
    value = _MAIL.sub("<EMAIL>", _PATH.sub(lambda m: "<PATH>\\" + re.split(r"[\\/]+", m.group(0).rstrip("\\/"))[-1], value))
    for n in _names():
        value = re.sub(rf"(?<!\w){re.escape(n)}(?!\w)", "<USER>", value, flags=re.I)
    return value


class Log:
    def __init__(self, path):
        self.path = Path(path)

    def write(self, kind, row):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        row = {"schema_version": VERSION, "kind": kind, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **scrub(row)}
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        return row

    def feedback(self, case_id, turn_id, rating, comment=""):
        if rating not in FEEDBACK:
            raise ValueError("unknown rating")
        return self.write("feedback", {"case_id": case_id, "turn_id": turn_id, "rating": rating, "comment": str(comment)[:1000], "verified": False, "training_label": False})
