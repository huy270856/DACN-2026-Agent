"""What one chat about a file knows, and how it is kept between questions (`file-chat-session-v2`).

A stored chat names its evidence and never holds it: tool, value and evidence id of every look, and the sentences of the SLM with the
cards they cite. On loading, every card is made again from the case and every sentence is checked again, so an edited or old file can
only lose content; it cannot show evidence that the case does not prove.
"""
import re
from datetime import datetime, timezone

from . import cards as K, case_tools as CT, prompts as P, render as R, text as X

VERSION = "file-chat-session-v2"
MESSAGES = {"CANNOT": R.CANNOT, "SAME": R.SAME, "NOT_WRITTEN": R.NOT_WRITTEN, "REASON": R.REASON, "LOST": "Câu trả lời cũ này không hiện lại được, vì bằng chứng của nó không còn khớp với hồ sơ hoặc với phiên bản hiện tại của ứng dụng."}
STATUS = ("ANSWERED", "CANNOT_ANSWER")
STORED = ("id", "at", "question", "status", "stop", "message", "gap", "unknown", "rows", "shown", "last", "now", "broken", "steps", "context_full", "stored_only", "model", "seconds")
MAX_TURNS, MAX_OBSERVATIONS = 200, 500


def number(i):
    return int(i[1:].split(".")[0])


def observation(i, tool, value, got):
    return {"id": i, "tool": tool, "value": value, "scope": got["scope"], "matched": got["matched"], "terms": got["terms"], "managed": got.get("managed", False), "evidence_id": got["evidence_id"], "how": got["how"],
            "version": got["version"], "items": {f"{i}.{n}": x for n, x in enumerate(got["items"], 1)}}


def _ids(value, pattern=r"O\d{1,3}(?:\.\d{1,3})?|DET|FILE"):
    return [i for i in value if isinstance(i, str) and re.fullmatch(pattern, i)][:1000]


class Session:
    VERSION = VERSION

    def __init__(self, case_id=""):
        """results: the turns as the UI shows them   dropped: parts of a stored chat that could not be made again"""
        self.case_id, self.observations, self.turns, self.results, self.broken, self.failed, self.readable, self.dropped = case_id, [], [], [], {}, {}, [], 0

    def add(self, tool, value, got, i=None):
        """Keeps one result of a tool. -> its observation"""
        i = i or f"O{max((number(o['id']) for o in self.observations), default=0) + 1}"
        self.observations.append(observation(i, tool, value, got))
        self.readable = list(dict.fromkeys([*self.readable, *got.get("functions", [])]))[:60]
        return self.observations[-1]

    def dump(self):
        return {"version": VERSION, "case_id": self.case_id, "observations": [{k: o[k] for k in ("id", "tool", "value", "evidence_id")} for o in self.observations],
                "turns": [{k: t[k] for k in STORED} for t in self.turns], "broken": self.broken, "failed": self.failed}

    @classmethod
    def load(cls, data, case):
        """Raises ValueError for a chat of another case or version. Anything else that is not as it was written is left out and counted in `dropped`."""
        if not isinstance(data, dict) or data.get("version") != VERSION or data.get("case_id") != case.case_id:
            raise ValueError("this session belongs to another case or version")
        s, info = cls(case.case_id), case.info()
        rows = lambda key: data[key] if isinstance(data.get(key), list) else []  # noqa: E731
        for o in rows("observations")[:MAX_OBSERVATIONS]:
            try:
                i, tool, value = o["id"], o["tool"], o["value"]
                if tool not in CT.TOOLS or not re.fullmatch(r"O[1-9]\d{0,2}", i) or CT.normal(tool, value) != value or s.observations and number(i) <= number(s.observations[-1]["id"]):
                    raise ValueError("not an observation")
                s.add(tool, value, case.restore(tool, value, o["evidence_id"], list(s.readable)), i)
            except (CT.ToolProblem, ValueError, KeyError, TypeError, AttributeError):
                s.dropped += 1
        for t in rows("turns")[-MAX_TURNS:]:
            try:
                s.keep(_turn(t), info, case.alerted)
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                s.dropped += 1
        known = lambda d, kind: {t: v for t, v in (d if isinstance(d, dict) else {}).items() if t in CT.TOOLS and isinstance(v, kind)}  # noqa: E731
        s.broken, s.failed = {t: re.sub(r"[^A-Z0-9_]", "_", v)[:60] for t, v in known(data.get("broken"), str).items()}, known(data.get("failed"), int)
        return s

    def keep(self, turn, info, alerted):
        """Adds an answered question. -> its result for the UI"""
        result = self.view(turn, info, alerted)
        said = [x["text"] for x in result["answer"]]
        self.turns.append({**turn, "answer": " ".join(said) or (R.REASON if turn["message"] == "REASON" else ""), "sentences": said})
        self.results.append(result)
        return result

    def view(self, turn, info, alerted, notice=None):
        """One question as the UI shows it. The only way to a result, for a new answer and for a stored one: cards from the observations of
        that time, and every sentence through the check."""
        seen = [o for o in self.observations if number(o["id"]) <= turn["last"]]
        cards, now, question, status = K.build(info, alerted, seen), set(turn["now"]), turn["question"], turn["status"]
        checks = R.judge(turn["rows"], {i: cards[i] for i in turn["shown"] if i in cards}, question) if status == "ANSWERED" else []
        message = notice if notice is not None else MESSAGES[turn["message"] or "LOST"]
        if status == "ANSWERED" and not turn["message"] and not any(c["status"] != "DROP" for c in checks):
            status = "CANNOT_ANSWER"
        technical = {i: {"raw": x["raw"], "evidence_id": o["evidence_id"], "tool": o["tool"]} for o in seen for i, x in o["items"].items() if isinstance(x, dict) and "raw" in x}
        return R.build(turn_id=turn["id"], at=turn["at"], question=question, status=status, steps=[_step(x, seen, cards) for x in turn["steps"]], stop=turn["stop"], cards=cards, checks=checks, unknown=turn["unknown"],
                       gap=R.gap_text(turn["gap"], cards, question) if status in STATUS else "", now=now, broken=turn["broken"], alerted=alerted, technical=technical, model=turn["model"], seconds=turn["seconds"],
                       notice=message, context_full=turn["context_full"], stored_only=CT.STORED.get(turn["stored_only"]) and {"code": turn["stored_only"], "text": CT.STORED[turn["stored_only"]]},
                       found=found(cards, question, now) if turn["message"] == "NOT_WRITTEN" else ())


def found(cards, question, now):
    """The cards to show when there is no answer: near to the question first, then what was read for it"""
    good = {i for i, c in cards.items() if c.get("obs") and c["kind"] not in ("UNEXPLAINED", "WITHHELD", "NOT_SEEN")}
    return [i for i in dict.fromkeys([*K.nearest(cards, question), *(i for i, c in cards.items() if c.get("obs") in now)]) if i in good][:R.MAX_BASIS]


def _seconds(value):
    value = float(value)
    if not 0 <= value < 1e6:                                 # also no NaN, which is no JSON for the browser
        raise ValueError("not a time")
    return value


def _turn(t):
    """A stored turn with every field of the right kind, or an exception"""
    if t["status"] not in STATUS or t["message"] not in ("", "CANNOT", "SAME", "NOT_WRITTEN", "REASON") or not re.fullmatch(r"TURN-[0-9a-f]{16}", t["id"]) or not isinstance(t["question"], str):
        raise ValueError("not a turn")
    rows = [{"kind": r["kind"] if r["kind"] == "INFERENCE" else "FACT", "text": str(r["text"])[:P.SENTENCE_CHARS], "evidence": _ids(r["evidence"])} for r in t["rows"][:20]]
    steps = [{"n": int(x["n"]), "tool": x["tool"], "value": X.clean(x["value"])[:P.VALUE_CHARS], "result": re.sub(r"[^A-Z0-9_]", "_", x["result"])[:60], "added": int(x["added"]), "seconds": _seconds(x["seconds"]), "by_code": x["by_code"] is True,
              "enough": x["enough"] is True, "observation": (_ids([x["observation"]]) or [None])[0]} for x in t["steps"][:20] if x["tool"] is None or x["tool"] in CT.TOOLS]
    return {"id": t["id"], "at": datetime.fromisoformat(t["at"]).astimezone(timezone.utc).isoformat(timespec="seconds"), "question": X.clean(t["question"])[:1000], "status": t["status"], "stop": t["stop"] if t["stop"] in R.STOPPED else "OTHER",
            "message": t["message"], "gap": str(t["gap"])[:P.GAP_CHARS], "unknown": [u for u in t["unknown"] if u in P.CHOICES], "rows": rows, "shown": _ids(t["shown"]), "last": int(t["last"]), "now": _ids(t["now"], r"O\d{1,3}"),
            "broken": [b for b in t["broken"] if b in CT.TOOLS], "steps": steps, "context_full": t["context_full"] is True, "stored_only": t["stored_only"] if t["stored_only"] in CT.STORED else "",
            "model": {k: re.sub(r"[^\w.:-]", "", str(t["model"][k]))[:40] for k in ("name", "digest")}, "seconds": _seconds(t["seconds"])}


def _step(x, seen, cards):
    """One step for the UI: what was looked at and what it gave. The words come from code, the rest from its observation."""
    t, o = x["tool"], next((o for o in seen if o["id"] == x["observation"]), None)
    return {"n": x["n"], "tool": t, "label": R.TOOL_VI[t] if t else R.STOPPED["ENOUGH"] if x["enough"] else "Dừng tìm", "value": (o or x)["value"] if t else "", "result": x["result"], "added": x["added"],
            "message": "" if o or not t else R.step_text(x["result"]), "scope": o["scope"] if o else "", "by_code": x["by_code"], "seconds": x["seconds"], "evidence_id": o["evidence_id"] if o else None,
            "cards": [i for i, c in cards.items() if o and c.get("obs") == o["id"]]}
