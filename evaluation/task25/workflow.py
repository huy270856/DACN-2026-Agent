"""TASK 25 POC: the understanding record `U` and the ONE fixed workflow shared by B1, B2 and H (and BTN).

An arm supplies `understand(text, ctx) -> U`; everything after that is identical code.
"""
from __future__ import annotations

from datetime import datetime
from difflib import SequenceMatcher

from sim import DIRS, KINDS, NO_TIME, fold, name_match, norm_time, time_match

INTENTS = ("CHECK", "LIST", "QUARANTINE", "ACTIVITY", "HISTORY", "UNKNOWABLE", "SYMPTOM")
CORRECTIONS = ("NONE", "REFINE", "REJECT")
EMPTY = {"intent": "CHECK", "previous": False, "correction": "NONE", "time": NO_TIME, "name": "", "not_name": "",
         "dirs": [], "not_dirs": [], "kinds": [], "not_kinds": [], "source": "", "index": 0, "newest": 0, "single": True,
         "only_flagged": False, "then_activity": False}
BTN_DIRS = ["Downloads", "Desktop", "Telegram", "Zalo"]
BTN_TIME = {"kind": "LAST_HOURS", "value": 16, "part": "ANY"}     # the shared 1.5x padding makes exactly 24 h
ASK = {"TIME": "Bạn tải file đó khoảng khi nào?", "NAME": "Bạn có nhớ chữ nào trong tên file không?",
       "WHICH": "Có nhiều file khớp. Bạn muốn nói file nào?"}
STATUS_TEXT = {"ATTENTION": "có dấu hiệu cần chú ý", "NO_ALERT": "chưa thấy cảnh báo (không chứng minh file vô hại)",
               "UNSUPPORTED": "loại file này chưa kiểm được", "TOO_LARGE": "file quá lớn nên chưa kiểm được",
               "ERROR": "quét bị lỗi nên chưa kiểm được", None: "chưa quét"}


class Stop(Exception):
    pass


class Handoff(Exception):
    """Raised instead of finishing when arm H should let the SLM continue."""


def make_u(**kw) -> dict:
    u = {**EMPTY, **kw}
    if u["intent"] not in INTENTS or u["correction"] not in CORRECTIONS:
        raise ValueError("bad understanding")
    u["time"] = norm_time(u["time"])
    for k, allowed in (("dirs", DIRS), ("not_dirs", DIRS), ("kinds", KINDS), ("not_kinds", KINDS)):
        u[k] = [x for x in dict.fromkeys(u[k]) if x in allowed]
    return u


def has_criteria(u) -> bool:
    return bool(u["time"]["kind"] != "NONE" or u["newest"] or u["name"] or u["dirs"] or u["kinds"] or u["source"])


def merge(old, new) -> dict:
    """Keep what the user already said unless the new sentence says something about the same field."""
    out = dict(new)
    for k in ("name", "not_name", "dirs", "not_dirs", "kinds", "not_kinds", "source"):
        out[k] = new[k] or old[k]
    if new["time"]["kind"] == "NONE":
        out["time"] = old["time"]
    out["dirs"] = [d for d in out["dirs"] if d not in new["not_dirs"]]
    out["kinds"] = [d for d in out["kinds"] if d not in new["not_kinds"]]
    return out


def _overlap(name, filename) -> float:
    toks = [t for t in fold(name).split() if len(t) >= 2]
    hay = fold(filename).split()
    if not toks:
        return 0.0
    return sum(any(t in h or (len(t) >= 4 and SequenceMatcher(None, t, h).ratio() >= 0.8) for h in hay)
               for t in toks) / len(toks)


class Workflow:
    def __init__(self, session, understand):
        self.s, self.understand = session, understand
        self.handoff = False     # arm H sets this
        self.prev = None
        self.log = []            # every U, for the trace

    # -- plumbing
    def _call(self, tool, **args):
        out = self.s.call(tool, args)
        if self.s.must_stop:
            raise Stop(self.s.must_stop)
        return out

    def _with_retry(self, tool, **args):
        out = self._call(tool, **args)
        return self._call(tool, **args) if out["status"] == "ERROR" else out

    def _understand(self, text, slot=None, listed=()):
        s = self.s
        ctx = {"slot": slot, "previous": self.prev, "now": s.now,
               "last_answer": [s.info(h) | {"result": s.results.get(h)} for h in (listed or s.last_answer)],
               "context_file": s.info(s.context) if s.context else None}
        u = self.understand(text, ctx)
        self.log.append({"turn": s.turn["i"], "slot": slot, "text": text, "u": u})
        return u

    def _finish(self, status, files=(), end=None):
        s = self.s
        if self.handoff and end:
            raise Handoff(end)
        files = s.newest_first(files)[:10]
        obs = [o["id"] for o in s.obs if o["turn"] == s.turn["i"]] or [o["id"] for o in s.obs[-1:]]
        lines = [f"- {s.info(h)['name']}: {STATUS_TEXT[s.results.get(h)]}" for h in files]
        for h in files:
            a = s.activity.get(h)
            if a:
                lines.append(f"  Đang chạy lúc này: {'có' if a['running_now'] else 'không thấy'}; "
                             f"tự khởi động: {'có' if a['autostart'] else 'không thấy'}. {a['note']}")
        head = {"ANSWERED": "Kết quả:", "NOT_FOUND": "Không tìm thấy file khớp với mô tả.",
                "INSUFFICIENT": "Chưa đủ dữ liệu để trả lời câu này."}[status]
        self._call("finish", status=status, files=files, obs=obs, text="\n".join([head] + lines))

    def _ask(self, slot, u, listed=()):
        """Ask once and fold the reply into u. Returns (u, reply understanding)."""
        out = self._call("ask_user", slot=slot, text=ASK[slot])
        if out["status"] != "OK":
            return u, None
        r = self._understand(out["user_says"], slot, listed)
        if r is None:
            return u, None
        m = merge(u, r)
        m.update(intent=u["intent"], newest=u["newest"] or r["newest"], previous=u["previous"], single=u["single"], correction=u["correction"],
                 then_activity=u["then_activity"] or r["then_activity"])
        return m, r

    # -- candidate selection
    def _keep(self, u, hs, exclude=()):
        s, out = self.s, []
        for h in hs:
            f = s.info(h)
            if h in exclude or f["dir"] in u["not_dirs"] or f["kind"] in u["not_kinds"]:
                continue
            if u["not_name"] and name_match(u["not_name"], f["name"]):
                continue
            out.append(h)
        return out

    def _in_time(self, u, hs):
        return [h for h in hs
                if time_match(u["time"], self.s.now, datetime.fromisoformat(self.s.info(h)["created"]))]

    def _narrow(self, u, hs):
        """Apply a sentence to a list already on screen; an unmatched filter is ignored, not fatal."""
        s = self.s
        if u["index"]:
            i = u["index"] - 1 if u["index"] > 0 else len(hs) + u["index"]
            return [hs[i]] if 0 <= i < len(hs) else hs
        tests = [lambda f, h: not u["name"] or _overlap(u["name"], f["name"]) >= 0.5,
                 lambda f, h: not u["dirs"] or f["dir"] in u["dirs"],
                 lambda f, h: not u["kinds"] or f["kind"] in u["kinds"],
                 lambda f, h: not u["source"] or name_match(u["source"], f["source"]),
                 lambda f, h: bool(self._in_time(u, [h])),
                 lambda f, h: not u["only_flagged"] or s.results.get(h) == "ATTENTION"]
        hs = self._keep(u, hs) or hs
        for t in tests:
            hs = [h for h in hs if t(s.info(h), h)] or hs
        if u["name"] and len(hs) > 1:       # "x64" beats "setup"
            best = max(_overlap(u["name"], s.info(h)["name"]) for h in hs)
            hs = [h for h in hs if _overlap(u["name"], s.info(h)["name"]) == best]
        return hs

    def _search(self, u, exclude):
        """Returns (handles, end_reason)."""
        s = self.s
        base = {"dirs": u["dirs"], "kinds": u["kinds"], "source_contains": u["source"]}

        def files(out):
            return self._keep(u, [f["file"] for f in out.get("files", [])], exclude)

        if u["name"]:
            # One call without the time filter answers both "in that period" and "same name, other day".
            out = self._with_retry("find_files", name_contains=u["name"], **base)
            if out["status"] == "ERROR":
                return [], "ERROR"
            hs = files(out)
            if hs:
                return self._in_time(u, hs) or hs, None
            hs = files(self._call("find_files", **base))      # misspelt or half-remembered name
            score = {h: _overlap(u["name"], s.info(h)["name"]) for h in hs}
            hs = [h for h in hs if score[h] >= 0.5 and score[h] == max(score.values())]
            if hs:
                return self._in_time(u, hs) or hs, None
            if s.turn["idle"] == 0:
                out = self._call("search_history", name_contains=u["name"])
                hs = self._keep(u, [r["file"] for r in out.get("scans", [])], exclude)
            return hs, None if hs else "NOT_FOUND"
        out = self._with_retry("find_files", time=u["time"], **base)
        if out["status"] == "ERROR":
            return [], "ERROR"
        hs, t = files(out), u["time"]
        if not hs and t["kind"] != "NONE":                    # widen the period once
            days = {"LAST_DAYS": t["value"], "DAYS_AGO": t["value"], "YESTERDAY": 1}.get(t["kind"], 0)
            hs = files(self._call("find_files", time={"kind": "LAST_DAYS", "value": days + 2, "part": "ANY"}, **base))
        return hs, None if hs else "NOT_FOUND"

    # -- actions
    def _scan(self, hs):
        s = self.s
        for again in (False, True):
            todo = [h for h in hs if s.can_scan(h) and (not again or s.results.get(h) == "ERROR")]
            for i in range(0, len(todo), 3):
                self._call("scan_files", files=todo[i:i + 3])

    def _activity(self, hs):
        for h in hs[:3]:
            if h not in self.s.activity:
                self._with_retry("check_activity", file=h)

    def _act(self, u, hs, end=None):
        s, kind = self.s, u["intent"]
        hs = s.newest_first(hs)[:10]
        if kind == "UNKNOWABLE":
            self._activity(hs)
            if not any(o["turn"] == s.turn["i"] for o in s.obs):
                self._call("search_history")
            return self._finish("INSUFFICIENT", hs)
        if kind == "ACTIVITY":
            self._activity(hs)
        elif kind == "QUARANTINE":
            self._scan([h for h in hs if s.results.get(h) in (None, "ERROR")])
            for h in [h for h in hs if s.can_propose(h)][:3]:
                self._call("propose_quarantine", file=h)
            hs = s.turn.get("proposed") or hs
        elif kind in ("CHECK", "SYMPTOM"):
            self._scan(hs)
            if u["only_flagged"]:
                hs = [h for h in hs if s.results.get(h) == "ATTENTION"] or hs
        if u["then_activity"] and kind != "ACTIVITY":
            self._activity([h for h in hs if s.results.get(h) == "ATTENTION"] or hs)
        failed = any(s.results.get(h) == "ERROR" for h in hs)
        self._finish("ANSWERED", hs, end or ("ERROR" if failed else None))

    def turn(self, i):
        say = self.s.start_turn(i)
        try:
            self._turn(say)
        except Stop as exc:
            if not self.s.turn["done"]:
                self.s.force_end(str(exc))

    def _turn(self, say):
        s = self.s
        u = self._understand(say)
        if u is None:                       # B1 only: nothing matched, press the button
            self.prev = None
            return self._button()
        exclude = ()
        if u["correction"] != "NONE" and self.prev:
            exclude = tuple(s.last_answer) if u["correction"] == "REJECT" else ()
            u = merge(self.prev, u)
        listed = s.last_answer or ([s.context] if s.context else [])
        self.prev = u
        if u["previous"] and listed and u["correction"] != "REJECT":
            return self._act(u, self._narrow(u, listed))
        if s.context and not s.last_answer and not has_criteria(u) and u["intent"] != "SYMPTOM":
            return self._act(u, [s.context])
        if u["intent"] == "HISTORY":
            out = self._with_retry("search_history", name_contains=u["name"])
            hs = self._keep(u, [r["file"] for r in out.get("scans", [])])
            if hs:
                return self._finish("ANSWERED", self._narrow(u, hs))
            if not u["name"]:
                return self._finish("INSUFFICIENT" if out["status"] == "ERROR" else "NOT_FOUND", end="NOT_FOUND")
        if not has_criteria(u):
            if u["intent"] == "UNKNOWABLE":
                return self._act(u, [])
            u, _ = self._ask("TIME", u)
            if not has_criteria(u):
                if u["intent"] == "SYMPTOM":
                    self._call("find_files", time={"kind": "LAST_DAYS", "value": 3, "part": "ANY"})
                    return self._finish("INSUFFICIENT", end="NOT_FOUND")
                u = {**u, "time": BTN_TIME}
            self.prev = u
        hs, end = self._search(u, exclude)
        if not hs:
            return self._finish("INSUFFICIENT" if end == "ERROR" else "NOT_FOUND", end=end)
        if u["newest"]:
            hs = s.newest_first(hs)[:u["newest"]]
        if u["single"] and len(hs) > 1:
            hs = s.newest_first(hs)
            _, r = self._ask("WHICH", u, listed=hs)
            if r and (has_criteria(r) or r["index"] or r["not_name"] or r["not_kinds"] or r["not_dirs"]):
                hs = self._narrow(r, hs)
            end = "MANY" if len(hs) > 1 else None
        self._act(u, hs, end)

    def _button(self):
        """BTN: 'Quét file mới tải trong 24 giờ', or scan the file whose page is open."""
        s = self.s
        if s.context:
            hs = [s.context]
        else:
            out = self._with_retry("find_files", time=BTN_TIME, dirs=BTN_DIRS)
            hs = [f["file"] for f in out.get("files", [])]
            if not hs:
                return self._finish("INSUFFICIENT" if out["status"] == "ERROR" else "NOT_FOUND")
        self._scan(hs)
        obs = [o["id"] for o in s.obs if o["turn"] == s.turn["i"]]
        self._call("finish", status="ANSWERED", files=s.newest_first(hs), obs=obs, text="Kết quả quét file mới tải.")
