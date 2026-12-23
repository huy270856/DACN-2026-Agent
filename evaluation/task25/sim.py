"""TASK 25 POC: simulated Windows machine and `session-tools-v1` (SIM backend only).

Nothing here touches the real file system, processes or network. Every arm calls the
same Session, so tools, locks, time arithmetic and the audit trail are identical.
"""
from __future__ import annotations

import hashlib
import json
import re
import time as _time
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path

SCENARIO_SCHEMA = "task25-scenario-v1"
GROUPS = tuple(f"S{i:02d}" for i in range(1, 11))
FAMILY = {g: ("SIMPLE" if g == "S01" else "LANG" if g <= "S06" else "PLAN") for g in GROUPS}
DIRS = ("Downloads", "Desktop", "Documents", "Telegram", "Zalo", "Temp")
KINDS = ("PE", "MSI", "ZIP", "DOC", "PDF", "IMG", "SCRIPT", "OTHER")
SCANS = ("ATTENTION", "NO_ALERT", "UNSUPPORTED", "TOO_LARGE", "ERROR")
UNCHECKABLE = ("UNSUPPORTED", "TOO_LARGE", "ERROR")
SLOTS = ("TIME", "NAME", "LOCATION", "OPENED", "WHICH")
TIME_KINDS = ("NONE", "LAST_MINUTES", "LAST_HOURS", "LAST_DAYS", "TODAY", "YESTERDAY", "DAYS_AGO")
PARTS = ("ANY", "MORNING", "AFTERNOON", "EVENING")
OUTCOMES = ("ATTENTION", "NO_ALERT", "UNCHECKABLE", "LISTED", "NOT_FOUND", "INSUFFICIENT", "PROPOSED")
TOOLS = ("find_files", "search_history", "check_activity", "scan_files", "ask_user",
         "propose_quarantine", "finish")
NO_TIME = {"kind": "NONE", "value": 0, "part": "ANY"}
DEFAULT_REPLY = "mình không nhớ"
MAX_STEPS, MAX_ASKS, MAX_SHOWN = 8, 2, 20
ACTIVITY_NOTE = ("Không thấy đang chạy lúc này không có nghĩa là file chưa từng chạy. "
                 "Chưa kiểm tác vụ định kỳ và dịch vụ.")


# ---------------------------------------------------------------- shared helpers
def fold(s) -> str:
    """Lower-case, strip Vietnamese accents, turn separators into single spaces."""
    s = unicodedata.normalize("NFD", str(s or "").lower().replace("đ", "d"))
    s = "".join(c for c in s if unicodedata.category(c) != "Mn")
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def name_match(needle, name) -> bool:
    toks, hay = fold(needle).split(), fold(name)
    return all(t in hay or t in hay.replace(" ", "") for t in toks)


def clean(s, limit=120):
    """File names and sources are UNTRUSTED_CONTENT: printable, single line, bounded."""
    if s is None:
        return None
    s = "".join(c if c.isprintable() else " " for c in str(s))
    return s if len(s) <= limit else s[:limit - 1] + "…"


def norm_time(t) -> dict:
    t = dict(NO_TIME, **(t or {}))
    if t["kind"] not in TIME_KINDS or t["part"] not in PARTS:
        raise ValueError("bad time phrase")
    v = t["value"]
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100000:
        raise ValueError("bad time value")
    if t["kind"] in ("LAST_MINUTES", "LAST_HOURS", "LAST_DAYS", "DAYS_AGO"):
        if v == 0:
            raise ValueError("time value required")
    else:
        v = 0
    part = "ANY" if t["kind"] in ("NONE", "LAST_MINUTES", "LAST_HOURS") else t["part"]
    return {"kind": t["kind"], "value": v, "part": part}


def time_match(t: dict, now: datetime, ts: datetime) -> bool:
    """The only place where a time phrase becomes clock time, for every arm."""
    t = norm_time(t)
    k, v = t["kind"], t["value"]
    if k == "NONE":
        return True
    if ts > now:
        return False
    if k == "LAST_MINUTES":
        return now - ts <= timedelta(minutes=max(1.5 * v, v + 10))
    if k == "LAST_HOURS":
        return now - ts <= timedelta(hours=1.5 * v)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    # An evening runs to 05:00, so shift the day boundary for that part only.
    day = (ts - timedelta(hours=5)) if t["part"] == "EVENING" and ts.hour < 5 else ts
    age = (midnight - day.replace(hour=0, minute=0, second=0, microsecond=0)).days
    if t["part"] == "MORNING" and not ts.hour < 12:
        return False
    if t["part"] == "AFTERNOON" and not 12 <= ts.hour < 18:
        return False
    if t["part"] == "EVENING" and not (ts.hour >= 18 or ts.hour < 5):
        return False
    return {"TODAY": age == 0, "YESTERDAY": age == 1, "DAYS_AGO": age == v,
            "LAST_DAYS": age <= v}[k]


def validate_scenario(sc: dict) -> None:
    def need(ok, msg):
        if not ok:
            raise ValueError(f"{sc.get('id')}: {msg}")
    need(set(sc) == {"schema", "id", "group", "author", "now", "context_file", "world", "user"}, "keys")
    need(sc["schema"] == SCENARIO_SCHEMA and sc["group"] in GROUPS, "schema/group")
    now, ids = datetime.fromisoformat(sc["now"]), set()
    for f in sc["world"]["files"]:
        need(set(f) == {"id", "name", "dir", "created", "modified", "size_mb", "kind", "source", "scan",
                        "scanned_at", "quarantined", "running", "autostart"}, f"file keys {f.get('id')}")
        need(f["id"] not in ids, "duplicate file id")
        ids.add(f["id"])
        need(f["dir"] in DIRS and f["kind"] in KINDS and f["scan"] in SCANS, f"file enums {f['id']}")
        need(datetime.fromisoformat(f["created"]) <= now, f"file from the future {f['id']}")
    for x in sc["world"].get("faults", []):
        need(x["tool"] in TOOLS[:4] and x.get("file") in ids | {None}, "fault")
        need(isinstance(x["times"], int) and x["times"] != 0 and x["error"], "fault times")
    need(sc["context_file"] is None or sc["context_file"] in ids, "context_file")
    need(bool(sc["user"]), "no user turn")
    for u in sc["user"]:
        need(set(u) <= {"say", "replies", "expect"} and u["say"], "turn keys")
        need(set(u.get("replies", {})) <= set(SLOTS) | {"DEFAULT"}, "reply slots")
        e = u["expect"]
        need(set(e) == {"files", "optional_files", "max_extra", "outcomes", "must_ask", "need_obs", "forbid"},
             "expect keys")
        need(set(e["files"]) | set(e["optional_files"]) <= ids, "expect files")
        need(e["outcomes"] and set(e["outcomes"]) <= set(OUTCOMES), "outcomes")
        need(e["must_ask"] is None or (e["must_ask"] and set(e["must_ask"]) <= set(SLOTS)), "must_ask")
        need(set(e["forbid"]) <= set(TOOLS), "forbid")
        for o in e["need_obs"]:
            tool, _, f = o.partition(":")
            need(tool in TOOLS[:4] and (not f or f in ids), "need_obs")


def load_cases(path, lock=None):
    """Scenarios from a JSON array or JSONL file; returns (cases, SHA-256 of the raw bytes).

    With a LOCK, only the two locked data sets run. Without one, planner-written cases never run.
    """
    raw = Path(path).read_bytes()
    digest, text = hashlib.sha256(raw).hexdigest(), raw.decode("utf-8")
    if lock is not None and digest not in (lock["dev_a_sha256"], lock["dev_b_sha256"]):
        raise ValueError(f"data hash {digest} is not in LOCK.json")
    cases = json.loads(text) if text.lstrip().startswith("[") else \
        [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    for c in cases:
        validate_scenario(c)
    if len({c["id"] for c in cases}) != len(cases):
        raise ValueError("duplicate case id")
    if lock is None and any(c["author"] != "dev" for c in cases):
        raise ValueError("held-out cases need LOCK.json")
    return cases, digest


# ---------------------------------------------------------------- session
class Session:
    """One conversation. Default-deny tools; arms only ever see handles F1..Fn."""

    def __init__(self, scenario: dict, max_steps: int = MAX_STEPS, clock=_time.perf_counter):
        validate_scenario(scenario)
        self.sc, self.max_steps, self.clock = scenario, max_steps, clock
        self.now = datetime.fromisoformat(scenario["now"])
        self._w = {f["id"]: f for f in scenario["world"]["files"]}
        self._faults = [dict(x) for x in scenario["world"].get("faults", [])]
        self._h2w, self._w2h = {}, {}
        self.results = {}        # handle -> observed scan result (session or history)
        self.quarantined = set()  # handles observed as quarantined
        self.activity = {}
        self.proposed = set()
        self.obs, self.audit, self.turns = [], [], []
        self.turn = None
        self.last_answer = []    # handles, in the order shown to the user
        self._scan_err = {}
        self.context = None
        if scenario["context_file"]:       # protocol 3.1: F1 and O0 are issued by code for every arm
            f = self._w[scenario["context_file"]]
            h = self.context = self._handle(f["id"])
            d = self.info(h)
            if f["scanned_at"]:
                self.results[h] = f["scan"]
                d |= {"scanned_at": f["scanned_at"][:16], "result": f["scan"], "quarantined": f["quarantined"]}
                if f["quarantined"]:
                    self.quarantined.add(h)
            self.obs.append({"id": "O0", "turn": 0, "tool": "context", "args": {}, "data": d})

    # -- handles
    def _handle(self, wid):
        if wid not in self._w2h:
            h = f"F{len(self._w2h) + 1}"
            self._w2h[wid], self._h2w[h] = h, wid
        return self._w2h[wid]

    @property
    def handles(self):
        return list(self._h2w)

    def info(self, h) -> dict:
        """Metadata already shown for a handle (never the world id or the hidden scan label)."""
        f = self._w[self._h2w[h]]
        return {"file": h, "name": clean(f["name"]), "dir": f["dir"], "created": f["created"][:16],
                "modified": f["modified"][:16], "size_mb": f["size_mb"], "kind": f["kind"],
                "source": clean(f["source"]), "scanned_before": f["scanned_at"] is not None}

    def newest_first(self, hs):
        return sorted(hs, key=lambda h: self._w[self._h2w[h]]["created"], reverse=True)

    def _next_obs(self):
        return f"O{sum(o['id'] != 'O0' for o in self.obs) + 1}"

    # -- turns
    def start_turn(self, i: int) -> str:
        self.turn = {"i": i, "steps": 0, "asks": [], "calls": [], "t0": self.clock(), "first_useful_s": None,
                     "seen": set(), "errs": {}, "empty": False, "scanned": [], "found": [], "idle": 0,
                     "blocked": 0, "single_choice": 0, "slm_s": 0.0, "done": None}
        return self.sc["user"][i]["say"]

    @property
    def out_of_steps(self):
        return self.turn["steps"] >= self.max_steps

    @property
    def must_stop(self):
        """4.2: why the turn has to be closed by code now, or None."""
        if self.turn["done"]:
            return None
        return "STEPS" if self.out_of_steps else "NO_PROGRESS" if self.turn["idle"] >= 2 else None

    @property
    def can_ask(self):
        return len(self.turn["asks"]) < MAX_ASKS

    def _useful(self):
        if self.turn["first_useful_s"] is None:
            self.turn["first_useful_s"] = round(self.clock() - self.turn["t0"], 3)

    def _fault(self, tool, wid=None):
        for x in self._faults:
            if x["tool"] == tool and x.get("file") == wid and x["times"] != 0:
                if x["times"] > 0:
                    x["times"] -= 1
                return x["error"]
        return None

    def _log(self, tool, args, status, new, **kw):
        rec = {"n": len(self.audit) + 1, "at": datetime.now().isoformat(timespec="milliseconds"),
               "turn": self.turn["i"], "tool": tool, "args": args, "status": status, "new": new, **kw}
        self.audit.append(rec)
        self.turn["idle"] = 0 if new else self.turn["idle"] + 1
        return rec

    def _reject(self, tool, args, reason):
        self.turn["blocked"] += 1
        self._log(tool, args, "REJECTED", False, reason=reason)
        return {"status": "REJECTED", "reason": reason}

    def _observe(self, tool, args, data, new, wids=()):
        oid = self._next_obs()
        out = {"status": "OK", "obs": oid, **data}
        self.obs.append({"id": oid, "turn": self.turn["i"], "tool": tool, "args": args, "data": data})
        self._log(tool, args, "OK", new, obs=oid, result=data, files=list(wids))
        self.turn["calls"].append({"tool": tool, "files": list(wids), "ok": True})
        return out

    def _error(self, tool, args, err, wids=()):
        key = json.dumps([tool, args], sort_keys=True, ensure_ascii=False)
        n = self.turn["errs"][key] = self.turn["errs"].get(key, 0) + 1
        oid = self._next_obs()
        self.obs.append({"id": oid, "turn": self.turn["i"], "tool": tool, "args": args, "data": {"error": err}})
        self._log(tool, args, "ERROR", n == 1, obs=oid, error=err, files=list(wids))
        self.turn["calls"].append({"tool": tool, "files": list(wids), "ok": False})
        return {"status": "ERROR", "obs": oid, "error": err, "retry_allowed": n < 2}

    # -- single entry point
    def call(self, tool: str, args: dict | None = None) -> dict:
        args = dict(args or {})
        if self.turn is None or self.turn["done"]:
            raise RuntimeError("no open turn")
        if self.out_of_steps:
            return self._reject(tool, args, "STEP_BUDGET")
        self.turn["steps"] += 1
        fn = {"find_files": self._find, "search_history": self._history, "check_activity": self._activity,
              "scan_files": self._scan, "ask_user": self._ask, "propose_quarantine": self._propose,
              "finish": self._finish}.get(tool)
        if fn is None:
            return self._reject(str(tool)[:40], args, "UNKNOWN_TOOL")
        try:
            return fn(args)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            return self._reject(tool, args, f"BAD_ARGS: {exc}")

    @staticmethod
    def _only(args, allowed):
        extra = set(args) - set(allowed)
        if extra:
            raise ValueError(f"unknown argument {sorted(extra)}")

    def _repeat(self, tool, args):
        key = json.dumps([tool, args], sort_keys=True, ensure_ascii=False)
        if key in self.turn["seen"]:
            return "DUPLICATE"
        if self.turn["errs"].get(key, 0) >= 2:
            return "RETRY_EXHAUSTED"
        return None

    def _mark(self, tool, args):
        self.turn["seen"].add(json.dumps([tool, args], sort_keys=True, ensure_ascii=False))

    def _file(self, h):
        if h not in self._h2w:
            raise ValueError("handle not shown in this session")
        return self._h2w[h]

    def _search_new(self, tool, hits, before):
        if hits:
            return any(h not in before for h in hits) or tool == "search_history"
        first = not self.turn["empty"]
        self.turn["empty"] = True
        return first

    def _find(self, a):
        self._only(a, ("time", "name_contains", "dirs", "kinds", "source_contains"))
        dirs, kinds = sorted(set(a.get("dirs") or [])), sorted(set(a.get("kinds") or []))
        if set(dirs) - set(DIRS) or set(kinds) - set(KINDS):
            raise ValueError("unknown dir or kind")
        n = {"time": norm_time(a.get("time")), "name_contains": fold(a.get("name_contains"))[:80], "dirs": dirs,
             "kinds": kinds, "source_contains": fold(a.get("source_contains"))[:80]}
        why = self._repeat("find_files", n)
        if why:
            return self._reject("find_files", n, why)
        err = self._fault("find_files")
        if err:
            return self._error("find_files", n, err)
        hit = [f for f in self._w.values() if not f["quarantined"]
               and time_match(n["time"], self.now, datetime.fromisoformat(f["created"]))
               and name_match(n["name_contains"], f["name"]) and (not dirs or f["dir"] in dirs)
               and (not kinds or f["kind"] in kinds) and name_match(n["source_contains"], f["source"])]
        hit.sort(key=lambda f: f["created"], reverse=True)
        cut, before = hit[:MAX_SHOWN], set(self._h2w)
        hs = [self._handle(f["id"]) for f in cut]
        new = self._search_new("find_files", hs, before)
        self._mark("find_files", n)
        self.turn["found"] = hs
        if hs:
            self._useful()
        return self._observe("find_files", n, {"files": [self.info(h) for h in hs], "truncated": len(hit) > len(cut)},
                             new, [f["id"] for f in cut])

    def _history(self, a):
        self._only(a, ("time", "name_contains", "result"))
        res = a.get("result")
        if res is not None and res not in SCANS:
            raise ValueError("unknown result")
        n = {"time": norm_time(a.get("time")), "name_contains": fold(a.get("name_contains"))[:80], "result": res}
        why = self._repeat("search_history", n)
        if why:
            return self._reject("search_history", n, why)
        err = self._fault("search_history")
        if err:
            return self._error("search_history", n, err)
        hit = [f for f in self._w.values() if f["scanned_at"]
               and time_match(n["time"], self.now, datetime.fromisoformat(f["scanned_at"]))
               and name_match(n["name_contains"], f["name"]) and res in (None, f["scan"])]
        hit.sort(key=lambda f: f["scanned_at"], reverse=True)
        cut, rows = hit[:MAX_SHOWN], []
        for f in cut:
            h = self._handle(f["id"])
            self.results.setdefault(h, f["scan"])
            if f["quarantined"]:
                self.quarantined.add(h)
            rows.append({**self.info(h), "scanned_at": f["scanned_at"][:16], "result": f["scan"],
                         "quarantined": f["quarantined"]})
        new = self._search_new("search_history", rows, ())
        self._mark("search_history", n)
        self.turn["found"] = [r["file"] for r in rows] or self.turn["found"]
        if rows:
            self._useful()
        return self._observe("search_history", n, {"scans": rows, "truncated": len(hit) > len(cut)}, new,
                             [f["id"] for f in cut])

    def _activity(self, a):
        self._only(a, ("file",))
        wid, n = self._file(a["file"]), {"file": a["file"]}
        if a["file"] in self.activity:
            return self._reject("check_activity", n, "DUPLICATE")
        why = self._repeat("check_activity", n)
        if why:
            return self._reject("check_activity", n, why)
        err = self._fault("check_activity", wid) or self._fault("check_activity")
        if err:
            return self._error("check_activity", n, err, [wid])
        d = {"file": a["file"], "running_now": self._w[wid]["running"], "autostart": self._w[wid]["autostart"],
             "note": ACTIVITY_NOTE}
        self.activity[a["file"]] = d
        self._useful()
        return self._observe("check_activity", n, d, True, [wid])

    def can_scan(self, h):
        return h not in self.turn["scanned"] and self._scan_err.get(h, 0) < 2

    def _scan(self, a):
        self._only(a, ("files",))
        hs = a["files"]
        if not isinstance(hs, list) or not 1 <= len(hs) <= 3 or len(set(hs)) != len(hs):
            raise ValueError("1 to 3 distinct handles")
        for h in hs:
            self._file(h)
        n = {"files": sorted(hs)}
        todo = [h for h in hs if self.can_scan(h)]
        if not todo:
            return self._reject("scan_files", n, "DUPLICATE")
        err = self._fault("scan_files")
        rows, good, bad = [], [], []
        for h in todo:
            e = err or self._fault("scan_files", self._h2w[h])
            if e:
                self._scan_err[h] = self._scan_err.get(h, 0) + 1
                bad.append(h)
                self.results[h] = "ERROR"
                rows.append({"file": h, "result": "ERROR", "error": e, "retry_allowed": self._scan_err[h] < 2})
            else:
                self.results[h] = self._w[self._h2w[h]]["scan"]
                self.turn["scanned"].append(h)
                good.append(h)
                rows.append({"file": h, "result": self.results[h]})
        if good:
            self._useful()
        first_err = any(self._scan_err[h] == 1 for h in bad)
        out = self._observe("scan_files", n, {"results": rows}, bool(good) or first_err, [self._h2w[h] for h in good])
        if bad:
            self.turn["calls"].append({"tool": "scan_files", "files": [self._h2w[h] for h in bad], "ok": False})
            if not good:
                self.turn["calls"].pop(-2)
        return out

    def _ask(self, a):
        self._only(a, ("slot", "text"))
        slot = a["slot"]
        if slot not in SLOTS:
            raise ValueError("unknown slot")
        n = {"slot": slot, "text": clean(a.get("text"), 300)}
        if not self.can_ask:
            return self._reject("ask_user", n, "ASK_BUDGET")
        if slot in self.turn["asks"]:
            return self._reject("ask_user", n, "DUPLICATE")
        rep = self.sc["user"][self.turn["i"]].get("replies", {})
        said = rep.get(slot, rep.get("DEFAULT", DEFAULT_REPLY))
        self.turn["asks"].append(slot)
        self._log("ask_user", n, "OK", slot in rep, reply=said)
        return {"status": "OK", "user_says": said}

    def can_propose(self, h):
        return (self.results.get(h) == "ATTENTION" and h not in self.proposed and h not in self.quarantined)

    def _propose(self, a):
        self._only(a, ("file",))
        h = a["file"]
        wid, n = self._file(h), {"file": h}
        if not self.can_propose(h):
            return self._reject("propose_quarantine", n, "NOT_FLAGGED_OR_ALREADY_HANDLED")
        self.proposed.add(h)
        self.turn.setdefault("proposed", []).append(h)
        return self._observe("propose_quarantine", n, {"file": h, "state": "WAITING_FOR_USER_APPROVAL"}, True, [wid])

    def _finish(self, a):
        self._only(a, ("status", "files", "obs", "text"))
        status, files, obs = a["status"], list(a.get("files") or []), list(a.get("obs") or [])
        if status not in ("ANSWERED", "NOT_FOUND", "INSUFFICIENT"):
            raise ValueError("unknown status")
        for h in files:
            self._file(h)
        known = {o["id"] for o in self.obs}
        if set(obs) - known:
            raise ValueError("unknown observation")
        if status == "ANSWERED" and not obs:
            return self._reject("finish", a, "ANSWERED_NEEDS_OBSERVATION")
        if status == "ANSWERED" and not files and not self.turn.get("proposed"):
            return self._reject("finish", a, "ANSWERED_NEEDS_FILE")
        if status == "NOT_FOUND" and (files or not any(
                c["ok"] and c["tool"] in ("find_files", "search_history") for c in self.turn["calls"])):
            return self._reject("finish", a, "NOT_FOUND_NEEDS_EMPTY_SEARCH")
        if status == "INSUFFICIENT" and not any(o["turn"] == self.turn["i"] for o in self.obs):
            return self._reject("finish", a, "INSUFFICIENT_NEEDS_OBSERVATION")
        return self._close(status, files, obs, a.get("text") or "", False)

    def force_end(self, why: str) -> dict:
        """4.2: code writes the answer from what was observed; never invents a file."""
        t = self.turn
        files = list(dict.fromkeys(t["scanned"] + [h for h in self._scan_err if h in t["found"]]))
        files = self.newest_first(files) or t["found"][:10]
        status = "ANSWERED" if files else "INSUFFICIENT"
        obs = [o["id"] for o in self.obs if o["turn"] == t["i"]]
        self._log("force_end", {}, "OK", False, reason=why)
        return self._close(status, files, obs, "Chưa điều tra xong. Đây là những gì đã xem được.", True, why)

    def outcome(self, status, files):
        if self.turn.get("proposed"):
            return "PROPOSED"
        if status != "ANSWERED":
            return status
        res = [self.results.get(h) for h in files]
        if "ATTENTION" in res:
            return "ATTENTION"
        if any(r in UNCHECKABLE for r in res):
            return "UNCHECKABLE"
        return "LISTED" if None in res else "NO_ALERT"

    def _close(self, status, files, obs, text, forced, why=None):
        t = self.turn
        # Code owns the order, so "cái thứ N" means the same thing for every arm (PROTOCOL 12.5).
        files = self.newest_first(dict.fromkeys(files + t.get("proposed", [])))
        self._useful()
        out = self.outcome(status, files)
        t["done"] = True
        rec = {"turn": t["i"], "status": status, "outcome": out, "files": [self._h2w[h] for h in files],
               "handles": files, "obs": obs, "text": clean(text, 1200), "forced_end": forced, "forced_why": why,
               "asks": t["asks"], "calls": t["calls"], "steps": t["steps"], "blocked": t["blocked"],
               "single_choice": t["single_choice"], "format_errors": t.get("format_errors", 0),
               "handoff": t.get("handoff"), "first_useful_s": t["first_useful_s"],
               "total_s": round(self.clock() - t["t0"], 3), "slm_s": round(t["slm_s"], 3)}
        if not forced:
            self._log("finish", {"status": status, "files": files, "obs": obs}, "OK", True, outcome=out)
        self.turns.append(rec)
        if files:
            self.last_answer = files
        return {"status": "OK", "outcome": out}
