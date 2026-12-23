"""TASK 25 step 0: strategy-level simulator, the frozen rule baseline and exact search. No model, no real files."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import fold, name_match  # noqa: E402

GOALS = ("CHECK", "LIST", "ACTIVITY", "HISTORY", "RESPOND", "UNKNOWABLE", "OTHER")
CRIT = ("hours", "name", "dirs", "kinds", "source")
SEARCH = ("FIND", "RELAX_TIME", "RELAX_NAME", "RELAX_PLACE", "HISTORY")
ON_FILES = ("SCAN", "ACTIVITY", "DEEP", "RELATED")
ROLES = ("GROUP", "FLAGGED", "NEWEST", "RUNNING", "AUTOSTART", "UNSIGNED")
ENDS = ("ANSWER", "PROPOSE", "NOT_FOUND", "INSUFFICIENT")
SCANS = ("ATTENTION", "NO_ALERT", "UNCHECKABLE")
FILE = {"dir": "Downloads", "h": 5.0, "kind": "PE", "source": None, "mb": 4, "scan": "NO_ALERT", "signed": None,
        "facts": (), "running": False, "autostart": False, "past": None, "quarantined": False, "locked": False}
BUDGET = 6


def understanding(**kw):
    u = {"goal": "CHECK", "single": False, "hours": 0, "name": "", "dirs": (), "kinds": (), "source": "", **kw}
    assert u["goal"] in GOALS and set(u) == {"goal", "single", *CRIT}, u
    return u


def matches(u, f, drop=()):
    return ((not u["hours"] or "hours" in drop or f["h"] <= u["hours"])
            and (not u["name"] or "name" in drop or name_match(u["name"], f["name"]))
            and (not u["dirs"] or "place" in drop or f["dir"] in u["dirs"])
            and (not u["kinds"] or f["kind"] in u["kinds"])
            and (not u["source"] or "place" in drop or name_match(u["source"], f["source"])))


class State:
    """What has been seen so far in one case. `log` is exactly what a chooser may read."""
    __slots__ = ("c", "u", "group", "seen", "obs", "log", "asked", "steps", "found")

    def __init__(self, case):
        self.c, self.u = case, case["u"]
        self.group = (case["open"],) if case["open"] else ()
        self.seen, self.obs, self.log, self.asked, self.steps = self.group, frozenset(), (), False, 0
        self.found = bool(self.group)

    def key(self):
        return (self.c["id"], self.group, self.seen, self.obs, self.asked, self.steps)

    def copy(self):
        n = object.__new__(State)
        for k in State.__slots__:
            setattr(n, k, getattr(self, k))
        return n

    def f(self, i):
        return self.c["files"][i]

    def did(self, s, i=None):
        return (s, i) in self.obs

    def target(self, t):
        """Role or '#n' (nth file ever shown) -> file ids. Roles use observed facts only."""
        if not t:
            return ()
        if t[0] == "#":
            n = int(t[1:]) - 1
            return (self.seen[n],) if n < len(self.seen) else ()
        if t == "GROUP":
            return self.group
        if t == "NEWEST":
            return (min(self.group, key=lambda i: self.f(i)["h"]),) if self.group else ()
        test = {"FLAGGED": lambda i: self.did("SCAN", i) and self.f(i)["scan"] == "ATTENTION",
                "RUNNING": lambda i: self.did("ACTIVITY", i) and self.f(i)["running"],
                "AUTOSTART": lambda i: self.did("ACTIVITY", i) and self.f(i)["autostart"],
                "UNSIGNED": lambda i: self.did("DEEP", i) and not self.f(i)["signed"]}[t]
        return tuple(i for i in self.seen if test(i))

    def can(self, a):
        s, t = a
        if s == "ASK":
            return not self.asked
        if s in SEARCH:
            need = {"RELAX_TIME": self.u["hours"], "RELAX_NAME": self.u["name"],
                    "RELAX_PLACE": self.u["dirs"] or self.u["source"]}.get(s, True)
            return bool(need) and not self.did(s, self._ukey())
        ids = self.target(t)
        if s in ON_FILES:
            return bool(ids) and len(ids) <= (3 if s == "DEEP" else 10) and any(not self.did(s, i) for i in ids)
        if s == "PROPOSE":
            return bool(ids) and all(self.did("SCAN", i) and self.f(i)["scan"] == "ATTENTION" for i in ids)
        if s == "ANSWER":
            return bool(ids) and bool(self.log)
        if s == "NOT_FOUND":
            return any(x[0] in SEARCH for x in self.log) and not self.group
        return bool(self.log)                      # INSUFFICIENT

    def _ukey(self):
        return tuple(self.u[k] for k in CRIT)

    def _show(self, i):
        f = self.f(i)
        return (f["name"], f["dir"], f["h"], f["kind"], f["source"], f["mb"])

    def step(self, a):
        """Apply a strategy; returns a new state whose log ends with (strategy, target, visible result, coarse result)."""
        s, t = a
        n = self.copy()
        n.steps += 1
        files = self.c["files"]
        new = lambda ids: n.seen + tuple(i for i in ids if i not in n.seen)      # noqa: E731
        if s == "ASK":
            n.asked = True
            r = self.c["reply"]
            n.u = {**self.u, **r["u"]}
            narrowed = tuple(i for i in self.group if r["u"] and matches({**understanding(), **r["u"]}, self.f(i)))
            if narrowed:
                n.group = narrowed
            full, rough = (r["say"], len(n.group)), (bool(r["u"]), _n(n.group))
        elif s in SEARCH:
            if s == "HISTORY":
                hit = [i for i, f in files.items() if f["past"] and name_match(self.u["name"], f["name"])]
            else:
                drop = {"FIND": (), "RELAX_TIME": ("hours",), "RELAX_NAME": ("name",), "RELAX_PLACE": ("place",)}[s]
                hit = [i for i, f in files.items() if not f["quarantined"] and matches(self.u, f, drop)]
            hit = tuple(sorted(hit, key=lambda i: files[i]["h"])[:10])
            n.obs |= {(s, self._ukey()), (s, None)}
            n.found = n.found or bool(hit)
            if hit:
                n.seen, n.group = new(hit), hit
            if s == "HISTORY":
                n.obs |= {("HISTORY", i) for i in hit}
                full = tuple((self._show(i), files[i]["past"], files[i]["quarantined"]) for i in hit)
                rough = (_n(hit), any(files[i]["past"] == "ATTENTION" for i in hit), any(files[i]["quarantined"] for i in hit))
            else:
                full, rough = tuple(self._show(i) for i in hit), (_n(hit),)
        else:
            ids = self.target(t)
            if s == "RELATED":
                near = lambda i, j: i != j and not files[i]["quarantined"] and (                     # noqa: E731
                    abs(files[i]["h"] - files[j]["h"]) <= 0.2 or files[i]["source"] and files[i]["source"] == files[j]["source"])
                hit = tuple(i for i in files if i not in ids and any(near(i, j) for j in ids))
                n.seen, n.group = new(hit), ids + hit
                full, rough = tuple(self._show(i) for i in hit), (_n(hit),)
                n.obs |= {(s, i) for i in ids}
            else:
                bad = [i for i in ids if s == "ACTIVITY" and files[i]["locked"]]
                n.obs |= {(s, i) for i in ids if i not in bad} | {("ERROR", i) for i in bad}
                k = {"SCAN": ("scan",), "ACTIVITY": ("running", "autostart"), "DEEP": ("signed", "facts")}[s]
                full = tuple((i, "ERROR" if i in bad else tuple(files[i][x] for x in k)) for i in ids)
                ok = [files[i] for i in ids if i not in bad]
                rough = (bool(bad), _n([f for f in ok if f["scan"] == "ATTENTION"]) if s == "SCAN" else 0,
                         any(f["scan"] == "UNCHECKABLE" for f in ok) if s == "SCAN" else 0,
                         (any(f["running"] for f in ok), any(f["autostart"] for f in ok)) if s == "ACTIVITY" else 0,
                         (any(not f["signed"] for f in ok), any(f["facts"] for f in ok)) if s == "DEEP" else 0)
        n.log += ((s, t, full, rough),)
        return n

    def passed(self, a):
        """Evaluator only: does ending with `a` satisfy the case?"""
        s, t = a
        ids = set(self.target(t)) if s in ("ANSWER", "PROPOSE") else set()
        for w in self.c["want"]:
            if s in w["end"] and (s not in ("ANSWER", "PROPOSE") or set(w["files"]) <= ids <= set(w["files"]) | set(w["also"])) \
                    and all(o in self.obs for o in w["need"]):
                return True
        return False


def _n(x):
    return min(len(x), 2)


def actions(st, single_files=True):
    """Every legal choice right now, as the constrained agent would be offered them."""
    tg = ROLES + (tuple(f"#{i + 1}" for i in range(len(st.seen))) if single_files else ())
    go = [("ASK", "")] + [(s, "") for s in SEARCH] + [(s, t) for s in ON_FILES for t in tg]
    end = [(s, t) for s in ("ANSWER", "PROPOSE") for t in tg] + [("NOT_FOUND", ""), ("INSUFFICIENT", "")]
    return [a for a in go if st.can(a)], [a for a in end if st.can(a)]


# ---------------------------------------------------------------- frozen baselines
def fixed(st, budget):
    for a in (("FIND", ""), ("SCAN", "GROUP")):
        if st.steps < budget and st.can(a) and not (a[0] == "FIND" and st.found):
            return a
    return ("ANSWER", "GROUP") if st.group else ("NOT_FOUND", "")


def rule(st, budget):
    """The strongest state-based policy the author could write before seeing any case."""
    u, g, left = st.u, st.u["goal"], budget - st.steps
    crit, ran = any(u[k] for k in CRIT), {x[0] for x in st.log}

    def first(*opts):
        return next((a for a in opts if left > 0 and st.can(a)), None)

    def end():
        flagged = st.target("FLAGGED")
        if g == "UNKNOWABLE":
            return ("INSUFFICIENT", "") if st.log else first(("HISTORY", ""))
        if any(o[0] == "ERROR" for o in st.obs) and g == "ACTIVITY":
            return ("INSUFFICIENT", "")
        if not st.group and not flagged:
            return ("NOT_FOUND", "") if st.can(("NOT_FOUND", "")) else ("INSUFFICIENT", "")
        if flagged and g != "LIST":
            left_in = tuple(i for i in flagged if not st.f(i)["quarantined"] or not st.did("HISTORY", i))
            return ("PROPOSE", "FLAGGED") if left_in else ("ANSWER", "FLAGGED")
        if g in ("ACTIVITY", "OTHER"):
            for r in ("RUNNING", "AUTOSTART"):
                if st.target(r):
                    return ("ANSWER", r)
        return ("ANSWER", "GROUP")

    if g == "HISTORY" and "HISTORY" not in ran and left > 0:
        return ("HISTORY", "")
    if not st.group:
        if not crit and g != "UNKNOWABLE":
            a = first(("ASK", ""))
            if a:
                return a
        a = first(("FIND", ""), ("RELAX_TIME", ""), ("RELAX_NAME", ""), ("RELAX_PLACE", ""), ("HISTORY", ""), ("ASK", ""))
        return a or end()
    if g in ("LIST", "HISTORY"):
        return end()
    if u["single"] and len(st.group) > 1 and "RELATED" not in ran:
        a = first(("ASK", ""))
        if a:
            return a
    if g in ("ACTIVITY", "UNKNOWABLE"):
        return first(("ACTIVITY", "GROUP")) or end()
    a = first(("SCAN", "GROUP"))
    if a:
        return a
    if st.target("FLAGGED"):
        return first(("ACTIVITY", "FLAGGED"), ("RELATED", "FLAGGED"), ("SCAN", "GROUP"), ("DEEP", "FLAGGED")) or end()
    return first(("ACTIVITY", "GROUP"), ("DEEP", "GROUP"), ("RELATED", "GROUP"), ("SCAN", "GROUP")) or end()


def play(case, policy, budget=BUDGET):
    st = State(case)
    while True:
        a = policy(st, budget)
        if a[0] in ENDS:
            ok = st.can(a) and st.passed(a)
            return {"id": case["id"], "ok": ok, "sure_wrong": not ok and a[0] != "INSUFFICIENT", "steps": st.steps,
                    "path": [x[:2] for x in st.log] + [a], "asked": st.asked}
        assert st.can(a) and st.steps < budget, (case["id"], a)
        st = st.step(a)


# ---------------------------------------------------------------- exact search
def best(states, budget, view, single_files=True, memo=None):
    """Most cases one policy can pass when it may only tell cases apart through `view(state)`.

    `states`: cases the policy cannot distinguish so far. Returns (passes, first action).
    """
    memo = {} if memo is None else memo
    k = (tuple(sorted(s.key() for s in states)), budget)
    if k in memo:
        return memo[k]
    go, end = {}, {}
    for s in states:
        g, e = actions(s, single_files)
        go |= dict.fromkeys(g)
        end |= dict.fromkeys(e)
    top, act = 0, None
    for a in end:
        v = sum(s.can(a) and s.passed(a) for s in states)
        if v > top:
            top, act = v, a
    if budget > 0:
        done = set()
        for a in go:
            if top == len(states):
                break
            ok = [s.step(a) for s in states if s.can(a)]
            if len(ok) <= top:
                continue
            sig = tuple(sorted(s.key() for s in ok))
            if sig in done:
                continue
            done.add(sig)
            parts = {}
            for s in ok:
                parts.setdefault(view(s), []).append(s)
            v, room = 0, len(ok)
            for p in parts.values():
                v += best(p, budget - 1, view, single_files, memo)[0]
                room -= len(p)
                if v + room <= top:
                    break
            else:
                if v > top:
                    top, act = v, a
    memo[k] = top, act
    return memo[k]


def full_view(s):
    return s.c["say"], s.log


def coarse_view(s):
    """Everything a rule on structured facts could use: request type, which criteria exist, counts and yes/no results."""
    u = s.c["u"]
    return (u["goal"], u["single"], bool(s.c["open"]), tuple(bool(u[k]) for k in CRIT), tuple(x[:2] + x[3:] for x in s.log))


def blind_view(s):
    return s.c["say"], tuple(x[:2] for x in s.log)
