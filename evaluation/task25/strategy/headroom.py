"""Step 0 result (PLAN.md section 5). Reads the locked cases.json only."""
import collections
import hashlib
import json
import random
import statistics as st
import sys
from pathlib import Path

from env import *

SHA = "ea13dd1eca80f2895bb5159c17c268c56c0bcc7bfa1adbec154c7387fa75bc27"
raw = Path(__file__).with_name("cases.json").read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
C = json.loads(raw)
for c in C:                                      # JSON lists back to the tuples env.py compares
    c["u"] = {k: tuple(v) if isinstance(v, list) else v for k, v in c["u"].items()}
    c["reply"]["u"] = {k: tuple(v) if isinstance(v, list) else v for k, v in c["reply"]["u"].items()}
    for x in c["files"].values():
        x["facts"] = tuple(x["facts"])
    for w in c["want"]:
        w["need"] = [tuple(x) for x in w["need"]]
GROUPS = list(dict.fromkeys(c["group"] for c in C))
BY = {c["id"]: c for c in C}


def solve(view, budget, single):
    """Passes per case for the best policy with this view (cases grouped by what is visible at the start)."""
    parts, memo, out = collections.defaultdict(list), {}, {}
    for c in C:
        parts[view(State(c))].append(State(c))

    def walk(states, b):
        v, a = best(states, b, view, single, memo)
        if a is None or a[0] in ENDS:
            out.update({s.c["id"]: (a is not None and s.can(a) and s.passed(a), a, s) for s in states})
            return
        out.update({s.c["id"]: (False, a, s) for s in states if not s.can(a)})
        nxt = collections.defaultdict(list)
        for s in states:
            if s.can(a):
                n = s.step(a)
                nxt[view(n)].append(n)
        for p in nxt.values():
            walk(p, b - 1)
    for p in parts.values():
        walk(p, budget)
    return out


def rand(case, budget, n=2000):
    rng, ok, bad = random.Random(case["id"]), 0, 0
    for _ in range(n):
        s = State(case)
        while True:
            go, end = actions(s)
            a = rng.choice((go if s.steps < budget else []) + end)
            if a[0] in ENDS:
                p = s.passed(a)
                ok, bad = ok + p, bad + (not p and a[0] != "INSUFFICIENT")
                break
            s = s.step(a)
    return ok / n, bad / n


def ci(d):                                       # bootstrap over twin pairs
    pr = collections.defaultdict(list)
    for i, v in d.items():
        pr[i[:-1]].append(v)
    x, g = [st.fmean(v) for v in pr.values()], random.Random(1)
    s = sorted(st.fmean(g.choices(x, k=len(x))) for _ in range(10000))
    return "%+.1f [%.1f, %.1f]" % (100 * st.fmean(x), 100 * s[250], 100 * s[9749])


R, SW = {}, {}
for name, pol in (("FIXED", fixed), ("RULE", rule)):
    r = {c["id"]: play(c, pol) for c in C}
    R[name], SW[name] = {i: float(x["ok"]) for i, x in r.items()}, {i: float(x["sure_wrong"]) for i, x in r.items()}
    if name == "RULE":
        rules = r
x = {c["id"]: rand(c, BUDGET) for c in C}
R["RANDOM"], SW["RANDOM"] = {i: v[0] for i, v in x.items()}, {i: v[1] for i, v in x.items()}
sol = {"RULE*": solve(coarse_view, BUDGET, False), "PLAN*": solve(blind_view, BUDGET, True), "BEST": solve(full_view, BUDGET, True)}
for n, s in sol.items():
    R[n] = {i: float(v[0]) for i, v in s.items()}
pct = lambda d, g=None: 100 * st.fmean(v for i, v in d.items() if g is None or BY[i]["group"] in g)      # noqa: E731
NOOPEN = [g for g in GROUPS if g != "OPEN"]
print("%-8s %6s %8s" % ("", "ALL", "no OPEN"), *("%9s" % g for g in GROUPS), " sure-wrong")
for n, d in R.items():
    print("%-8s %6.1f %8.1f" % (n, pct(d), pct(d, NOOPEN)), *("%9.1f" % pct(d, [g]) for g in GROUPS),
          "%9.1f" % pct(SW[n]) if n in SW else "")
for a, b in (("BEST", "RULE"), ("BEST", "RULE*"), ("RULE*", "RULE"), ("BEST", "PLAN*")):
    for g in (None, NOOPEN):
        print(f"{a} - {b}", "ALL" if g is None else "no OPEN",
              ci({i: R[a][i] - R[b][i] for i in BY if g is None or BY[i]["group"] in g}))
for b in (3, 4, 5):
    print("budget", b, "RULE %.1f RULE* %.1f BEST %.1f" % (100 * st.fmean(play(c, rule, b)["ok"] for c in C),
          100 * st.fmean(v[0] for v in solve(coarse_view, b, False).values()), 100 * st.fmean(v[0] for v in solve(full_view, b, True).values())))
print("RULE strategies per case %.2f, asks %d" % (st.fmean(r["steps"] for r in rules.values()), sum(r["asked"] for r in rules.values())))
# User effort: shortest correct path, once driven by hand (one action per strategy and one to conclude), once by an ideal agent.
short = {}
for b in range(BUDGET + 1):
    for i, v in solve(full_view, b, True).items():
        if v[0] and i not in short:
            short[i] = v
hand = {i: s.steps + 1 for i, (_, a, s) in short.items()}
agent = {i: 1 + s.asked + (a[0] == "PROPOSE") for i, (_, a, s) in short.items()}
print("strategies on the shortest correct path %.2f; user actions by hand %.2f, with an ideal agent %.2f" % (
    st.fmean(s.steps for _, _, s in short.values()), st.fmean(hand.values()), st.fmean(agent.values())))
opts = []
for i, (_, a, s) in short.items():
    t = State(BY[i])
    for x in s.log:
        opts.append(sum(map(len, actions(t))))
        t = t.step(x[:2])
    opts.append(sum(map(len, actions(t))))
print("decision points %d, with 2+ legal choices %.1f%%, median choices %d" % (len(opts), 100 * st.fmean(o > 1 for o in opts), st.median(opts)))
if "--cases" in sys.argv:
    for c in C:
        i = c["id"]
        if not R["RULE"][i] or not R["RULE*"][i]:
            print(i, "RULE", int(R["RULE"][i]), "RULE*", int(R["RULE*"][i]), rules[i]["path"], "| BEST", [x[:2] for x in short[i][2].log] + [short[i][1]])
print("twin pairs with BOTH cases passed, of %d:" % (len(C) // 2), {n: sum(d[i] == 1 and d[i[:-1] + "B"] == 1 for i in d if i[-1] == "A") for n, d in R.items() if n != "RANDOM"})
