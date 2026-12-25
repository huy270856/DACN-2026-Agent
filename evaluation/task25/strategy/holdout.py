"""POST-HOC check, added after seeing headroom.py: does a rule tuned on 23 pairs work on the 24th?

At any situation the tuned rule never met, it falls back to the frozen `rule`. Usage: python holdout.py
"""
import io
import contextlib
with contextlib.redirect_stdout(io.StringIO()):
    from headroom import *

pairs = list(dict.fromkeys(i[:-1] for i in BY))
res = {}
for out in pairs:
    memo, train = {}, [State(c) for c in C if c["id"][:-1] != out]
    for c in (BY[out + "A"], BY[out + "B"]):
        s, b, known = State(c), BUDGET, True
        group = [t for t in train if coarse_view(t) == coarse_view(s)]
        while True:
            a = best(group, b, coarse_view, False, memo)[1] if group else None
            if a is None or not s.can(a):
                group, a = [], rule(s, BUDGET)
            known = known and bool(group)
            if a[0] in ENDS:
                res[c["id"]] = (float(s.can(a) and s.passed(a)), known)
                break
            s, b = s.step(a), b - 1
            group = [n for t in group if t.can(a) for n in [t.step(a)] if coarse_view(n) == coarse_view(s)]
ok = {i: v[0] for i, v in res.items()}
print("tuned rule on held-out pairs: ALL %.1f, no OPEN %.1f" % (pct(ok), pct(ok, NOOPEN)), {g: round(pct(ok, [g]), 1) for g in GROUPS})
print("BEST - held-out ALL", ci({i: 1 - v for i, v in ok.items()}), "| held-out - RULE", ci({i: v - R["RULE"][i] for i, v in ok.items()}))
print("cases fully inside situations the tuned rule had met: %d, passed %d" % (sum(v[1] for v in res.values()), sum(v[0] for v in res.values() if v[1])))
print("lost vs RULE:", [i for i in ok if ok[i] < R["RULE"][i]], "gained:", [i for i in ok if ok[i] > R["RULE"][i]])
