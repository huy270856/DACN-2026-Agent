"""Post-hoc, no model call: which planner failures a strategy layer could remove, and what the tried hybrid did at its hand-off points."""
import sys
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "planner_check" / "error_analysis")]
from lib import *; from sim import fold
O=load("oracle_4b")
def bad_args(r):
    """A search before any question used a name, type or folder that the ready understanding does not contain."""
    U={}; [U.setdefault(x["turn"],x["u"]) for x in r["understanding"] if "u" in x]
    for q in r["audit"]:
        if q["tool"] not in("find_files","search_history") or q["status"]=="REJECTED": continue
        if any(p["tool"]=="ask_user" and p["turn"]==q["turn"] and p["n"]<q["n"] for p in r["audit"]): continue
        u,a=U[q["turn"]],q["args"]; n,w=fold(a.get("name_contains") or ""),fold(u["name"]); k,d=set(a.get("kinds") or []),set(a.get("dirs") or [])
        if n and (not w or n not in w and w not in n) or k-set(u["kinds"]) or d-set(u["dirs"]): return True
    return False
c=collections.Counter("pass" if r["score"]["success"] else "bad arguments" if bad_args(r) else "forced stop" if any(t["forced_end"] for t in r["turns"]) else "own decision" for r in O if r["arm"]=="O-B3")
n=sum(c.values()); print("O-B3 runs",dict(c)); print("if every bad-argument run passed: %.1f; if every forced stop passed too: %.1f"%(100*(c["pass"]+c["bad arguments"])/n,100*(n-c["own decision"])/n))
fx={r["id"]:r["score"] for r in O if r["arm"]=="O-B2"}
def hand(rows,ref,name):
    h=collections.Counter(); w=collections.Counter()
    for r in rows:
        for k,t in enumerate(r["turns"]):
            if t.get("handoff"): w[t["handoff"]]+=1; h[("ok" if ref(r)["turns"][k]["pass"] else "wrong")+" -> "+("ok" if r["score"]["turns"][k]["pass"] else "wrong")]+=1
    print(name,sum(h.values()),"hand-offs",dict(w),"fixed workflow -> hybrid:",dict(h))
hand([r for r in O if r["arm"]=="O-H"],lambda r:fx[r["id"]],"ready understanding, 4B:")
for m in M:
    ref={(r["id"],r["seed"]):r["score"] for r in M[m] if r["arm"]=="B2"}; hand([r for r in M[m] if r["arm"]=="H"],lambda r:ref[(r["id"],r["seed"])],"own understanding, "+m+":")
