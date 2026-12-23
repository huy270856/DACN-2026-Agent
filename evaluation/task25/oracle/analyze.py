"""Reads runs/oracle_4b next to the frozen 4B traces. Post-hoc diagnostic, no model call."""
import sys
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "planner_check" / "error_analysis")]
from lib import *; import random
O=load("oracle_4b"); R=[r for r in M["4B"] if r["arm"] in("B2","B3","H")]+O
S=collections.defaultdict(lambda: collections.defaultdict(list)); [S[r["arm"]][r["id"]].append(r) for r in R]
ok=lambda r:r["score"]["success"]
noask=lambda r:all(all(v for k,v in t["checks"].items() if k!="ask_limit") for t in r["score"]["turns"])
FAM=dict(ALL=None,SIMPLE=("S01",),LANG=("S02","S03","S04","S05","S06"),PLAN=("S07","S08","S09","S10"))
hard={r["id"] for r in O if r["arm"]=="O-B2" and not ok(r)}
def rate(a,ids,f=ok): return {i:st.fmean(f(r) for r in S[a][i]) for i in ids}
def diff(a,b,ids,f=ok):
    x,y=rate(a,ids,f),rate(b,ids,f); d=[100*(x[i]-y[i]) for i in ids]; g=random.Random(1); s=sorted(st.fmean(g.choices(d,k=len(d))) for _ in range(10000))
    return f"{st.fmean(d):+.1f} [{s[250]:.1f}, {s[9749]:.1f}]"
for f,g in FAM.items():
    ids=[i for i in B if not g or i[2:5] in g]; print(f,len(ids),{a:round(100*st.fmean(rate(a,ids).values()),1) for a in("B2","O-B2","B3","O-B3","H","O-H")},"| no ask limit",{a:round(100*st.fmean(rate(a,ids,noask).values()),1) for a in("O-B2","O-B3","O-H")})
    for a,b in(("O-B2","B2"),("O-B3","B3"),("O-H","H"),("O-B3","O-B2"),("O-H","O-B2")): print("    ",a,"-",b,diff(a,b,ids))
print("9 cases the fixed workflow cannot pass:",{a:{i[2:]:sum(map(ok,S[a][i])) for i in sorted(hard)} for a in("B3","O-B3","O-H")})
easy=[i for i in B if i not in hard]; print("other 51:",{a:round(100*st.fmean(rate(a,easy).values()),1) for a in("O-B2","O-B3","O-H")}, "O-B3 - O-B2",diff("O-B3","O-B2",easy))
for a in("B2","B3","H","O-B2","O-B3","O-H"):
    t=[x for i in B for r in S[a][i] for x in r["turns"]]; c=[x for i in B for r in S[a][i] for x in r["score"]["turns"]]
    print(a,"confident_wrong %.1f forced %.1f asks/turn %.2f slm s/case %.1f"%(100*st.fmean(x["confident_wrong"] for x in c),100*st.fmean(x["forced_end"] for x in t),st.fmean(len(x["asks"]) for x in t),sum(x["slm_s"] for x in t)/len([1 for i in B for r in S[a][i]])),collections.Counter(x["forced_why"] for x in t if x["forced_end"]))
# Bound that does not depend on the hand-made understandings: a (case, seed) passes if B3 or O-B3 passed it.
key={(r["arm"],r["id"],r["seed"]):ok(r) for r in R}; either={i:st.fmean(key["B3",i,s] or key["O-B3",i,s] for s in(42,7,123)) for i in B}
d=[100*(either[i]-rate("O-B2",[i])[i]) for i in B]; g=random.Random(1); s_=sorted(st.fmean(g.choices(d,k=len(d))) for _ in range(10000))
print("B3 or O-B3 per seed: %.1f, minus O-B2 %+.1f [%.1f, %.1f]"%(100*st.fmean(either.values()),st.fmean(d),s_[250],s_[9749]))
if "--cases" in sys.argv:
    for i in B:
        for r in S["O-B3"][i]:
            if ok(r): continue
            for u,t,x in zip(B[i]["user"],r["turns"],r["score"]["turns"]):
                if x["pass"]: continue
                print(i[2:],r["seed"],[k for k,v in x["checks"].items() if not v],t["status"],t["outcome"],t["files"],"want",u["expect"]["files"],u["expect"]["outcomes"][:2],"|"," > ".join(q["tool"]+str({k:v for k,v in (q["args"] or {}).items() if k not in("text","obs") and v and v!={"kind":"NONE","value":0,"part":"ANY"}})+("!" if q["status"]!="OK" else "") for q in r["audit"] if q["turn"]==t["turn"])[:330])
