"""POST-HOC, exploratory: B1 first, take an SLM arm's result only when B1 visibly got stuck.
Trigger uses only what B1 itself can see. Chosen after seeing DEV-B, so it is a hypothesis, not a result."""
import statistics as st, json, random
from recompute import R,S,B,replay
trig={}
for r in R:
    if r["arm"]!="B1": continue
    t=replay(r); none=any(x.get("u") is None for x in r["understanding"] if "u" in x)
    trig[r["id"]]=dict(no_rule=none, dead_end=t[-1]["status"]!="ANSWERED", asked=any(x["asks"] for x in t))
b1={i:float(S["B1"][i][0]) for i in B}
print("B1 alone",round(100*st.fmean(b1.values()),1))
for name,f in dict(no_rule=lambda x:x["no_rule"],no_rule_or_dead_end=lambda x:x["no_rule"] or x["dead_end"]).items():
    sw=[i for i in B if f(trig[i])]
    for a in("B2","B3","H"):
        v={i:(st.fmean(S[a][i]) if i in sw else b1[i]) for i in B}; d=[100*(v[i]-b1[i]) for i in B]; g=random.Random(1); s=sorted(st.fmean(g.choices(d,k=60)) for _ in range(10000))
        print(name,a,"switch",len(sw),"(B1 right in",int(sum(b1[i] for i in sw)),") ->",round(100*st.fmean(v.values()),1),f"diff {st.fmean(d):.1f} [{s[250]:.1f}, {s[9749]:.1f}]")
print("B1 wrong but looked confident:",[i for i in B if not b1[i] and not (trig[i]["no_rule"] or trig[i]["dead_end"])])
