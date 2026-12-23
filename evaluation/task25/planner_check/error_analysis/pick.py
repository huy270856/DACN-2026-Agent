"""AI output used only to pick inside the rules list: offline strict score."""
import sys,os; import lib
from lib import *; import random
from score import score_turn
def results(r,k):
    """Scan results observed in the audit up to turn k (world ids)."""
    out={}; h2w={}
    ctx=B[r["id"]]["context_file"]; W={f["id"]:f for f in B[r["id"]]["world"]["files"]}
    if ctx: 
        h2w["F1"]=ctx
        if W[ctx]["scanned_at"]: out[ctx]=W[ctx]["scan"]
    for a in r["audit"]:
        if a["turn"]>k or a["status"]!="OK": continue
        if a["tool"] in("find_files","search_history"):
            key="files" if a["tool"]=="find_files" else "scans"
            for x,w in zip(a["result"][key],a["files"]):
                h2w[x["file"]]=w
                if a["tool"]=="search_history": out[w]=W[w]["scan"]
        elif a["tool"]=="scan_files":
            for x in a["result"]["results"]: out[h2w[x["file"]]]=x["result"]
    return out
def oc(fs,res):
    v=[res.get(f) for f in fs]
    return "ATTENTION" if "ATTENTION" in v else "UNCHECKABLE" if set(v)&{"UNSUPPORTED","TOO_LARGE","ERROR"} else "LISTED" if None in v else "NO_ALERT"
def fused(r,mode):
    b=b1[r["id"]]; c=B[r["id"]]; new=[]; calls=0
    for k,u in enumerate(c["user"]):
        t=b["turns"][k]; a=r["turns"][k]; nt=t
        if t["status"]=="ANSWERED" and len(t["files"])>1 and t["outcome"]!="PROPOSED":
            calls+=1; p=[f for f in t["files"] if f in a["files"]]
            if p and len(p)<len(t["files"]): nt={**t,"files":p,"outcome":oc(p,results(b,k))}
        elif not t["files"] and mode=="also_empty":
            calls+=1
            nt={**a,"asks":t["asks"]+a["asks"]}
        new.append(nt)
    s=[score_turn(u["expect"],x,tuple(new[:i])) for i,(u,x) in enumerate(zip(c["user"],new))]
    return all(x["pass"] for x in s),sum(x["confident_wrong"] for x in s),calls
for mode in("list_only","also_empty"):
    print("==",mode)
    for m in M:
        for a in("B2","B3","H"):
            p=collections.defaultdict(list); cw=[];cl=[]
            for r in M[m]:
                if r["arm"]==a: x=fused(r,mode); p[r["id"]].append(x[0]); cw.append(x[1]); cl.append(x[2])
            base={i:b1[i]["score"]["success"] for i in B}; d=[100*(st.fmean(p[i])-base[i]) for i in B]; rg=random.Random(1); s=sorted(st.fmean(rg.choices(d,k=60)) for _ in range(10000))
            print(f"{m}/{a} strict {100*st.fmean(st.fmean(v) for v in p.values()):.1f} vs 53.3: {st.fmean(d):+.1f} [{s[250]:.1f},{s[9749]:.1f}] confident_wrong {100*sum(cw)/216:.1f} (B1 29.2) AI calls on {100*sum(cl)/216:.0f}% turns won",[i[2:] for i in B if st.fmean(p[i])-base[i]>.5],"lost",[i[2:] for i in B if base[i]-st.fmean(p[i])>.3])
