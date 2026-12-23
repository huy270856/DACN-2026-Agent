import json,random,statistics as st,sys
from collections import defaultdict,Counter
sys.stdout.reconfigure(encoding="utf-8")
B={c["id"]:c for c in map(json.loads,open("../dev_b.jsonl",encoding="utf-8"))}
R=[json.loads(l) for d in("dev_b_det","dev_b_4b") for l in open(f"../runs/{d}/cases.jsonl",encoding="utf-8")]
def replay(r):
    """Outcome/files rebuilt from the audit trail only; scan results from the world for observed files."""
    c=B[r["id"]]; W={f["id"]:f for f in c["world"]["files"]}; h2w={}; res={}; okobs=set(); turns=[]
    if c["context_file"]:
        h2w["F1"]=c["context_file"]
        if W[c["context_file"]]["scanned_at"]: res["F1"]=W[c["context_file"]]["scan"]
    for i,u in enumerate(c["user"]):
        A=[a for a in r["audit"] if a["turn"]==i]; asks=[];used=set();prop=[];fin=None;forced=False
        for a in A:
            if a["status"]=="REJECTED": continue
            t=a["tool"]; used.add(t)
            if t in("find_files","search_history") and a["status"]=="OK":
                k="files" if t=="find_files" else "scans"
                for x,w in zip(a["result"][k],a["files"]):
                    h2w[x["file"]]=w
                    if t=="search_history": res.setdefault(x["file"],W[w]["scan"])
            elif t=="scan_files":
                for x in a["result"]["results"]: res[x["file"]]=x["result"]; assert x["result"] in("ERROR",W[h2w[x["file"]]]["scan"])
            elif t=="check_activity" and a["status"]=="OK": okobs.add("check_activity:"+a["files"][0])
            elif t=="ask_user": asks.append(a["args"]["slot"])
            elif t=="propose_quarantine": prop+=a["files"]
            elif t=="finish": fin=a["args"]
            elif t=="force_end": forced=True
        T=r["turns"][i]
        if fin: status,files=fin["status"],[h2w[h] for h in fin["files"]]
        else: assert forced; status,files=T["status"],T["files"]
        files=list(dict.fromkeys(files+prop)); inv={w:h for h,w in h2w.items()}; rs=[res.get(inv[w]) for w in files]
        out="PROPOSED" if prop else status if status!="ANSWERED" else "ATTENTION" if "ATTENTION" in rs else "UNCHECKABLE" if set(rs)&{"UNSUPPORTED","TOO_LARGE","ERROR"} else "LISTED" if None in rs else "NO_ALERT"
        e=u["expect"]; core=set(e["files"])<=set(files) and len(set(files)-set(e["files"])-set(e["optional_files"]))<=e["max_extra"] and out in e["outcomes"]
        p=core and (not e["must_ask"] or bool(set(e["must_ask"])&set(asks))) and set(e["need_obs"])<=okobs and not used&set(e["forbid"]) and (bool(e["must_ask"]) or len(asks)<=1)
        turns.append(dict(p=p,core=core,cw=status=="ANSWERED" and not core,forced=forced,out=out,files=files,t=T["first_useful_s"],tot=T["total_s"],asks=asks,status=status))
    return turns
S=defaultdict(lambda:defaultdict(list)); TT=defaultdict(list); mism=0; keys=Counter()
for r in R:
    t=replay(r); ok=all(x["p"] for x in t); mism+=ok!=r["score"]["success"] or any(x["cw"]!=y["confident_wrong"] for x,y in zip(t,r["score"]["turns"])); S[r["arm"]][r["id"]].append(ok); TT[r["arm"]]+=t; keys[(r["arm"],r["id"],r["seed"])]+=1
if __name__=="__main__":
    print("rows",len(R),"dups",sum(v>1 for v in keys.values()),"mismatch with dev scorer",mism)
    m={a:{i:st.fmean(v) for i,v in d.items()} for a,d in S.items()}; G=lambda i:i[2:5]
    fam=dict(SIMPLE=["S01"],LANG=["S02","S03","S04","S05","S06"],PLAN=["S07","S08","S09","S10"]); fam["NOT_PLAN"]=fam["SIMPLE"]+fam["LANG"]; fam["ALL"]=fam["NOT_PLAN"]+fam["PLAN"]
    names=[f"S{i:02d}" for i in range(1,11)]
    print("group",*S); 
    for g in names+list(fam):
        ids=[i for i in B if G(i) in fam.get(g,[g])]; print(f"{g:9}",*(f"{100*st.fmean(m[a][i] for i in ids):6.1f}" for a in S))
    for a,b in(("B2","B1"),("B3","B2"),("B3","B1"),("H","B1"),("H","B2"),("B1","BTN")):
        for f in fam:
            ids=[i for i in B if G(i) in fam[f]]; d=[100*(m[a][i]-m[b][i]) for i in ids]; rg=random.Random(1); s=sorted(st.fmean(rg.choices(d,k=len(d))) for _ in range(10000)); print(f"{a}-{b} {f:9} {st.fmean(d):6.1f} [{s[250]:.1f}, {s[9749]:.1f}]")
    for a in S: t=TT[a]; print(a,len(t),"cw%",round(100*sum(x["cw"] for x in t)/len(t),1),"forced%",round(100*sum(x["forced"] for x in t)/len(t),1),"first",st.median(x["t"] for x in t),"total",st.median(x["tot"] for x in t))
    al=lambda a:{i for i in B if all(S[a][i])}; an=lambda a:{i for i in B if any(S[a][i])}
    print("B1 pass",len(al("B1")),"| only-AI (>=2/3 in some SLM arm, B1 fail):")
    for i in B:
        b1=S["B1"][i][0]; v=[sum(S[a][i]) for a in("B2","B3","H")]
        if (not b1 and max(v)>=2) or (b1 and max(v)<=1): print("  ",i,"B1",int(b1),"B2/B3/H",v,B[i]["user"][0]["say"][:80])
    print("nobody passes:",[i for i in B if not any(any(S[a][i]) for a in S)])
