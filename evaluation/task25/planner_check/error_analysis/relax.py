from raw import *; import random
PLAN=("S07","S08","S09","S10")
nc=collections.Counter()
for m in M:
    for r in raw(m):
        if r.get("purpose") in("understand","step"): nc[(m,r["arm"],r["case"],r["request"]["options"]["seed"])]+=1
rows={}
for r in D: rows.setdefault(r["arm"],[]).append((r,0))
for m in M:
    for r in M[m]: rows.setdefault(f"{m}/{r['arm']}",[]).append((r,nc[(m,r["arm"],r["id"],r["seed"])]))
print("world size: mean",st.fmean(len(c["world"]["files"]) for c in B.values()),"max",max(len(c["world"]["files"]) for c in B.values()),"PLAN mean",st.fmean(len(c["world"]["files"]) for i,c in B.items() if i[2:5] in PLAN))
def everything(g):
    v=[]
    for i,c in B.items():
        if i[2:5] not in g: continue
        vis={f["id"] for f in c["world"]["files"] if not f["quarantined"]}|({c["context_file"]} if c["context_file"] else set())
        v.append(all((set(u["expect"]["files"])<=vis) if u["expect"]["files"] else False for u in c["user"]))
    return 100*st.fmean(v)
def everything2(g): # empty-want turns counted as pass-through (ignored)
    v=[]
    for i,c in B.items():
        if i[2:5] in g: v.append(all(set(u["expect"]["files"])<={f["id"] for f in c["world"]["files"]} for u in c["user"]))
    return 100*st.fmean(v)
ALLG=[f"S{i:02d}" for i in range(1,11)]
print("trivial 'list every file' lenient: PLAN",everything(PLAN),"ALL",everything(ALLG),"| cases with a non-empty target only: PLAN",everything2(PLAN))
def met(rs,g):
    o=collections.defaultdict(list); tp=fp=w=0
    for r,n in rs:
        if r["id"][2:5] not in g: continue
        o["lenient"].append(r["score"]["lenient"]); o["strict"].append(r["score"]["success"]); o["llm"].append(n)
        o["sec"].append(sum(t["total_s"] for t in r["turns"])); 
        for u,t in zip(B[r["id"]]["user"],r["turns"]):
            e=u["expect"]; W=set(e["files"]); ok=W|set(e["optional_files"]); G=t["files"]
            sc=[f for c in t["calls"] if c["tool"]=="scan_files" for f in c["files"]]
            o["scan"].append(len(sc)); o["scanx"].append(len([f for f in set(sc) if f not in ok])); o["ask"].append(len(t["asks"])); o["steps"].append(t["steps"]); o["listed"].append(len(G)); o["extra"].append(len([f for f in G if f not in ok])); o["forced"].append(t["forced_end"])
            o["seen"].append(len(t["handles"]))
            if W:
                o["rec"].append(len(W&set(G))/len(W)); o["empty"].append(not G)
                if G: o["prec"].append(len(ok&set(G))/len(G))
                o["exact"].append(W<=set(G)<=ok)
            else: o["fa"].append(bool(set(G)-ok))
    f=lambda k,p=100:round(p*st.fmean(o[k]),1) if o[k] else None
    return dict(strict=f("strict"),lenient=f("lenient"),recall=f("rec"),precision=f("prec"),exact=f("exact"),listed=f("listed",1) and round(st.fmean(o["listed"]),2),extra=round(st.fmean(o["extra"]),2),scans=round(st.fmean(o["scan"]),2),scan_wrong=round(st.fmean(o["scanx"]),2),asks=round(st.fmean(o["ask"]),2),steps=round(st.fmean(o["steps"]),2),forced=f("forced"),llm=round(st.fmean(o["llm"]),2),sec_med=round(st.median(o["sec"]),1),sec_p90=round(sorted(o["sec"])[int(.9*len(o["sec"]))-1],1))
for name,g in(("PLAN",PLAN),("LANG",("S02","S03","S04","S05","S06")),("ALL",ALLG)):
    print("==",name)
    for k,rs in rows.items(): print(f"{k:7}",met(rs,g))
L={k:collections.defaultdict(list) for k in rows}
for k,rs in rows.items():
    for r,_ in rs: L[k][r["id"]].append(r["score"]["lenient"])
def diff(a,b,g):
    d=[100*(st.fmean(L[a][i])-st.fmean(L[b][i])) for i in B if i[2:5] in g]; rg=random.Random(1); s=sorted(st.fmean(rg.choices(d,k=len(d))) for _ in range(10000)); return f"{st.fmean(d):+.1f} [{s[250]:.1f}, {s[9749]:.1f}]"
for a in("9B/H","4B/H","9B/B2"): print("lenient",a,"- B1 PLAN",diff(a,"B1",PLAN),"ALL",diff(a,"B1",ALLG))
print("per PLAN case lenient: 9B/H vs B1; strict; files")
for i in B:
    if i[2:5] in PLAN and st.fmean(L["9B/H"][i])!=st.fmean(L["B1"][i]):
        r=[x for x,_ in rows["9B/H"] if x["id"]==i]; print("  ",i,"H lenient",L["9B/H"][i],"strict",[x["score"]["success"] for x in r],"files",r[0]["turns"][-1]["files"],r[0]["turns"][-1]["outcome"],"| B1",L["B1"][i],b1[i]["turns"][-1]["files"],b1[i]["turns"][-1]["outcome"],"want",B[i]["user"][-1]["expect"]["files"],B[i]["user"][-1]["expect"]["outcomes"][0],"world",len(B[i]["world"]["files"]))
