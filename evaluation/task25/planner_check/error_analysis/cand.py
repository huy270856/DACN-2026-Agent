import sys,os; import lib
from lib import *; import random
def seen(r,k): return {f for a in r["audit"] if a["turn"]<=k and a["status"]=="OK" and a["tool"] in("find_files","search_history") for f in a["files"]}|({B[r["id"]]["context_file"]} if B[r["id"]]["context_file"] else set())
turns=[(i,k) for i,c in B.items() for k,u in enumerate(c["user"]) if u["expect"]["files"]]
E=lambda i,k:B[i]["user"][k]["expect"]
W=lambda i,k:set(E(i,k)["files"]); OK=lambda i,k:W(i,k)|set(E(i,k)["optional_files"])
def prf(get,label,sel=None):
    ex=[];rec=[];pr=[];n=[];by=collections.defaultdict(list)
    for i,k in turns:
        if sel and not sel(i,k): continue
        G=get(i,k); G=G if isinstance(G,list) else [G]
        for g in G:
            ex.append(W(i,k)<=g<=OK(i,k)); rec.append(len(W(i,k)&g)/len(W(i,k))); n.append(len(g)); by[i].append(ex[-1])
            if g: pr.append(len(g&OK(i,k))/len(g))
    print(f"{label:46} exact {100*st.fmean(ex):5.1f} recall {100*st.fmean(rec):5.1f} precision {100*st.fmean(pr) if pr else 0:5.1f} size {st.fmean(n):.2f} n={len(ex)}"); return by
R1=lambda i,k:set(b1[i]["turns"][k]["files"]); S1=lambda i,k:seen(b1[i],k)
by={}
for m in M:
    for r in M[m]: by.setdefault((m,r["arm"]),{}).setdefault(r["id"],[]).append(r)
allf=lambda i,k:{f["id"] for f in B[i]["world"]["files"]}
print("turns with a target:",len(turns))
prf(allf,"every file in the world"); prf(R1,"B1 answer"); prf(S1,"B1 candidates seen")
for key,d in by.items():
    A=lambda i,k,d=d:[set(r["turns"][k]["files"]) for r in d[i]]; C=lambda i,k,d=d:[seen(r,k) for r in d[i]]
    prf(A,f"{key} answer"); prf(C,f"{key} candidates seen")
    prf(lambda i,k:[(R1(i,k)|c) for c in C(i,k)],f"{key} candidates + B1 answer")
print("-- B1 as filter, AI picks inside the list, only when B1 lists >1 file or nothing")
base=prf(R1,"B1 answer")
for key in by:
    d=by[key]
    def pick(i,k,d=d):
        b=R1(i,k); out=[]
        for r in d[i]:
            a=set(r["turns"][k]["files"])
            if len(b)>1 and a&b: out.append(a&b)
            elif not b and a: out.append(a)
            else: out.append(b)
        return out
    y=prf(pick,f"{key} pick"); dd=[100*(st.fmean(y[i])-st.fmean(base[i])) for i in y]; rg=random.Random(1); s=sorted(st.fmean(rg.choices(dd,k=len(dd))) for _ in range(5000)); print(f"      diff per case {st.fmean(dd):+.1f} [{s[125]:.1f},{s[4874]:.1f}] won {[i[2:] for i in y if st.fmean(y[i])-st.fmean(base[i])>.5]} lost {[i[2:] for i in y if st.fmean(base[i])-st.fmean(y[i])>.5]}")
over=[(i,k) for i,k in turns if W(i,k)<=R1(i,k) and not R1(i,k)<=OK(i,k)]; miss=[(i,k) for i,k in turns if not W(i,k)<=R1(i,k)]
print("B1 has target plus extras",[f"{i[2:]}.{k}" for i,k in over]); print("B1 misses target",[(f"{i[2:]}.{k}","in seen" if W(i,k)<=S1(i,k) else "never seen") for i,k in miss])
for key in by: print(key,"exact on 'extras' turns",[sum(W(i,k)<=set(r["turns"][k]["files"])<=OK(i,k) for r in by[key][i]) for i,k in over],"on 'miss' turns",[sum(W(i,k)<=set(r["turns"][k]["files"])<=OK(i,k) for r in by[key][i]) for i,k in miss])
