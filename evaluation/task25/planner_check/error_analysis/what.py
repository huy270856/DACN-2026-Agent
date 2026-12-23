from raw import *; from cf import *; import random
RAW={}
for m in M:
    for r in raw(m):
        if r.get("purpose")=="understand" and r["arm"]=="B2":
            s=r["request"]["messages"][1]["content"]; says=json.loads(s.split("Câu của người dùng: ")[-1])
            RAW.setdefault((m,r["case"],r["request"]["options"]["seed"]),[]).append((r["turn"],says,json.loads(r["response"]["message"]["content"])))
# time errors for clear phrases
want=[("hôm qua|hqua|hom qua",("YESTERDAY",),1),("hôm nay|hnay",("TODAY",),0),("tối qua",("YESTERDAY",),1),("sáng nay",("TODAY",),0)]
for m in M:
    for rx,ks,d in want:
        c=collections.Counter()
        for k,v in RAW.items():
            if k[0]!=m: continue
            for t,say,o in v:
                if re.search(rx,o["time_words"].lower()): c[f"{o['time']['kind']} {o['time']['value']} {o['time']['part']}"]+=1
        print(m,rx,dict(c))
    c=collections.Counter(f"{o['time']['kind']} {o['time']['value']}" for k,v in RAW.items() if k[0]==m for t,s,o in v if not o["time_words"].strip()); print(m,"time given with no quote (dropped by code)",c.most_common(6))
def ev(name,mk):
    out=[]
    for m in M:
        S=collections.defaultdict(list)
        for r in M[m]:
            if r["arm"]=="B2": S[r["id"]].append(replay(r,mk(m,r))[0]["success"])
        p={i:st.fmean(v) for i,v in S.items()}; d=[100*(p[i]-b1[i]["score"]["success"]) for i in B]
        rg=random.Random(1); s=sorted(st.fmean(rg.choices(d,k=60)) for _ in range(5000))
        lang=[i for i in B if i[2:5] in("S02","S03","S04","S05","S06")]
        out.append(f"{m} ALL {100*st.fmean(p.values()):.1f} (vs B1 {st.fmean(d):+.1f} [{s[125]:.1f},{s[4874]:.1f}]) LANG {100*st.fmean(p[i] for i in lang):.1f}")
        if name.startswith("rules-first"): print("   ",m,"lost vs B1",[i[2:] for i in B if b1[i]["score"]["success"] and p[i]<.5],"won",[i[2:] for i in B if not b1[i]["score"]["success"] and p[i]>.5])
    print(f"{name:44}"," | ".join(out))
none=lambda m,r:None
ev("as run",none)
def rtime(m,r):
    def e(u,text,ctx,t):
        x=RB.pick_time(RB.norm(text),ctx["now"])
        if x: u["time"]=x
        return u
    return e
ev("code converts time (rules parser)",rtime)
def fuse(m,r):
    def e(u,text,ctx,t):
        q=RB.parse(text,ctx)
        if q is None: return u
        for f in EMPTY:
            if f in("single","intent"): continue
            if q[f]!=EMPTY[f]: u[f]=q[f]
        if q["intent"]!="CHECK": u["intent"]=q["intent"]
        u["single"]=q["single"]; u["kinds"]=[k for k in u["kinds"] if k not in u["not_kinds"]]; u["dirs"]=[k for k in u["dirs"] if k not in u["not_dirs"]]
        return u
    return e
ev("rules-first per field, SLM fills blanks",fuse)
def oracle(field):
    def mk(m,r):
        g=(gold(r["id"]) or [None])[0]
        def e(u,text,ctx,t):
            q=g and g.get((t,ctx["slot"]))
            if q:
                for c in field: 
                    for f in F[c]: u[f]=q[f]
            return u
        return e
    return mk
for f in F: ev("oracle fix only: "+f,oracle([f]))
ev("oracle all fields",oracle(list(F)))
# quote filter effect
def nofilter(m,r):
    q=list(RAW[(m,r["id"],r["seed"])])
    def e(u,text,ctx,t):
        o=next((dict(o) for tt,s,o in q if tt==t and s==text),None)
        if o is None: return u
        o2={k:o[k] for k in("intent","previous","correction","time","not_name","dirs","not_dirs","kinds","not_kinds","source","index","newest","only_flagged","then_activity")}
        try: 
            u2=make_u(**{**o2,"name":o["name_words"],"single":not o["many_words"],"kinds":[k for k in o["kinds"] if k not in o["not_kinds"]],"dirs":[k for k in o["dirs"] if k not in o["not_dirs"]]}); return u2
        except Exception: return u
    return e
ev("without the quote filter",nofilter)
