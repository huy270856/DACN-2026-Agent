import sys,os,json,re,itertools
import lib
from lib import *
import b1 as RB; from workflow import Workflow,make_u,EMPTY; from sim import Session,fold; from score import score_case
exec(re.search(r"T=lambda.*?\n\}\n",open("planner_check/ceiling.py",encoding="utf-8").read(),re.S)[0]); CE=U
def run(c,und):
    s=Session(c,max_steps=8); w=Workflow(s,und); [w.turn(k) for k in range(len(c["user"]))]
    return score_case(c,s.turns),s
def replay(r,edit=None):
    """Drive the fixed workflow with the recorded U; unseen question slots fall back to the rules parser."""
    c=B[r["id"]]; log=[x for x in r["understanding"] if "u" in x]; box={}
    def und(text,ctx):
        s=box["s"]; t=s.turn["i"]
        u=next((x["u"] for x in log if x["turn"]==t and x["slot"]==ctx["slot"]),None)
        if u is None: u=RB.parse(text,ctx) if ctx["slot"] else make_u()
        u=dict(u)
        return edit(u,text,ctx,t) if edit else u
    s=Session(c,max_steps=8); box["s"]=s; w=Workflow(s,und); [w.turn(k) for k in range(len(c["user"]))]
    return score_case(c,s.turns),s
F={"time":["time","newest"],"name":["name"],"target":["kinds","dirs","source"],"negation":["not_name","not_dirs","not_kinds"],"reference":["previous","index","correction","only_flagged"],"intent":["intent","then_activity"],"number":["single"]}
def gold(i):
    """List of alternative gold U sequences: the rules' own U when the rules passed, else the Planner's best U."""
    if b1[i]["score"]["success"]: return [{(x["turn"],x["slot"]):x["u"] for x in b1[i]["understanding"]}]
    out=[]
    for us in CE.get(i,[]):
        g={(k,None):make_u(**u) for k,u in enumerate(us)}
        def und(text,ctx,g=g):
            return RB.parse(text,ctx) if ctx["slot"] else dict(g[(box[0].turn["i"],None)])
        s=Session(B[i],max_steps=8); box=[s]; w=Workflow(s,und); [w.turn(k) for k in range(len(us))]
        if score_case(B[i],s.turns)["success"]: out.append(g)
    return out
# four cases the Planner had not hand-written before, then U that an SLM arm itself passed with
CE.update({"B-S02-04":[[dict(time=T("TODAY",0,p),kinds=PE,then_activity=True)] for p in("MORNING","ANY")],
"B-S06-04":[[dict(name="keyboard_tool.exe"),dict(source="kho-tool.test",intent=i,previous=False,**many)] for i in("LIST","CHECK")],
"B-S06-05":[[dict(time=T("TODAY"),kinds=PE,intent="LIST",**many),dict(previous=True,not_name="alpha",**many)]],
"B-S08-04":[[dict(newest=2,dirs=["Downloads"],**many)]]})
def slm(i): return [{(x["turn"],x["slot"]):x["u"] for x in r["understanding"] if "u" in x} for m in M for r in M[m] if r["id"]==i and r["arm"]=="B2" and r["score"]["success"]]
_gold=gold
def gold(i): return _gold(i) or slm(i)
def attribute(r):
    gs=gold(r["id"]); names=list(F)
    if not gs: return "NO_GOLD"
    for n in range(1,len(names)+1):
        for combo in itertools.combinations(names,n):
            for g in gs:
                def edit(u,text,ctx,t):
                    q=g.get((t,ctx["slot"]))
                    if q is None: return u
                    for c in combo:
                        for f in F[c]: u[f]=q[f]
                    return u
                if replay(r,edit)[0]["success"]: return "+".join(combo)
    return "UNRESOLVED"
if __name__=="__main__":
    mis=0
    for m in M:
        cnt=collections.Counter(); per=collections.defaultdict(list)
        for r in M[m]:
            if r["arm"]!="B2": continue
            mis+=replay(r)[0]["success"]!=r["score"]["success"]
            if r["score"]["success"]: continue
            a=attribute(r); cnt[a]+=1; per[r["id"]].append(a)
        print(m,sum(cnt.values()),cnt.most_common()); 
        for i,v in per.items(): print("   ",i,"rules-ok" if b1[i]["score"]["success"] else "rules-fail",v)
    print("replay mismatches",mis)
