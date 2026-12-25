"""Rules-only checks on DEV-B: first committed rules, no abbreviation dictionary, no understanding at all."""
import re,subprocess,types
import lib; from lib import B,D,b1 as rec,collections,json
import b1; from workflow import Workflow; from sim import Session,fold; from score import score_case
v1=types.ModuleType("b1_round0"); exec(subprocess.run(["git","show","3d3d051:evaluation/task25/b1.py"],capture_output=True,check=True).stdout.decode("utf-8"),v1.__dict__)
A={c["id"]:c for c in json.load(open("dev_a.json",encoding="utf-8"))}
def run(cases,parse):
    out={}
    for i,c in cases.items():
        s=Session(c,max_steps=8); w=Workflow(s,parse); [w.turn(k) for k in range(len(c["user"]))]; out[i]=score_case(c,s.turns)["success"]
    return out
f=run(B,b1.parse); assert all(f[i]==rec[i]["score"]["success"] for i in B)
def rep(n,r,base=None): print(f"{n:32} {sum(r.values())}/{len(r)}","" if base is None else f"lost {[i[2:] for i in r if base[i] and not r[i]]} won {[i[2:] for i in r if r[i] and not base[i]]}")
rep("final rules, DEV-A",run(A,b1.parse)); rep("final rules, DEV-B",f); rep("first committed rules, DEV-B",run(B,v1.parse),f)
sv=dict(b1.ABBR); b1.ABBR.clear(); rep("no abbreviation dictionary",run(B,b1.parse),f); b1.ABBR.update(sv)
rep("no understanding (button)",run(B,lambda t,c:None),f)
u=collections.Counter(w for c in B.values() for x in c["user"] for w in re.findall(r"\w+",fold(re.sub(r"(\d+)(p|ph|h)\b",r"\1 \2",x["say"]))) if w in sv)
print("abbreviation entries",len(sv),"used by DEV-B:",dict(u))
