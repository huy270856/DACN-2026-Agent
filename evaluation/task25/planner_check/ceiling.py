"""POST-HOC DIAGNOSTIC: fixed workflow + planner-written best possible U. Not a score."""
import json,sys; sys.path[:0]=["..","../../.."]; sys.stdout.reconfigure(encoding="utf-8")
from sim import Session; from workflow import Workflow,make_u; from score import score_case; import b1
B={c["id"]:c for c in map(json.loads,open("../dev_b.jsonl",encoding="utf-8"))}
T=lambda k,v=0,p="ANY":{"kind":k,"value":v,"part":p}
PE=["PE"]; many=dict(single=False)
U={ # several best attempts per case; pass if ANY attempt passes
"B-S03-01":[[dict(time=T("LAST_DAYS",3),dirs=["Telegram"],kinds=PE,intent=i,**many)] for i in("CHECK","LIST")],
"B-S03-02":[[dict(time=T("YESTERDAY"),dirs=["Downloads"],intent=i,**many)] for i in("CHECK","LIST")],
"B-S03-05":[[dict(time=T("LAST_DAYS",7),dirs=["Zalo","Telegram"],kinds=PE,**many)]],
"B-S04-02":[[dict(time=T("LAST_DAYS",v),kinds=PE,name=n)] for v in(3,7) for n in("","docx","doc")],
"B-S04-03":[[dict(dirs=["Temp"],kinds=k,name=n)] for k in([],PE) for n in("",)],
"B-S04-05":[[dict(time=T("TODAY",0,"MORNING"),kinds=PE,name=n)] for n in("","pdf","reader")],
"B-S05-03":[[dict(time=T("TODAY"),kinds=PE,**many),dict(intent="ACTIVITY",previous=True,single=s)] for s in(True,False)],
"B-S06-03":[[dict(time=t,**many),dict(intent="QUARANTINE",previous=True,only_flagged=True)] for t in(T("TODAY",0,"AFTERNOON"),T("LAST_HOURS",2),T("LAST_MINUTES",120))],
"B-S06-06":[[dict(name=n,intent=i,**many),dict(previous=True,index=x)] for n in("game_mod","game_mod.exe") for i in("LIST","CHECK") for x in(0,1)]+[[dict(name="game_mod",dirs=["Desktop"],intent=i),dict(previous=True)] for i in("LIST","CHECK")],
"B-S08-01":[[dict(time=t)] for t in(T("LAST_HOURS",1),)],
"B-S08-02":[[dict(name="autotune",**many)],[dict(name="autotune",not_dirs=["Downloads"])]],
"B-S08-05":[[dict(name=n,time=t,kinds=k)] for n in("vietkey","") for t in(T("LAST_DAYS",3),) for k in([],PE)],
"B-S08-06":[[dict(intent=i,only_flagged=True,then_activity=True,**many)] for i in("HISTORY","ACTIVITY","CHECK")],
"B-S09-03":[[dict(name=n)] for n in("blockworld_launcher.exe","blockworld_launcher","blockworld")],
"B-S09-06":[[dict(name="trayicon",intent="ACTIVITY")]],
"B-S10-05":[[dict(time=T("YESTERDAY"),intent="UNKNOWABLE",**m)] for m in(many,{})]+[[dict(intent="UNKNOWABLE")]],
}
can=[]
for c,tries in U.items():
    got=[]
    for us in tries:
        s=Session(B[c]); 
        def und(text,ctx,s=s,us=us):
            if ctx["slot"]:
                return b1.parse(text,ctx)
            return make_u(**us[s.turn["i"]])
        w=Workflow(s,und)
        for i in range(len(us)): w.turn(i)
        r=score_case(B[c],s.turns); got.append((r["success"],[(t["outcome"],t["files"],[k for k,v in x["checks"].items() if not v]) for t,x in zip(s.turns,r["turns"])]))
    ok=any(g[0] for g in got); can.append(ok); print(c,"PASS possible" if ok else "FAIL always",len(tries),"tries |",got[0][1] if not ok else "")
print("cannot pass even with best U:",can.count(False),"of",len(can))
