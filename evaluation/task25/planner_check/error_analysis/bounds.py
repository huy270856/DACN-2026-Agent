from pick import *
import what
win=[]
for i,c in B.items():
    b=b1[i]; new=[]
    for k,u in enumerate(c["user"]):
        t=b["turns"][k]; W=set(u["expect"]["files"])
        if t["status"]=="ANSWERED" and len(t["files"])>1 and W and W<=set(t["files"]) and W!=set(t["files"]):
            f=[x for x in t["files"] if x in W]; t={**t,"files":f,"outcome":oc(f,results(b,k))}
        new.append(t)
    ok=all(score_turn(u["expect"],x,tuple(new[:j]))["pass"] for j,(u,x) in enumerate(zip(c["user"],new)))
    if ok and not b["score"]["success"]: win.append(i)
print("BOUND perfect picker inside B1 list: +",len(win),win,round(100*(32+len(win))/60,1))
cw=n=0
for i in B:
    r=next(x for x in M["4B"] if x["id"]==i and x["arm"]=="B2")
    s,_=what.replay(r,what.oracle(list(what.F))("4B",r)); cw+=sum(t["confident_wrong"] for t in s["turns"]); n+=len(s["turns"])
print("BOUND perfect understanding: confident_wrong",cw,n,round(100*cw/n,1))
