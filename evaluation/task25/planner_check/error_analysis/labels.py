"""Cases where the rules pass and an AI arm fails: one cause per failed run, assigned by the Planner from the traces."""
from lib import *
CAUSE=dict(V="Hiểu sai tiếng Việt",E="Sai entity extraction",T="Sai tool selection",A="Sai tool arguments",P="Sai planning",F="Sai output format",G="Sai do runtime hoặc guardrail",S="Sai do tiêu chí chấm")
# model/arm: {case: "one letter per failed seed, in seed order 42,7,123"}
L={
"4B/B2":{"S02-01":"VVV","S02-02":"EEE","S02-05":"VVV","S02-06":"VVV","S03-03":"GG","S03-04":"VVV","S03-06":"EEE","S05-06":"EE","S07-03":"EE","S07-04":"VVV","S09-02":"EEE"},
"9B/B2":{"S02-02":"EEE","S02-03":"EEE","S02-06":"VVV","S03-06":"EEE","S05-02":"EEE","S05-05":"E","S06-01":"VVV","S07-02":"VVV","S07-03":"VVV","S07-04":"VV","S10-01":"VVV"},
"4B/B3":{"S01-02":"AA","S01-05":"T","S02-01":"VVV","S02-02":"E","S02-05":"AAA","S02-06":"VVV","S03-03":"GGG","S03-06":"AA","S05-01":"P","S05-06":"AAA","S07-03":"EE","S07-04":"VVV","S09-02":"EE","S09-04":"SSS","S09-05":"VVV","S10-01":"PPP"},
"9B/B3":{"S02-01":"AA","S02-02":"EEE","S02-03":"E","S02-05":"EE","S02-06":"AAA","S03-03":"AAA","S03-04":"TTT","S03-06":"EEE","S05-01":"A","S05-02":"EEE","S05-05":"SSS","S05-06":"A","S06-01":"VS","S06-02":"SS","S07-01":"PPP","S07-03":"VV","S07-04":"VVP","S09-01":"AAA","S09-04":"S","S09-05":"VVV","S10-01":"VV"},
"4B/H":{"S02-01":"VVV","S02-02":"EE","S02-05":"VV","S02-06":"VV","S03-03":"GGG","S03-04":"VVV","S03-06":"EEE","S05-05":"S","S05-06":"EE","S06-01":"SSS","S06-02":"SSS","S07-03":"EE","S07-04":"VVV","S09-02":"EE","S09-04":"SSS"},
"9B/H":{"S01-06":"PSS","S02-02":"EEE","S02-03":"EEE","S02-06":"VVV","S03-04":"PPS","S03-06":"EEE","S05-02":"EEE","S05-05":"PPP","S06-01":"VVV","S06-02":"SSS","S07-04":"V","S10-01":"VVV"},
}
only_ask=lambda r: all(all(v for k,v in t["checks"].items() if k!="ask_limit") for t in r["score"]["turns"])
if __name__=="__main__":
    tab=collections.defaultdict(collections.Counter); bad=[]
    for key,d in L.items():
        m,a=key.split("/"); rows=[r for s in(42,7,123) for r in M[m] if r["arm"]==a and r["seed"]==s and b1[r["id"]]["score"]["success"] and not r["score"]["success"]]
        got=collections.defaultdict(list); [got[r["id"][2:]].append(r) for r in rows]
        if {k:len(v) for k,v in got.items()}!={k:len(v) for k,v in d.items()}: bad.append((key,{k:len(v) for k,v in got.items() if len(v)!=len(d.get(k,""))},set(d)-set(got)))
        for k,v in got.items():
            for r,c in zip(v,d.get(k,"")):
                tab[key][c]+=1
                if (c=="S")!=only_ask(r): bad.append((key,k,r["seed"],c,"S must mean: fails only by the one-question rule",only_ask(r)))
    print("PROBLEMS",bad)
    print("| Nguyên nhân |"," | ".join(L),"| Tổng |"); print("|---"*(len(L)+2)+"|")
    for c,n in CAUSE.items(): print("|",n,"|"," | ".join(str(tab[k][c]) for k in L),"|",sum(tab[k][c] for k in L),"|")
    print("| Tổng |"," | ".join(str(sum(tab[k].values())) for k in L),"|",sum(sum(x.values()) for x in tab.values()),"|")
    print("cases touched",len({k for d in L.values() for k in d}),"of 32 rule passes; B2 only",len(set(L["4B/B2"])|set(L["9B/B2"])),"both models B2",sorted(set(L["4B/B2"])&set(L["9B/B2"])))
