"""POST-HOC error analysis of the frozen DEV-B runs. Reads traces only: no model call, no locked file changed, no official score.
Run any script here from any directory, e.g. `python labels.py`."""
import json,sys,os,collections,statistics as st
HERE=os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(HERE,"..","..")); sys.path[:0]=[HERE,os.getcwd(),os.path.join(os.getcwd(),"..","..")]
sys.dont_write_bytecode=True; sys.stdout.reconfigure(encoding="utf-8")
B={c["id"]:c for c in map(json.loads,open("dev_b.jsonl",encoding="utf-8"))}
def load(d): return [json.loads(l) for l in open(f"runs/{d}/cases.jsonl",encoding="utf-8")]
D=load("dev_b_det"); M={"4B":load("dev_b_4b"),"9B":load("dev_b_9b")}
b1={r["id"]:r for r in D if r["arm"]=="B1"}
from workflow import EMPTY
def cu(u): return None if u is None else {k:v for k,v in u.items() if v!=EMPTY.get(k)}
