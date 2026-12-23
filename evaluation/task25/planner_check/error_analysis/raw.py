import sys,os,gzip; import lib
from lib import *
from sim import fold
def raw(m):
    p="runs/dev_b_4b/raw.jsonl.gz" if m=="4B" else "runs/dev_b_9b/raw.jsonl.gz"
    return [json.loads(l) for l in gzip.open(p,"rt",encoding="utf-8")]
