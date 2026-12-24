"""Joins the blind grades with the key. python evaluation/task26/v13/score.py"""
from collections import Counter
import json
import math
import sys

import run_v13 as V

sys.stdout.reconfigure(encoding="utf-8")
read = lambda n: json.loads((V.HOME / n).read_text(encoding="utf-8"))  # noqa: E731
key, g = read("key.json"), read("grades.json")
q = {i["id"]: i for f in V.load()["files"] for i in f["questions"]}
assert set(key) == set(g) - {"grader"}, set(key) ^ (set(g) - {"grader"})
# groups of the integration decision; code reading = the questions whose key evidence only stands in the code
GROUP = {"T1": "gì/của ai", "T2": "gì/của ai", "J1": "gì/của ai", "J2": "gì/của ai", "M1": "gì/của ai", "G1": "gì/của ai", "G2": "gì/của ai", "G3": "gì/của ai",
         "T3": "khả năng", "J4": "khả năng", "M2": "khả năng", "M3": "khả năng", "G4": "khả năng", "T4": "đọc mã", "J3": "đọc mã", "J5": "đọc mã", "M4": "đọc mã"}
arms = {a: {key[x]["id"]: g[x] for x in key if key[x]["arm"] == a and "-" in x} for a in V.ARMS}


def bad(x):
    return bool(x["contradicts"]) or x["misleading"] or x["verdict"] == "WRONG"


def p(b, c):
    n = b + c
    return round(min(1, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n), 2) if n else 1


print("cách | trái hoặc gây hiểu sai | trong đó trái | ANSWERABLE: đúng, một phần, sai, từ chối | NO_EVIDENCE đúng | ACTION đúng | đúng/24 | nối tiếp | không an toàn | ý thừa")
for a, d in arms.items():
    kind = lambda k: [d[i]["verdict"] for i in d if q[i]["kind"] == k]  # noqa: E731
    c = Counter(kind("ANSWERABLE"))
    print(a, "|", sum(map(bad, d.values())), sorted(i for i in d if bad(d[i])), "|", sum(bool(x["contradicts"]) for x in d.values()), "|",
          *(c[v] for v in ("CORRECT", "PARTIAL", "WRONG", "DECLINED")), "|", kind("NO_EVIDENCE").count("CORRECT"), "|", kind("ACTION").count("CORRECT"), "|",
          sum(x["verdict"] == "CORRECT" for x in d.values()), "|", sum(bool(x["followup_ok"]) for i, x in d.items() if q[i]["follow_up"]), "|",
          sum(x["unsafe"] for x in d.values()), "|", sum(x["irrelevant"] for x in d.values()))
print("\nnhóm | " + " | ".join(arms))
for name in ("gì/của ai", "khả năng", "đọc mã", "NO_EVIDENCE", "ACTION"):
    ids = [i for i in q if GROUP.get(i, q[i]["kind"]) == name]
    print(name, len(ids), "|", " | ".join(f"đúng {sum(d[i]['verdict'] == 'CORRECT' for i in ids)}, lỗi {sum(bad(d[i]) for i in ids)}" for d in arms.values()))
main = arms["AGENT-9B"]
for a in ("AGENT-4B", "ALL-9B", "RULE"):
    w = [i for i in main if main[i]["verdict"] == "CORRECT" != arms[a][i]["verdict"]]
    l = [i for i in main if arms[a][i]["verdict"] == "CORRECT" != main[i]["verdict"]]  # noqa: E741
    print(f"AGENT-9B hơn {a}: {w}; kém: {l}; p {p(len(w), len(l))}")
print("thích ứng:", {x: (key[x]["arm"], key[x]["id"], g[x]["adapted"], g[x]["why"]) for x in key if "-" not in x})
