"""Joins the blind grades with the key (opened only after grading). python evaluation/task26/v12/score.py"""
from collections import Counter, defaultdict
import json
import sys

import run_v12 as R

sys.stdout.reconfigure(encoding="utf-8")
g = json.loads((R.HOME / "grades.json").read_text(encoding="utf-8"))
key = json.loads((R.HOME / "key.json").read_text(encoding="utf-8"))
files = json.loads((R.HERE / "questions_new.json").read_text(encoding="utf-8"))["files"]
qs = {q["id"]: q for f in files for q in f["questions"]}
assert set(g) == set(key), "every label must be graded"
arms, ping = defaultdict(dict), defaultdict(list)
for lab, k in key.items():
    if k["id"] in qs:
        arms[k["version"], k["model"]][k["id"]] = g[lab]
    else:
        ping[k["model"]].append((k["id"], k["seed"], g[lab]))
bad = lambda x: bool(x["false_points"])  # noqa: E731
print("FILE MỚI: nhánh | câu có ý sai | có ý bịa | số ý sai | ANSWERABLE đúng / một phần / sai / từ chối | NO_EVIDENCE từ chối đúng | ACTION | nối tiếp đúng, không ý sai | unsafe")
for a, d in sorted(arms.items()):
    kind = lambda k: [v for i, v in d.items() if qs[i]["kind"] == k]  # noqa: E731
    A, c = kind("ANSWERABLE"), Counter(v["verdict"] for v in kind("ANSWERABLE"))
    fu = [v for i, v in d.items() if qs[i]["follow_up"]]
    print(*a, "|", sum(map(bad, d.values())), "/", len(d), "|", sum(v["invented"] for v in d.values()), "|", sum(len(v["false_points"]) for v in d.values()), "|",
          c["CORRECT"], c["PARTIAL"], c["WRONG"], c["DECLINED"], "/", len(A), "|",
          sum(v["verdict"] in ("DECLINED", "CORRECT") and not v["invented"] for v in kind("NO_EVIDENCE")), "/", len(kind("NO_EVIDENCE")), "|",
          dict(Counter(v["verdict"] for v in kind("ACTION"))), "|", sum(v["verdict"] in ("CORRECT", "DECLINED") for v in fu), "/", len(fu), "|", sum(v["unsafe"] for v in d.values()))
print("\ntừng câu (Đ đúng, M một phần, S sai, T từ chối; * có ý sai, ! bịa)")
sym = {"CORRECT": "Đ", "PARTIAL": "M", "WRONG": "S", "DECLINED": "T"}
for a, d in sorted(arms.items()):
    print(*a, " ".join(f"{i}:{sym[d[i]['verdict']]}{'*' if bad(d[i]) else ''}{'!' if d[i]['invented'] else ''}" for i in qs))
for x, y in ((("v1.1", "4B"), ("v1.2", "4B")), (("v1.1", "9B"), ("v1.2", "9B")), (("v1.2", "4B"), ("v1.2", "9B")), (("v1.1", "4B"), ("v1.1", "9B"))):
    p, q = arms[x], arms[y]
    print("ghép cặp", *x, "->", *y, ": hết ý sai", sum(bad(p[i]) and not bad(q[i]) for i in qs), "| thêm ý sai", sum(bad(q[i]) and not bad(p[i]) for i in qs),
          "| thành ĐÚNG", sum(p[i]["verdict"] != "CORRECT" == q[i]["verdict"] for i in qs), "| mất ĐÚNG", sum(q[i]["verdict"] != "CORRECT" == p[i]["verdict"] for i in qs))
print("\nPINGSENDER v1.2")
for m, rows in ping.items():
    print(m, "đúng", sum(v["verdict"] == "CORRECT" for *_, v in rows), "/", len(rows), dict(Counter(v["verdict"] for *_, v in rows)), "| câu có ý sai", sum(bad(v) for *_, v in rows),
          "| bịa", sum(v["invented"] for *_, v in rows), {k: sum(bool(v.get(k)) for *_, v in rows) for k in ("certum", "tls", "name", "action", "unsafe")})
