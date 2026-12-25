"""Counts answers with a point that CONTRADICTS the evidence (the locked criterion) apart from points that only go beyond
it. The first grading had put both in one list. python evaluation/task26/v12/split_score.py"""
from collections import defaultdict
import json
import math
import sys

import run_v12 as R

sys.stdout.reconfigure(encoding="utf-8")
read = lambda n: json.loads((R.HOME / n).read_text(encoding="utf-8"))  # noqa: E731
cls, where, key, g = read("split_grades.json"), read("split_key.json"), read("key.json"), read("grades.json")
assert set(where) == set(cls) - {"grader"}
TO_FALSE = "X12 X42 X46 X94 X18 X78 X26 X41 X59 X65 X125 X54 X36 X96 X92".split()      # borderline items named by the grader
TO_OVER = "X29 X85 X23 X35 X70 X63 X126 X81 X90".split()


def false_labels(flip_false=(), flip_over=()):
    return {where[x][0] for x in where if (cls[x]["class"] == "FALSE" and x not in flip_over) or x in flip_false}


def arms(bad):
    d = defaultdict(dict)
    for lab, k in key.items():
        d["ping" if k["id"][0] == "P" else "new", k["version"], k["model"]][k["id"], k["seed"]] = lab in bad
    return d


def p(b, c):
    n = b + c
    return round(min(1, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n), 2) if n else 1


main = arms(false_labels())
over = arms({where[x][0] for x in where if cls[x]["class"] == "OVERREACH"})
low, high = arms(false_labels((), TO_OVER)), arms(false_labels(TO_FALSE))
print("bộ, nhánh | câu có ý TRÁI | khoảng khi đổi mục khó phân xử | câu có ý VƯỢT | câu | câu trái hoặc bịa hoặc trả lời sai")
for a in sorted(main):
    lab = [l for l, k in key.items() if ("ping" if k["id"][0] == "P" else "new", k["version"], k["model"]) == a]
    print(*a, "|", sum(main[a].values()), "|", sum(low[a].values()), "-", sum(high[a].values()), "|", sum(over[a].values()), "|", len(lab), "|",
          sum(l in false_labels() or g[l]["invented"] or g[l]["verdict"] == "WRONG" for l in lab), "|", sorted(i for (i, _), v in main[a].items() if v))
for x, y in ((("v1.1", "4B"), ("v1.2", "4B")), (("v1.1", "9B"), ("v1.2", "9B")), (("v1.2", "4B"), ("v1.2", "9B"))):
    P, Q = main["new", *x], main["new", *y]
    b, c = sum(P[i] and not Q[i] for i in P), sum(Q[i] and not P[i] for i in P)
    print(*x, "->", *y, "bớt", b, "thêm", c, "p", p(b, c))
