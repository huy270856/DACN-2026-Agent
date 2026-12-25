"""TASK 27 stage 1: the sentence check on the labelled v1.2 claims, no model call. Diagnosis on data that was seen before.

    python evaluation/task27/stage1/gate_v12.py [show]

The v1.2 claims were written from the raw tool lines and cite them. They carry no FACT/INFERENCE label, so FACT is assumed.
"""
from collections import Counter
import json
from pathlib import Path
import sys

import cards as K
import check as C

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "task26" / "v21"))
import gate as OLD  # noqa: E402


def claims():
    """The same two sets as gate.py of v2.1: (label, number, claim, row, all rows)"""
    rows, grades, key, cls, where = map(OLD.read, ("results.json", "grades.json", "key.json", "split_grades.json", "split_key.json"))
    by = {(r["model"], r["version"], r["seed"], r["id"]): r for r in rows}
    marked = {tuple(v): cls[k]["class"] for k, v in where.items()}
    for lab, k in key.items():
        if k["version"] != "v1.2":
            continue
        row = by[k["model"], k["version"], k["seed"], k["id"]]
        for n, p in enumerate((p for p in (row.get("answer") or {}).get("points", []) if not p.get("withheld")), 1):
            c = marked.get((lab, n))
            if c == "FALSE" or (c is None and grades[lab]["verdict"] == "CORRECT" and n not in grades[lab]["false_points"]):
                yield ("FALSE" if c == "FALSE" else "TRUE"), lab, n, p, row, rows


def judge(p, row, rows):
    """Every cited line gets its own card: ids that build() merged are looked up through their own line."""
    obs = OLD.observations(rows, row)
    lines = {"DET": "Bộ phát hiện: KHÔNG cảnh báo (không rõ điểm)", "FILE": "", **{k: v for k, v in row["cited"].items() if k in ("DET", "FILE")}}
    cards = K.build(lines, obs)
    for i in p["evidence"]:
        o = next((o for o in obs if o["id"] == i.split(".")[0]), None)
        if i not in cards and o and i in o["lines"]:
            cards[i] = {**K.MAKE[o["tool"]](o["lines"][i], o), "raw": o["lines"][i]}
        elif i not in cards and o and i == o["id"]:
            cards[i] = K.card("OBSERVED", "Phạm vi đã xem", raw=o["scope"])
    return C.check({"kind": "FACT", "text": p["text"], "evidence": p["evidence"]}, cards, row["question"])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    done = [(label, lab, n, p, judge(p, row, rows)) for label, lab, n, p, row, rows in claims()]
    for label in ("FALSE", "TRUE"):
        mine = [x for x in done if x[0] == label]
        print(label, len(mine), dict(Counter(x[4]["status"] for x in mine)), "| bỏ vì:", dict(Counter(r for x in mine if x[4]["status"] == "DROP" for r in x[4]["reasons"])),
              "| thêm:", dict(Counter(r for x in mine if x[4]["status"] == "LIMIT" for r in x[4]["reasons"])))
        for _, lab, n, p, c in mine if "show" in sys.argv else ():
            if (c["status"] == "DROP") == (label == "TRUE"):
                print("  ", lab, n, c["status"], c["reasons"], "|", p["text"], "" if c["status"] == "DROP" else "=> " + c["text"])


if __name__ == "__main__":
    main()
