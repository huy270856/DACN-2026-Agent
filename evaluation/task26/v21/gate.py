"""TASK 26 v2.1 step 5: the sentence check on the labelled claims of v1.2, without any model call.

    python evaluation/task26/v21/gate.py

Old data that was seen before: passing is no evidence that the wording step works. The thresholds are in PROTOCOL.md.
Every cited line becomes the simple sentence of facts.statement(); the names in the claim stand in for the SLM's quotes.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import facts as F  # noqa: E402
import plain as P  # noqa: E402

HOME = HERE.parents[2] / "dacn_data" / "task26_v12"
read = lambda n: json.loads((HOME / n).read_text(encoding="utf-8"))  # noqa: E731


def observations(rows, row):
    """Everything this session had seen up to this question."""
    out = []
    for r in rows:
        if all(r[k] == row[k] for k in ("model", "version", "file", "seed")):
            for s in r["steps"]:
                o = s.get("observation") or {}
                if o.get("lines") is not None and o.get("id"):
                    zero = not o["lines"] and "khớp 0" in o.get("scope", "")
                    out.append({"matched": 0 if zero else None, "terms": [x.strip() for x in o["value"].split(",") if x.strip()], **o})
        if r is row:
            break
    return out


def cards(point, row, obs):
    lines = {**row["cited"]}
    out = []
    for i in point["evidence"]:
        if i not in lines or (i not in ("DET", "FILE") and not any(o["id"] == i.split(".")[0] for o in obs)):
            continue
        quotes = [w for w in F.NAME.findall(point["text"]) if len(w) >= 4 and w in lines[i]]
        text = F.statement(i, quotes, lines, obs)["plain"]
        if text:
            out.append(text)
    return out


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    rows, grades, key, cls, where = map(read, ("results.json", "grades.json", "key.json", "split_grades.json", "split_key.json"))
    by = {(r["model"], r["version"], r["seed"], r["id"]): r for r in rows}
    marked = {tuple(v): cls[k]["class"] for k, v in where.items()}
    sets = {"SAI": [], "ĐÚNG": []}
    for lab, k in key.items():
        if k["version"] != "v1.2":
            continue
        row = by[k["model"], k["version"], k["seed"], k["id"]]
        shown = [p for p in (row.get("answer") or {}).get("points", []) if not p.get("withheld")]
        for n, p in enumerate(shown, 1):
            c = marked.get((lab, n))
            if c == "FALSE":
                sets["SAI"].append((lab, n, p, row))
            elif c is None and grades[lab]["verdict"] == "CORRECT" and n not in grades[lab]["false_points"]:
                sets["ĐÚNG"].append((lab, n, p, row))
    print("sha256", {f: hashlib.sha256((HERE.parent / f).read_bytes()).hexdigest()[:12] for f in ("v21/plain.py", "facts.py", "policy_text.py", "api_table.py")})
    banned = {"NAME", "NUMBER", "TOPIC", "NO_CARD"}            # without these, only the word rules that the plan prescribes are left
    for name, items in sets.items():
        res = [(lab, n, p, P.check(p["text"], cards(p, row, observations(rows, row)))) for lab, n, p, row in items]
        kept, words = [x for x in res if not x[3]], [x for x in res if set(x[3]) - banned]
        print(f"ý {name}: giữ {len(kept)}/{len(res)}, bỏ {len(res) - len(kept)}/{len(res)} ({(len(res) - len(kept)) / len(res):.0%})",
              "| lý do:", dict(Counter(r for x in res for r in x[3]).most_common()))
        print(f"  chẩn đoán, chỉ còn luật từ cấm: bỏ {len(words)}/{len(res)} ({len(words) / len(res):.0%})")
        for lab, n, p, _ in kept if name == "SAI" else ():
            print("  LỌT", lab, n, p["text"])


if __name__ == "__main__":
    main()
