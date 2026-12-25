"""TASK 27 stage 1: the sentences that round 1 wrote, through the CURRENT check. No model call; tuning on data that was seen.

    python evaluation/task27/stage1/replay_round1.py [show]

It cannot show what the new prompt and cards make the model write; only what the new check does with the old sentences.
"""
from collections import Counter
import sys

import check as C
import render as R
import run_stage1 as V


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    home = V.home(1)
    rows, key, grades = V.read(home / "results.json"), V.read(home / "sentence_key.json"), V.read(home / "sentence_grades.json")
    label = {(k["arm"], k["id"], k["n"]): grades[s]["label"] for s, k in key.items()}
    for arm in V.MODELS:
        count, shown, empty = {m: Counter() for m in ("round 1", "check", "check + one inference")}, [], 0
        why = Counter()
        for r in (x for x in rows if x["arm"] == arm and x["output"]):
            said = r["output"]["sentences"]
            now = [C.check(s, r["cards"], r["question"]) for s in said]
            alone = [c["status"] for c in now]
            R.one_inference(said, now)
            empty += all(c["status"] == "DROP" for c in now)
            for n, s in enumerate(said, 1):
                lab = label[arm, r["id"], n]
                for m, status in (("round 1", r["checks"][n - 1]["status"]), ("check", alone[n - 1]), ("check + one inference", now[n - 1]["status"])):
                    count[m][lab, "DROP" if status == "DROP" else "kept"] += 1
                if now[n - 1]["status"] == "DROP":
                    why.update((lab, x) for x in now[n - 1]["reasons"])
                if (now[n - 1]["status"] == "DROP") == (lab == "TRUE") and lab != "UNCLEAR":
                    shown.append((lab, r["id"], n, now[n - 1]["status"], now[n - 1]["reasons"], s["text"]))
        print(f"== {arm}")
        for m, c in count.items():
            print(f"  {m}: false kept {c['FALSE', 'kept']}/{c['FALSE', 'kept'] + c['FALSE', 'DROP']}, true dropped {c['TRUE', 'DROP']}/{c['TRUE', 'kept'] + c['TRUE', 'DROP']}")
        print("  answers with no sentence left:", empty, "|", dict(why))
        for x in sorted(shown) if "show" in sys.argv else ():
            print("  ", *x)


if __name__ == "__main__":
    main()
