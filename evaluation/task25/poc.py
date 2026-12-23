"""TASK 25 POC CLI: run arms on a scenario file and score them. Traces are never overwritten."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]

import b1  # noqa: E402
from score import SCORER, score_case  # noqa: E402
from lock import read_lock, runtime_problems  # noqa: E402
from sim import Session, load_cases  # noqa: E402
from workflow import Workflow  # noqa: E402

DETERMINISTIC = ("BTN", "B1")


class Button(Workflow):
    """The button ignores the sentence; its fixed 20-file limit replaces the step budget."""

    def _turn(self, say):
        self._button()


def run_case(arm, sc, seed=None, llm=None):
    s = Session(sc, max_steps=99 if arm == "BTN" else 8)
    if arm in DETERMINISTIC:
        d = Button(s, None) if arm == "BTN" else Workflow(s, b1.parse)
    else:
        import slm_arms as slm
        d = slm.driver(arm, s, llm, seed)
    for i in range(len(sc["user"])):
        d.turn(i)
        if not s.turn["done"]:
            raise RuntimeError(f"{sc['id']} turn {i} left open")
    return {"arm": arm, "seed": seed, "id": sc["id"], "group": sc["group"], "score": score_case(sc, s.turns),
            "turns": s.turns, "audit": s.audit, "understanding": d.log}


def show(sc, r):
    print(f"FAIL {r['arm']} {r['seed'] or ''} {sc['id']}")
    for u, t, x in zip(sc["user"], r["turns"], r["score"]["turns"]):
        bad = [k for k, v in x["checks"].items() if not v]
        print("  ", "ok " if x["pass"] else "BAD", u["say"][:100], "|", t["outcome"], t["files"], "asks", t["asks"],
              "| want", u["expect"]["files"], u["expect"]["outcomes"], bad, t["forced_why"] or "")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", required=True)
    p.add_argument("--arms", default="BTN,B1")
    p.add_argument("--seeds", default="42,7,123")
    p.add_argument("--ids", default="")
    p.add_argument("--out", help="new directory under runs/")
    p.add_argument("--show", action="store_true", help="print failing cases")
    p.add_argument("--model", default="qwen3.5:4b")
    p.add_argument("--num-gpu", type=int)
    p.add_argument("--second-digest", help="digest of the registered 9B model (PROTOCOL section 6)")
    a = p.parse_args()
    lock = read_lock()
    every, digest = load_cases(a.data, lock)
    cases = [c for c in every if not a.ids or c["id"] in a.ids.split(",")]
    llm, rows, arms = None, [], a.arms.split(",")
    seeds = [int(x) for x in a.seeds.split(",")]
    if lock and not a.out:
        raise SystemExit("LOCK.json exists: --out is mandatory")
    if lock and digest == lock["dev_b_sha256"] and a.ids:
        raise SystemExit("the held-out set only runs whole")
    out = HERE / "runs" / a.out if a.out else None
    if out:
        out.mkdir(parents=True, exist_ok=False)
    if set(arms) - set(DETERMINISTIC):
        import slm_arms as slm
        llm = slm.Client(a.model, out / "raw.jsonl" if out else None, num_gpu=a.num_gpu)
        bad = runtime_problems(lock, llm.info, seeds, a.second_digest) if lock else []
        if bad:
            (out / "run_end.json").write_text(json.dumps({"valid": False, "problems": bad}, indent=1), encoding="utf-8")
            raise SystemExit(f"runtime differs from LOCK, nothing was run: {bad}")
        llm.warm_up()
    if out:
        (out / "run.json").write_text(json.dumps({
            "scorer": SCORER, "argv": sys.argv[1:], "data_sha256": digest, "lock_commit": lock and lock["commit"],
            "model": llm.info if llm else None}, ensure_ascii=False, indent=1), encoding="utf-8")
    for arm in arms:
        for seed in ([None] if arm in DETERMINISTIC else seeds):
            for sc in cases:
                r = run_case(arm, sc, seed, llm)
                rows.append(r)
                if out:
                    with open(out / "cases.jsonl", "a", encoding="utf-8", newline="\n") as fh:
                        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                    with open(out / "audit.jsonl", "a", encoding="utf-8", newline="\n") as fh:
                        for rec in r["audit"]:
                            fh.write(json.dumps({"arm": arm, "seed": seed, "case": sc["id"], **rec}, ensure_ascii=False) + "\n")
                if a.show and not r["score"]["success"]:
                    show(sc, r)
    if out:
        # Ollama can update itself during a long run, so look again before calling the run valid.
        bad = []
        if llm:
            after = slm.Client(a.model, num_gpu=a.num_gpu).info
            bad = [f"{k} changed during the run" for k in ("digest", "ollama") if after[k] != llm.info[k]]
            bad += runtime_problems(lock, after, seeds, a.second_digest) if lock else []
        bad += [] if read_lock() == lock else ["LOCK.json changed during the run"]
        (out / "run_end.json").write_text(json.dumps({"valid": not bad, "problems": bad, "rows": len(rows)}, indent=1),
                                          encoding="utf-8")
        if bad:
            raise SystemExit(f"RUN INVALID: {bad}")
    for arm in arms:
        rs, by = [r for r in rows if r["arm"] == arm], {}
        for r in rs:
            by.setdefault(r["group"], []).append(r["score"]["success"])
        print(arm, f"{sum(r['score']['success'] for r in rs)}/{len(rs)}",
              " ".join(f"{g}:{sum(v)}/{len(v)}" for g, v in sorted(by.items())))


if __name__ == "__main__":
    main()
