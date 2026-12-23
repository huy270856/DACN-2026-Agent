"""Oracle Intent on the frozen DEV-B: inject a ready understanding into the fixed workflow, the planner loop and the hybrid.

No locked source is changed. `python oracle/run.py --check` runs only the parts that need no model."""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "planner_check" / "error_analysis")]
import cf                                                  # noqa: E402  (sets cwd and paths)
from cf import B, CE, b1, RB, make_u, score_case           # noqa: E402
import slm_arms as slm                                     # noqa: E402
from lock import read_lock, runtime_problems               # noqa: E402
from sim import Session                                    # noqa: E402
from workflow import Workflow                              # noqa: E402

Y = {"kind": "YESTERDAY", "value": 0, "part": "ANY"}
FIX = {("B-S01-06", 0): dict(single=False), ("B-S02-02", 0): dict(time=Y), ("B-S03-06", 0): dict(single=False),
       ("B-S06-01", 0): dict(single=False), ("B-S06-02", 0): dict(single=False),
       ("B-S10-02", 0): dict(previous=False)}


def table():
    out = {}
    for i, c in B.items():
        g = cf.gold(i)
        for k in range(len(c["user"])):
            u = g[0][(k, None)] if g else make_u(**CE[i][0][k])
            out[(i, k)] = make_u(**{**u, **FIX.get((i, k), {})})
            if g:                                     # ready readings of the user's replies, when the source had them
                out.update({(i, *q): make_u(**v) for q, v in g[0].items() if q[1]})
    return out


TABLE = table()


def run(arm, case, seed=None, llm=None):
    s = Session(case, max_steps=8)
    if arm == "O-B2":
        d = Workflow(s, None)
    else:
        d = slm.StepLoop(s, llm, seed, arm) if arm == "O-B3" else slm.Hybrid(s, llm, seed)
    d.understand = lambda text, ctx: dict(
        TABLE.get((case["id"], s.turn["i"], ctx["slot"])) or RB.parse(text, ctx) if ctx["slot"] else TABLE[(case["id"], s.turn["i"])])
    for k in range(len(case["user"])):
        d.turn(k)
    return {"arm": arm, "seed": seed, "id": case["id"], "group": case["group"], "score": score_case(case, s.turns),
            "turns": s.turns, "audit": s.audit, "understanding": d.log}


if __name__ == "__main__":
    lock = read_lock()
    fixed = [run("O-B2", c) for c in B.values()]
    print("O-B2", sum(r["score"]["success"] for r in fixed), "/ 60; fails", [r["id"][2:] for r in fixed if not r["score"]["success"]])
    if sys.argv[1:] == ["--check"]:
        sys.exit()
    out = HERE.parent / "runs" / "oracle_4b"
    out.mkdir(exist_ok=False)
    llm = slm.Client("qwen3.5:4b", out / "raw.jsonl")
    bad = runtime_problems(lock, llm.info, lock["seeds"])
    if bad:
        sys.exit(f"runtime differs from LOCK, nothing was run: {bad}")
    (out / "run.json").write_text(json.dumps({"kind": "POST-HOC oracle diagnostic", "model": llm.info, "seeds": lock["seeds"],
        "oracle": [[list(k), u] for k, u in TABLE.items()]}, ensure_ascii=False, indent=1), encoding="utf-8")
    llm.warm_up()
    with open(out / "cases.jsonl", "a", encoding="utf-8", newline="\n") as fh:
        for r in fixed:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        for arm in ("O-B3", "O-H"):
            for seed in lock["seeds"]:
                rs = []
                for c in B.values():
                    rs.append(run(arm, c, seed, llm))
                    fh.write(json.dumps(rs[-1], ensure_ascii=False) + "\n")
                    fh.flush()
                print(arm, seed, sum(r["score"]["success"] for r in rs), "/ 60", flush=True)
    after = slm.Client("qwen3.5:4b").info
    bad = runtime_problems(lock, after, lock["seeds"])
    (out / "run_end.json").write_text(json.dumps({"valid": not bad, "problems": bad}, indent=1), encoding="utf-8")
    print("END", bad or "valid")
