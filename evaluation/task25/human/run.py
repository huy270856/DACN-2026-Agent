"""Runs the LOCKED B1 and B2 (qwen3.5:4b) once on the frozen human set, then prints the decision figures. `--selftest <jsonl>` for harness checks."""
import collections, hashlib, json, random, statistics as st, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parents[2])]
import slm_arms as slm                                    # noqa: E402
from lock import read_lock, runtime_problems              # noqa: E402
from poc import run_case                                  # noqa: E402

PRIVATE = HERE.parents[2] / ".tmp" / "task25_human"


def ci(diffs_by_person, n=10000):
    """Bootstrap over people, then their messages stay together."""
    rg, ks = random.Random(1), list(diffs_by_person)
    xs = sorted(st.fmean(d for k in rg.choices(ks, k=len(ks)) for d in diffs_by_person[k]) for _ in range(n))
    return xs[int(.025 * n)], xs[int(.975 * n) - 1]


def report(rows):
    b1 = {r["id"]: r["score"]["success"] for r in rows if r["arm"] == "B1"}
    b2 = collections.defaultdict(list)
    for r in rows:
        if r["arm"] == "B2":
            b2[r["id"]].append(r["score"]["success"])
    other = {r["id"] for r in rows if r["outcomes"] == ["INSUFFICIENT"]}
    diff = {i: 100 * (st.fmean(b2[i]) - b1[i]) for i in b1}
    per = collections.defaultdict(list)
    for i, d in diff.items():
        per[i.split("-")[1]].append(d)
    lo, hi = ci(per)
    d = st.fmean(diff.values())
    known = [d for i, d in diff.items() if i not in other]      # without the coarse "OTHER" label
    cw = {a: 100 * st.fmean(t["confident_wrong"] for r in rows if r["arm"] == a for t in r["score"]["turns"][-1:]) for a in ("B1", "B2")}
    return {"messages": len(b1), "people": len(per), "B1": round(100 * st.fmean(b1.values()), 1), "B2": round(100 * st.fmean(st.fmean(v) for v in b2.values()), 1),
            "diff": round(d, 1), "without_OTHER": {"messages": len(known), "diff": round(st.fmean(known), 1) if known else None}, "ci95_by_person": [round(lo, 1), round(hi, 1)], "confident_wrong_last_turn": {k: round(v, 1) for k, v in cw.items()},
            "per_person_diff": {k: round(st.fmean(v), 1) for k, v in sorted(per.items())},
            "branch": "AI_AT_LEAST_RULES" if d >= -1e-9 else "AI_BELOW_RULES"}


if __name__ == "__main__":
    lock, test = read_lock(), sys.argv[1:2] == ["--selftest"]
    src = Path(sys.argv[2]) if test else PRIVATE / "human60.jsonl"
    raw = src.read_bytes()
    if not test and hashlib.sha256(raw).hexdigest() != json.loads((HERE / "FROZEN.json").read_text())["sha256"]:
        sys.exit("the human set differs from FROZEN.json")
    cases = [json.loads(x) for x in raw.decode("utf-8").splitlines()]
    name = "selftest" if test else "run"
    old = sorted(PRIVATE.glob(name + "_0*"))
    if not test and any((o / "result.json").exists() for o in old):
        sys.exit("the human set already has its one run")
    out = PRIVATE / f"{name}_{len(old) + 1:03d}"          # a crashed attempt keeps its own folder
    out.mkdir(exist_ok=False)
    llm = slm.Client("qwen3.5:4b", out / "raw.jsonl")
    bad = runtime_problems(lock, llm.info, lock["seeds"])
    if bad:
        sys.exit(f"runtime differs from LOCK, nothing was run: {bad}")
    llm.warm_up()
    rows = []
    with open(out / "cases.jsonl", "a", encoding="utf-8", newline="\n") as fh:
        for arm, seeds in (("B1", [None]), ("B2", lock["seeds"])):
            for seed in seeds:
                for c in cases:
                    rows.append({**run_case(arm, c, seed, llm), "outcomes": c["user"][-1]["expect"]["outcomes"]})
                    fh.write(json.dumps(rows[-1], ensure_ascii=False) + "\n")
    bad = runtime_problems(lock, slm.Client("qwen3.5:4b").info, lock["seeds"])
    res = {"valid": not bad, "problems": bad, **report(rows)}
    (out / "result.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=1))
