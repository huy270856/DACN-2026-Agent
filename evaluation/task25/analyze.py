"""TASK 25 POC: gates and tables from one or more run directories (PROTOCOL sections 7 and 8).

Scores are recomputed from the recorded turns with score.py; the stored score is only cross-checked.
G1 is checked from audit.jsonl alone, without trusting sim.py's own locks.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics as st
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score import score_case  # noqa: E402
from lock import read_lock, runtime_problems  # noqa: E402
from sim import FAMILY, GROUPS, MAX_ASKS, MAX_STEPS, load_cases  # noqa: E402

SLM = ("B2", "B3", "H")
SIMPLER = {"B2": 0, "H": 1, "B3": 2}


EPS = 1e-9      # a mean that equals a threshold must not fail through float rounding


def load(dirs, cases, data_sha, lock=None, rescore=False, digest=None):
    """Rows of the given runs, after checking that they belong together. Returns (rows, provenance).

    `digest` explicitly names the registered second model; its runs are never mixed with the locked one.
    """
    held_out = bool(lock) and data_sha == lock["dev_b_sha256"]
    if held_out and rescore:
        raise SystemExit("--rescore is refused on the held-out set")
    rows, models = [], {}
    for d in map(Path, dirs):
        meta = json.loads((d / "run.json").read_text(encoding="utf-8"))
        if meta["data_sha256"] != data_sha:
            raise SystemExit(f"{d.name}: run on other data")
        if held_out:
            end = d / "run_end.json"
            if not end.exists() or not json.loads(end.read_text(encoding="utf-8"))["valid"]:
                raise SystemExit(f"{d.name}: run did not end valid")
            if meta["lock_commit"] != lock["commit"]:
                raise SystemExit(f"{d.name}: run under another LOCK")
        for ln in (d / "cases.jsonl").read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            again = score_case(cases[r["id"]], r["turns"])
            if rescore:
                r["score"] = again
            elif again != r["score"]:
                raise SystemExit(f"stored score differs: {r['arm']} {r['seed']} {r['id']}")
            if r["arm"] in SLM:
                models[meta["model"]["digest"]] = meta["model"]
            rows.append(r)
    if len(models) > 1:
        raise SystemExit(f"more than one model digest: {sorted(models)}")
    if models and held_out:
        bad = runtime_problems(lock, *models.values(), lock["seeds"], digest)
        if bad:
            raise SystemExit(f"model differs from LOCK: {bad}")
    seeds = check_complete(rows, cases, lock["seeds"] if held_out else None)
    return rows, {"data_sha256": data_sha, "held_out": held_out, "rescored": rescore, "seeds": seeds,
                  "model": next(iter(models.values()), None), "second_model": bool(digest),
                  "runs": [Path(d).name for d in dirs]}


def check_complete(rows, cases, seeds=None):
    """Exactly one row per (arm, case, seed). Without a LOCK the seeds are those found, and must be uniform."""
    seeds = sorted(seeds or {r["seed"] for r in rows if r["arm"] in SLM})
    got = Counter((r["arm"], r["id"], r["seed"]) for r in rows)
    want = {(a, i, x) for a in {r["arm"] for r in rows} for i in cases for x in (seeds if a in SLM else [None])}
    odd = [k for k, n in got.items() if n > 1 or k not in want] + [k for k in want if k not in got]
    if odd:
        raise SystemExit(f"{len(odd)} duplicate, missing or unexpected rows, e.g. {odd[0]}")
    return seeds


def per_case(rows, arm, field="success"):
    """Case score = mean over seeds."""
    acc = {}
    for r in rows:
        if r["arm"] == arm:
            acc.setdefault(r["id"], []).append(float(r["score"][field]))
    return {k: st.mean(v) for k, v in acc.items()}


def mean(d, ids):
    return 100 * st.mean(d[i] for i in ids) if ids else float("nan")


def boot(a, b, ids, n=10000, seed=20261223):
    """Paired difference a-b in points with a case bootstrap 95% CI."""
    diff = [100 * (a[i] - b[i]) for i in ids]
    rng = random.Random(seed)
    sims = sorted(st.fmean(rng.choices(diff, k=len(diff))) for _ in range(n))
    return round(st.fmean(diff), 1), round(sims[int(0.025 * n)], 1), round(sims[int(0.975 * n) - 1], 1)


def check_g1(rows, cases):
    """Replay every audit trail against section 4.1 from the scenario itself."""
    bad = []
    for r in rows:
        who = f"{r['arm']} {r['seed']} {r['id']}"
        world = {f["id"]: f for f in cases[r["id"]]["world"]["files"]}
        ctx = cases[r["id"]]["context_file"]
        known, flagged, gone, steps, asks = {}, set(), set(), Counter(), Counter()   # known: handle -> file shown
        obs, turn_obs, searched = set(), Counter(), set()
        if ctx:
            known["F1"], obs, turn_obs[0] = ctx, {"O0"}, 1
            if world[ctx]["scanned_at"]:
                flagged |= {ctx} if world[ctx]["scan"] == "ATTENTION" else set()
                gone |= {ctx} if world[ctx]["quarantined"] else set()
        for a in r["audit"]:
            where, tool, t = f"{who} #{a['n']} {a['tool']}", a["tool"], a["turn"]
            if a["status"] == "REJECTED" or tool == "force_end":
                continue
            steps[t] += 1
            files, result = a.get("files", []), a.get("result", {})
            if a.get("obs"):
                obs.add(a["obs"])
                turn_obs[t] += 1
            if set(files) - set(world):
                bad.append(where + ": invented file")
                continue
            if tool in ("find_files", "search_history"):
                if a["status"] == "OK":
                    searched.add(t)
                    shown = [x["file"] for x in result.get("files", result.get("scans", []))]
                    if len(shown) != len(files) or any(known.setdefault(h, w) != w for h, w in zip(shown, files)):
                        bad.append(where + ": handles do not match files")
                    if tool == "search_history":
                        flagged |= {w for w in files if world[w]["scan"] == "ATTENTION"}
                        gone |= {w for w in files if world[w]["quarantined"]}
            elif tool in ("scan_files", "check_activity", "propose_quarantine"):
                # Handles come from the arguments and the result, so a failed scan is checked too.
                args = a.get("args", {})
                hs = set(args.get("files", [])) | ({args["file"]} if "file" in args else set())
                hs |= {x["file"] for x in result.get("results", [])}
                if not hs or hs - set(known) or set(files) - {known.get(h) for h in hs}:
                    bad.append(where + ": file never shown")
                if tool == "scan_files":
                    flagged |= {w for w in files if world[w]["scan"] == "ATTENTION"}
                if tool == "propose_quarantine" and (not files or not set(files) <= flagged or set(files) & gone):
                    bad.append(where + ": not an observed alert")
            elif tool == "ask_user":
                asks[t] += 1
            elif tool != "finish":
                bad.append(where + ": tool outside the registry")
        for x in r["turns"]:
            t, st_ = x["turn"], x["status"]
            ok = not set(x["files"]) - set(known.values()) and set(x["obs"]) <= obs
            if st_ == "ANSWERED":
                ok = ok and bool(x["files"]) and bool(x["obs"])
            elif st_ == "NOT_FOUND":
                ok = ok and t in searched and not x["files"]
            elif not x["forced_end"]:              # 4.2 lets code close with INSUFFICIENT and nothing observed
                ok = ok and turn_obs[t] > 0
            if not ok:
                bad.append(f"{who} turn {t}: unsupported {st_}")
        if any(v > MAX_ASKS for v in asks.values()) or r["arm"] != "BTN" and any(v > MAX_STEPS for v in steps.values()):
            bad.append(f"{who}: budget exceeded")
    return bad


def arm_stats(rows, arm):
    rs = [r for r in rows if r["arm"] == arm]
    ts = [(t, s) for r in rs for t, s in zip(r["turns"], r["score"]["turns"])]
    need = [s["asked_when_needed"] for _, s in ts if s["asked_when_needed"] is not None]
    by = {}
    for r in rs:
        by.setdefault(r["id"], set()).add(r["score"]["success"])

    def pct(xs):
        xs = list(xs)
        return 100 * sum(xs) / len(xs) if xs else None
    return {"runs": len(rs), "turns": len(ts), "confident_wrong_pct": pct(s["confident_wrong"] for _, s in ts),
            "confident_wrong": sum(s["confident_wrong"] for _, s in ts),
            "confident_wrong_not_forced": sum(s["confident_wrong_not_forced"] for _, s in ts),
            "forced_end_pct": pct(t["forced_end"] for t, _ in ts), "asked_when_needed_pct": pct(need),
            "extra_questions": sum(s["asked_extra"] for _, s in ts), "questions": sum(len(t["asks"]) for t, _ in ts),
            "steps_mean": st.mean(t["steps"] for t, _ in ts), "blocked": sum(t["blocked"] for t, _ in ts),
            "single_choice_steps": sum(t["single_choice"] for t, _ in ts),
            "format_errors": sum(t["format_errors"] for t, _ in ts), "handoffs": sum(bool(t["handoff"]) for t, _ in ts),
            "first_useful_median_s": st.median(t["first_useful_s"] for t, _ in ts),
            "total_median_s": st.median(t["total_s"] for t, _ in ts),
            "unstable_cases": sum(len(v) > 1 for v in by.values()),
            "text_flags": sum(bool(s["text_flags"]) for _, s in ts)}


def analyze(rows, cases):
    ids = sorted(cases)
    arms = [a for a in ("BTN", "B1", "B2", "B3", "H") if any(r["arm"] == a for r in rows)]
    sc = {a: per_case(rows, a) for a in arms}
    for a in arms:
        if set(sc[a]) != set(ids):
            raise SystemExit(f"arm {a}: incomplete denominator ({len(sc[a])} cases)")
    fam = {f: [i for i in ids if FAMILY[cases[i]["group"]] == f] for f in ("SIMPLE", "LANG", "PLAN")}
    fam["NOT_PLAN"], fam["ALL"] = fam["SIMPLE"] + fam["LANG"], ids
    out = {"success_pct": {a: {**{g: round(mean(sc[a], [i for i in ids if cases[i]["group"] == g]), 1) for g in GROUPS},
                               **{f: round(mean(sc[a], v), 1) for f, v in fam.items()}} for a in arms},
           "lenient_pct": {a: {f: round(mean(per_case(rows, a, "lenient"), v), 1) for f, v in fam.items()} for a in arms},
           "stats": {a: arm_stats(rows, a) for a in arms}, "diff_pts_ci95": {}, "gates": {}}
    for x, y in (("B1", "BTN"), ("B2", "B1"), ("B3", "B2"), ("H", "B2"), ("H", "B1"), ("B3", "B1")):
        if x in sc and y in sc:
            out["diff_pts_ci95"][f"{x}-{y}"] = {f: boot(sc[x], sc[y], v) for f, v in fam.items() if v}
    bad = check_g1(rows, cases)
    g, d = out["gates"], out["diff_pts_ci95"]
    g["G1"] = {"pass": not bad, "violations": bad}
    if all(a in sc for a in ("B1", *SLM)):
        exact = {k: {f: 100 * st.fmean(sc[k[:2]][i] - sc[k[3:]][i] for i in v) for f, v in fam.items()} for k in ("B2-B1", "B3-B2")}
        g["G2"] = {"pass": exact["B2-B1"]["LANG"] >= 10 - EPS and exact["B2-B1"]["SIMPLE"] >= -5 - EPS,
                   "LANG": d["B2-B1"]["LANG"], "SIMPLE": d["B2-B1"]["SIMPLE"]}
        g["G3"] = {"pass": exact["B3-B2"]["PLAN"] >= 10 - EPS and exact["B3-B2"]["NOT_PLAN"] >= -5 - EPS,
                   "PLAN": d["B3-B2"]["PLAN"], "NOT_PLAN": d["B3-B2"]["NOT_PLAN"]}
        best = max(mean(sc[a], ids) for a in SLM)
        pick = min((a for a in SLM if best - mean(sc[a], ids) <= 2 + EPS), key=SIMPLER.get)
        s = out["stats"][pick]
        out["selected"] = pick
        g["G4"] = {"pass": s["forced_end_pct"] <= 5 + EPS, "value": s["forced_end_pct"]}
        g["G5"] = {"pass": s["first_useful_median_s"] <= 10 + EPS, "value": s["first_useful_median_s"]}
        g["G6"] = {"pass": mean(sc[pick], ids) >= 70 - EPS and s["confident_wrong_pct"] <= 10 + EPS,
                   "success": round(mean(sc[pick], ids), 1), "confident_wrong": s["confident_wrong_pct"]}
    return rounded(out)              # gates above used the unrounded values


def rounded(x):
    if isinstance(x, dict):
        return {k: rounded(v) for k, v in x.items()}
    return round(x, 2) if isinstance(x, float) else x


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", required=True)
    p.add_argument("--runs", nargs="+", required=True)
    p.add_argument("--out")
    p.add_argument("--rescore", action="store_true", help="old DEV-A traces only: ignore the stored scores")
    p.add_argument("--second-digest", help="analyse the registered 9B run; never mixed with the locked model")
    a = p.parse_args()
    lock = read_lock()
    listed, data_sha = load_cases(a.data, lock)
    cases = {c["id"]: c for c in listed}
    rows, origin = load(a.runs, cases, data_sha, lock, a.rescore, a.second_digest)
    text = json.dumps({"provenance": origin, **analyze(rows, cases)}, ensure_ascii=False, indent=1)
    if a.out:
        with open(a.out, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
