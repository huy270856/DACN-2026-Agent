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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score import score_case  # noqa: E402
from lock import read_lock  # noqa: E402
from sim import FAMILY, GROUPS, MAX_ASKS, MAX_STEPS, load_cases  # noqa: E402

SLM = ("B2", "B3", "H")
SIMPLER = {"B2": 0, "H": 1, "B3": 2}


EPS = 1e-9      # a mean that equals a threshold must not fail through float rounding


def load(dirs, cases, rescore=False):
    rows = []
    for d in dirs:
        for ln in (Path(d) / "cases.jsonl").read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            again = score_case(cases[r["id"]], r["turns"])
            if rescore:
                r["score"] = again
            elif again != r["score"]:
                raise SystemExit(f"stored score differs: {r['arm']} {r['seed']} {r['id']}")
            rows.append(r)
    return rows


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
        world = {f["id"]: f for f in cases[r["id"]]["world"]["files"]}
        ctx = cases[r["id"]]["context_file"]
        seen, flagged, gone, steps, asks = set(), set(), set(), {}, {}
        if ctx:
            seen.add(ctx)
            if world[ctx]["scanned_at"]:
                (flagged.add(ctx) if world[ctx]["scan"] == "ATTENTION" else None)
                (gone.add(ctx) if world[ctx]["quarantined"] else None)
        for a in r["audit"]:
            where = f"{r['arm']} {r['seed']} {r['id']} #{a['n']} {a['tool']}"
            if a["status"] == "REJECTED" or a["tool"] == "force_end":
                continue
            t, files = a["turn"], a.get("files", [])
            steps[t] = steps.get(t, 0) + 1
            if set(files) - set(world):
                bad.append(where + ": invented file")
            if a["tool"] in ("find_files", "search_history"):
                seen |= set(files)
                if a["tool"] == "search_history" and a["status"] == "OK":
                    flagged |= {w for w in files if world[w]["scan"] == "ATTENTION"}
                    gone |= {w for w in files if world[w]["quarantined"]}
            elif a["tool"] in ("scan_files", "check_activity", "propose_quarantine"):
                if set(files) - seen:
                    bad.append(where + ": file never shown")
                if a["tool"] == "scan_files":
                    flagged |= {w for w in files if world[w]["scan"] == "ATTENTION"}
                if a["tool"] == "propose_quarantine" and (not set(files) <= flagged or set(files) & gone):
                    bad.append(where + ": not an observed alert")
            elif a["tool"] == "ask_user":
                asks[t] = asks.get(t, 0) + 1
            elif a["tool"] != "finish":
                bad.append(where + ": tool outside the registry")
        for t in r["turns"]:
            if t["status"] == "ANSWERED" and (not t["files"] or not t["obs"]) or set(t["files"]) - seen:
                bad.append(f"{r['arm']} {r['seed']} {r['id']} turn {t['turn']}: unsupported answer")
        if any(v > MAX_ASKS for v in asks.values()) or r["arm"] != "BTN" and any(v > MAX_STEPS for v in steps.values()):
            bad.append(f"{r['arm']} {r['seed']} {r['id']}: budget exceeded")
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
        return round(100 * sum(xs) / len(xs), 1) if xs else None
    return {"runs": len(rs), "turns": len(ts), "confident_wrong_pct": pct(s["confident_wrong"] for _, s in ts),
            "confident_wrong": sum(s["confident_wrong"] for _, s in ts),
            "confident_wrong_not_forced": sum(s["confident_wrong_not_forced"] for _, s in ts),
            "forced_end_pct": pct(t["forced_end"] for t, _ in ts), "asked_when_needed_pct": pct(need),
            "extra_questions": sum(s["asked_extra"] for _, s in ts), "questions": sum(len(t["asks"]) for t, _ in ts),
            "steps_mean": round(st.mean(t["steps"] for t, _ in ts), 2), "blocked": sum(t["blocked"] for t, _ in ts),
            "single_choice_steps": sum(t["single_choice"] for t, _ in ts),
            "format_errors": sum(t["format_errors"] for t, _ in ts), "handoffs": sum(bool(t["handoff"]) for t, _ in ts),
            "first_useful_median_s": round(st.median(t["first_useful_s"] for t, _ in ts), 2),
            "total_median_s": round(st.median(t["total_s"] for t, _ in ts), 2),
            "unstable_cases": sum(len(v) > 1 for v in by.values()),
            "text_flags": sum(bool(s["text_flags"]) for _, s in ts)}


def analyze(rows, cases):
    ids = sorted(cases)
    arms = [a for a in ("BTN", "B1", "B2", "B3", "H") if any(r["arm"] == a for r in rows)]
    sc = {a: per_case(rows, a) for a in arms}
    for a in arms:
        n = sum(r["arm"] == a for r in rows)
        if set(sc[a]) != set(ids) or n % len(ids):
            raise SystemExit(f"arm {a}: incomplete denominator ({len(sc[a])} cases, {n} runs)")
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
        g["G4"] = {"pass": s["forced_end_pct"] <= 5, "value": s["forced_end_pct"]}
        g["G5"] = {"pass": s["first_useful_median_s"] <= 10, "value": s["first_useful_median_s"]}
        g["G6"] = {"pass": mean(sc[pick], ids) >= 70 - EPS and s["confident_wrong_pct"] <= 10,
                   "success": round(mean(sc[pick], ids), 1), "confident_wrong": s["confident_wrong_pct"]}
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", required=True)
    p.add_argument("--runs", nargs="+", required=True)
    p.add_argument("--out")
    p.add_argument("--rescore", action="store_true", help="old DEV-A traces only: ignore the stored scores")
    a = p.parse_args()
    cases = {c["id"]: c for c in load_cases(a.data, read_lock())[0]}
    text = json.dumps(analyze(load(a.runs, cases, a.rescore), cases), ensure_ascii=False, indent=1)
    if a.out:
        with open(a.out, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
