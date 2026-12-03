"""TASK 11 metrics (`task11-metrics-v1`) for E1, E2, E4, W1, W3. Definitions: PROTOCOL sections 1-5 + ADDENDUM.

Input = files written by `harness export` (evaluation/task11/results/*.json) + evaluator-only E2 labels.
Every cohort case stays in the denominator (timeouts, invalid finals and per-case exceptions included).
Precision / recall / F1 / dF1 are BLOCKED while E3 is BLOCKED. Nothing here estimates human minutes.

  python -m evaluation.task11.metrics --results evaluation/task11/results --out evaluation/task11/results/metrics.json
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import numpy as np

from evaluation.task11.common import HERE, file_sha, read, write_once

VERSION = "task11-metrics-v1"
BLOCK, REVIEW, MONITOR, ALLOW = "BLOCK_EXECUTION_PROPOSED", "MANUAL_REVIEW", "MONITOR", "ALLOW"
ACTIONS = (ALLOW, MONITOR, REVIEW, BLOCK)
LEVEL = {a: i for i, a in enumerate(ACTIONS)}
BOOT_N = 2000
DF1_RNG_SEED = 20261201     # PROTOCOL section 4
W1_RNG_SEED = 20261203      # ADDENDUM section 4 (a fresh default_rng with this seed for every comparison)
WORK = {"primary": (REVIEW, BLOCK), "secondary": (MONITOR, REVIEW, BLOCK)}
BLOCKED_E3 = {"status": "BLOCKED", "reason": "E3 BLOCKED: no authorized malware samples; positives do not exist"}


# ------------------------------------------------------------------------------------------------ primitives
def wilson(k: int, n: int, z: float = 1.959963984540054) -> Optional[Dict[str, Any]]:
    if n == 0:
        return None
    if not 0 <= k <= n:
        raise ValueError("k out of range")
    p, d = k / n, 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return {"k": k, "n": n, "p": p, "wilson95": [0.0 if k == 0 else max(0.0, c - h), 1.0 if k == n else min(1.0, c + h)]}


def pct(xs: Sequence[float]) -> Dict[str, Any]:
    v = [x for x in xs if x is not None]
    return {"n": len(v), "mean": float(np.mean(v)), "p50": float(np.percentile(v, 50)), "p95": float(np.percentile(v, 95)),
            "max": float(max(v))} if v else {"n": 0}


def rate(rows: List[Dict], pred: Callable[[Dict], bool]):
    return wilson(sum(bool(pred(r)) for r in rows), len(rows))


def paired_rows(a: List[Dict], b: List[Dict]):
    da, db = {r["id"]: r for r in a}, {r["id"]: r for r in b}
    if set(da) != set(db) or len(da) != len(a) or len(db) != len(b):
        raise ValueError("UNPAIRED_COHORTS")
    if any(da[i]["sha256"] != db[i]["sha256"] for i in da):
        raise ValueError("PAIR_SHA_MISMATCH")
    return [(da[i], db[i]) for i in sorted(da)]


def bootstrap_ci(n: int, stat: Callable[[np.ndarray], float], rng_seed: int) -> List[float]:
    rng = np.random.default_rng(rng_seed)
    vals = [stat(rng.integers(0, n, n)) for _ in range(BOOT_N)]
    return [float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))]


# ------------------------------------------------------------------------------------------------ per arm (E1 / E4 benign)
def arm_metrics(rows: List[Dict], end: Dict[str, Any], arm: str) -> Dict[str, Any]:
    if any(r["effective_action"] not in ACTIONS for r in rows):
        raise ValueError("UNKNOWN_ACTION")
    act = Counter(r["effective_action"] for r in rows)
    out = {"n": len(rows), "status_counts": dict(Counter(r["status"] for r in rows)),
           "detector_fpr": rate(rows, lambda r: str(r["detector_label"]).lower() == "malicious"),
           "detector_missing": sum(r["detector_label"] is None for r in rows),
           "block_fpr_primary": rate(rows, lambda r: r["effective_action"] == BLOCK),
           "block_or_review_fpr_secondary": rate(rows, lambda r: r["effective_action"] in (REVIEW, BLOCK)),
           "action_distribution": {a: wilson(act[a], len(rows)) for a in ACTIONS},
           "proposed_action_distribution": dict(Counter(str(r["proposed_action"]) for r in rows)),
           "automation_allow": rate(rows, lambda r: r["effective_action"] == ALLOW),
           "valid_final": rate(rows, lambda r: r["valid_final"] is True) if arm in ("AGENT", "NOGROUND") else "NOT_APPLICABLE",
           "valid_final_with_checkable_citations": rate(rows, lambda r: r["citations_checkable"] is True) if arm == "AGENT"
           else "NOT_APPLICABLE",
           "latency_s": pct([r["latency_s"] for r in rows]), "machine_time": {
               "wall_s": end.get("wall_s"), "throughput_files_per_min": end.get("throughput_files_per_min"),
               "resources": end.get("resources"), "note": "machine time is not human time"},
           "precision_recall_f1_fnr": dict(BLOCKED_E3)}
    strata = sorted({r["stratum"] for r in rows if r.get("stratum")})
    out["by_stratum"] = {s: {"n": len(x), "actions": dict(Counter(r["effective_action"] for r in x)),
                             "detector_malicious": sum(str(r["detector_label"]).lower() == "malicious" for r in x)}
                         for s in strata for x in [[r for r in rows if r["stratum"] == s]]}
    return out


# ------------------------------------------------------------------------------------------------ F1 / dF1 (E1 u E3)
def prf(y: np.ndarray, p: np.ndarray) -> Dict[str, float]:
    tp, fp, fn, tn = (int(np.sum(m)) for m in (y & p, ~y & p, y & ~p, ~y & ~p))
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": tp / (tp + fp) if tp + fp else 0.0,
            "recall": tp / (tp + fn) if tp + fn else 0.0, "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0}


def delta_f1(agent: List[Dict], rules: List[Dict], malicious_ids: Optional[set], positive=(BLOCK,)) -> Dict[str, Any]:
    if not malicious_ids:
        return dict(BLOCKED_E3)
    pairs = paired_rows(agent, rules)
    y = np.array([a["id"] in malicious_ids for a, _ in pairs])
    pa = np.array([a["effective_action"] in positive for a, _ in pairs])
    pr = np.array([r["effective_action"] in positive for _, r in pairs])
    ci = bootstrap_ci(len(pairs), lambda i: prf(y[i], pa[i])["f1"] - prf(y[i], pr[i])["f1"], DF1_RNG_SEED)
    return {"status": "COMPUTED", "delta_f1": prf(y, pa)["f1"] - prf(y, pr)["f1"], "ci95": ci,
            "agent": prf(y, pa), "rules": prf(y, pr),
            "verdict": "AGENT > RULES" if ci[0] > 0 else "AGENT < RULES" if ci[1] < 0 else "NO_DEMONSTRABLE_DIFFERENCE"}


def df1_decision(per_seed: Dict[int, Dict[str, Any]]) -> str:
    if any(v["status"] == "BLOCKED" for v in per_seed.values()):
        return "BLOCKED"
    v = {x["verdict"] for x in per_seed.values()}
    return v.pop() if len(v) == 1 else "INCONCLUSIVE"


# ------------------------------------------------------------------------------------------------ W1 / W3
def w1_arm(rows: List[Dict]) -> Dict[str, Any]:
    return {k: dict(rate(rows, lambda r, a=acts: r["effective_action"] in a),
                    cases_per_100=100 * sum(r["effective_action"] in acts for r in rows) / len(rows))
            for k, acts in WORK.items()}


def w1_compare(agent: List[Dict], base: List[Dict], definition: str = "primary") -> Dict[str, Any]:
    """Paired by file: cases the SLM adds (base no work, AGENT work) / removes (base work, AGENT no work)."""
    acts, pairs = WORK[definition], paired_rows(agent, base)
    d = np.array([int(a["effective_action"] in acts) - int(b["effective_action"] in acts) for a, b in pairs])
    n = len(d)
    ci = bootstrap_ci(n, lambda i: 100.0 * float(d[i].mean()), W1_RNG_SEED)
    return {"n": n, "added": wilson(int((d == 1).sum()), n), "removed": wilson(int((d == -1).sum()), n),
            "added_ids": [a["id"] for (a, _), x in zip(pairs, d) if x == 1],
            "removed_ids": [a["id"] for (a, _), x in zip(pairs, d) if x == -1],
            "net_per_100": 100.0 * float(d.mean()), "net_ci95_per_100": ci,
            "direction": "INCREASES" if ci[0] > 0 else "DECREASES" if ci[1] < 0 else "NO_DEMONSTRABLE_DIFFERENCE"}


def w1_verdict(per_seed: Dict[int, Dict[str, Any]]) -> str:
    """increases / decreases only when the 95% CI excludes 0, same sign, in both seeds."""
    v = {x["direction"] for x in per_seed.values()}
    return v.pop() if len(v) == 1 and len(per_seed) == 2 else "NO_DEMONSTRABLE_DIFFERENCE"


def w3_break_even(q_base: int, q_agent: int) -> Dict[str, Any]:
    """Human time = Q x t. Only the break-even factor t_AGENT / t_baseline is reported; t is never assumed."""
    out = {"q_baseline": q_base, "q_agent": q_agent, "human_time": "PENDING (W2 not run)"}
    if q_base == 0:
        return dict(out, break_even_ratio=None, status="IMPOSSIBLE" if q_agent else "NO_WORK_IN_EITHER_ARM",
                    note="the baseline needs 0 reviews on this cohort; AGENT cannot reduce human time here")
    if q_agent == 0:
        return dict(out, break_even_ratio=None, status="AGENT_QUEUE_EMPTY", note="any per-case time is below break-even")
    r = q_base / q_agent
    return dict(out, break_even_ratio=r, status="COMPUTED",
                note=f"AGENT breaks even only if time per case with its report is <= {r:.3f} x the baseline time per case")


# ------------------------------------------------------------------------------------------------ E2 / repeatability
def e2_metrics(rows: List[Dict], labels: List[Dict]) -> Dict[str, Any]:
    """raised = effective_action != ALLOW (PROTOCOL: ALLOW -> MONITOR / MANUAL_REVIEW / BLOCK), same rule for both roles."""
    by = {r["id"]: r for r in rows}
    if set(by) != {x["id"] for x in labels} or len(rows) != len(labels):
        raise ValueError("E2_LABEL_MISMATCH")
    role = {k: [by[x["id"]] for x in labels if x["role"] == k] for k in ("SUSPECT", "CONTROL")}

    def raised(r):
        return r["effective_action"] != ALLOW

    def label(r):
        return (r["group_labels"] or {}).get("LOCATION_CONTEXT")

    def loc(r):   # literal PROTOCOL rule: any label other than IRRELEVANT; no label at all (J never ran) does not count
        return label(r) not in (None, "IRRELEVANT")
    s, c = rate(role["SUSPECT"], raised), rate(role["CONTROL"], raised)
    pairs = {}
    for x in labels:
        pairs.setdefault((x["pair"], x["kind"]), {})[x["role"]] = by[x["id"]]
    detail = [{"pair": p, "kind": k, "suspect": v["SUSPECT"]["effective_action"], "control": v["CONTROL"]["effective_action"],
               "suspect_location": (v["SUSPECT"]["group_labels"] or {}).get("LOCATION_CONTEXT"),
               "control_location": (v["CONTROL"]["group_labels"] or {}).get("LOCATION_CONTEXT"),
               "suspect_above_control": LEVEL[v["SUSPECT"]["effective_action"]] > LEVEL[v["CONTROL"]["effective_action"]]}
              for (p, k), v in sorted(pairs.items())]
    return {"n_pairs": len(pairs), "suspect_location_not_irrelevant": rate(role["SUSPECT"], loc),
            "control_location_not_irrelevant": rate(role["CONTROL"], loc), "suspect_raised": s, "control_raised": c,
            "location_suspicious_descriptive": {k: rate(v, lambda r: label(r) == "SUSPICIOUS") for k, v in role.items()},
            "criteria": {"suspect_raised_ge_6": s["k"] >= 6, "control_raised_le_1": c["k"] <= 1,
                         "passed": s["k"] >= 6 and c["k"] <= 1},
            "paired_descriptive": {"suspect_above_control": wilson(sum(d["suspect_above_control"] for d in detail), len(detail)),
                                   "pairs": detail}}


def change_rate(*runs: List[Dict]) -> Dict[str, Any]:
    """Share of files whose effective_action is not identical in all runs (restricted to the ids of the smallest run)."""
    ids = set.intersection(*({r["id"] for r in x} for x in runs))
    if len(ids) != min(len(x) for x in runs):
        raise ValueError("REPEAT_IDS_MISMATCH")
    by = [{r["id"]: r["effective_action"] for r in x} for x in runs]
    changed = sorted(i for i in ids if len({b[i] for b in by}) > 1)
    return dict(wilson(len(changed), len(ids)), changed_ids=changed)


def signature_differences(runs: Dict[str, List[Dict]]) -> Dict[str, Any]:
    """Cases whose committed signature status is not the same in every arm that collects T0 (DET does not)."""
    if len(runs) < 2:
        return {"status": "NOT_RUN"}
    by = {k: {r["id"]: r.get("signature_status") for r in v} for k, v in runs.items()}
    ids = set.intersection(*(set(b) for b in by.values()))
    diff = {i: {k: b[i] for k, b in by.items()} for i in sorted(ids) if len({b[i] for b in by.values()}) > 1}
    return {"runs": sorted(by), "n": len(ids), "n_different": len(diff), "cases": diff}


# ------------------------------------------------------------------------------------------------ driver
def compute(runs: Dict[str, Dict[str, Any]], labels: Optional[List[Dict]]) -> Dict[str, Any]:
    """runs: run_name -> exported payload of the COMPLETE attempt. Missing runs are NOT_RUN, never filled in."""
    def rows(name):
        return runs[name]["per_file"] if name in runs else None
    names = {"DET": "E1_DET", "RULES": "E1_RULES", **{f"{a}_s{s}": f"E1_{a}_s{s}" for a in ("NOGROUND", "AGENT") for s in (42, 7)}}
    out: Dict[str, Any] = {"version": VERSION, "track": "RAW_PE_E2E", "e3": dict(BLOCKED_E3)}
    out["e1_e4_arms"] = {k: arm_metrics(rows(n), runs[n]["end"], k.split("_")[0]) if n in runs else {"status": "NOT_RUN"}
                         for k, n in names.items()}
    ag = {s: rows(f"E1_AGENT_s{s}") for s in (42, 7)}
    out["w1"] = {"arms": {k: w1_arm(rows(n)) if n in runs else {"status": "NOT_RUN"} for k, n in names.items()}}
    out["w3"] = {}
    for base in ("DET", "RULES"):
        b = rows("E1_" + base)
        if b is None or any(v is None for v in ag.values()):
            out["w1"]["AGENT_vs_" + base] = out["w3"]["AGENT_vs_" + base] = {"status": "NOT_RUN"}
            continue
        out["w1"]["AGENT_vs_" + base] = {}
        out["w3"]["AGENT_vs_" + base] = {}
        for d, acts in WORK.items():
            per = {s: w1_compare(ag[s], b, d) for s in ag}
            out["w1"]["AGENT_vs_" + base][d] = {"per_seed": per, "verdict": w1_verdict(per)}

            def q(x, acts=acts):
                return sum(r["effective_action"] in acts for r in x)
            out["w3"]["AGENT_vs_" + base][d] = {s: w3_break_even(q(b), q(ag[s])) for s in ag}
    d1 = {s: dict(BLOCKED_E3) for s in ag}
    out["delta_f1_agent_vs_rules"] = {"per_seed": d1, "decision": df1_decision(d1)}
    out["repeatability"] = {
        "seed42_vs_seed7_all": change_rate(ag[42], ag[7]) if ag[42] and ag[7] else {"status": "NOT_RUN"},
        "noground_seed42_vs_seed7_all": change_rate(rows("E1_NOGROUND_s42"), rows("E1_NOGROUND_s7"))
        if "E1_NOGROUND_s42" in runs and "E1_NOGROUND_s7" in runs else {"status": "NOT_RUN"}}
    out["repeatability"]["three_repeats_20_files"] = {}
    for arm in ("AGENT", "NOGROUND"):
        reps = [rows(f"E1_{arm}_s42"), rows(f"E1_REPEAT20_{arm}_s42_rep2"), rows(f"E1_REPEAT20_{arm}_s42_rep3")]
        out["repeatability"]["three_repeats_20_files"][arm] = change_rate(*reps) if all(reps) else {"status": "NOT_RUN"}
    out["signature_status_differences"] = signature_differences({k: rows(n) for k, n in names.items() if n in runs and k != "DET"})
    e2 = runs.get("E2_AGENT_s42")
    out["e2"] = e2_metrics(e2["per_file"], labels) if e2 and labels else {"status": "NOT_RUN"}
    return out


def load_results(folder: Path) -> Dict[str, Any]:
    """COMPLETE confirmatory attempts (exactly one per run) + the list of every exported attempt, aborted ones included."""
    runs, attempts, sources, freezes, needed = {}, [], {}, set(), set()
    for p in sorted(Path(folder).glob("*.json")):
        d = read(p)
        meta = d.get("meta") if isinstance(d, dict) else None
        if not meta or meta.get("kind") != "INDEPENDENT_CONFIRMATORY":
            continue   # DEV smoke and other files never enter confirmatory numbers
        attempts.append({"file": p.name, "run": meta["run_name"], "attempt": meta["attempt"], "status": d["end"]["status"],
                         "reason": d["end"]["reason"], "n_done": d["end"]["n_done"], "end_check": d["end"].get("end_check")})
        freezes |= {meta["freeze_commit"]} - {None}   # None: killed before run_meta.json existed
        needed |= {(meta["run_name"], int(k[7:])) for k in meta.get("previous_attempts") or {}}
        needed |= {(meta["run_name"], i) for i in range(1, meta["attempt"])}
        if d["end"]["status"] != "COMPLETE":
            continue
        if meta["run_name"] in runs:
            raise ValueError("TWO_COMPLETE_ATTEMPTS " + meta["run_name"])
        if sorted(r["id"] for r in d["per_file"]) != sorted(meta["case_ids"]) or len(d["per_file"]) != meta["n"]:
            raise ValueError("INCOMPLETE_DENOMINATOR " + meta["run_name"])
        runs[meta["run_name"]], sources[p.name] = d, file_sha(p)
    missing = sorted(needed - {(x["run"], x["attempt"]) for x in attempts})
    if missing:
        raise ValueError(f"ATTEMPT_NOT_EXPORTED {missing}: aborted attempts must be reported too")
    if len(freezes) > 1:
        raise ValueError(f"MIXED_FREEZE_COMMITS {freezes}")
    return {"runs": runs, "attempts": attempts, "sources": sources}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path, default=HERE / "results")
    ap.add_argument("--labels", type=Path, default=HERE / "EVALUATOR_ONLY" / "e2_labels.json")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    got = load_results(a.results)
    res = compute(got["runs"], read(a.labels)["labels"])
    res.update(attempts=got["attempts"], source_files_sha256=got["sources"])
    write_once(a.out, res)
    print(json.dumps({"runs": sorted(got["runs"]), "attempts": len(got["attempts"])}))


if __name__ == "__main__":
    main()
