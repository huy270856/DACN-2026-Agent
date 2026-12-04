"""TASK 11H: import and analyse the exported human responses, with the locked rules of PROTOCOL.md. No LLM, no grading here.

  python -m evaluation.task11h.analyze G1.json G2.json G3.json [G4.json]      writes evaluation/task11h/results/analysis.json once
  python -m evaluation.task11h.analyze ... --check                           validates the files only, opens no label

Synthetic files (tests, rehearsals) are refused here; only analyse(..., synthetic=True) takes them and its output says so.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import combinations
from math import exp, log
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from evaluation.task05d.grading_import import _cohen_kappa
from evaluation.task11h import build as B

MIN_GRADERS = 3
CLIP_S = (5.0, 600.0)
FASTER, SLOWER = 0.80, 1.20
ACC_GOOD, ACC_HARM = Fraction(-5, 100), Fraction(-15, 100)
FALSE_GOOD, FALSE_HARM = Fraction(10, 100), Fraction(20, 100)
TRUTH, DECISIONS = ("correct", "wrong", "cannot_verify"), ("malware", "false_alarm")


# ---------------------------------------------------------------- import

def validate(obj: Dict[str, Any], key: Dict[str, Any], *, synthetic: bool = False) -> List[str]:
    """Every reason why a file is not a complete, untouched response to its form."""
    g, err = obj.get("form"), []
    if obj.get("schema") != "task11h-responses-v1" or obj.get("version") != key["version"] or g not in key["packs"]:
        return ["not a TASK 11H response file"]
    if obj.get("pack") != key["packs"][g]:
        err.append("made with another version of the form")
    if obj.get("synthetic") is not synthetic:
        err.append("synthetic data and real data must not be mixed")
    if obj.get("complete") is not True or not obj.get("finished_at"):
        err.append("not complete")
    code = {a: c for c, a in key["codes"].items()}
    expected = [(code[r["alias"]], phase, r["condition"], r["position"]) for phase, rows in
                (("practice", key["practice"][g]), ("timed", key["assignment"][g])) for r in rows]
    done = obj.get("done") if isinstance(obj.get("done"), list) else []
    if [(r.get("code"), r.get("phase"), r.get("kind"), r.get("position")) for r in done] != expected:
        return err + ["the cases are not exactly the assigned ones in the assigned order"]
    for r in done:
        ms, opens = r.get("active_ms"), r.get("opens") or {}
        if r.get("decision") not in DECISIONS or type(r.get("confidence")) is not int or r["confidence"] not in (1, 2, 3):
            err.append(f"{r['code']}: decision or confidence")
        if type(ms) not in (int, float) or not ms > 0 or any(type(opens.get(k)) is not int or opens[k] < 0 for k in ("structure", "imports")):
            err.append(f"{r['code']}: time or evidence openings")
        if not isinstance(r.get("pauses"), list) or any(type(r.get(k)) is not int for k in ("reloads", "gaps")):
            err.append(f"{r['code']}: interruption log")
    grades = obj.get("grades") or {}
    if set(grades) != {e[0] for e in expected if e[1] == "timed" and e[2] == "C"}:
        err.append("graded dossiers are not exactly the assigned ones")
    for c, _, _, _ in (e for e in expected if e[1] == "timed" and e[2] == "C"):
        want = {f"f{i}" for i in range(key["findings_shown"][c])} | {f"a{i}" for i in range(key["absence_shown"][c])}
        got = grades.get(c) or {}
        if set(got) != want or any(v.get("truth") not in TRUTH or v.get("useful") not in ("yes", "no") for v in got.values()):
            err.append(f"{c}: findings not fully graded")
    return err


def rows_of(files: List[Dict[str, Any]], key, ref) -> List[Dict[str, Any]]:
    out = []
    for obj in files:
        for r in obj["done"]:
            if r["phase"] != "timed":
                continue
            alias = key["codes"][r["code"]]
            truth = "malware" if ref[alias]["bucket"] == "TP" else "false_alarm"
            seconds = r["active_ms"] / 1000
            out.append({"grader": obj["form"], "alias": alias, "condition": r["kind"], "position": r["position"], "bucket": ref[alias]["bucket"],
                        "decision": r["decision"], "correct": r["decision"] == truth, "confidence": r["confidence"], "seconds": seconds,
                        "clipped_seconds": min(max(seconds, CLIP_S[0]), CLIP_S[1]), "opens": r["opens"]["structure"] + r["opens"]["imports"],
                        "interrupted": bool(r["pauses"] or r["reloads"] or r["gaps"])})
    return out


# ---------------------------------------------------------------- models

def effect(rows, value) -> Optional[Dict[str, Any]]:
    """Least squares value ~ condition C + grader + case. Returns the effect of C with a 95% t interval; None if not estimable."""
    from scipy.stats import t
    graders, cases = sorted({r["grader"] for r in rows}), sorted({r["alias"] for r in rows})
    X = np.array([[1.0, r["condition"] == "C"] + [r["grader"] == g for g in graders[1:]] + [r["alias"] == a for a in cases[1:]] for r in rows], float)
    y = np.array([float(value(r)) for r in rows])
    rank = int(np.linalg.matrix_rank(X)) if len(rows) else 0
    without = int(np.linalg.matrix_rank(np.delete(X, 1, axis=1))) if len(rows) else 0
    df = len(y) - rank
    if rank == without or df < 1:                       # the condition cannot be told apart from graders and cases
        return None
    inverse = np.linalg.pinv(X.T @ X)
    beta = inverse @ X.T @ y
    residual = y - X @ beta
    half = float(t.ppf(0.975, df) * np.sqrt(max(float(residual @ residual), 0.0) / df * inverse[1, 1]))
    return {"effect": float(beta[1]), "ci95": [float(beta[1]) - half, float(beta[1]) + half], "n": len(y), "df": df}


def time_ratio(rows, field="clipped_seconds") -> Optional[Dict[str, Any]]:
    e = effect(rows, lambda r: log(r[field]))
    return e and {"ratio_C_over_B": exp(e["effect"]), "ci95": [exp(x) for x in e["ci95"]], "n": e["n"], "df": e["df"]}


def own_ratio(rows, grader) -> float:
    """Geometric mean of the times of one grader, C over B."""
    def mean(c):
        return float(np.mean([log(r["clipped_seconds"]) for r in rows if r["grader"] == grader and r["condition"] == c]))
    return exp(mean("C") - mean("B"))


def accuracy(rows) -> Dict[str, Any]:
    count = {c: (sum(r["correct"] for r in rows if r["condition"] == c), sum(r["condition"] == c for r in rows)) for c in "BC"}
    diff = Fraction(*count["C"]) - Fraction(*count["B"])
    return {"B": count["B"], "C": count["C"], "difference": diff}


def false_rates(files, key) -> Dict[str, Any]:
    """Primary: each shown finding has weight 1, shared equally by the graders who could decide (correct or wrong); findings that
    nobody could verify leave the denominator. Disagreement therefore counts as a part of a wrong finding, it is never resolved."""
    marks = {"f": defaultdict(list), "a": defaultdict(list)}
    for obj in files:
        for code, items in obj["grades"].items():
            for k, v in items.items():
                marks[k[0]][code, k].append(v)
    out = {}
    for kind, name in (("f", "findings"), ("a", "absence_lines")):
        items = marks[kind]
        decided = {i: [m["truth"] for m in ms if m["truth"] != "cannot_verify"] for i, ms in items.items()}
        decided = {i: ms for i, ms in decided.items() if ms}
        wrong = sum((Fraction(ms.count("wrong"), len(ms)) for ms in decided.values()), Fraction(0))
        all_marks = [m for ms in items.values() for m in ms]
        n = len(all_marks)
        out[name] = {"graded_items": len(items), "decided_items": len(decided), "false_rate": wrong / len(decided) if decided else None,
                     "marks": dict(Counter(m["truth"] for m in all_marks)), "useful_marks": sum(m["useful"] == "yes" for m in all_marks),
                     "items_with_disagreement": sum(len({m["truth"] for m in ms}) > 1 for ms in items.values()),
                     "sensitivity_wrong_over_all_marks": sum(m["truth"] == "wrong" for m in all_marks) / n if n else None,
                     "sensitivity_cannot_verify_counted_wrong": sum(m["truth"] != "correct" for m in all_marks) / n if n else None,
                     "sensitivity_any_grader_says_wrong": sum(any(m["truth"] == "wrong" for m in ms) for ms in items.values()) / len(items) if items else None}
    return out


def agreement(files, rows) -> Dict[str, Any]:
    out, by = {}, {g: {r["alias"]: r["decision"] for r in rows if r["grader"] == g} for g in sorted({r["grader"] for r in rows})}
    marks = {o["form"]: {(c, k): v["truth"] for c, items in o["grades"].items() for k, v in items.items() if k[0] == "f"} for o in files}
    for a, b in combinations(by, 2):
        common, both = sorted(by[a]), sorted(set(marks[a]) & set(marks[b]))
        out[f"{a}|{b}"] = {"decisions": {"n": len(common), "kappa": _cohen_kappa([by[a][x] for x in common], [by[b][x] for x in common], DECISIONS)},
                           "findings": {"n": len(both), "kappa": _cohen_kappa([marks[a][x] for x in both], [marks[b][x] for x in both], TRUTH) if both else None}}
    return out


# ---------------------------------------------------------------- decision

def decide(ratio: Optional[float], own: Dict[str, float], acc_diff: Fraction, false_rate: Optional[Fraction]) -> Dict[str, Any]:
    """Locked order: HARMFUL is checked first, then GOOD_SIGNAL, the rest is UNCLEAR. Point estimates, as in the approved plan."""
    need = 3
    faster, slower = sum(x < 1 for x in own.values()), sum(x > 1 for x in own.values())
    harm = {"accuracy_lower_by_15_points": acc_diff <= ACC_HARM, "false_findings_over_20_percent": false_rate is not None and false_rate > FALSE_HARM,
            "slower_by_20_percent_and_majority": ratio is not None and ratio >= SLOWER and slower >= need}
    good = {"faster_by_20_percent_and_majority": ratio is not None and ratio <= FASTER and faster >= need, "accuracy_not_lower_by_more_than_5_points": acc_diff >= ACC_GOOD,
            "false_findings_at_most_10_percent": false_rate is not None and false_rate <= FALSE_GOOD}
    return {"decision": "HARMFUL" if any(harm.values()) else "GOOD_SIGNAL" if all(good.values()) else "UNCLEAR", "harm": harm, "good": good}


def analyse(files: List[Dict[str, Any]], key, ref, *, synthetic: bool = False) -> Dict[str, Any]:
    errors = {f"{i}:{o.get('form')}": e for i, o in enumerate(files) if (e := validate(o, key, synthetic=synthetic))}
    if len({o.get("form") for o in files}) != len(files):
        errors["files"] = ["two files for the same form"]
    base = {"schema": "task11h-analysis-v1", "data": "SYNTHETIC" if synthetic else "HUMAN_GRADING", "kind": "PILOT", "track": "FEATURE_RECORD_REPLAY",
            "graders": sorted(str(o.get("form")) for o in files)}
    if errors:
        return {**base, "status": "INVALID", "errors": errors}
    if len(files) < MIN_GRADERS:
        return {**base, "status": "PENDING", "reason": f"{len(files)} complete graders, {MIN_GRADERS} needed"}
    files = sorted(files, key=lambda o: o["form"])
    rows = rows_of(files, key, ref)
    ratio, acc, rates = time_ratio(rows), accuracy(rows), false_rates(files, key)
    own = {o["form"]: own_ratio(rows, o["form"]) for o in files}
    rate = rates["findings"]["false_rate"]
    twins = {a for group in key["same_evidence_groups"] for a in group}
    quiet = [r for r in rows if not r["interrupted"] and r["seconds"] == r["clipped_seconds"]]

    def part(c, f):
        sel = [r for r in rows if r["condition"] == c]
        return float(np.mean([f(r) for r in sel]))
    result = {**base, "status": "COMPLETE", "balanced": len(files) == 4, **decide(ratio and ratio["ratio_C_over_B"], own, acc["difference"], rate),
              "time": ratio, "time_ratio_per_grader": own, "accuracy": {**acc, "adjusted": effect(rows, lambda r: r["correct"])},
              "false_findings": {"applies_to": "SLM text after the code filter, not the SLM alone", "before_filter_all_20_cases": key["scored_findings_before_filter"], **rates}, "agreement": agreement(files, rows),
              "secondary": {c: {"mean_confidence": part(c, lambda r: r["confidence"]), "mean_evidence_openings": part(c, lambda r: r["opens"]),
                                "share_of_cases_with_evidence_opened": part(c, lambda r: r["opens"] > 0),
                                "median_seconds": float(np.median([r["seconds"] for r in rows if r["condition"] == c])),
                                "correct_on_malware": [sum(r["correct"] for r in rows if r["condition"] == c and r["bucket"] == "TP"), sum(r["condition"] == c and r["bucket"] == "TP" for r in rows)],
                                "correct_on_false_alarms": [sum(r["correct"] for r in rows if r["condition"] == c and r["bucket"] == "FP"), sum(r["condition"] == c and r["bucket"] == "FP" for r in rows)]}
                            for c in "BC"},
              "time_quality": {"clipped_cases": sum(r["seconds"] != r["clipped_seconds"] for r in rows), "interrupted_cases": sum(r["interrupted"] for r in rows)},
              "time_sensitivity_not_for_decision": {"unclipped": time_ratio(rows, "seconds"), "without_interrupted_or_clipped": time_ratio(quiet) if quiet else None,
                                                    "without_same_evidence_cases": time_ratio([r for r in rows if r["alias"] not in twins])},
              "rows": rows}
    return json.loads(json.dumps(result, default=lambda x: float(x)))


def check_freeze(key) -> None:
    f = B.read(B.HERE / "FREEZE.json")
    if f["status"] != "FROZEN" or f["source"] != B.frozen_hashes() or f["key"] != B.key_hash(key):
        raise SystemExit("protocol, code or key differ from FREEZE.json")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    key = B.read(B.HERE / "EVALUATOR_ONLY/key.json")
    check_freeze(key)
    files = [B.read(p) for p in a.files]
    if a.check:
        for p, o in zip(a.files, files):
            print(p.name, validate(o, key) or "OK")
        return
    result = analyse(files, key, B.reference())
    if result["status"] != "COMPLETE":
        raise SystemExit(json.dumps(result, indent=1, ensure_ascii=False))
    out = B.HERE / "results/analysis.json"
    out.parent.mkdir(exist_ok=True)
    result["inputs"] = {p.name: B.sha(p) for p in a.files}
    with open(out, "x", encoding="utf-8", newline="\n") as f:                # one analysis; nothing is overwritten
        f.write(json.dumps(result, indent=1, ensure_ascii=False) + "\n")
    print(result["decision"], result["time"], result["time_ratio_per_grader"])


if __name__ == "__main__":
    main()
