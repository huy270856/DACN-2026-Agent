"""TASK 11H: forms, assignment, import and locked decision rules. All responses here are SYNTHETIC."""
from __future__ import annotations

import copy
import json
from collections import Counter
from fractions import Fraction

import pytest

from evaluation.task11h import analyze as A, build as B

KEY = B.read(B.HERE / "EVALUATOR_ONLY/key.json")
REF = B.reference()
CODE = {a: c for c, a in KEY["codes"].items()}


def response(g, *, c_time=1.0, wrong_c=0, wrong_findings=0.0):
    """SYNTHETIC grader: 60 s per case with a grader and a case effect, all decisions correct except `wrong_c` C cases."""
    done, grades, missed, seen = [], {}, 0, 0
    for phase, rows in (("practice", KEY["practice"][g]), ("timed", KEY["assignment"][g])):
        for r in rows:
            truth = "malware" if REF[r["alias"]]["bucket"] == "TP" else "false_alarm"
            c = r["condition"] == "C"
            if c and phase == "timed" and missed < wrong_c:
                truth, missed = ("false_alarm" if truth == "malware" else "malware"), missed + 1
            ms = 60000 * (1 + 0.1 * int(g[1])) * (1 + 0.02 * int(r["alias"][-2:])) * (c_time if c else 1)
            done.append({"code": CODE[r["alias"]], "phase": phase, "kind": r["condition"], "position": r["position"], "active_ms": round(ms),
                         "decision": truth, "confidence": 2, "opens": {"structure": 1, "imports": 0}, "pauses": [], "reloads": 0, "gaps": 0, "gap_ms": 0})
            if c and phase == "timed":
                code = CODE[r["alias"]]
                grades[code] = {}
                for k in [f"f{i}" for i in range(KEY["findings_shown"][code])] + [f"a{i}" for i in range(KEY["absence_shown"][code])]:
                    seen += k[0] == "f"
                    bad = k[0] == "f" and int(seen * wrong_findings) > int((seen - 1) * wrong_findings)
                    grades[code][k] = {"truth": "wrong" if bad else "correct", "useful": "yes"}
    return {"schema": "task11h-responses-v1", "version": KEY["version"], "form": g, "pack": KEY["packs"][g], "synthetic": True, "complete": True,
            "finished_at": "x", "done": done, "grades": grades}


def run(graders=B.GRADERS, **kw):
    return A.analyse([response(g, **kw) for g in graders], KEY, REF, synthetic=True)


def test_assignment_is_balanced_and_swapped():
    buckets = {a: REF[a]["bucket"] for a in B.aliases()}
    assert Counter(buckets.values()) == {"TP": 10, "FP": 10}
    for g, rows in KEY["assignment"].items():
        assert sorted(r["alias"] for r in rows) == B.aliases()
        assert Counter((r["condition"], buckets[r["alias"]]) for r in rows) == {(c, b): 5 for c in "BC" for b in ("TP", "FP")}
        assert Counter(r["condition"] for r in rows[:10]) == {"B": 5, "C": 5}
    for a, b in (("G1", "G2"), ("G3", "G4")):
        pairs = list(zip(KEY["assignment"][a], KEY["assignment"][b]))
        assert all(x["alias"] == y["alias"] and {x["condition"], y["condition"]} == {"B", "C"} for x, y in pairs)
    twin = {a: str(i) for i, group in enumerate(KEY["same_evidence_groups"]) for a in group}
    assert B.assign(buckets, twin) == KEY["assignment"]


@pytest.mark.parametrize("kw, decision", [
    ({"c_time": 0.7}, "GOOD_SIGNAL"), ({"c_time": 0.95}, "UNCLEAR"), ({"c_time": 1.3}, "HARMFUL"),
    ({"c_time": 0.7, "wrong_c": 2}, "HARMFUL"), ({"c_time": 0.7, "wrong_c": 1}, "UNCLEAR"),
    ({"c_time": 0.7, "wrong_findings": 0.15}, "UNCLEAR"), ({"c_time": 0.7, "wrong_findings": 0.34}, "HARMFUL")])
def test_three_branches_on_synthetic_data(kw, decision):
    r = run(**kw)
    assert r["data"] == "SYNTHETIC" and r["status"] == "COMPLETE" and r["decision"] == decision
    assert r["time"]["ratio_C_over_B"] == pytest.approx(kw["c_time"], rel=1e-3)      # grader and case effects are removed


def test_three_graders_are_estimated_and_two_are_not_enough():
    r = run(("G1", "G2", "G3"), c_time=0.7)
    assert r["decision"] == "GOOD_SIGNAL" and r["balanced"] is False and r["time"]["ratio_C_over_B"] == pytest.approx(0.7, rel=1e-3)
    assert run(("G1", "G2"))["status"] == "PENDING"


def test_decision_boundaries_and_order():
    own = {"G1": .7, "G2": .7, "G3": .7, "G4": 1.1}
    d = lambda *a: A.decide(*a)["decision"]
    assert d(0.80, own, Fraction(-5, 100), Fraction(10, 100)) == "GOOD_SIGNAL"
    assert d(0.80, own, Fraction(-15, 100), Fraction(0)) == "HARMFUL"
    assert d(0.80, own, Fraction(0), Fraction(20, 100)) == "UNCLEAR"
    assert d(0.80, own, Fraction(0), Fraction(21, 100)) == "HARMFUL"
    assert d(0.80, {**own, "G3": 1.1}, Fraction(0), Fraction(0)) == "UNCLEAR"
    assert d(1.20, {g: 1.2 for g in own}, Fraction(0), Fraction(0)) == "HARMFUL"
    assert d(None, own, Fraction(0), None) == "UNCLEAR"


def test_cannot_verify_and_disagreement_rule():
    def o(*marks):
        return {"form": "x", "grades": {"K01": {f"f{i}": {"truth": m, "useful": "no"} for i, m in enumerate(marks)}}}
    r = A.false_rates([o("wrong", "cannot_verify", "correct"), o("correct", "cannot_verify", "cannot_verify")], KEY)["findings"]
    assert r["false_rate"] == Fraction(1, 4) and r["decided_items"] == 2 and r["graded_items"] == 3


def test_import_rejects_untrustworthy_files():
    good = response("G1")
    assert A.validate(good, KEY, synthetic=True) == []
    assert A.validate(good, KEY)                                     # synthetic data is refused by the real path
    for change in (lambda o: o["done"].pop(), lambda o: o.update(pack="0"), lambda o: o.update(complete=False),
                   lambda o: o["done"][5].update(active_ms=0), lambda o: o["done"][5].update(decision="?"),
                   lambda o: o["grades"].popitem(), lambda o: o["grades"].update(K99={"f0": {"truth": "wrong", "useful": "no"}}), lambda o: o["done"].reverse()):
        bad = copy.deepcopy(good)
        change(bad)
        assert A.validate(bad, KEY, synthetic=True)
    assert A.analyse([good, good, response("G2")], KEY, REF, synthetic=True)["status"] == "INVALID"


def test_leak_scan_finds_planted_content():
    data = {"cases": [{"head": "clean"}]}
    assert B.leaks(B.render(data)) == []
    r = REF["sample_0005"]
    for planted in ("sample_0005", str(r["raw_score"]), r["avclass"], "a" * 64, "C:\\x", "ground truth"):
        assert B.leaks(B.render({"cases": [{"head": planted}]})), planted


def test_rebuilt_forms_match_and_hold_no_evaluator_data(tmp_path):
    if not (B.ROOT / "evaluation/task08/runtime/cohort_v1_records").exists():
        pytest.skip("local EMBER records not present")
    frozen = (B.HERE / "FREEZE.json").exists()
    trial = B.build(tmp_path / "trial")
    assert not set(trial["key"]["packs"].values()) & set(B.build(tmp_path, True)["key"]["packs"].values())   # trial forms are separate
    r = B.build(tmp_path, frozen)                                            # raises on a leak or when evidence differs from the trace
    assert json.loads(json.dumps(r["key"])) == KEY
    assert r["report"]["scored_cases_total"]["absence_newly_rejected"] == 6
    raw = {}
    for g in B.GRADERS:
        for c in B.embedded((tmp_path / f"PHIEU_{g}.html").read_text(encoding="utf-8"))["cases"]:
            assert raw.setdefault(c["code"], c["raw"]) == c["raw"]   # same raw evidence in B and C
    if frozen:
        assert B.read(B.HERE / "FREEZE.json")["forms"] == r["files"]
