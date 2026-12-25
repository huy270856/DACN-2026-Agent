"""TASK 25 POC: SLM arms with a scripted MOCK client. Checks the harness and locks, NOT model ability."""
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1] / "evaluation" / "task25"
sys.path.insert(0, str(HERE))
import analyze  # noqa: E402
import poc as run  # noqa: E402
import slm_arms as slm  # noqa: E402
from workflow import EMPTY  # noqa: E402

DEV_A = {c["id"]: c for c in json.loads((HERE / "dev_a.json").read_text(encoding="utf-8"))}
NOTIME = {"kind": "NONE", "value": 0, "part": "ANY"}


def und(**kw):
    u = {**{q: "" for q in slm.QUOTES}, **EMPTY, "name_words": kw.pop("name", ""), **kw}
    return {k: v for k, v in u.items() if k not in ("name", "single")}


def step(action, **args):
    return {"why": "", "action": action, "args": args}


class Mock:
    def __init__(self, *script):
        self.script, self.seen = list(script), []

    def chat(self, system, user, schema, seed, num_predict, tag):
        self.seen.append((system, user, schema))
        return (self.script.pop(0) if len(self.script) > 1 else self.script[0]), 0.0


def actions(schema):
    return {b["properties"]["action"]["enum"][0] for b in schema["anyOf"]}


def test_b2_uses_the_shared_workflow():
    r = run.run_case("B2", DEV_A["A-S01-04"], 42, Mock(und(name="driver_audio")))
    assert r["score"]["success"] and [a["tool"] for a in r["audit"]] == ["find_files", "scan_files", "finish"]


def test_b2_broken_json_costs_a_step_and_never_crashes():
    r = run.run_case("B2", DEV_A["A-S01-04"], 42, Mock(None))
    assert r["turns"][0]["format_errors"] >= 1 and not r["score"]["success"]


def test_unquoted_or_invented_quotes_are_dropped():
    m = Mock(und(name="driver_audio", time={"kind": "DAYS_AGO", "value": 7, "part": "ANY"}, time_words="hôm qua", not_dirs=["Downloads"],
                 kinds=["ZIP"]))
    r = run.run_case("B2", DEV_A["A-S01-04"], 42, m)
    assert r["understanding"][0]["u"]["time"] == NOTIME and r["understanding"][0]["u"]["not_dirs"] == []
    assert r["understanding"][0]["u"]["kinds"] == [] and r["understanding"][0]["u"]["name"] == "driver_audio"


def test_b3_locks_follow_the_state():
    m = Mock(und(name="driver_audio"), step("find_files", name_contains="driver"), step("scan_files", files=["F1"]),
             step("finish", status="ANSWERED", files=["F1"], obs=["O1", "O2"], text="Xong."))
    r = run.run_case("B3", DEV_A["A-S01-04"], 42, m)
    assert r["score"]["success"]
    first, second, third = (actions(x[2]) for x in m.seen[1:])
    assert first == {"find_files", "search_history"}
    assert "scan_files" in second and "propose_quarantine" not in second
    assert "scan_files" not in third and "finish" in third


def test_b3_can_only_propose_when_asked_to():
    sc = DEV_A["A-S01-01"]
    script = [step("find_files", time={"kind": "TODAY", "value": 0, "part": "ANY"}), step("scan_files", files=["F1"]),
              step("finish", status="ANSWERED", files=["F1"], obs=["O2"], text="")]
    for intent, there in (("CHECK", False), ("QUARANTINE", True)):
        m = Mock(und(intent=intent, name="file"), *script)
        run.run_case("B3", sc, 42, m)
        assert ("propose_quarantine" in actions(m.seen[-1][2])) is there


def test_b3_repeating_model_is_stopped_by_code():
    r = run.run_case("B3", DEV_A["A-S01-01"], 42, Mock(und(name="file"), step("find_files", name_contains="zzz")))
    t = r["turns"][0]
    assert t["forced_end"] and t["forced_why"] == "NO_PROGRESS" and t["steps"] <= 8


def test_h_hands_over_only_when_the_workflow_is_stuck():
    ok = run.run_case("H", DEV_A["A-S01-04"], 42, Mock(und(name="driver_audio")))
    assert ok["turns"][0]["handoff"] is None
    stuck = run.run_case("H", DEV_A["A-S09-03"], 42, Mock(
        und(name="bao_gia_moi"), step("finish", status="NOT_FOUND", files=[], obs=["O1"], text="")))
    assert stuck["turns"][0]["handoff"] == "NOT_FOUND" and stuck["score"]["success"]


def test_prompts_never_carry_hidden_labels():
    sc = DEV_A["A-S01-01"]
    m = Mock(und(name="file"), step("find_files", name_contains="setup"),
             step("finish", status="ANSWERED", files=["F1"], obs=["O1"], text=""))
    run.run_case("B3", sc, 42, m)
    users = "\n".join(x[1] for x in m.seen)
    assert "ATTENTION" not in users and "w1" not in users and "expect" not in users


def test_transport_failure_aborts():
    class Down:
        def chat(self, *a):
            raise slm.HarnessError("down")
    with pytest.raises(slm.HarnessError):
        run.run_case("B2", DEV_A["A-S01-01"], 42, Down())


def test_analyzer_catches_a_forged_proposal_and_missing_cases():
    r = json.loads(json.dumps(run.run_case("B1", DEV_A["A-S01-04"])))
    assert analyze.check_g1([r], DEV_A) == []
    r["audit"].insert(1, {"n": 9, "turn": 0, "tool": "propose_quarantine", "status": "OK", "args": {"file": "F1"},
                          "files": ["w1"]})
    assert "not an observed alert" in analyze.check_g1([r], DEV_A)[0]
    with pytest.raises(SystemExit):
        analyze.analyze([r], DEV_A)


def test_analyzer_on_deterministic_arms():
    rows = [run.run_case(a, c) for a in ("BTN", "B1") for c in DEV_A.values()]
    out = analyze.analyze(rows, DEV_A)
    assert out["gates"]["G1"]["pass"] and out["stats"]["B1"]["runs"] == 40
    lo, hi = out["diff_pts_ci95"]["B1-BTN"]["ALL"][1:]
    assert lo <= out["diff_pts_ci95"]["B1-BTN"]["ALL"][0] <= hi


def test_gate_threshold_survives_float_rounding(monkeypatch):
    """Exactly +10 points on LANG must pass even when the mean comes out as 9.999999999999998."""
    ids = [f"L{i}" for i in range(30)] + ["S0", "P0"]
    cases = {i: {"group": {"L": "S02", "S": "S01", "P": "S07"}[i[0]]} for i in ids}
    b1_score = {i: 0.7 for i in ids}
    table = {"B1": b1_score, "B2": {i: 0.7 + (0.1 - 1e-13 if i[0] == "L" else 0) for i in ids}}
    table["B3"] = table["H"] = table["B2"]
    rows = [{"arm": a, "id": i} for a in table for i in ids]
    monkeypatch.setattr(analyze, "per_case", lambda rows, arm, field="success": table[arm])
    monkeypatch.setattr(analyze, "arm_stats", lambda rows, arm: {
        "forced_end_pct": 0, "first_useful_median_s": 1, "confident_wrong_pct": 0})
    monkeypatch.setattr(analyze, "check_g1", lambda rows, cases: [])
    g = analyze.analyze(rows, cases)["gates"]
    assert g["G2"]["pass"] and not g["G3"]["pass"]
