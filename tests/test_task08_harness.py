"""TASK 08 S3: MOCK_LLM end-to-end of the AGENT arm on staged EMBER records (FEATURE_RECORD_REPLAY).

MOCK_LLM: not evidence of autonomous behaviour; checks plumbing, F-handle grounding, isolation, leakage.
"""
import json
from pathlib import Path
from unittest import mock

import pytest

from agent.planner import PlanResult
from evaluation.task08 import harness as H

COHORT = Path(__file__).resolve().parents[1] / "evaluation/task08/cohort_v1"


class Mock08:
    is_mock = True

    def __init__(self):
        self.ctxs = []

    def decide(self, ctx):
        self.ctxs.append(ctx)
        f, avail = ctx["facts"], ctx["facts"]["available_actions"]
        props = ctx["schema"].get("properties", {})
        if ctx["finalization_stage"] and "findings" in props:   # F1
            facts = f.get("structure_facts", [])
            fnd = [{"kind": "OBSERVED", "statement": f"Structure rule {x['rule']} was observed.", "refs": [x["handle"]]}
                   for x in facts[:2]]
            return PlanResult(json.dumps({"analysis": "f1", "findings": fnd}), 0.0, {})
        if ctx["finalization_stage"]:                            # F2
            basis = [x["handle"] for x in f.get("structure_facts", [])[:1]]
            return PlanResult(json.dumps({"analysis": "f2", "answer_status": "PARTIALLY_ANSWERED", "evidence_needed": [],
                                          "next_verification": [], "detector_relation": {
                                              "value": "CONFLICTS" if basis else "NOT_INFORMATIVE", "basis_sources": basis},
                                          "absence_claims": [], "unresolved": [
                                              {"topic": "runtime behaviour", "reason": "NOT_STATIC_DETERMINABLE"}]}), 0.0, {})
        tools = ctx["schema"]["oneOf"]
        offered = [b["properties"]["tool_id"]["enum"] for b in tools if b["properties"]["action"].get("const") == "RUN_ANALYZER"]
        offered = offered[0] if offered else []
        if "static.pe_structure" in offered:
            obj = {"analysis": "structure", "action": "RUN_ANALYZER", "tool_id": "static.pe_structure"}
        elif "static.pe_imports_table" in offered:
            obj = {"analysis": "imports", "action": "RUN_ANALYZER", "tool_id": "static.pe_imports_table"}
        else:
            obj = {"analysis": "done", "action": "ANSWER"}
        return PlanResult(json.dumps(obj), 0.0, {})


def test_agent_arm_mock_e2e(tmp_path):
    from evaluation.task08 import cohort as CO
    if not CO.RECORDS.exists():
        pytest.skip("cohort records not materialized")
    with mock.patch.object(H, "RUNTIME", tmp_path / "runtime"):
        res = H.prepare(tmp_path / "out", set_name="DEV_SMOKE", arm="AGENT", seed=42, kind="DEV_DEBUG",
                        ollama_info={"status": "MOCK"}, aliases=["smoke_0001", "smoke_0002"])
        assert res["n"] == 2 and res["parity_all_match"]      # pipeline score == cohort reference score
        out = H.run(tmp_path / "out", planner_factory=lambda a: Mock08())
    for alias, status, passed in out["runs"]:
        assert status in ("FINISHED", "FINISHED_FLAGGED") and passed is True
        r = json.loads((tmp_path / "out" / f"{alias}_AGENT.json").read_text(encoding="utf-8"))
        assert r["track"] == "FEATURE_RECORD_REPLAY" and r["identity_strength"] == "PARTIAL"
        assert r["schema_version"] == "investigation-v4.3" and r["tool_attempts"] == 2
        src = r["verification"]["resolved_sources"]
        if r["final"]["findings"]:
            assert any(s["kind"] == "STRUCTURE_FACT" and s["literal"].split()[0] == s["rule_id"] for s in src)
        facts_blob = json.dumps([t["context"]["facts"] for t in r["turns"]])
        assert "claimed_pe_sha256" not in facts_blob and '"label"' not in facts_blob
    assert not list((tmp_path / "out").glob("**/target.bin"))   # staged records stay in runtime only


def test_metrics_v1_logic():
    from evaluation.task08 import metrics as M
    rows = [{"alias": f"a{i}", "bucket": b, "relation": rel, "has_support": sup, "final": True, "latency_s": 1.0,
             "grounding": {"ok": True, "cited_f": 1}, "self_corroboration": [], "status": "FINISHED", "isolation_passed": True}
            for i, (b, rel, sup) in enumerate([("FN", "CONFLICTS", True), ("FN", "CONFLICTS", False), ("FP", "AGREES", True),
                                               ("TP", "CONFLICTS", True), ("TN", "AGREES", True)])]
    s = M.summarize(rows, "AGENT_s42")
    assert s["catch_rate"] == {"n": 1, "d": 3, "rate": 0.3333} and s["false_alarm"]["n"] == 1
    rules = {"catch_rate": {"rate": 0.1}, "false_alarm": {"rate": 0.1}}
    ag = {"s42": {"catch_rate": {"rate": 0.4}, "false_alarm": {"rate": 0.1}},
          "s7": {"catch_rate": {"rate": 0.35}, "false_alarm": {"rate": 0.1}}}
    c = M.compare(ag, rules)
    assert c["catch_rate"]["agent_better"] and not c["false_alarm"]["agent_worse"] and c["agent_beats_rules"]
    ag["s7"]["catch_rate"]["rate"] = 0.12                      # gain within noise -> not better
    assert not M.compare(ag, rules)["agent_beats_rules"]
    assert M.SELF_CORR_RE.search("High entropy is consistent with the detector prediction.")
    assert not M.SELF_CORR_RE.search("Section .text has entropy 7.3.")
    assert M.agent_row(None, "x", "FN")["status"] == "MISSING_TRACE"


def test_metrics_grounding_detects_mismatch():
    from evaluation.task08 import metrics as M
    fact = {"id": "F1", "rule_id": "SEC_WX", "kind": "INDICATOR", "observed": {"section": "A"}, "description": "d"}
    r = {"final_state": {"evidence": [{"facet": "static.pe_structure", "status": "SUCCESS", "value": {"facts": [fact]}}]},
         "final": {"findings": [{"refs": ["F1", "F2"]}], "detector_relation": {"basis_sources": []}},
         "verification": {"resolved_sources": [{"kind": "STRUCTURE_FACT", "handle": "F1", "fact_id": "F1", "rule_id": "SEC_WX",
                                                "literal": 'SEC_WX {"section": "B"}'}]}}
    g = M.grounding(r)
    assert g["literal_mismatch"] == ["F1"] and g["unresolved_f_refs"] == ["F2"] and not g["ok"]
