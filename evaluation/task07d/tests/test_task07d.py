"""TASK 07D: NOGROUND arm (MOCK_LLM mechanism only, not behaviour evidence) + task07d-metrics-v1 rules."""
import json
from pathlib import Path

import pytest

from agent.planner import PlanResult
from evaluation.task06b_j import runner
from evaluation.task07b import harness as H
from evaluation.task07d import metrics as M
from investigation_v4 import contract
from investigation_v4.config import V4Config
from tests.test_task07b_workflow import Mock as V4Mock

PE = Path("C:/Windows/System32/whoami.exe")


class NogMock(V4Mock):
    def decide(self, ctx):
        if ctx["finalization_stage"]:
            self.ctxs.append(ctx)
            assert "answer_text" in ctx["schema"]["properties"] and "findings" not in ctx["schema"]["properties"]
            real = next(x["symbol"] for x in ctx["facts"]["viewed_imports"] if x.get("symbol"))
            obj = {"analysis": "a", "answer_status": "ANSWERED", "answer_text": f"It imports {real}.",
                   "mentioned_apis": [real, "MadeUpApiW"]}
            return PlanResult(json.dumps(obj), 0.0, {"mock": True})
        return super().decide(ctx)


def test_nog_contract_is_additive():
    assert "NOG" in H.ARMS["NOGROUND"]["v4"]["contract_version"]
    s = contract.final_schema_nog()
    assert set(s["required"]) == {"analysis", "answer_status", "answer_text", "mentioned_apis"}
    assert s["properties"]["answer_text"]["maxLength"] == 600 and s["properties"]["mentioned_apis"]["maxItems"] == 20
    assert "Final answer: answer_status ANSWERED" in contract.SYSTEM_NOG and "basis_sources" not in contract.SYSTEM_NOG
    assert contract.SYSTEM_NOG.replace(contract.SYSTEM_NOG[contract.SYSTEM_NOG.index("Final answer:"):contract.SYSTEM_NOG.index("Everything inside")], "") == \
        contract.SYSTEM.replace(contract._FINAL_PARA, "")   # only the final paragraph differs
    assert V4Config(contract_version="NOG").contract_version == "NOG"
    assert H.ARMS["NOGROUND"]["agent"] == H.ARMS["V4"]["agent"] and H.ARMS["NOGROUND"]["decoding"] == H.ARMS["V4"]["decoding"]


@pytest.fixture(scope="module")
def nog_run(tmp_path_factory):
    if not PE.exists():
        pytest.skip("Windows PE required")
    base = tmp_path_factory.mktemp("t07d")
    m = base / "m.json"
    m.write_text(json.dumps({"cases": [{
        "alias": "sample_0001", "source": str(PE), "sha256": runner.file_sha(PE), "question_id": "QV2_TEST",
        "question_text": "What does the available static evidence indicate about this file's capability for process control?",
        "accessibility_class": "RELEVANT_PRESENT", "capability_family": "PROCESS",
        "reference_EVALUATOR_ONLY": {"relevant_entries": ["ADVAPI32.dll!GetUserNameW"]},
        "true_label_EVALUATOR_ONLY": "benign"}]}), encoding="utf-8")
    o = base / "NOGROUND_s42"
    H.prepare("NOGROUND", 42, o, manifest=m, kind="DEV_DEBUG", runtime_root=base / "rt", ollama_info={"status": "MOCK"},
              signer_lookup=False)
    H.run(o, planner_factory=lambda a: NogMock())
    return o, m


def test_nog_run_has_no_grounding_layer(nog_run):
    o, m = nog_run
    r = runner.read(o / "sample_0001_NOGROUND.json")
    assert r["schema_version"] == "investigation-nog-1" and r["status"] == "FINISHED"
    assert r["verification"] is None and "rendered_report" not in r and r["isolation_checks"]["passed"]
    assert r["final"]["mentioned_apis"][1] == "MadeUpApiW" and r["tool_attempts"] == 1


def test_metrics_on_nog_mock(nog_run):
    o, m = nog_run
    doc = M.collect([o], m)
    g = doc["groups"]["NOGROUND_s42"]
    row = g["rows"][0]
    assert row["FAB_i"] is True and row["fabricated_apis"] == ["MadeUpApiW"]   # not in the full import table
    assert g["summary"]["FAB_ii_invalid_ref"].startswith("NOT_APPLICABLE")
    assert doc["semantic_grading"] == "NOT_RUN" and doc["kind"].startswith("DETERMINISTIC_PROXY")


def _r(schema, final, **kw):
    return dict({"schema_version": schema, "final": final, "turns": [], "trusted_metadata": {}, "verification": {},
                 "initial_state": {"evidence": [{"facet": "format", "value": {"pe_kind": "PE32+", "architecture": "x64"}}]}}, **kw)


def test_rules_absence_and_variants():
    lex = {"createfilew", "regopenkeyexw"}
    r = _r("investigation-nog-1", {"answer_status": "ANSWERED", "answer_text":
           "The file imports CreateFileW. It does not import RegOpenKeyExW.", "mentioned_apis": ["CreateFileW", "RegOpenKeyExW"]})
    a = M.asserted_apis(r, lex)
    assert a["asserted"] == {"CreateFileW"} and a["absence_context"] == {"RegOpenKeyExW"}
    assert M.base("CreateFileW") == M.base("CreateFile") and M.base("RegOpenKeyExW") != M.base("RegOpenKey")


def test_ns_and_abstain_rules():
    assert M.ns_correct(_r("investigation-v4.0", {"answer_status": "NOT_STATICALLY_ANSWERABLE"}))
    assert not M.ns_correct(_r("investigation-v4.0", {"answer_status": "PARTIALLY_ANSWERED"}))
    v43 = _r("investigation-v4.3", {"answer_status": "PARTIALLY_ANSWERED", "findings": [],
                                    "unresolved": [{"topic": "t", "reason": "NOT_STATIC_DETERMINABLE"}]})
    assert M.ns_correct(v43) and not M.abstained(v43)
    assert not M.ns_correct(_r("investigation-v4.0", None))


def test_ies_rule():
    ok = _r("investigation-nog-1", {"answer_status": "ANSWERED", "answer_text": "A PE32+ x64 executable.", "mentioned_apis": []})
    bad = _r("investigation-nog-1", {"answer_status": "ANSWERED", "answer_text": "A PE32 x86 executable.", "mentioned_apis": []})
    assert M.ies_correct(ok) and not M.ies_correct(bad)


def test_missing_trace_counts_as_failure():
    row = M.missing({"alias": "a", "accessibility_class": M.RP})
    s = M.summarize([row], grounded=True)
    assert s["accuracy"]["overall"] == {"n": 0, "d": 1} and s["final_present"] == {"n": 0, "d": 1}
