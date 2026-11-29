"""TASK 09C: investigation-v5.0 (J k-vote, F2 extension, action-policy-v1, renderer, CLI). MOCK_LLM: plumbing only."""
import json
from pathlib import Path

import pytest

from agent.planner import PlanResult
from dacn import cli
from dacn.config import AppConfig
from investigation_v4 import action_policy as AP, contract, renderer, v5_judge as J
from tests.test_task08_harness import Mock08

NOTEPAD = Path("C:/Windows/System32/notepad.exe")


class JMock:
    """Per-seed scripted J responses: script[group] = list of objects (one per seed index)."""
    is_mock = True

    def __init__(self, script, seeds):
        self.script, self.seeds = script, seeds

    def __call__(self, seed):
        i = self.seeds.index(seed)
        outer = self

        class P:
            def decide(self, ctx):
                obj = outer.script.get(ctx["facts"]["group"], [{"label": "IRRELEVANT", "refs": [], "note": "x"}] * 3)[i]
                return PlanResult(json.dumps(obj), 0.0, {})
        return P()


def _state():
    ev = lambda facet, v: {"facet": facet, "status": "SUCCESS", "evidence_id": facet, "value": v}
    return {"evidence": [
        ev("static.pe_structure", {"facts": [{"id": "F1", "rule_id": "SEC_WX", "observed": {}, "description": "d"},
                                             {"id": "F2", "rule_id": "IMP_FEW", "observed": {}, "description": "d"}],
                                   "profile": {}}),
        ev("static.signature", {"status": "VALID", "signature_type": "CATALOG", "signer": "CN=x", "issuer": "CN=y"}),
        ev("context.file_location", {"location_bucket": "OTHER", "file_name": "svchost.exe",
                                     "motw": {"present": True, "zone": "INTERNET"}, "flags": ["NAME_MASQUERADE"]})]}


def test_groups_view_handles_deterministic():
    v = J.groups_view(_state())
    assert [i["handle"] for i in v["STRUCTURE"]["items"]] == ["F1"]
    assert [i["handle"] for i in v["IMPORTS"]["items"]] == ["F2"]
    assert [i["handle"] for i in v["LOCATION_CONTEXT"]["items"]] == ["LOC1", "LOC2", "LOC3"]
    assert "STRINGS" not in v and v["SIGNATURE_PUBLISHER"]["items"][0]["handle"] == "SIG1"
    assert J.groups_view(_state()) == v


def test_j_majority_no_consensus_and_unknown_ref():
    v5 = J.V5Config()
    seeds = v5.seeds(42)
    assert seeds == [42, 1051, 2060]
    s = {"STRUCTURE": [{"label": "SUSPICIOUS", "refs": ["F1"], "note": "a"}] * 2 + [{"label": "IRRELEVANT", "refs": [], "note": "b"}],
         "IMPORTS": [{"label": "SUSPICIOUS", "refs": ["F2"], "note": "a"}, {"label": "BENIGN_EXPLANATION", "refs": ["F2"], "note": "b"},
                     {"label": "IRRELEVANT", "refs": [], "note": "c"}],
         "LOCATION_CONTEXT": [{"label": "SUSPICIOUS", "refs": ["F1"], "note": "wrong group ref"},
                              {"label": "SUSPICIOUS", "refs": [], "note": "missing ref"},
                              {"label": "SUSPICIOUS", "refs": ["LOC3"], "note": "ok"}]}
    out = J.run_judgments(_state(), JMock(s, seeds), v5, 42)
    g = out["groups"]
    assert g["STRUCTURE"]["consensus"]["label"] == "SUSPICIOUS" and g["STRUCTURE"]["consensus"]["agree"] == 2
    assert g["STRUCTURE"]["consensus"]["disagreement"] and len(g["STRUCTURE"]["runs"]) == 3
    assert g["IMPORTS"]["consensus"]["label"] == "NO_CONSENSUS"
    runs = g["LOCATION_CONTEXT"]["runs"]
    assert not runs[0]["valid"] and not runs[1]["valid"] and runs[2]["valid"]   # unknown ref / missing ref rejected
    assert g["LOCATION_CONTEXT"]["consensus"]["label"] == "NO_CONSENSUS"
    assert g["STRINGS"]["status"] == "NO_DATA"
    assert g["LOCATION_CONTEXT"]["schema"]["properties"]["refs"]["items"]["enum"] == ["LOC1", "LOC2", "LOC3"]
    assert "detector" not in json.dumps(g["STRUCTURE"]["context"]["facts"])
    assert g["STRUCTURE"]["context"]["user"].startswith("UNTRUSTED_CASE_DATA")


def test_v5config_versioned_and_validated():
    assert J.V5Config().version == "investigation-v5.1-config-3" and J.V50_CONFIG.version == "investigation-v5.0-config-2"
    with pytest.raises(ValueError):
        J.V5Config(k=2)
    small = J.run_judgments(_state(), JMock({}, J.V5Config().seeds(42)), J.V5Config(max_group_chars=50), 42)
    assert small["groups"]["STRUCTURE"]["status"] == "CONTEXT_BUDGET"   # fail-closed, not truncated
    with pytest.raises(ValueError):
        J.V5Config(groups=("NOPE",))


def _g(label, refs=("H1",), handles=("H1",)):
    return {"status": "JUDGED", "handles": list(handles), "consensus": {"label": label, "refs": list(refs), "agree": 3, "k": 3}}


@pytest.mark.parametrize("det,groups,proposed,sig,expected", [
    ("malicious", {"STRUCTURE": _g("SUSPICIOUS"), "IMPORTS": _g("SUSPICIOUS")}, "QUARANTINE_PROPOSED", None, "QUARANTINE_PROPOSED"),
    ("malicious", {"STRUCTURE": _g("SUSPICIOUS"), "IMPORTS": _g("BENIGN_EXPLANATION")}, "QUARANTINE_PROPOSED", None, "MANUAL_REVIEW"),
    ("malicious", {"STRUCTURE": _g("SUSPICIOUS"), "IMPORTS": _g("SUSPICIOUS", refs=("ZZ",))}, "QUARANTINE_PROPOSED", None, "MANUAL_REVIEW"),
    ("malicious", {"STRUCTURE": _g("SUSPICIOUS"), "IMPORTS": _g("SUSPICIOUS"), "SIGNATURE_PUBLISHER": _g("BENIGN_EXPLANATION")},
     "QUARANTINE_PROPOSED", "VALID", "MANUAL_REVIEW"),
    ("malicious", {"STRUCTURE": _g("SUSPICIOUS"), "LOCATION_CONTEXT": _g("SUSPICIOUS"), "SIGNATURE_PUBLISHER": _g("BENIGN_EXPLANATION")},
     "QUARANTINE_PROPOSED", "VALID", "QUARANTINE_PROPOSED"),
    ("benign", {"STRUCTURE": _g("BENIGN_EXPLANATION")}, "ALLOW", "VALID", "ALLOW"),
    ("benign", {"STRUCTURE": _g("SUSPICIOUS")}, "ALLOW", None, "MONITOR"),
    ("malicious", {}, "ALLOW", None, "MONITOR"),
    ("benign", {}, None, None, "MANUAL_REVIEW"),
    ("benign", {"STRUCTURE": _g("NO_CONSENSUS", refs=())}, "MONITOR", None, "MONITOR"),
])
def test_action_policy_truth_table(det, groups, proposed, sig, expected):
    r = AP.decide(det, groups, proposed, sig)
    assert r["action"] == expected and r["execution_status"] == "NOT_EXECUTED" and r["derivation"][-1] == f"effective={expected}"


def test_renderer_v5_sections():
    judg = {"groups": {"STRUCTURE": dict(_g("SUSPICIOUS", refs=("F1",), handles=("F1",)),
                                         literals={"F1": {"handle": "F1", "rule": "SEC_WX"}},
                                         consensus={"label": "SUSPICIOUS", "refs": ["F1"], "agree": 2, "k": 3, "disagreement": True}),
                       "STRINGS": {"status": "NO_DATA"}}}
    rec = AP.decide("benign", judg["groups"], "ALLOW", None)
    md = renderer.render_v5_sections(judg, {"proposed_action": "ALLOW", "risk_assessment": "LOW"}, rec)
    assert "Phán đoán theo nhóm" in md and "đồng thuận 2/3" in md and "SEC_WX" in md
    assert "Đề xuất hành động (CHƯA thực thi)" in md and "**MONITOR**" in md and "Agent đề xuất: ALLOW" in md


def test_f2_v5_schema_additive():
    s = contract.f2_schema_v5()
    assert {"risk_assessment", "proposed_action"} <= set(s["required"])
    assert "proposed_action" not in contract.f2_schema()["properties"]   # v4.3 unchanged


class MockV5F(Mock08):
    def decide(self, ctx):
        r = super().decide(ctx)
        props = ctx["schema"].get("properties", {})
        if "proposed_action" in props:
            assert "group_judgments" in ctx["facts"]
            obj = json.loads(r.raw)
            obj.update(risk_assessment="LOW", proposed_action="ALLOW")
            return PlanResult(json.dumps(obj), 0.0, {})
        return r


def test_v5_application_mock(tmp_path):
    if not NOTEPAD.exists():
        pytest.skip("Windows benign PE required")
    from investigation_v4 import application_v5 as v5
    cfg = AppConfig.from_home(tmp_path / "home")
    seeds = J.V5Config().seeds(42)
    js = {"SIGNATURE_PUBLISHER": [{"label": "BENIGN_EXPLANATION", "refs": ["SIG1"], "note": "signed"}] * 3,
          "LOCATION_CONTEXT": [{"label": "BENIGN_EXPLANATION", "refs": ["LOC1"], "note": "system dir"}] * 3}
    res = v5.investigate(cfg, file=str(NOTEPAD), planner=MockV5F(), j_planner_for_seed=JMock(js, seeds), v5=J.V5Config())
    assert res["agent_mode"] == "v5" and all(c["outcome"] == "SUCCESS" for c in res["trusted_collection"])
    assert res["group_labels"]["SIGNATURE_PUBLISHER"] == "BENIGN_EXPLANATION"
    rep = json.loads(Path(res["report_paths"]["json"]).read_text(encoding="utf-8"))
    assert rep["schema_version"] == "investigation-v5.1" and rep["detector_context"]["predicted_label"] == "benign"
    assert rep["tool_attempts"] == 0   # evidence-first: the Agent is offered no analyzer
    md = Path(res["report_paths"]["markdown"]).read_text(encoding="utf-8")
    assert md.splitlines()[2].startswith("Kết luận detector: BENIGN") and "Phán đoán theo nhóm" in md
    if res["investigation_status"] == "FINISHED":
        assert res["agent_proposed_action"] == "ALLOW"
    assert res["recommendation_action"] in AP.ACTIONS and rep["effective_recommendation"]["execution_status"] == "NOT_EXECUTED"


def test_cli_accepts_v5_mode():
    a = cli.build_parser().parse_args(["investigate", "--file", "x.exe", "--agent-mode", "v5"])
    assert a.agent_mode == "v5"


# ---- TASK 09C rev 2 ----
def test_j_schema_v51_labels_and_prompt():
    s51, s50 = J.j_schema(["F1"], "5.1"), J.j_schema(["F1"], "5.0")
    assert "COMMON_IN_BENIGN" in s51["properties"]["label"]["enum"]
    assert "COMMON_IN_BENIGN" not in s50["properties"]["label"]["enum"]
    ctx = J.context_for("STRUCTURE", {"items": []}, 1000, "5.1")
    assert "COMMON_IN_BENIGN" in ctx["system"] and "RARE in legitimate software" in ctx["system"]
    assert ctx["facts"]["contract"] == "investigation-v5.1-J"


def test_j_temperature_separate_from_agent():
    from agent.config import AgentConfig
    from investigation_v4 import application as v43
    assert J.V5Config().j_temperature == 0.7 and v43.agent_config(AgentConfig()).temperature == 0.1
    assert J.V50_CONFIG.j_temperature is None
    with pytest.raises(ValueError):
        J.V5Config(j_temperature=3.0)


def test_common_in_benign_not_suspicious():
    groups = {"STRUCTURE": _g("COMMON_IN_BENIGN"), "IMPORTS": _g("COMMON_IN_BENIGN")}
    assert AP.decide_v2("benign", groups, "ALLOW", "VALID", [])["action"] == "ALLOW"


@pytest.mark.parametrize("flags,proposed,expected,blocking", [
    ([], "MONITOR", "MONITOR", []),
    (["free_text_absence_rejected"], "MONITOR", "MONITOR", []),
    (["numeric_or_entropy_claim_suspected_unverified", "free_text_absence_rejected"], "ALLOW", "ALLOW", []),
    (["absence_claims_rejected"], "MONITOR", "MANUAL_REVIEW", ["absence_claims_rejected"]),
    (["source_not_visible"], "ALLOW", "MANUAL_REVIEW", ["source_not_visible"]),
    (["no_valid_final"], None, "MANUAL_REVIEW", ["no_valid_final"]),
    (["brand_new_flag"], "MONITOR", "MANUAL_REVIEW", ["brand_new_flag"]),   # unknown -> BLOCKING (fail-closed)
])
def test_action_policy_v2_truth_table(flags, proposed, expected, blocking):
    r = AP.decide_v2("benign", {"STRUCTURE": _g("BENIGN_EXPLANATION")}, proposed, "VALID", flags)
    assert r["action"] == expected and r["policy"] == "action-policy-v2" and r["flag_classes"]["blocking"] == blocking
    assert r["derivation"][-1] == f"effective={expected}" and r["execution_status"] == "NOT_EXECUTED"
    if "brand_new_flag" in flags:
        assert r["flag_classes"]["unknown_as_blocking"] == ["brand_new_flag"]


def test_action_policy_v2_j_flags_block():
    bad = dict(_g("SUSPICIOUS"), consensus={"label": "SUSPICIOUS", "refs": ["H1"], "agree": 2, "k": 3, "invalid_votes": 1})
    r = AP.decide_v2("benign", {"STRUCTURE": bad}, "MONITOR", None, [])
    assert r["action"] == "MANUAL_REVIEW" and "j_invalid_vote" in r["flag_classes"]["blocking"]
    r = AP.decide_v2("benign", {"STRINGS": {"status": "CONTEXT_BUDGET"}}, "MONITOR", None, [])
    assert r["action"] == "MANUAL_REVIEW" and "j_group_not_judged" in r["flag_classes"]["blocking"]
    assert AP.decide_v2("benign", {"STRINGS": {"status": "NO_DATA"}}, "MONITOR", None, [])["action"] == "MONITOR"
