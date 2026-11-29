"""TASK 09A.2 v5.2 (T0/T1 tiers, QUERY_STRINGS, BLOCK_EXECUTION_PROPOSED, action-policy-v2.1). MOCK_LLM: plumbing only."""
import json
from pathlib import Path

import pytest

from agent.planner import PlanResult
from investigation_v4 import action_policy as AP, contract, ledger, strings_query as SQ, v5_judge as J, verifier
from tests.test_task08_harness import Mock08

NOTEPAD = Path("C:/Windows/System32/notepad.exe")


def _item(n, cat, val):
    return {"id": f"S{n}", "category": cat, "encoding": "ASCII", "offset": n, "value": val, "truncated": False,
            "run_key": False, "trust_level": "UNTRUSTED_CONTENT"}


def _state(items, truncated=False):
    counts = {c: sum(i["category"] == c for i in items) for c in SQ.CATEGORIES}
    return {"evidence": [{"facet": "static.pe_strings", "status": "SUCCESS", "evidence_id": "EV-s",
                          "value": {"items": items, "category_counts": counts, "items_truncated": truncated}}]}


ITEMS = [_item(i + 1, "URL", f"http://h{i}.test/x") for i in range(10)] + [_item(11, "REGISTRY", "HKCU\\Software\\Run")]


def test_query_category_substring_and_paging():
    st = _state(ITEMS)
    r = SQ.query(st, "CATEGORY", "URL", 0)
    assert r["total_matches"] == 10 and len(r["entries"]) == 8 and r["next_page"] == 1
    assert all(e["trust_level"] == "UNTRUSTED_CONTENT" and e["handle"].startswith("S") for e in r["entries"])
    assert len(SQ.query(st, "CATEGORY", "URL", 1)["entries"]) == 2
    assert SQ.query(st, "SUBSTRING", "h3.TEST", 0)["total_matches"] == 1        # case-insensitive literal
    assert SQ.query(st, "SUBSTRING", "nothing-here", 0)["total_matches"] == 0
    for by, v, p, code in (("CATEGORY", "NOPE", 0, "STRINGS_UNKNOWN_CATEGORY"), ("SUBSTRING", "a*b", 0, "STRINGS_BAD_SUBSTRING"),
                           ("SUBSTRING", "ab", 0, "STRINGS_BAD_SUBSTRING"), ("CATEGORY", "URL", 2, "STRINGS_PAGE_OUT_OF_RANGE"),
                           ("REGEX", "x", 0, "STRINGS_BAD_QUERY")):
        with pytest.raises(SQ.StringsQueryError) as e:
            SQ.query(st, by, v, p)
        assert e.value.code == code
    with pytest.raises(SQ.StringsQueryError):
        SQ.query({"evidence": []}, "CATEGORY", "URL", 0)


def test_t0_summary_deterministic_and_bounded():
    s = SQ.summary(_state(ITEMS), 2)
    assert s["category_counts"]["URL"] == 10 and [x["handle"] for x in s["first_items_per_category"]["URL"]] == ["S1", "S2"]
    assert s == SQ.summary(_state(ITEMS), 2) and "not the whole binary" in s["note"]


def test_strings_ledger_and_absence_scope():
    log = [{"by": "CATEGORY", "value": "URL", "total_matches": 10, "handles": ["S1", "S2"]},
           {"by": "SUBSTRING", "value": "evil", "total_matches": 0, "handles": []},
           {"by": "CATEGORY", "value": "IP", "total_matches": 0, "handles": []}]
    led = SQ.ledger(log, 3, False)
    assert [e["id"] for e in led] == ["Q3", "Q4", "Q5"] and not led[0]["exhausted"] and led[1]["exhausted"]
    claims = {"absence_claims": [{"api_or_prefix": "evil.test", "scope_ref": "Q4"}, {"api_or_prefix": "URL", "scope_ref": "Q3"},
                                 {"api_or_prefix": "IP", "scope_ref": "Q5"}, {"api_or_prefix": "good", "scope_ref": "Q4"}]}
    ab = verifier.check_absence_claims(claims, led, None, strings_items=ITEMS)
    assert [a["api_or_prefix"] for a in ab["accepted"]] == ["evil.test", "IP"]
    assert {r["api_or_prefix"]: r["reason"].split(":")[0] for r in ab["rejected"]} == {"URL": "SCOPE_NOT_EXHAUSTED", "good": "OUT_OF_SCOPE"}
    assert not SQ.ledger(log, 1, True)[1]["exhausted"]   # truncated committed list -> never exhausted


def test_v52_contract_and_policy_v21():
    assert "BLOCK_EXECUTION_PROPOSED" in contract.f2_schema_v52()["properties"]["proposed_action"]["enum"]
    assert "QUARANTINE_PROPOSED" not in contract.f2_schema_v52()["properties"]["proposed_action"]["enum"]
    assert "QUARANTINE_PROPOSED" in contract.f2_schema_v5()["properties"]["proposed_action"]["enum"]   # v5.0/5.1 unchanged
    assert contract.f1_schema_v52()["properties"]["findings"]["items"]["properties"]["refs"]["items"]["pattern"].endswith("S[1-9][0-9]?)$")
    g = {"STRUCTURE": {"status": "JUDGED", "handles": ["F1"], "consensus": {"label": "SUSPICIOUS", "refs": ["F1"]}},
         "LOCATION_CONTEXT": {"status": "JUDGED", "handles": ["LOC3"], "consensus": {"label": "SUSPICIOUS", "refs": ["LOC3"]}}}
    r = AP.decide_v2("malicious", g, "BLOCK_EXECUTION_PROPOSED", None, [], version="2.1")
    assert r["action"] == "BLOCK_EXECUTION_PROPOSED" and r["policy"] == "action-policy-v2.1"
    assert AP.decide_v2("malicious", g, "QUARANTINE_PROPOSED", None, [], version="2.1")["action"] == "MANUAL_REVIEW"
    assert AP.decide_v2("malicious", g, "BLOCK_EXECUTION_PROPOSED", None, [], version="2")["action"] == "MANUAL_REVIEW"
    assert AP.decide_v2("malicious", g, "QUARANTINE_PROPOSED", None, [], version="2")["action"] == "QUARANTINE_PROPOSED"
    one = {"STRUCTURE": g["STRUCTURE"]}
    assert AP.decide_v2("malicious", one, "BLOCK_EXECUTION_PROPOSED", None, [], version="2.1")["action"] == "MANUAL_REVIEW"
    assert J.V52_CONFIG.version == "investigation-v5.2-config-4" and J.V52_CONFIG.j_contract == "5.2"


def test_groups_view_tiered_uses_summary_plus_retrieved():
    v = J.groups_view(_state(ITEMS), {"first_n": 1, "viewed_strings": {"S7": SQ.view(ITEMS[6])}, "viewed_imports": {}})
    assert [i["handle"] for i in v["STRINGS"]["items"]] == ["S1", "S7", "S11"]


class MockV52(Mock08):
    """Action turns: one QUERY_STRINGS then ANSWER; F2 proposes BLOCK_EXECUTION_PROPOSED."""
    def __init__(self):
        super().__init__()
        self.queried = False

    def decide(self, ctx):
        props = ctx["schema"].get("properties", {})
        if not ctx["finalization_stage"]:
            names = [b["properties"]["action"].get("const") for b in ctx["schema"]["oneOf"]]
            assert "RUN_ANALYZER" not in names
            if "QUERY_STRINGS" in names and not self.queried:
                self.queried = True
                assert "strings_summary" in ctx["facts"]
                return PlanResult(json.dumps({"analysis": "s", "action": "QUERY_STRINGS", "by": "CATEGORY", "value": "URL",
                                              "page": 0}), 0.0, {})
            return PlanResult(json.dumps({"analysis": "done", "action": "ANSWER"}), 0.0, {})
        r = super().decide(ctx)
        if "proposed_action" in props:
            assert "group_judgments" in ctx["facts"]
            obj = json.loads(r.raw)
            obj.update(risk_assessment="HIGH", proposed_action="BLOCK_EXECUTION_PROPOSED")
            return PlanResult(json.dumps(obj), 0.0, {})
        return r


def test_v52_application_mock(tmp_path):
    if not NOTEPAD.exists():
        pytest.skip("Windows benign PE required")
    from dacn.config import AppConfig
    from investigation_v4 import application_v5 as v5
    from tests.test_task09c_v5 import JMock
    seeds = J.V52_CONFIG.seeds(42)
    js = {"LOCATION_CONTEXT": [{"label": "BENIGN_EXPLANATION", "refs": ["LOC1"], "note": "system dir"}] * 3}
    cfg = AppConfig.from_home(tmp_path / "home")
    res = v5.investigate(cfg, file=str(NOTEPAD), planner=MockV52(), j_planner_for_seed=JMock(js, seeds))
    rep = json.loads(Path(res["report_paths"]["json"]).read_text(encoding="utf-8"))
    assert rep["schema_version"] == "investigation-v5.2" and rep["tool_attempts"] == 0
    assert all("latency_s" in c for c in rep["trusted_collection"]) and rep["slm_turn_latency_s"]
    assert any(t.get("strings_query_result") for t in rep["turns"])
    assert rep["trusted_metadata"]["strings_ledger"] and rep["j_latency_s"] is not None
    rec = rep["effective_recommendation"]
    assert rec["policy"] == "action-policy-v2.1" and rec["agent_proposed_action"] == "BLOCK_EXECUTION_PROPOSED"
    assert rec["action"] == "MANUAL_REVIEW" and rec["execution_status"] == "NOT_EXECUTED"   # < 2 grounded SUSPICIOUS


def test_t0_summary_context_budget_bounded():
    many = [_item(i + 1, SQ.CATEGORIES[i % 7], "x" * 150 + str(i)) for i in range(64)]
    s = SQ.summary(_state(many, truncated=True), 2)
    assert sum(len(v) for v in s["first_items_per_category"].values()) <= 2 * len(SQ.CATEGORIES)
    assert len(json.dumps(s)) < 2 * len(SQ.CATEGORIES) * 300 + 1000 and s["list_truncated"] is True   # <= 14 items x (160 chars + keys)
    v = J.groups_view(_state(many), {"first_n": 2, "viewed_strings": {}, "viewed_imports": {}})
    assert len(json.dumps(v["STRINGS"])) < J.V52_CONFIG.max_group_chars
