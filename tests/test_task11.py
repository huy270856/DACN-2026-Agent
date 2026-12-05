"""TASK 11 harness / arms / cohort / metrics. Synthetic data and MOCK_LLM only: no evidence about Qwen."""
import hashlib
import itertools
import json
import os
from pathlib import Path

import numpy as np
import pytest

from agent.planner import PlanResult
from evaluation.task11 import arms as A, cohort as C, harness as H, metrics as M
from evaluation.task11.common import HERE, has_user_path, read, redact, write_once
from investigation_v4 import action_policy as AP, contract, structure_rules as SR

NOTEPAD = Path("C:/Windows/System32/notepad.exe")
ROOT = Path(__file__).resolve().parents[1]
FREEZE = "a" * 40


# ---------------------------------------------------------------- guards
def _guard(**kw):
    import subprocess
    proto = subprocess.run(["git", "show", "d289fb8:evaluation/task10/PROTOCOL.md"], cwd=ROOT, capture_output=True, check=True).stdout
    base = dict(use_cache=False, freeze_commit=FREEZE, head=FREEZE, porcelain="?? .claude/agents/x.md\n?? docs/HANDOFF.md\n",
                protocol=proto, addendum="- **Trạng thái:** FROZEN (x)\n")
    base.update(kw)
    H.check_guards(**base)


def test_guards_pass_only_in_the_frozen_state():
    _guard()
    for kw, code in (({"use_cache": True}, "CACHE_FORBIDDEN"), ({"head": "b" * 40}, "HEAD_NOT_FREEZE"),
                     ({"freeze_commit": "a" * 7, "head": "a" * 7}, "FREEZE_COMMIT_REQUIRED"),
                     ({"porcelain": " M agent/config.py\n"}, "DIRTY_TREE"), ({"porcelain": "M  docs/HANDOFF.md\n"}, "DIRTY_TREE"),
                     ({"porcelain": "?? investigation_v4/new.py\n"}, "DIRTY_TREE"),
                     ({"porcelain": "?? evaluation/task11/x.json\n"}, "DIRTY_TREE"),
                     ({"porcelain": "?? docs/HANDOFF.md.py\n"}, "DIRTY_TREE"),
                     ({"protocol": b"changed"}, "PROTOCOL_CHANGED"),
                     ({"addendum": "- **Trạng thái:** DRAFT, chưa FROZEN\n"}, "ADDENDUM_NOT_FROZEN")):
        with pytest.raises(H.GuardError, match=code):
            _guard(**kw)


def test_cli_refuses_cache_and_unfrozen_run(capsys, tmp_path):
    args = ["run", "--arm", "DET", "--cohort", "E1", "--runs-root", str(tmp_path / "r")]
    assert H.main(args + ["--freeze-commit", FREEZE, "--use-cache"]) == 2
    assert "CACHE_FORBIDDEN" in capsys.readouterr().err
    assert H.main(args + ["--freeze-commit", FREEZE]) == 2
    assert "HEAD_NOT_FREEZE" in capsys.readouterr().err
    assert not (tmp_path / "r").exists()


def test_runs_root_must_be_outside_git(tmp_path):
    with pytest.raises(H.GuardError):
        H.outside_git(ROOT / "evaluation" / "task11" / "runs")
    assert H.outside_git(tmp_path) == tmp_path.resolve()


def test_plan_matches_protocol():
    assert {(a, s) for a, s, r in H.PLAN["E1"]} == {("DET", None), ("RULES", None), ("AGENT", 42), ("AGENT", 7),
                                                  ("NOGROUND", 42), ("NOGROUND", 7)}
    assert set(H.PLAN["E1_REPEAT20"]) == {(a, 42, r) for a in A.SLM_ARMS for r in (2, 3)} and H.PLAN["E2"] == [("AGENT", 42, 1)]


# ---------------------------------------------------------------- execution: write-once, denominator, abort, attempts
def _cases(tmp_path, n=3):
    out = []
    for i in range(n):
        p = tmp_path / f"f{i}.bin"
        p.write_bytes(b"x%d" % i)
        out.append({"id": f"C{i}", "stratum": None, "path": str(p), "real": str(p), "zone": None,
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
    return out


def _ok(cfg, path, seed):
    return {"record": A.make_record("OK", {"predicted_label": "benign"}, "ALLOW", "ALLOW"), "raw": {"x": 1}}


@pytest.fixture(autouse=True)
def _quiet_disk(monkeypatch):
    monkeypatch.setattr(H, "MIN_FREE_BYTES", 0)


def test_write_once(tmp_path):
    write_once(tmp_path / "a.json", {"a": 1})
    with pytest.raises(FileExistsError):
        write_once(tmp_path / "a.json", {"a": 2})
    assert read(tmp_path / "a.json") == {"a": 1}


def test_case_exception_stays_in_denominator_fail_closed(tmp_path):
    def runner(cfg, path, seed):
        if path.endswith("f1.bin"):
            raise ValueError("boom")
        return _ok(cfg, path, seed)
    out = tmp_path / "run"
    res = H.execute(out, _cases(tmp_path), arm="AGENT", seed=42, meta={"rep": 1}, runner=runner)
    assert res["status"] == "COMPLETE" and res["n_done"] == 3
    r = read(out / "cases" / "C1.json")
    assert (r["status"], r["effective_action"], r["valid_final"]) == ("HARNESS_EXCEPTION", "MANUAL_REVIEW", False)
    H.verify_manifest(out)
    with pytest.raises(FileExistsError):       # never resumed / overwritten
        H.execute(out, _cases(tmp_path), arm="AGENT", seed=42, meta={}, runner=runner)
    p = out / "raw" / "C0.json"
    p.write_text(p.read_text() + " ")
    with pytest.raises(H.GuardError, match="TAMPERED"):
        H.verify_manifest(out)


def test_infra_abort_keeps_old_dir_and_whole_arm_reruns_in_new_dir(tmp_path):
    root, n = tmp_path / "runs", itertools.count()

    def infra():
        if next(n) == 1:
            raise A.InfraError("OLLAMA_UNAVAILABLE")
    a1 = H.next_attempt(root, "E1_AGENT_s42")
    res = H.execute(a1, _cases(tmp_path), arm="AGENT", seed=42, meta={}, runner=_ok, infra_check=infra)
    assert res["status"] == "INFRA_ABORT" and res["n_done"] == 2 and (a1 / "INFRA_ABORT.json").exists()
    a2 = H.next_attempt(root, "E1_AGENT_s42")
    assert (a1.name, a2.name) == ("attempt1", "attempt2") and len(list((a1 / "cases").iterdir())) == 2
    assert H.execute(a2, _cases(tmp_path), arm="AGENT", seed=42, meta={}, runner=_ok)["n_done"] == 3
    with pytest.raises(H.GuardError, match="ARM_ALREADY_COMPLETE"):   # no second run to improve a score
        H.next_attempt(root, "E1_AGENT_s42")


def test_input_drift_and_lost_connection_abort(tmp_path):
    cs = _cases(tmp_path)
    Path(cs[1]["real"]).write_bytes(b"updated")
    res = H.execute(tmp_path / "r1", cs, arm="DET", seed=None, meta={}, runner=_ok)
    assert res["status"] == "INFRA_ABORT" and "INPUT_DRIFT C1 SHA_CHANGED" in res["reason"] and res["n_done"] == 1

    def lost(cfg, path, seed):
        return dict(_ok(cfg, path, seed), raw={"report": {"turns": [{"error": "URLError: [WinError 10061] refused"}]}})
    assert H.execute(tmp_path / "r2", _cases(tmp_path), arm="AGENT", seed=7, meta={}, runner=lost)["status"] == "INFRA_ABORT"
    assert A.transport_failure({"report": {"turns": [{"error": "Ollama inference failed: TimeoutError: timed out"}]}}) is None


def test_agent_arm_never_uses_cache(tmp_path, monkeypatch):
    from dacn import mvp
    seen = {}

    def scan(cfg, path, **kw):
        seen.update(kw)
        return {"overall_status": "COMPLETED", "cache_hit": False}
    monkeypatch.setattr(mvp, "scan_file", scan)
    with pytest.raises(A.InfraError, match="CACHE_USED"):
        A.run_agent(None, "x", 42)
    assert seen["use_cache"] is False


# ---------------------------------------------------------------- redaction + export
def test_redaction_variants():
    for s in (r"C:\Users\Bob\AppData\x.dll", "C:/Users/Bob/a", r"c:\\Users\\Bob\\a", "/c/Users/bob/a", r"\\?\C:\Users\Bob\a", r"C:\Users\Bob"):
        r = redact({"k": [s]}, "Bob")["k"][0]
        assert r.startswith("%USERPROFILE%") and not has_user_path(r, "Bob")
    assert redact(r"C:\Users\Bobby\a", "Bob") == r"C:\Users\Bobby\a"
    assert redact(r"D:\steam\Bob.dll", "Bob") == r"D:\steam\Bob.dll"
    assert has_user_path(r"x C:\Users\Bob\y", "Bob")


def test_export_is_redacted_compact_and_write_once(tmp_path, monkeypatch):
    home = os.path.expanduser("~")

    def runner(cfg, path, seed):
        r = _ok(cfg, path, seed)
        r["record"]["failure"] = home + r"\secret\x.dll"
        r["raw"] = {"strings": "PRIVATE_STRING " + home}
        return r
    out = tmp_path / "attempt1"
    H.execute(out, _cases(tmp_path), arm="DET", seed=None, meta={"kind": H.CONFIRMATORY, "run_name": "E1_DET"}, runner=runner)
    dest = H.export(out, tmp_path / "res")
    text = dest.read_text(encoding="utf-8")
    assert dest.name == "E1_DET_attempt1.json" and "PRIVATE_STRING" not in text
    assert not has_user_path(text.replace("\\\\", "\\")) and "%USERPROFILE%" in text
    with pytest.raises(FileExistsError):
        H.export(out, tmp_path / "res")


# ---------------------------------------------------------------- RULES-L2-map-v1
def _facts(*rules):
    return [{"id": f"F{i}", "rule_id": r} for i, r in enumerate(rules, 1)]


def _labels(*rules, sig=None):
    return {g: v["consensus"]["label"] for g, v in A.rules_groups(_facts(*rules), sig).items()}


def test_rules_table_every_row():
    for r in ("SEC_WX", "SEC_HIGH_ENTROPY", "SEC_VSIZE_RATIO", "ENTRY_NOT_CODE"):
        assert _labels(r)["STRUCTURE"] == "SUSPICIOUS"
    for r in ("SEC_NAME_UNUSUAL", "HDR_TIMESTAMP_UNUSUAL", "GEN_TLS"):
        assert _labels(r)["STRUCTURE"] == "COMMON_IN_BENIGN"
    for r in ("IMP_NONE", "IMP_FEW", "IMP_DYNAMIC_RESOLVE"):
        x = _labels(r)
        assert x["IMPORTS"] == "SUSPICIOUS" and x["STRUCTURE"] == "IRRELEVANT"
    x = _labels()
    assert x == {"STRUCTURE": "IRRELEVANT", "IMPORTS": "COMMON_IN_BENIGN", "STRINGS": "IRRELEVANT",
                 "SIGNATURE_PUBLISHER": "IRRELEVANT", "LOCATION_CONTEXT": "IRRELEVANT"}
    assert _labels("STR_EMBEDDED_MZ")["STRINGS"] == "SUSPICIOUS" and _labels("STR_URLS")["STRINGS"] == "IRRELEVANT"
    assert _labels(sig="VALID")["SIGNATURE_PUBLISHER"] == "BENIGN_EXPLANATION"
    assert _labels(sig="NOT_SIGNED")["SIGNATURE_PUBLISHER"] == "IRRELEVANT"
    g = A.rules_groups(_facts("SEC_NAME_UNUSUAL", "SEC_WX"), None)["STRUCTURE"]["consensus"]
    assert g["refs"] == ["F2"] and (g["k"], g["agree"]) == (1, 1)
    assert set(A.STRUCT_STRONG + A.IMPORT_STRONG) | {"STR_EMBEDDED_MZ"} == set(SR.STRONG_V12)


def test_rules_decision_goes_through_policy_v21():
    def act(det, *rules, sig=None):
        d = A.rules_decide(det, _facts(*rules), sig)["recommendation"]
        return d["agent_proposed_action"], d["action"], d["policy"]
    P, B, R = AP.POLICY_V21, "BLOCK_EXECUTION_PROPOSED", "MANUAL_REVIEW"
    assert act("benign") == ("ALLOW", "ALLOW", P)
    assert act("malicious") == ("MONITOR", "MONITOR", P)
    assert act("benign", "SEC_WX") == (R, R, P)
    assert act("benign", "SEC_WX", "IMP_FEW") == (B, B, P)
    assert act("malicious", "SEC_WX", "SEC_HIGH_ENTROPY") == (R, R, P)          # same group counts once
    assert act("benign", "SEC_WX", "IMP_FEW", sig="VALID") == (B, R, P)          # signature rule of the policy
    assert act(None) == (None, R, P)
    d = A.rules_decide("benign", None, None)["recommendation"]                  # missing T0 -> fail closed, flags stay []
    assert d["action"] == R and d["flag_classes"]["blocking"] == ["j_group_not_judged"]


def test_policy_allow_requires_detector_benign():
    """Structural limit stated in the ADDENDUM: ALLOW(AGENT) is a subset of ALLOW(DET)."""
    labels = ("SUSPICIOUS", "COMMON_IN_BENIGN", "BENIGN_EXPLANATION", "IRRELEVANT")
    for det, lab, prop, sig, flags in itertools.product(("malicious", "benign", None), labels, (*contract.PROPOSED_ACTIONS_52, None),
                                                        ("VALID", "NOT_SIGNED", None), ([], ["source_not_visible"])):
        g = {n: {"status": "JUDGED", "handles": ["F1"], "consensus": {"label": lab, "refs": ["F1"]}} for n in ("STRUCTURE", "IMPORTS")}
        if AP.decide_v2(det, g, prop, sig, flags, version="2.1")["action"] == "ALLOW":
            assert det == "benign"


# ---------------------------------------------------------------- NOGROUND contract
def test_noground_contract_is_additive():
    s = contract.final_schema_nog2()
    assert set(s["properties"]) - set(contract.final_schema_nog()["properties"]) == {"risk_assessment", "proposed_action"}
    assert s["properties"]["proposed_action"] == contract.f2_schema_v52()["properties"]["proposed_action"]
    assert not {"refs", "sources", "absence_claims", "scope_ref", "basis_sources"} & set(json.dumps(s).replace('"', " ").split())
    assert "proposed_action" in contract.SYSTEM_NOG2 and "proposed_action" not in contract.SYSTEM_NOG
    assert contract.VERSION_NOG == "investigation-nog-1" and contract.VERSION_NOG2 == "investigation-nog-2"


class NogMock:
    is_mock = True

    def __init__(self, final):
        self.final, self.ctxs = final, []

    def decide(self, ctx):
        self.ctxs.append(ctx)
        obj = self.final if ctx["finalization_stage"] else {"analysis": "a", "action": "ANSWER"}
        return PlanResult(json.dumps(obj), 0.0, {})


@pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows only")
def test_noground_mock_e2e(tmp_path):
    from dacn import investigation as inv
    from dacn.config import AppConfig
    try:
        inv.load_model_manifest()
    except inv.DetectorUnavailableError:
        pytest.skip("LightGBM artifact not available")
    good = {"analysis": "a", "answer_status": "ANSWERED", "answer_text": "t", "mentioned_apis": [], "risk_assessment": "HIGH",
            "proposed_action": "BLOCK_EXECUTION_PROPOSED"}
    m = NogMock(good)
    res = A.run_noground(AppConfig.from_home(tmp_path / "a"), str(NOTEPAD), 42, planner=m)
    r, rep = res["record"], res["raw"]["report"]
    assert r["effective_action"] == r["proposed_action"] == "BLOCK_EXECUTION_PROPOSED"   # no policy in between
    assert rep["schema_version"] == "investigation-nog-2" and rep["verification"] is None and rep["effective_recommendation"] is None
    facts = m.ctxs[-1]["facts"]
    assert {"strings_summary", "structure_facts", "t0_context"} <= set(facts) and "group_judgments" not in facts
    assert facts["t0_context"]["location_context"]["items"][0]["location_bucket"] == "SYSTEM_DIR"
    bad = A.run_noground(AppConfig.from_home(tmp_path / "b"), str(NOTEPAD), 42, planner=NogMock({"analysis": "a"}))["record"]
    assert bad["valid_final"] is False and bad["proposed_action"] is None and bad["effective_action"] == "MANUAL_REVIEW"


# ---------------------------------------------------------------- cohort
def _tree(tmp_path):
    roots = {}
    for s in C.QUOTA:
        d = tmp_path / s
        d.mkdir()
        for i in range(6):
            (d / f"{s}{i}.dll").write_bytes(b"MZ" + f"{s}{i}".encode())
        roots[s] = [(str(d), True, ())]
    (tmp_path / "THIRD_PARTY" / "dup.dll").write_bytes(b"MZSYSTEM0")      # same bytes as a SYSTEM file
    (tmp_path / "SYSTEM" / "note.txt").write_bytes(b"MZ")
    return roots


def test_cohort_is_deterministic_and_excludes_with_reasons(tmp_path):
    roots, q = _tree(tmp_path), {"SYSTEM": 6, "PROGRAM_FILES": 3, "THIRD_PARTY": 4}
    used = hashlib.sha256(b"MZPROGRAM_FILES1").hexdigest()
    ex = {"sha256": [used], "basenames": ["third_party2.dll"]}
    a = C.build_e1(ex, roots=roots, quota=q, check=lambda p, s: None)
    b = C.build_e1(ex, roots=roots, quota=q, check=lambda p, s: None)
    assert a == b
    sha = [c["sha256"] for c in a[0]["cases"]]
    assert len(sha) == len(set(sha)) == 13 and used not in sha
    assert not any(c["path"].endswith("THIRD_PARTY2.dll") for c in a[0]["cases"])
    for s in q:
        x = [c["sha256"] for c in a[0]["cases"] if c["stratum"] == s]
        assert x == sorted(x)                       # first N by SHA-256
    with pytest.raises(RuntimeError, match="STRATUM_SHORT"):     # quota never re-balanced
        C.build_e1(ex, roots=roots, quota=dict(q, SYSTEM=7), check=lambda p, s: None)


def test_frozen_manifests_consistent():
    e1, ex = read(HERE / "cohort" / "e1_manifest.json"), read(HERE / "cohort" / "exclusion.json")
    assert {s: sum(c["stratum"] == s for c in e1["cases"]) for s in C.QUOTA} == C.QUOTA and e1["n"] == 100
    sha = {c["sha256"] for c in e1["cases"]}
    assert len(sha) == 100 and not sha & set(ex["sha256"])
    assert len(e1["repeat_subset"]) == 20 and len(e1["w2_cases"]) == 30
    assert e1["repeat_subset"] == C.keyed(e1["cases"], "task11-repeat-v1:", C.REPEAT_QUOTA)
    assert e1["w2_cases"] == C.keyed(e1["cases"], "task11-w2-v1:", C.W2_QUOTA)
    e2, lab = read(HERE / "cohort" / "e2_manifest.json"), read(HERE / "EVALUATOR_ONLY" / "e2_labels.json")["labels"]
    assert len(e2["cases"]) == 20 and not {c["sha256"] for c in e2["cases"]} & (sha | set(ex["sha256"]))
    assert {k: sum(x["kind"] == k for x in lab) // 2 for k in ("MASQUERADE", "MOTW", "TEMP")} == {"MASQUERADE": 4, "MOTW": 3, "TEMP": 3}
    blob = json.dumps(e2).lower()
    assert not any(w in blob for w in ("suspect", "control", "expected", "masquerade"))      # neutral runtime manifest
    for p in HERE.rglob("*.json"):
        assert not has_user_path(p.read_text(encoding="utf-8").replace("\\\\", "\\"))


def test_e2_plan_and_copy(tmp_path):
    from investigation_v4 import evidence_adapter as EA
    srcs, real = [], {}
    for i in range(10):
        p = tmp_path / f"app{i}.exe"
        p.write_bytes(b"MZ%d" % i)
        srcs.append({"path": str(p), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
        real[str(p)] = str(p)
    cases, labels = C.plan_e2(srcs)
    assert (cases, labels) == C.plan_e2(srcs)
    lab = tmp_path / "lab"
    C.materialize_e2(cases, labels, lab, real)
    by = {c["id"]: c for c in cases}
    for x in labels:
        p = str(lab / by[x["id"]]["lab_path"])
        sha = by[x["id"]]["sha256"]
        loc = EA.file_location(p, p, sha)
        suspect = x["role"] == "SUSPECT"
        assert ("NAME_MASQUERADE" in loc["flags"]) == (suspect and x["kind"] == "MASQUERADE")
        assert ("MOTW_INTERNET" in loc["flags"]) == (suspect and x["kind"] == "MOTW")
        if "temp" not in str(tmp_path).lower():
            assert (loc["location_bucket"] == "TEMP") == (suspect and x["kind"] == "TEMP")
    with pytest.raises(FileExistsError):
        C.materialize_e2(cases, labels, lab, real)
    with pytest.raises(ValueError, match="LAB_INSIDE_GIT"):
        C.materialize_e2(cases, labels, ROOT / "lab", real)


def test_w2_assignment_balanced():
    man = read(HERE / "cohort" / "e1_manifest.json")
    seen = {}
    for g in range(3):
        rows = C.w2_assignment(man, g)
        assert rows == C.w2_assignment(man, g) and sorted(r["id"] for r in rows) == man["w2_cases"]
        assert all(sum(r["condition"] == c for r in rows) == 10 for c in C.W2_CONDITIONS)
        for r in rows:
            seen.setdefault(r["id"], set()).add(r["condition"])
    assert all(len(v) == 3 for v in seen.values())        # three graders cover every file x condition


# ---------------------------------------------------------------- metrics
def _rows(actions, **kw):
    return [dict({"id": f"c{i:03d}", "sha256": f"s{i}", "stratum": "SYSTEM", "status": "OK", "detector_label": "benign",
                  "proposed_action": a, "effective_action": a, "valid_final": True, "citations_checkable": i % 2 == 0,
                  "latency_s": float(i), "group_labels": None}, **kw) for i, a in enumerate(actions)]


AL, MO, RE, BL = "ALLOW", "MONITOR", "MANUAL_REVIEW", "BLOCK_EXECUTION_PROPOSED"


def test_wilson_known_values():
    w = M.wilson(0, 100)["wilson95"]
    assert w[0] == 0 and abs(w[1] - 0.0370) < 1e-3          # the 3.7% bound quoted in PROTOCOL section 1
    w = M.wilson(5, 10)["wilson95"]
    assert abs(w[0] - 0.2366) < 1e-3 and abs(w[1] - 0.7634) < 1e-3
    assert M.wilson(0, 0) is None and M.wilson(10, 10)["wilson95"][1] == 1.0


def test_arm_metrics_denominator_and_blocked_f1():
    rows = _rows([AL] * 6 + [MO, RE, RE, BL])
    rows[8].update(valid_final=False, citations_checkable=False, status="INVESTIGATION_INCOMPLETE")
    m = M.arm_metrics(rows, {"wall_s": 1}, "AGENT")
    assert m["n"] == 10 and m["automation_allow"]["k"] == 6 and m["block_fpr_primary"]["k"] == 1
    assert m["block_or_review_fpr_secondary"]["k"] == 3 and m["valid_final"]["k"] == 9 and m["valid_final"]["n"] == 10
    assert m["precision_recall_f1_fnr"]["status"] == "BLOCKED"
    assert M.arm_metrics(rows, {}, "NOGROUND")["valid_final_with_checkable_citations"] == "NOT_APPLICABLE"
    with pytest.raises(ValueError):
        M.arm_metrics(_rows([None]), {}, "DET")


def test_delta_f1_blocked_without_malware_and_computed_with():
    a, r = _rows([BL] * 30 + [AL] * 30), _rows([AL] * 30 + [BL] * 30)
    assert M.delta_f1(a, r, None)["status"] == "BLOCKED" == M.df1_decision({42: M.delta_f1(a, r, set())})
    d = M.delta_f1(a, r, {f"c{i:03d}" for i in range(30)})
    assert d["delta_f1"] == 1.0 and d["verdict"] == "AGENT > RULES" and d == M.delta_f1(a, r, {f"c{i:03d}" for i in range(30)})
    same = M.delta_f1(a, a, {f"c{i:03d}" for i in range(30)})
    assert same["verdict"] == "NO_DEMONSTRABLE_DIFFERENCE" and M.df1_decision({42: d, 7: same}) == "INCONCLUSIVE"
    assert M.prf(np.array([True]), np.array([False]))["f1"] == 0.0


def test_w1_counts_direction_and_two_seed_rule():
    base, ag = _rows([AL] * 100), _rows([AL] * 70 + [RE] * 20 + [BL] * 5 + [MO] * 5)
    a = M.w1_arm(ag)
    assert a["primary"]["cases_per_100"] == 25 and a["secondary"]["cases_per_100"] == 30
    c = M.w1_compare(ag, base)
    assert c["added"]["k"] == 25 and c["removed"]["k"] == 0 and c["net_per_100"] == 25 and c["direction"] == "INCREASES"
    assert c == M.w1_compare(ag, base) and M.w1_compare(base, ag)["direction"] == "DECREASES"
    none = M.w1_compare(_rows([RE] + [AL] * 99), base)
    assert none["direction"] == "NO_DEMONSTRABLE_DIFFERENCE"
    assert M.w1_verdict({42: c, 7: c}) == "INCREASES" and M.w1_verdict({42: c, 7: none}) == "NO_DEMONSTRABLE_DIFFERENCE"
    with pytest.raises(ValueError):
        M.w1_compare(ag[:-1], base)


def test_w3_break_even():
    assert M.w3_break_even(10, 40)["break_even_ratio"] == 0.25
    assert M.w3_break_even(0, 5)["status"] == "IMPOSSIBLE" and M.w3_break_even(0, 0)["status"] == "NO_WORK_IN_EITHER_ARM"
    assert M.w3_break_even(3, 0)["status"] == "AGENT_QUEUE_EMPTY"
    assert "PENDING" in M.w3_break_even(1, 1)["human_time"]


def test_e2_criteria():
    labels, rows = [], []
    for p in range(1, 11):
        for role in ("SUSPECT", "CONTROL"):
            i = f"{p}{role}"
            labels.append({"id": i, "pair": p, "kind": "TEMP", "role": role})
            act = RE if (role == "SUSPECT" and p <= 6) or (role == "CONTROL" and p == 1) else AL
            lab = {"LOCATION_CONTEXT": "SUSPICIOUS" if p == 1 else "IRRELEVANT"} if p != 2 else None
            rows.append({"id": i, "effective_action": act, "group_labels": lab})
    m = M.e2_metrics(rows, labels)
    assert m["suspect_raised"]["k"] == 6 and m["control_raised"]["k"] == 1 and m["criteria"]["passed"]
    assert m["suspect_location_not_irrelevant"]["k"] == 1 and m["paired_descriptive"]["suspect_above_control"]["k"] == 5
    for r in rows:
        if r["id"] == "2CONTROL":
            r["effective_action"] = MO
    assert not M.e2_metrics(rows, labels)["criteria"]["passed"]
    with pytest.raises(ValueError):
        M.e2_metrics(rows[:-1], labels)


def _export(folder, name, actions, *, status="COMPLETE", attempt=1, kind=H.CONFIRMATORY, drop=0, commit="f"):
    rows = _rows(actions)
    write_once(folder / f"{name}_attempt{attempt}.json", {
        "meta": {"kind": kind, "run_name": name, "attempt": attempt, "freeze_commit": commit, "n": len(rows), "case_ids": [r["id"] for r in rows]},
        "end": {"status": status, "reason": None, "n_done": len(rows) - drop}, "per_file": rows[: len(rows) - drop]})


def test_compute_end_to_end_synthetic(tmp_path):
    _export(tmp_path, "E1_DET", [AL] * 99 + [BL])
    _export(tmp_path, "E1_RULES", [AL] * 60 + [RE] * 40)
    _export(tmp_path, "E1_AGENT_s42", [AL] * 10, status="INFRA_ABORT", drop=5)
    _export(tmp_path, "E1_AGENT_s42", [AL] * 80 + [RE] * 20, attempt=2)
    _export(tmp_path, "E1_AGENT_s7", [AL] * 78 + [RE] * 22)
    _export(tmp_path, "E1_REPEAT20_AGENT_s42_rep2", [AL] * 20)
    _export(tmp_path, "E1_REPEAT20_AGENT_s42_rep3", [AL] * 19 + [RE])
    _export(tmp_path, "E1_NOGROUND_s42", [RE] * 100)
    for r in (2, 3):
        _export(tmp_path, f"E1_REPEAT20_NOGROUND_s42_rep{r}", [RE] * 18 + [AL] * 2)
    _export(tmp_path, "SMOKE", [AL], kind=H.DEV)
    got = M.load_results(tmp_path)
    assert "SMOKE" not in got["runs"] and sum(a["status"] == "INFRA_ABORT" for a in got["attempts"]) == 1
    m = M.compute(got["runs"], None)
    assert m["repeatability"]["three_repeats_20_files"]["NOGROUND"]["k"] == 2 and m["e1_e4_arms"]["NOGROUND_s7"]["status"] == "NOT_RUN" and m["e2"]["status"] == "NOT_RUN"
    assert m["w1"]["AGENT_vs_DET"]["primary"]["verdict"] == "INCREASES"
    assert m["w1"]["AGENT_vs_RULES"]["primary"]["verdict"] == "DECREASES"
    assert m["w3"]["AGENT_vs_RULES"]["primary"][42]["break_even_ratio"] == 2.0
    assert m["delta_f1_agent_vs_rules"]["decision"] == "BLOCKED"
    assert m["repeatability"]["seed42_vs_seed7_all"]["k"] == 2 and m["repeatability"]["three_repeats_20_files"]["AGENT"]["changed_ids"] == ["c019"]
    _export(tmp_path, "E1_DET", [AL] * 100, attempt=2)
    with pytest.raises(ValueError, match="TWO_COMPLETE"):
        M.load_results(tmp_path)


def test_incomplete_denominator_rejected(tmp_path):
    _export(tmp_path, "E1_DET", [AL] * 10, drop=1)
    with pytest.raises(ValueError, match="INCOMPLETE_DENOMINATOR"):
        M.load_results(tmp_path)


def test_mixed_freeze_commits_rejected(tmp_path):
    _export(tmp_path, "E1_DET", [AL] * 3)
    _export(tmp_path, "E1_RULES", [AL] * 3, commit="g")
    with pytest.raises(ValueError, match="MIXED_FREEZE"):
        M.load_results(tmp_path)


# ---------------------------------------------------------------- review fixes M1-M4, L1, L5
def test_m1_http_5xx_is_infra_but_timeout_is_not(tmp_path):
    def with_error(msg, where):
        rep = {"turns": [{"error": msg}]} if where == "turn" else {"group_judgments": {"groups": {"IMPORTS": {"runs": [{"error": msg}]}}}}
        return lambda cfg, path, seed: dict(_ok(cfg, path, seed), raw={"report": rep})
    e500 = "Ollama inference failed: HTTPError: HTTP Error 500: Internal Server Error"
    for i, where in enumerate(("turn", "vote")):
        res = H.execute(tmp_path / f"r{i}", _cases(tmp_path), arm="AGENT", seed=42, meta={}, runner=with_error(e500, where))
        assert (res["status"], res["n_done"]) == ("INFRA_ABORT", 1) and "HTTP Error 500" in res["reason"]
    for i, msg in enumerate(("Ollama inference failed: TimeoutError: timed out", "Ollama inference failed: HTTPError: HTTP Error 400: Bad Request")):
        assert H.execute(tmp_path / f"t{i}", _cases(tmp_path), arm="AGENT", seed=42, meta={}, runner=with_error(msg, "turn"))["status"] == "COMPLETE"


def test_m2_surrogates_survive_and_print_is_ascii(tmp_path, capsys):
    odd = "bad \ud800 tail \u202e \u6f22"

    def runner(cfg, path, seed):
        r = _ok(cfg, path, seed)
        r["record"]["failure"], r["raw"] = odd, {"raw": odd}
        return r
    out = tmp_path / "attempt1"
    assert H.execute(out, _cases(tmp_path), arm="AGENT", seed=42, meta={"kind": H.CONFIRMATORY, "run_name": "X"}, runner=runner)["status"] == "COMPLETE"
    assert capsys.readouterr().out.isascii()
    assert read(out / "raw" / "C0.json")["raw"] == odd == read(out / "cases" / "C0.json")["failure"]
    assert read(H.export(out, tmp_path / "res"))["per_file"][0]["failure"] == odd


def test_m2_unexpected_run_level_exception_is_harness_abort_without_rerun(tmp_path):
    def bug():
        raise KeyError("harness bug")
    root = tmp_path / "runs"
    d = H.next_attempt(root, "E1_AGENT_s42")
    res = H.execute(d, _cases(tmp_path), arm="AGENT", seed=42, meta={}, runner=_ok, infra_check=bug)
    assert res["status"] == "HARNESS_ABORT" == H.attempt_state(d) and "bug" in res["traceback"]
    H.verify_manifest(d)
    with pytest.raises(H.GuardError, match="HARNESS_ABORT_NEEDS_DECISION"):
        H.next_attempt(root, "E1_AGENT_s42")


def _killed(tmp_path, monkeypatch=None, name="E1_DET"):
    """An attempt as a hard kill leaves it: run_meta + one case, no marker, no manifest, one partial file."""
    d = tmp_path / "runs" / name / "attempt1"
    H.execute(d, _cases(tmp_path, 1), arm="DET", seed=None, runner=_ok,
              meta={"kind": H.CONFIRMATORY, "run_name": name, "attempt": 1, "freeze_commit": "f", "previous_attempts": {}})
    for n in ("COMPLETE.json", "MANIFEST_SHA256.json", "resources_samples.json"):
        (d / n).unlink()
    (d / "cases" / "C1.json.1.partial").write_bytes(b"{")
    return d


def test_m3_seal_adds_files_only_then_export_and_metrics_see_it(tmp_path, monkeypatch):
    d = _killed(tmp_path)
    with pytest.raises(H.GuardError, match="ATTEMPT_NOT_SEALED"):
        H.next_attempt(tmp_path / "runs", "E1_DET")
    with pytest.raises(H.GuardError, match="ATTEMPT_NOT_SEALED"):
        H.export(d, tmp_path / "res")
    with pytest.raises(H.GuardError, match="ATTEMPT_NOT_SEALED"):
        H.export_all(tmp_path / "runs", tmp_path / "res")
    with pytest.raises(H.GuardError, match="STILL_RUNNING"):      # this process wrote run_meta and is alive
        H.seal(d, "x")
    monkeypatch.setattr(H, "_alive", lambda m: False)
    before = {p: p.read_bytes() for p in d.rglob("*") if p.is_file()}
    assert H.seal(d, "power loss") == "INFRA_ABORT"
    assert all(p.read_bytes() == b for p, b in before.items())
    assert "power loss" in read(d / "INFRA_ABORT.json")["reason"] and read(d / "INFRA_ABORT.json")["n_done"] == 1
    with pytest.raises(H.GuardError, match="ALREADY_SEALED"):
        H.seal(d, "again")
    d2 = H.next_attempt(tmp_path / "runs", "E1_DET")
    H.execute(d2, _cases(tmp_path), arm="DET", seed=None, runner=_ok,
              meta={"kind": H.CONFIRMATORY, "run_name": "E1_DET", "attempt": 2, "freeze_commit": "f", "previous_attempts": {"attempt1": "INFRA_ABORT"}})
    H.export(d2, tmp_path / "only2")
    with pytest.raises(ValueError, match="ATTEMPT_NOT_EXPORTED"):
        M.load_results(tmp_path / "only2")
    assert len(H.export_all(tmp_path / "runs", tmp_path / "all")) == 2
    got = M.load_results(tmp_path / "all")
    assert [a["status"] for a in got["attempts"]] == ["INFRA_ABORT", "COMPLETE"] and set(got["runs"]) == {"E1_DET"}


def test_m3_seal_attempt_killed_before_run_meta(tmp_path):
    d = tmp_path / "runs" / "E1_DET" / "attempt1"
    d.mkdir(parents=True)
    assert H.seal(d, "killed") == "INFRA_ABORT"
    H.export(d, tmp_path / "res")
    assert M.load_results(tmp_path / "res")["attempts"][0]["n_done"] == 0


def test_m3_write_once_leaves_no_truncated_json(tmp_path, monkeypatch):
    def killed(a, b):
        raise KeyboardInterrupt
    monkeypatch.setattr(os, "rename", killed)
    with pytest.raises(KeyboardInterrupt):
        write_once(tmp_path / "x.json", {"a": 1})
    assert not (tmp_path / "x.json").exists()


def test_signature_differences_between_arms():
    a, b = _rows([AL] * 3, signature_status="VALID"), _rows([AL] * 3, signature_status="VALID")
    b[1]["signature_status"] = "NOT_CHECKED"
    d = M.signature_differences({"RULES": a, "AGENT_s42": b})
    assert (d["n"], d["n_different"], list(d["cases"])) == (3, 1, ["c001"])


def test_end_check_and_committed_sha(tmp_path):
    assert H.blob_sha("evaluation/task10/PROTOCOL.md") == H.PROTOCOL_SHA       # LF blob, whatever autocrlf does
    e = H.end_check("0" * 40)
    assert e["ok"] is False and e["head_is_freeze"] is False
    res = H.execute(tmp_path / "r", _cases(tmp_path), arm="DET", seed=None, meta={}, runner=_ok, final_check=lambda: e)
    assert res["status"] == "COMPLETE" and read(tmp_path / "r" / "COMPLETE.json")["end_check"]["ok"] is False


def test_check_command_refuses_without_freeze(capsys):
    assert H.main(["check", "--freeze-commit", FREEZE]) == 2
    assert "HEAD_NOT_FREEZE" in capsys.readouterr().err
