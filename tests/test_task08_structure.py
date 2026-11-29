"""TASK 08 S1: EMBER_FEATURE_RECORD staging + Node B detection + replay adapters + static.pe_structure (D1-D9)."""
import copy
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

import case_manager as cm
import context_collector as nodeb
from investigation_v4 import feature_record as FR, structure_rules as R, structure_tool as ST, imports_table_tool as IT

WHOAMI = Path("C:/Windows/System32/whoami.exe")


@pytest.fixture(scope="module")
def raw():
    if not WHOAMI.exists():
        pytest.skip("Windows benign PE required")
    from research.independent_static_ml import pe_extractor
    return pe_extractor.extract_from_file(str(WHOAMI)).raw


def _record(raw):
    return dict(raw, md5="0" * 32, label=1, avclass="SECRET_FAMILY", appeared="2018-07")


def test_stage_drops_evaluator_only_fields(raw):
    data = FR.stage_bytes(_record(raw))
    text = data.decode("ascii")
    for leak in ('"label"', '"avclass"', "SECRET_FAMILY", '"appeared"', '"md5"'):
        assert leak not in text
    obj = FR.parse_bytes(data)
    assert obj["claimed_pe_sha256"] == raw["sha256"] and data.startswith(FR.MAGIC) == data.startswith(nodeb.EMBER_RECORD_MAGIC)


def test_parse_rejects_extra_keys_and_pe_bytes(raw):
    good = json.loads(FR.stage_bytes(_record(raw)))
    bad = dict(good, label=1)
    with pytest.raises(ValueError):
        FR.parse_bytes(json.dumps(bad, separators=(",", ":")).encode())
    with pytest.raises(ValueError):
        FR.parse_bytes(WHOAMI.read_bytes()[:4096])


def test_node_b_detects_record_without_pe_metadata(raw, tmp_path):
    p = tmp_path / "target.bin"
    p.write_bytes(FR.stage_bytes(_record(raw)))
    ctx = nodeb.collect_file_context(str(p))
    assert ctx["facets"]["format"]["value"]["format"] == "EMBER_FEATURE_RECORD"
    assert ctx["facets"]["pe_header"]["value"] == {"is_pe": False}
    assert ctx["facets"]["sha256"]["value"] != raw["sha256"]   # bound identity = record file, not the PE


def test_source_format_fails_closed():
    from dacn import investigation as inv
    st = {"evidence": [{"facet": "format", "status": "SUCCESS", "evidence_id": "x", "value": {"format": "ZIP"}}]}
    with pytest.raises(ValueError):
        inv.source_format_of(st)


def test_rules_v1_on_crafted_raw(raw):
    r = copy.deepcopy(raw)
    r["section"] = {"entry": "UPX1", "sections": [
        {"name": "UPX0", "size": 0, "vsize": 90000, "entropy": 0.0, "props": ["MEM_EXECUTE", "MEM_WRITE", "MEM_READ"]},
        {"name": "UPX1", "size": 4000, "vsize": 8000, "entropy": 7.9, "props": ["CNT_INITIALIZED_DATA", "MEM_EXECUTE"]}]}
    r["imports"] = {"kernel32.dll": ["LoadLibraryA", "GetProcAddress", "ExitProcess"]}
    r["strings"] = dict(r["strings"], urls=2, MZ=3)
    rules = [f["rule_id"] for f in R.facts(r)]
    for need in ("SEC_WX", "SEC_HIGH_ENTROPY", "SEC_NAME_UNUSUAL", "SEC_VSIZE_RATIO", "ENTRY_NOT_CODE", "IMP_FEW",
                 "IMP_DYNAMIC_RESOLVE", "STR_URLS", "STR_EMBEDDED_MZ"):
        assert need in rules
    ids = [f["id"] for f in R.facts(r)]
    assert ids == [f"F{i}" for i in range(1, len(ids) + 1)]
    assert all(f["kind"] == "INDICATOR" for f in R.facts(r))


def test_d7_rejects_inconsistent_payload(raw):
    from investigation_v4 import structure_adapter as SA
    p = SA.build(FR.stage_bytes(_record(raw)), FR.FORMAT)
    ST.check_payload(p, FR.FORMAT)
    for mut in (lambda q: q.update(identity_strength="STRONG"), lambda q: q.update(source_format="RAW_PE"),
                lambda q: q["facts"][0].update(id="F9") if q["facts"] else q.update(track="RAW_PE_E2E")):
        q = copy.deepcopy(p)
        mut(q)
        with pytest.raises(ValueError):
            ST.check_payload(q, FR.FORMAT)
    with pytest.raises(ValueError):
        SA.build(WHOAMI.read_bytes(), FR.FORMAT)
    with pytest.raises(ValueError):
        SA.build(FR.stage_bytes(_record(raw)), "RAW_PE")


def _call(path, tool, prov, args):
    s = cm.read_json(path)
    return {"schema_version": "d0-v1", "call_id": "CALL-t08-" + uuid.uuid4().hex[:12], "case_id": s["case_id"],
            "expected_revision": s["revision"], "tool_id": tool, "tool_version": "0.1.0", "provider_id": prov,
            "target_ref": copy.deepcopy(s["target_ref"]), "arguments": args, "reason": "test",
            "requested_by": "workflow", "requested_at": datetime.now(timezone.utc).isoformat(),
            "budget": {k: (ST.LIMITS if tool == ST.TOOL_ID else IT.LIMITS)[k] for k in ("timeout_ms", "max_output_bytes")}}


def test_e2e_replay_through_d1_d9(raw, tmp_path):
    from dacn import application as app, investigation as inv
    from dacn.config import AppConfig
    stg = tmp_path / "t" / "target.bin"
    stg.parent.mkdir()
    stg.write_bytes(FR.stage_bytes(_record(raw)))
    cfg = AppConfig.from_home(tmp_path / "home")
    it = app.intake_file(str(stg), cfg)
    path = cm.case_path(cfg.cases_dir, it["case_id"])
    sf = inv.source_format_of(cm.read_json(path))
    assert sf == FR.FORMAT
    reg, orch = inv.build_detector_backend(cfg, include_imports_table=True, include_structure=True, source_format=sf)
    assert inv.run_static_prediction(cfg, orch, path, cm.read_json(path), source_format=sf).outcome == "SUCCESS"
    for tool, prov, args in ((ST.TOOL_ID, ST.provider_id(sf), ST.ARGUMENTS), (IT.TOOL_ID, IT.RECORD_PROVIDER, IT.ARGUMENTS)):
        rec = orch.run_tool_call(_call(path, tool, prov, args), path)
        assert rec.outcome == "SUCCESS", (tool, rec.reason_code, getattr(rec, "message", None))
    ev = {e["facet"]: e["value"] for e in cm.read_json(path)["evidence"] if e["status"] == "SUCCESS"}
    pred, st, tab = ev["static.pe_malware_prediction"], ev["static.pe_structure"], ev["static.pe_imports_table"]
    assert pred["extractor"]["name"] == "ember_feature_record_replay" and "FEATURE_RECORD_REPLAY" in pred["limitations"][0]
    assert st["track"] == "FEATURE_RECORD_REPLAY" and st["identity_strength"] == "PARTIAL"
    assert st["claimed_pe_sha256"] == raw["sha256"] and st["target_sha256"] == pred["target_sha256"] == tab["target_sha256"]
    assert tab["total_entries"] == sum(len(v) for v in raw["imports"].values())
    # The RAW_PE adapter refuses a record (and the D4 allowlist differs per trusted source format).
    reg2, orch2 = inv.build_detector_backend(cfg, include_structure=True, source_format="RAW_PE")
    assert orch2.run_tool_call(_call(path, ST.TOOL_ID, ST.provider_id("RAW_PE"), ST.ARGUMENTS_RAW), path).outcome != "SUCCESS"


def test_e2e_raw_pe_structure(tmp_path):
    if not WHOAMI.exists():
        pytest.skip("Windows benign PE required")
    from dacn import application as app, investigation as inv
    from dacn.config import AppConfig
    cfg = AppConfig.from_home(tmp_path / "home")
    path = cm.case_path(cfg.cases_dir, app.intake_file(str(WHOAMI), cfg)["case_id"])
    sf = inv.source_format_of(cm.read_json(path))
    assert sf == "RAW_PE"
    reg, orch = inv.build_detector_backend(cfg, include_structure=True, source_format=sf)
    assert orch.run_tool_call(_call(path, ST.TOOL_ID, ST.provider_id(sf), ST.ARGUMENTS_RAW), path).outcome == "SUCCESS"
    st = next(e["value"] for e in cm.read_json(path)["evidence"] if e["facet"] == "static.pe_structure")
    assert st["identity_strength"] == "STRONG" and st["claimed_pe_sha256"] is None and st["track"] == "RAW_PE_E2E"


def test_rules_arm_v1():
    from evaluation.task08 import rules_arm as RA
    f = lambda i, r, **o: {"id": f"F{i}", "rule_id": r, "kind": "INDICATOR", "observed": o, "description": "d"}
    packed = {"facts": [f(1, "SEC_WX"), f(2, "SEC_HIGH_ENTROPY", section="UPX1"), f(3, "IMP_FEW")], "profile": {}}
    assert RA.decide(packed, "benign")["relation"] == "CONFLICTS"
    assert RA.decide(packed, "malicious")["relation"] == "AGREES"
    rsrc = {"facts": [f(1, "SEC_WX"), f(2, "SEC_HIGH_ENTROPY", section=".rsrc"), f(3, "IMP_FEW")], "profile": {}}
    assert RA.decide(rsrc, "benign")["relation"] == "AGREES"     # .rsrc entropy is not counted
    signed = {"facts": [f(1, "GEN_TLS")], "profile": {"has_signature": True}}
    assert RA.decide(signed, "malicious")["relation"] == "CONFLICTS"
    assert RA.decide(None, "benign")["relation"] == "NOT_INFORMATIVE"


def test_cohort_records_feature_only():
    import subprocess
    from evaluation.task08 import cohort as CO
    d = Path(__file__).resolve().parents[1] / "evaluation/task08/cohort_v1"
    m = json.loads((d / "cohort_manifest.json").read_text(encoding="utf-8"))
    # Review High (2026-11-28): records are never tracked in Git; they live only in the gitignored runtime dir.
    tracked = subprocess.check_output(["git", "ls-files", "evaluation/task08"], cwd=d.parents[2], text=True).split()
    assert not [t for t in tracked if "/records/" in t or t.startswith("evaluation/task08/runtime")]
    if not CO.RECORDS.exists():
        pytest.skip("cohort records not materialized (python -m evaluation.task08.cohort materialize)")
    for c in m["cases"]:
        obj = FR.parse_bytes(CO.load_record(c))   # SHA-verified, strict: only feature keys
        assert not any(k in obj for k in FR.EVALUATOR_ONLY_KEYS)
    assert all(set(c) == {"alias", "set", "record_file", "record_sha256", "claimed_pe_sha256"} for c in m["cases"])


def test_rules_v11_timestamp_fix(raw):
    r = copy.deepcopy(raw)
    r["header"]["coff"]["timestamp"] = 1700000000          # 2023: v1 flags it, v1.1 must not
    assert "HDR_TIMESTAMP_UNUSUAL" in [f["rule_id"] for f in R.facts(r, R.RULES_VERSION)]
    assert "HDR_TIMESTAMP_UNUSUAL" not in [f["rule_id"] for f in R.facts(r, R.RULES_VERSION_11, now_ts=1800000000)]
    for ts in (0, 1900000000):
        r["header"]["coff"]["timestamp"] = ts
        assert "HDR_TIMESTAMP_UNUSUAL" in [f["rule_id"] for f in R.facts(r, R.RULES_VERSION_11, now_ts=1800000000)]


def test_replay_v1_output_unchanged_vs_task08_frozen():
    """TASK 08 frozen traces were produced with rules v1; the replay path must reproduce them exactly."""
    from evaluation.task08 import cohort as CO
    from investigation_v4 import structure_adapter as SA
    root = Path(__file__).resolve().parents[1] / "evaluation/task08/results/frozen/AGENT_s42"
    if not CO.RECORDS.exists() or not root.exists():
        pytest.skip("records not materialized or frozen results absent")
    man = {c["alias"]: c for c in json.loads((CO.ROOT / "evaluation/task08/cohort_v1/cohort_manifest.json").read_text(encoding="utf-8"))["cases"]}
    n = 0
    for p in sorted(root.glob("sample_*_AGENT.json"))[:10]:
        r = json.loads(p.read_text(encoding="utf-8"))
        ev = next((e["value"] for e in r["final_state"]["evidence"] if e["facet"] == "static.pe_structure"), None)
        if ev is None:
            continue
        now = SA.build(CO.load_record(man[r["alias"]]), FR.FORMAT)
        assert now["facts"] == ev["facts"] and now["rules_version"] == ev["rules_version"] == R.RULES_VERSION
        n += 1
    assert n > 0


def test_rules_v12_raw_pe(raw):
    r = copy.deepcopy(raw)
    r["section"]["sections"] = [dict(r["section"]["sections"][0], name=n) for n in (".sdata", "fothk", ".imrsiv")]
    r["header"]["coff"]["timestamp"] = 2936530605
    r["general"]["has_signature"] = 0
    f12 = R.facts(r, R.RULES_VERSION_12, now_ts=1800000000)
    unusual = [f["observed"]["section"] for f in f12 if f["rule_id"] == "SEC_NAME_UNUSUAL"]
    assert unusual == ["fothk", ".imrsiv"]                        # PE-spec name accepted; undocumented stay unusual
    ts = next(f for f in f12 if f["rule_id"] == "HDR_TIMESTAMP_UNUSUAL")
    assert ts["observed"] == {"timestamp": 2936530605, "now_ts": 1800000000} and "reproducible-build" in ts["description"]
    assert "HDR_TIMESTAMP_UNUSUAL" not in R.STRONG_V12
    sig = next(f for f in f12 if f["rule_id"] == "GEN_NO_SIGNATURE")
    assert "catalog" in sig["description"] and "not checked" in sig["description"]
    assert ".sdata" in [f["observed"]["section"] for f in R.facts(r, R.RULES_VERSION) if f["rule_id"] == "SEC_NAME_UNUSUAL"]
