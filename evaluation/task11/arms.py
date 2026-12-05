"""TASK 11 arms. Each returns {record, raw}. Same Node B intake + same detector through D1-D9 for every arm.

DET       detector malicious -> BLOCK_EXECUTION_PROPOSED, benign -> ALLOW (no T0 evidence, no SLM)
RULES     same T0 collection as AGENT; RULES-L2-map-v1 replaces J and F2; same action-policy-v2.1, flags = []
NOGROUND  investigation-nog-2: same T0 + same retrieval tools as v5.2; no refs / J / verifier / renderer / policy
AGENT     product contract investigation-v5.2 through dacn.mvp.scan_file (cache forbidden)
"""
from __future__ import annotations

import json
import re
from functools import partial
from pathlib import Path
from typing import Any, Dict, List, Optional

import case_manager as cm
from agent.planner import DecodingOptions
from dacn import application as app, investigation as inv
from investigation_v3 import audit
from investigation_v4 import action_policy, application as v43, application_v5 as v5, contract, evidence_tools as ET
from investigation_v4 import structure_rules, v5_judge as J, workflow as v4w
from investigation_v4.config import V4Config

ARMS = ("DET", "RULES", "NOGROUND", "AGENT")
SLM_ARMS = ("NOGROUND", "AGENT")
SEEDS = (42, 7)
MAP_VERSION = "RULES-L2-map-v1"
FAIL_CLOSED = "MANUAL_REVIEW"
STRUCT_STRONG = ("SEC_WX", "SEC_HIGH_ENTROPY", "SEC_VSIZE_RATIO", "ENTRY_NOT_CODE")
IMPORT_STRONG = ("IMP_NONE", "IMP_FEW", "IMP_DYNAMIC_RESOLVE")
STRUCT_PREFIX = ("SEC_", "ENTRY_", "HDR_", "GEN_", "EXP_")
if set(STRUCT_STRONG + IMPORT_STRONG + ("STR_EMBEDDED_MZ",)) != set(structure_rules.STRONG_V12):
    raise RuntimeError("RULES-L2-map-v1 no longer matches STRONG_V12")


class InfraError(RuntimeError):
    """Shared infrastructure is broken (PROTOCOL section 6): the whole arm must abort."""


# ------------------------------------------------------------------------------------------------ RULES-L2-map-v1
def rules_groups(facts: Optional[List[Dict[str, Any]]], signature_status: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """PROTOCOL section 4 table. facts None (structure evidence missing) -> groups not judged -> policy MANUAL_REVIEW."""
    if facts is None:
        return {g: {"status": "T0_STRUCTURE_MISSING"} for g in ("STRUCTURE", "IMPORTS", "STRINGS")}
    handles = [f["id"] for f in facts]

    def ids(pred):
        return [f["id"] for f in facts if pred(f["rule_id"])]

    def group(label, refs):
        return {"status": "JUDGED", "handles": handles, "consensus": {
            "label": label, "agree": 1, "k": 1, "votes": {label: 1}, "disagreement": False, "invalid_votes": 0, "refs": refs}}

    st = ids(lambda r: r in STRUCT_STRONG)
    other = ids(lambda r: r.startswith(STRUCT_PREFIX) and r not in STRUCT_STRONG)
    im, mz = ids(lambda r: r in IMPORT_STRONG), ids(lambda r: r == "STR_EMBEDDED_MZ")
    return {"STRUCTURE": group("SUSPICIOUS", st) if st else group("COMMON_IN_BENIGN", other) if other
            else group("IRRELEVANT", []),
            "IMPORTS": group("SUSPICIOUS", im) if im else group("COMMON_IN_BENIGN", []),
            "STRINGS": group("SUSPICIOUS", mz) if mz else group("IRRELEVANT", []),
            "SIGNATURE_PUBLISHER": group("BENIGN_EXPLANATION" if signature_status == "VALID" else "IRRELEVANT", []),
            "LOCATION_CONTEXT": group("IRRELEVANT", [])}


def rules_propose(groups: Dict[str, Dict[str, Any]], detector: Optional[str]) -> Optional[str]:
    n = sum((g.get("consensus") or {}).get("label") == "SUSPICIOUS" for g in groups.values())
    if n >= 2:
        return "BLOCK_EXECUTION_PROPOSED"
    if n == 1:
        return "MANUAL_REVIEW"
    return {"benign": "ALLOW", "malicious": "MONITOR"}.get(str(detector).lower())


def rules_decide(detector, facts, signature_status) -> Dict[str, Any]:
    groups = rules_groups(facts, signature_status)
    rec = action_policy.decide_v2(detector, groups, rules_propose(groups, detector), signature_status, [], version="2.1")
    return {"groups": groups, "recommendation": rec}


# ------------------------------------------------------------------------------------------------ shared front end
def _intake(cfg, path: str):
    if Path(path).stat().st_size > v43.MAX_BYTES:
        raise ValueError("PE exceeds 8 MiB analyzer budget")
    it = app.intake_file(path, cfg)
    if it["collection_status"] == "FAILED":
        raise ValueError("NODE_B_INTAKE_FAILED")
    return cm.case_path(cfg.cases_dir, it["case_id"])


def _state(p):
    return cm.validate_case(cm.read_json(p))


def _backend(cfg, case_path, *, t0: bool):
    st = _state(case_path)
    sf = inv.source_format_of(st)
    if sf != "RAW_PE":
        raise ValueError("NOT_RAW_PE")
    kw = dict(include_imports_table=True, include_structure=True, evidence_tools=tuple(ET.TOOLS),
              original_path=ET.original_path_of(st)) if t0 else {}
    try:
        reg, orch = inv.build_detector_backend(cfg, source_format=sf, **kw)
    except inv.DetectorUnavailableError as exc:
        raise InfraError(f"DETECTOR_UNAVAILABLE: {exc}") from exc
    rec = inv.run_static_prediction(cfg, orch, case_path, st, source_format=sf)
    pred = (inv.read_prediction_evidence(_state(case_path)) or {}).get("value") or {}
    return reg, orch, rec, pred


def make_record(status, pred, proposed, effective, **kw):
    base = {"status": status, "detector_label": pred.get("predicted_label"), "raw_score": pred.get("raw_score"),
            "proposed_action": proposed, "effective_action": effective, "risk_assessment": None, "group_labels": None,
            "blocking_flags": None, "advisory_flags": None, "valid_final": None, "citations_checkable": None,
            "n_refs": None, "signature_status": None, "slm_calls": 0, "slm_latency_s": None, "failure": None}
    unknown = set(kw) - set(base)
    if unknown:
        raise KeyError(unknown)
    base.update(kw)
    return base


# ------------------------------------------------------------------------------------------------ arms
def run_det(cfg, path, seed=None):
    case_path = _intake(cfg, path)
    _r, _o, rec, pred = _backend(cfg, case_path, t0=False)
    act = {"malicious": "BLOCK_EXECUTION_PROPOSED", "benign": "ALLOW"}.get(str(pred.get("predicted_label")).lower())
    r = make_record("OK" if act else "DETECTOR_FAILED", pred, act, act or FAIL_CLOSED,
                    failure=None if act else rec.reason_code)
    return {"record": r, "raw": {"prediction": pred, "case": _state(case_path)}}


def run_rules(cfg, path, seed=None):
    case_path = _intake(cfg, path)
    reg, orch, rec, pred = _backend(cfg, case_path, t0=True)
    log = v5.collect(orch, reg, case_path)
    st = _state(case_path)
    ev = J._ok(st, "static.pe_structure")
    d = rules_decide(pred.get("predicted_label"), ev["value"]["facts"] if ev else None, v5._sig_status(st))
    pol = d["recommendation"]
    fail = (rec.reason_code or "DETECTOR_FAILED") if not pred else None if ev else "T0_STRUCTURE_MISSING"
    r = make_record("OK" if fail is None else "T0_INCOMPLETE", pred, pol["agent_proposed_action"], pol["action"],
                    failure=fail, signature_status=v5._sig_status(st), blocking_flags=pol["flag_classes"]["blocking"],
                    advisory_flags=pol["flag_classes"]["advisory"],
                    group_labels={g: v["consensus"]["label"] for g, v in d["groups"].items() if v["status"] == "JUDGED"})
    return {"record": r, "raw": {"map_version": MAP_VERSION, "decision": d, "trusted_collection": log, "case": st}}


def t0_context(state) -> Dict[str, Any]:
    """Signature / version / location T0 evidence. v5.2 shows it to the model only through the J groups; NOGROUND has no J,
    so the same committed items are shown directly (no handles, still inside UNTRUSTED_CASE_DATA)."""
    views = J.groups_view(state)
    return {g.lower(): {"items": [{k: v for k, v in i.items() if k != "handle"} for i in views[g]["items"]],
                        "note": views[g]["note"]} for g in ("SIGNATURE_PUBLISHER", "LOCATION_CONTEXT") if g in views}


def run_noground(cfg, path, seed, planner=None):
    case_path = _intake(cfg, path)
    reg, orch, rec, pred = _backend(cfg, case_path, t0=True)
    if not pred:
        return {"record": make_record("DETECTOR_FAILED", pred, None, FAIL_CLOSED, valid_final=False,
                                      failure=rec.reason_code), "raw": {"case": _state(case_path)}}
    log = v5.collect(orch, reg, case_path)
    acfg, dec, events = v43.agent_config(), DecodingOptions(seed=seed, num_ctx=12288), []
    policy = audit.attach(orch, events)
    rep = v4w.run(case_path, acfg, V4Config(retrieval_mode="QUERY", contract_version="NOG2"), reg, orch, policy,
                  question=v5.QUESTION, planner=planner or v4w.V4Planner(acfg, dec), decoding=dec, events=events,
                  tools=(), t1={"first_n": J.V52_CONFIG.strings_first_n,
                                "system_note": contract.STAGE_T1_V52,
                                "extra": {"t0_context": t0_context(_state(case_path))}})
    # drop the v4 recommendation computed by the shared loop: this arm has no policy
    rep.update(track="RAW_PE_E2E", trusted_collection=log, effective_recommendation=None,
               note="NOGROUND: proposed_action is used directly; no policy, J, verifier or renderer")
    final = rep.get("final")
    act = (final or {}).get("proposed_action")
    lat = [t["latency_s"] for t in rep["turns"] if t.get("latency_s") is not None]
    r = make_record(rep["status"], pred, act, act or FAIL_CLOSED, risk_assessment=(final or {}).get("risk_assessment"),
                    valid_final=final is not None, slm_calls=len(rep["turns"]), slm_latency_s=round(sum(lat), 2),
                    failure=rep.get("failure"), signature_status=v5._sig_status(rep["final_state"]))
    return {"record": r, "raw": {"report": rep}}


def citations(report: Dict[str, Any]):
    """(checkable, n_refs): a final exists, >= 1 finding handle was cited, and every cited handle resolved to a
    committed item that was visible to the model. Checkable does not mean the evidence entails the claim."""
    ver = report.get("verification") or {}
    refs = [s for s in ver.get("resolved_sources", []) if str(s.get("cited_in", "")).startswith("findings[")]
    bad = [f for f in ver.get("finding_flags", []) if f.get("flag") in ("source_not_visible", "observed_without_source")]
    return bool(report.get("final") is not None and refs and not bad), len(refs)


def run_agent(cfg, path, seed, investigate=None):
    from dacn import mvp
    scan = mvp.scan_file(cfg, path, investigate=investigate or partial(v5.investigate, seed=seed), source="TASK11",
                         use_cache=False)
    if "cache_hit" in scan:
        raise InfraError("CACHE_USED")
    if scan["overall_status"] == "BLOCKED_DETECTOR":
        raise InfraError("DETECTOR_UNAVAILABLE")
    jp = (scan.get("report_paths") or {}).get("json")
    rep = json.loads(Path(jp).read_text(encoding="utf-8")) if jp else {}
    fl = (rep.get("effective_recommendation") or {}).get("flag_classes") or {}
    ok, n = citations(rep)
    votes = [r for g in (rep.get("group_judgments") or {}).get("groups", {}).values() for r in g.get("runs", [])]
    lat = [x["latency_s"] for x in rep.get("turns", []) + votes if x.get("latency_s") is not None]
    r = make_record(rep.get("status") or scan["overall_status"], rep.get("detector_context") or {},
                    scan["agent_proposed_action"], scan["effective_action"] or FAIL_CLOSED,
                    risk_assessment=scan["risk_assessment"], group_labels=scan["group_labels"],
                    blocking_flags=fl.get("blocking"), advisory_flags=fl.get("advisory"),
                    valid_final=rep.get("final") is not None, citations_checkable=ok, n_refs=n,
                    signature_status=v5._sig_status(rep["final_state"]) if rep.get("final_state") else None,
                    slm_calls=len(rep.get("turns", [])) + len(votes), slm_latency_s=round(sum(lat), 2),
                    failure=rep.get("failure") if rep else scan["overall_status"])
    return {"record": r, "raw": {"scan_record": scan, "report": rep}}


RUNNERS = {"DET": run_det, "RULES": run_rules, "NOGROUND": run_noground, "AGENT": run_agent}
INFRA_MARKS = ("ConnectionRefusedError", "ConnectionResetError", "RemoteDisconnected", "WinError 10061", "WinError 10054")
HTTP_5XX = re.compile(r"HTTP Error 5\d\d")   # e.g. the model cannot be loaded (out of VRAM) or its runner crashed


def transport_failure(raw: Dict[str, Any]) -> Optional[str]:
    """Connection-level or HTTP 5xx Ollama failure inside any turn / J vote. Timeouts are NOT infrastructure (stay in denominator)."""
    rep = raw.get("report") or {}
    errs = [t.get("error") for t in rep.get("turns", [])] + [rep.get("failure")]
    errs += [r.get("error") for g in (rep.get("group_judgments") or {}).get("groups", {}).values() for r in g.get("runs", [])]
    return next((e for e in errs if e and (HTTP_5XX.search(e) or any(m in e for m in INFRA_MARKS))), None)
