"""TASK 09C: `python -m dacn investigate --agent-mode v5` (contract investigation-v5.0, RAW_PE_E2E, opt-in).

Flow (v4.3 is reused unchanged except the additive F2 extension):
  1. Node B intake -> D1-D9 backend with the detector + pe_structure + pe_imports_table + the four
     TASK 09B evidence tools. All six analyzers are run by TRUSTED workflow code (requested_by=workflow)
     with pinned arguments; the Agent loop then gets no RUN_ANALYZER (evidence-first) and may only
     LIST_IMPORT_INDEX / QUERY_IMPORTS / ANSWER.
  2. J: per-group k-vote judgments (v5_judge).
  3. v4.3 loop with F1 unchanged and F2 extended with risk_assessment + proposed_action; J consensus is
     shown read-only.
  4. action-policy-v1 (trusted) -> effective_recommendation (NOT executed).
Nothing relabels the detector; nothing is quarantined.
"""
from __future__ import annotations

import copy
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import case_manager as cm
from agent.planner import DecodingOptions
from dacn import application as app, investigation as inv
from investigation_v3 import audit

from . import action_policy, application as v43, contract, evidence_tools as ET, imports_table_tool as IT
from . import renderer, structure_tool as ST, triage_policy, v5_judge as J, workflow as v4w
from .config import V4Config

MODE = "v5"
QUESTION = v43.QUESTION


def _call(state, spec, args, budget):
    return {"schema_version": "d0-v1", "call_id": "CALL-v5-" + uuid.uuid4().hex[:16], "case_id": state["case_id"],
            "expected_revision": state["revision"], "tool_id": spec["tool_id"], "tool_version": spec["tool_version"],
            "provider_id": spec["provider"]["id"], "target_ref": copy.deepcopy(state["target_ref"]),
            "arguments": dict(args), "reason": "investigation-v5.0 trusted evidence-first collection",
            "requested_by": "workflow", "requested_at": datetime.now(timezone.utc).isoformat(),
            "budget": {k: budget[k] for k in ("timeout_ms", "max_output_bytes")}}


def collect(orch, registry, path) -> list:
    plan = [(ST.TOOL_ID, ST.ARGUMENTS_RAW, ST.LIMITS), (IT.TOOL_ID, IT.ARGUMENTS, IT.LIMITS)] + \
           [(t, ET.arguments(t), ET.LIMITS) for t in ET.TOOLS]
    log = []
    for tid, args, limits in plan:
        state = cm.read_json(path)
        spec = next(s for s in registry.list_tools() if s["tool_id"] == tid) if hasattr(registry, "list_tools") \
            else registry.get_tool(tid)
        t0 = time.monotonic()
        rec = orch.run_tool_call(_call(state, spec, args, limits), path)
        log.append({"tool_id": tid, "outcome": rec.outcome, "reason_code": rec.reason_code,
                    "latency_s": round(time.monotonic() - t0, 3)})
    return log


def _sig_status(state):
    e = J._ok(state, "static.signature")
    return e["value"]["status"] if e else None


NOT_ANALYZED_TOO_LARGE = "NOT_ANALYZED_TOO_LARGE"
def too_large_reason_vi(limit_bytes: int) -> str:
    return (f"AI chỉ điều tra file tối đa {limit_bytes // (1024 * 1024)} MiB, vì các bước kiểm tra mà AI dựa vào chưa "
            "được kiểm chứng trên file lớn hơn.")


TOO_LARGE_REASON_VI = too_large_reason_vi(16 * 1024 * 1024)   # TASK 24: product default (ember2024)


def target_size(state) -> Optional[int]:
    """Size recorded by Node B at intake (None if unknown: treated as too large, fail-closed)."""
    v = ((state.get("target_ref") or {}).get("snapshot") or {}).get("size_bytes")
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def too_large_result(case_id, size, limit=None) -> Dict[str, Any]:
    """TASK 13A-1 (1c): the file has a case and SHA-256 but no analyzer and no Agent ran. Never an error, never
    a 'no alert' result."""
    return {"supported": True, "overall_status": NOT_ANALYZED_TOO_LARGE, "case_id": case_id, "error": None,
            "size_bytes": size, "limit_bytes": limit or v43.MAX_BYTES,
            "reason": too_large_reason_vi(limit or v43.MAX_BYTES),
            "detector_verdict": None, "recommendation_action": None, "report_paths": {}}


def prepare_t0(config, *, file: Optional[str] = None, case_id: Optional[str] = None) -> Dict[str, Any]:
    """Shared trusted part (TASK 12 K1): Node B intake -> D1-D9 detector -> T0 tools. No SLM, no network.

    Used by BOTH the v5 investigation and `scan/watch --fast`, so there is one pipeline only. "stop" is the
    result to return when the detector is unavailable or failed (None = T0 ran)."""
    if file is not None:
        intake = app.intake_file(file, config)   # TASK 13A-1 (1c): Node B runs first, so a large file still gets a case
        if intake["collection_status"] == "FAILED":
            raise app.ApplicationError("Node B intake failed")
        case_id = intake["case_id"]
    path = cm.case_path(config.cases_dir, case_id)
    state = cm.validate_case(cm.read_json(path))
    out = {"stop": None, "case_id": case_id, "path": path, "registry": None, "orch": None, "collection": []}
    try:   # format first (Node B already decided it), so a large non-PE file keeps the "PE only" outcome
        sf = inv.source_format_of(state)
    except ValueError as exc:
        raise app.ApplicationError(str(exc)) from exc
    if sf != "RAW_PE":
        raise app.ApplicationError("--agent-mode v5 accepts real PE files only")
    size = target_size(state)
    try:   # TASK 24: the active detector's limit (ember2024 16 MiB, ember2018 8 MiB), never above v4.3's ceiling
        limit = min(v43.MAX_BYTES, inv.analysis_limit_bytes())
    except inv.DetectorUnavailableError as exc:
        return dict(out, stop={"supported": True, "overall_status": "BLOCKED_DETECTOR", "error": str(exc),
                               "report_paths": {}})
    if size is None or size > limit:   # before any analyzer
        return dict(out, stop=too_large_result(case_id, size, limit))
    try:
        registry, orch = inv.build_detector_backend(config, include_imports_table=True, include_structure=True,
                                                    source_format=sf, evidence_tools=tuple(ET.TOOLS),
                                                    original_path=ET.original_path_of(state))
    except inv.DetectorUnavailableError as exc:
        return dict(out, stop={"supported": True, "overall_status": "BLOCKED_DETECTOR", "error": str(exc),
                               "report_paths": {}})
    if inv.read_prediction_evidence(state) is None:
        record = inv.run_static_prediction(config, orch, path, state, source_format=sf)
        if record.outcome != "SUCCESS":
            return dict(out, stop={"supported": True, "overall_status": "DETECTOR_FAILED", "case_id": case_id,
                                   "error": record.reason_code or record.error, "report_paths": {}})
    return dict(out, registry=registry, orch=orch, collection=collect(orch, registry, path))


def fast_triage(config, *, file: str) -> Dict[str, Any]:
    """TASK 12 K1 (opt-in `--fast`): the same T0 as v5, then triage-policy-v1.1. The Agent is deferred, not replaced:
    it runs later on request via `investigate --case-id`. Never creates a block request."""
    t0 = prepare_t0(config, file=file)
    if t0["stop"] is not None and t0["stop"]["overall_status"] == NOT_ANALYZED_TOO_LARGE:
        return dict(t0["stop"], **triage_policy.too_large(), case_id=t0["case_id"])
    if t0["stop"] is not None:
        return dict(t0["stop"], case_id=t0["case_id"], recommendation_action=None, policy=None)
    pred = inv.read_prediction_evidence(cm.validate_case(cm.read_json(t0["path"])))
    rec = triage_policy.decide(((pred or {}).get("value") or {}).get("predicted_label"), t0["collection"])
    return {"supported": True, "case_id": t0["case_id"], "error": rec["error"],
            "overall_status": "COMPLETED" if rec["action"] else "DETECTOR_RESULT_MISSING",
            "detector_verdict": rec["detector_label"], "recommendation_action": rec["action"],
            "triage_status": rec["triage_status"], "t0_missing": rec["t0_missing"], "policy": rec["policy"],
            "trusted_collection": t0["collection"], "report_paths": {}}


def investigate(config, *, file: Optional[str] = None, case_id: Optional[str] = None, agent_config_=None,
                planner=None, j_planner_for_seed=None, seed: int = 42, v5: Optional[J.V5Config] = None) -> Dict[str, Any]:
    started = time.monotonic()
    v5 = v5 or J.V52_CONFIG   # TASK 09A.2: CLI default = v5.2 (v5.1 = J.V5Config(), v5.0 = J.V50_CONFIG)
    t0 = prepare_t0(config, file=file, case_id=case_id)
    if t0["stop"] is not None:
        return t0["stop"]
    path, registry, orch, collection = t0["path"], t0["registry"], t0["orch"], t0["collection"]
    cfg = agent_config_ or v43.agent_config()
    state = cm.validate_case(cm.read_json(path))
    if j_planner_for_seed is None:
        from dataclasses import replace
        jcfg = cfg if v5.j_temperature is None else replace(cfg, temperature=v5.j_temperature)   # J only
        j_planner_for_seed = lambda s: v4w.V4Planner(jcfg, DecodingOptions(seed=s, num_ctx=12288))  # noqa: E731
    remaining = lambda: min(cfg.inference_timeout_s, cfg.wall_clock_s - (time.monotonic() - started))  # noqa: E731
    events: list = []
    policy = audit.attach(orch, events)
    dec = DecodingOptions(seed=seed, num_ctx=12288)
    tiered = v5.j_contract == "5.2"
    holder: Dict[str, Any] = {}
    t1 = None
    if tiered:   # v5.2: J runs AFTER the SLM retrieval steps (T1), on T0 summary + retrieved items, before F2
        def before_f2(viewed_imports, viewed_strings):
            t_j = time.monotonic()
            holder["judg"] = J.run_judgments(cm.validate_case(cm.read_json(path)), j_planner_for_seed, v5, seed,
                                             remaining_s=remaining,
                                             tiered={"first_n": v5.strings_first_n, "viewed_imports": viewed_imports,
                                                     "viewed_strings": viewed_strings})
            holder["j_latency"] = time.monotonic() - t_j
            return {"group_judgments": J.consensus_view(holder["judg"])}
        t1 = {"first_n": v5.strings_first_n, "f1_schema": contract.f1_schema_v52(), "before_f2": before_f2,
              "system_note": contract.STAGE_T1_V52}
        f2_ext = {"schema": contract.f2_schema_v52(), "keys": contract.V5_F2_KEYS, "stage_note": contract.STAGE_F2_V52}
    else:
        t_j = time.monotonic()
        holder["judg"] = J.run_judgments(state, j_planner_for_seed, v5, seed, remaining_s=remaining)
        holder["j_latency"] = time.monotonic() - t_j
        f2_ext = {"schema": contract.f2_schema_v5(), "keys": contract.V5_F2_KEYS, "stage_note": contract.STAGE_F2_V5,
                  "extra": {"group_judgments": J.consensus_view(holder["judg"])}}
    report = v4w.run(path, cfg, V4Config(retrieval_mode="QUERY", contract_version="4.3"), registry, orch, policy,
                     question=QUESTION, planner=planner or v4w.V4Planner(cfg, dec), decoding=dec, events=events,
                     tools=(), f2_ext=f2_ext, t1=t1)
    judg = holder.get("judg") or {"config": J.asdict(v5), "seeds": v5.seeds(seed), "groups": {},
                                  "status": "NOT_RUN_NO_F2_REACHED"}
    j_latency = holder.get("j_latency")
    final = report.get("final")
    detector = report.get("detector_context")
    final_state = report["final_state"]
    if v5.j_contract == "5.0":   # history: v1 policy, proposal used only when status FINISHED
        proposed = (final or {}).get("proposed_action") if report["status"] == "FINISHED" else None
        rec = action_policy.decide((detector or {}).get("predicted_label"), judg["groups"], proposed,
                                   _sig_status(final_state))
        if final is not None and report["status"] != "FINISHED":
            rec["derivation"].insert(1, f"investigation status {report['status']} -> Agent proposal not used")
    else:                         # v5.1: action-policy-v2 with explicit BLOCKING / ADVISORY flag classes
        proposed = (final or {}).get("proposed_action")
        flags = list((report.get("verification") or {}).get("flags", [])) if final is not None else ["no_valid_final"]
        if tiered and not judg["groups"]:
            flags = flags + ["j_group_not_judged"]   # F2 never reached -> J never ran: BLOCKING
        rec = action_policy.decide_v2((detector or {}).get("predicted_label"), judg["groups"], proposed,
                                      _sig_status(final_state), flags, version="2.1" if tiered else "2")
    report.update(schema_version={"5.0": contract.VERSION_50, "5.1": contract.VERSION_51,
                                  "5.2": contract.VERSION_52}[v5.j_contract],
                  slm_turn_latency_s=[t.get("latency_s") for t in report.get("turns", [])], agent_mode=MODE, track="RAW_PE_E2E", question=QUESTION,
                  v5_config=J.asdict(v5), trusted_collection=collection, group_judgments=judg,
                  j_latency_s=j_latency, v43_effective_recommendation=report.get("effective_recommendation"),
                  effective_recommendation=rec, total_latency_s=time.monotonic() - started)
    head = v43.header(detector, final, rec, report["status"])
    body = report.get("rendered_report") or (
        "INVESTIGATION_INCOMPLETE / MANUAL_REVIEW: Agent không tạo được final hợp lệ "
        f"(failure: {report.get('failure')}). Kết luận detector ở trên vẫn là kết quả của LightGBM.")
    v5_md = renderer.render_v5_sections(judg, final, rec)
    note = inv.detector_note((inv.read_prediction_evidence(final_state) or {}).get("value"))   # TASK 16
    if note:
        head = head + "\n" + note
    folder = config.home / "reports"
    folder.mkdir(exist_ok=True)
    target = folder / (report["case_id"] + "-v5-" + uuid.uuid4().hex[:8])
    jp, mp = target.with_suffix(".json"), target.with_suffix(".md")
    jp.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    mp.write_text(f"# Phiếu điều tra tĩnh ({report['schema_version']})\n\n" + head.replace("\n", "  \n") + "\n\n---\n\n"
                  + v5_md + "\n\n---\n\n" + body + f"\n\n---\n\nĐề xuất (trusted {rec['policy']}, không containment):"
                  "\n\n```json\n" + json.dumps(rec, ensure_ascii=False, indent=2) + "\n```\n", encoding="utf-8")
    return {"supported": True, "agent_mode": MODE, "case_id": report["case_id"],
            "overall_status": "COMPLETED" if final is not None else report["status"],
            "investigation_status": report["status"], "summary": head.split("\n"),
            "detector_verdict": (detector or {}).get("predicted_label"),
            "agent_relation": ((final or {}).get("detector_relation") or {}).get("value"),
            "group_labels": {g: v["consensus"]["label"] for g, v in judg["groups"].items() if v["status"] == "JUDGED"},
            "agent_proposed_action": proposed, "recommendation_action": rec["action"],
            "risk_assessment": (final or {}).get("risk_assessment"), "trusted_collection": collection,
            "latency_s": report["total_latency_s"], "j_latency_s": j_latency, "failure": report.get("failure"),
            "report_paths": {"json": str(jp), "markdown": str(mp)}}
