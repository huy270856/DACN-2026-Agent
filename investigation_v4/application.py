"""TASK 09A: `python -m dacn investigate --agent-mode v4.3` on a REAL PE (track RAW_PE_E2E).

Node B intake -> trusted source_format_of (must be PE) -> D1-D9 backend with the real LightGBM
detector, `static.pe_imports_table` and `static.pe_structure` (LIEF, rules v1.1) -> investigation-v4.3
(F1 presence findings / F2 decision + absence + unresolved) -> trusted Vietnamese renderer.
D4/D5/D7/D8/D9 unchanged; the target is only read, never executed. The report header always shows the
detector verdict (raw score, not a probability) and the Agent's relation + a NOT-EXECUTED recommendation,
including when the investigation is incomplete. Nothing here relabels the detector.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

import case_manager as cm
from agent.config import AgentConfig
from agent.planner import DecodingOptions
from dacn import application as app, investigation as inv
from investigation_v3 import audit

from . import imports_table_tool as IT, structure_tool as ST, workflow as v4w
from .config import V4Config
from .controller import ToolBinding

MODE = "v4.3"
MAX_BYTES = 16 * 1024 * 1024   # TASK 24 ceiling; the active detector's limit applies (inv.analysis_limit_bytes)
QUESTION = ("Does the available static evidence about this file support, conflict with, or say nothing about the "
            "static detector's prediction? State what is observed, what is not, and what remains unknown.")
TOOLS = (ToolBinding(ST.TOOL_ID, ST.FACET, ST.ARGUMENTS_RAW), ToolBinding(IT.TOOL_ID, IT.FACET, IT.ARGUMENTS))
DEFAULT_AGENT = dict(max_iterations=9, max_tool_calls=2, max_context_chars=24000, num_predict=3072,
                     inference_timeout_s=90, wall_clock_s=480, max_tokens=180000)
RELATION_VI = {"AGREES": "AGREES (bằng chứng tĩnh phù hợp với nhãn detector)",
               "CONFLICTS": "CONFLICTS (bằng chứng tĩnh mâu thuẫn với nhãn detector)",
               "NOT_INFORMATIVE": "NOT_INFORMATIVE (bằng chứng tĩnh không đủ để nhận định)"}


def agent_config(base: Optional[AgentConfig] = None, max_iters: Optional[int] = None) -> AgentConfig:
    from dataclasses import replace
    cfg = replace(base or AgentConfig(), **DEFAULT_AGENT)
    return replace(cfg, max_iterations=max_iters) if max_iters else cfg


def header(detector: Optional[Dict[str, Any]], final: Optional[Dict[str, Any]], rec: Dict[str, Any],
           status: str) -> str:
    if detector:
        verdict = (f"Kết luận detector: {str(detector['predicted_label']).upper()} (raw score "
                   f"{detector['raw_score']:.6f}, không phải xác suất, threshold {detector['threshold']:.4f})")
    else:
        verdict = "Kết luận detector: KHÔNG CÓ (detector không chạy được)"
    rel = ((final or {}).get("detector_relation") or {}).get("value")
    agent = ("Nhận định của Agent: " + RELATION_VI[rel]) if rel else \
        f"Nhận định của Agent: KHÔNG CÓ (trạng thái {status}; chưa có final hợp lệ)"
    action = (f"Đề xuất hành động (CHƯA thực thi, cần người quyết định): {rec.get('action')}"
              + (f" — ưu tiên {rec['priority']}" if rec.get("priority") else ""))
    return "\n".join([verdict, agent, action, f"Trạng thái điều tra: {status}"])


def investigate(config, *, file: Optional[str] = None, case_id: Optional[str] = None,
                agent_config_: Optional[AgentConfig] = None, planner=None, seed: int = 42) -> Dict[str, Any]:
    if file is not None:
        try:
            limit = min(MAX_BYTES, inv.analysis_limit_bytes())   # TASK 24: per detector
            if Path(file).stat().st_size > limit:
                raise app.ApplicationError(f"v4.3 PE exceeds {limit // (1024 * 1024)} MiB analyzer budget")
        except OSError as exc:
            raise app.ApplicationError("Target metadata unavailable") from exc
        intake = app.intake_file(file, config)
        if intake["collection_status"] == "FAILED":
            raise app.ApplicationError("Node B intake failed")
        case_id = intake["case_id"]
    path = cm.case_path(config.cases_dir, case_id)
    state = cm.validate_case(cm.read_json(path))
    try:
        sf = inv.source_format_of(state)
    except ValueError as exc:
        raise app.ApplicationError(str(exc)) from exc
    if sf != "RAW_PE":
        raise app.ApplicationError("--agent-mode v4.3 on the CLI accepts real PE files only")
    try:
        registry, orch = inv.build_detector_backend(config, include_imports_table=True, include_structure=True,
                                                    source_format=sf)
    except inv.DetectorUnavailableError as exc:
        return {"supported": True, "overall_status": "BLOCKED_DETECTOR", "error": str(exc), "report_paths": {}}
    if inv.read_prediction_evidence(state) is None:
        record = inv.run_static_prediction(config, orch, path, state, source_format=sf)
        if record.outcome != "SUCCESS":
            return {"supported": True, "overall_status": "DETECTOR_FAILED", "case_id": case_id,
                    "error": record.reason_code, "report_paths": {}}
    events: list = []
    policy = audit.attach(orch, events)
    cfg = agent_config_ or agent_config()
    dec = DecodingOptions(seed=seed, num_ctx=12288)
    v4 = V4Config(retrieval_mode="QUERY", contract_version="4.3")
    report = v4w.run(path, cfg, v4, registry, orch, policy, question=QUESTION,
                     planner=planner or v4w.V4Planner(cfg, dec), decoding=dec, events=events, tools=TOOLS)
    report.update(agent_mode=MODE, track="RAW_PE_E2E", question=QUESTION)
    detector = report.get("detector_context")
    rec = report.get("effective_recommendation") or {}
    head = header(detector, report.get("final"), rec, report["status"])
    folder = config.home / "reports"
    folder.mkdir(exist_ok=True)
    target = folder / (report["case_id"] + "-v43-" + uuid.uuid4().hex[:8])
    jp, mp = target.with_suffix(".json"), target.with_suffix(".md")
    jp.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    body = report.get("rendered_report") or (
        "INVESTIGATION_INCOMPLETE / MANUAL_REVIEW: Agent không tạo được final hợp lệ "
        f"(failure: {report.get('failure')}). Kết luận detector ở trên vẫn là kết quả của LightGBM.")
    mp.write_text("# Phiếu điều tra tĩnh (investigation-v4.3)\n\n" + head.replace("\n", "  \n") + "\n\n---\n\n" + body
                  + "\n\n---\n\nĐề xuất (trusted, không containment):\n\n```json\n"
                  + json.dumps(rec, ensure_ascii=False, indent=2) + "\n```\n", encoding="utf-8")
    return {"supported": True, "agent_mode": MODE, "case_id": report["case_id"],
            "overall_status": "COMPLETED" if report.get("final") is not None else report["status"],
            "investigation_status": report["status"], "summary": head.split("\n"),
            "detector_verdict": (detector or {}).get("predicted_label"),
            "agent_relation": ((report.get("final") or {}).get("detector_relation") or {}).get("value"),
            "recommendation_action": rec.get("action"), "tool_attempts": report.get("tool_attempts"),
            "query_attempts": report.get("query_attempts"), "latency_s": report.get("latency_s"),
            "failure": report.get("failure"), "report_paths": {"json": str(jp), "markdown": str(mp)}}
