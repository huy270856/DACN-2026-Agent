"""TASK 08 harness: prepare / run the AGENT arm on staged EMBER feature records (FEATURE_RECORD_REPLAY).

Option (A) (Planner/Owner 2026-11-28):
* each cohort record (feature-only bytes) is staged under the gitignored runtime dir and goes through
  Node B intake -> trusted source_format_of(format facet) -> D1-D9 backend for that format;
* the detector runs through D1-D9 with the replay adapter (vector from the record, as TASK 05C);
* the Agent (investigation-v4.3) may run `static.pe_structure` and `static.pe_imports_table`
  (trusted ToolBindings; the model never selects the adapter or a path);
* every trace records track FEATURE_RECORD_REPLAY and identity_strength PARTIAL.
Evaluator-only data (label/avclass/appeared/bucket) is read only for the score-parity check and the
leakage scan, and written only under EVALUATOR_ONLY/. Write-once; crashed cases are recorded, never retried.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import time
import traceback
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import case_manager as cm
from agent.config import AgentConfig
from agent.planner import DecodingOptions
from dacn import application as app, investigation as inv
from dacn.config import AppConfig
from evaluation.task06b_j import runner
from evaluation.task08 import cohort as cohort_mod
from evaluation.task07b.harness import EXPECTED_QWEN, check_qwen, git_state
from investigation_v3 import audit
from investigation_v4 import feature_record as FR, imports_table_tool as IT, structure_tool as ST, workflow as v4w
from investigation_v4.config import V4Config
from investigation_v4.controller import ToolBinding

ROOT = runner.ROOT
HARNESS_VERSION = "task08-harness-v1"
RUNTIME = ROOT / "evaluation/task08/runtime"   # gitignored: staged records never leave it
COHORT = ROOT / "evaluation/task08/cohort_v1"
SEEDS = (42, 7)
QUESTION = ("Does the available static evidence about this file support, conflict with, or say nothing about the "
            "static detector's prediction? State what is observed, what is not, and what remains unknown.")
AGENT = dict(max_iterations=9, max_tool_calls=2, max_context_chars=24000, num_predict=3072,
             inference_timeout_s=90, wall_clock_s=480, max_tokens=180000)
ARMS = {"AGENT": {"agent": AGENT, "decoding": {"num_ctx": 12288},
                  "v4": {"retrieval_mode": "QUERY", "contract_version": "4.3"}}}
TOOLS = (ToolBinding(ST.TOOL_ID, ST.FACET, ST.ARGUMENTS), ToolBinding(IT.TOOL_ID, IT.FACET, IT.ARGUMENTS))
FROZEN_KIND = "DEV_EVALUATION_FRESH_COHORT"
KINDS = ("DEV_DEBUG", "DEV_SMOKE", FROZEN_KIND)
SOURCES = sorted([p.relative_to(ROOT).as_posix() for p in (ROOT / "investigation_v4").glob("*.py")]
                 + [p.relative_to(ROOT).as_posix() for p in (ROOT / "evaluation/task08").glob("*.py")]
                 + ["dacn/investigation.py", "context_collector.py", "d0/schemas/pe-structure-output-v1.schema.json",
                    "d0/schemas/pe-structure-input-v1.schema.json", "d0/schemas/pe-imports-table-output-v1.schema.json",
                    "investigation_v4/ordinal_table.json"])


def make(arm: str, seed: int):
    spec = ARMS[arm]
    return AgentConfig(**spec["agent"]), DecodingOptions(seed=seed, **spec["decoding"]), V4Config(**spec["v4"])


def sources() -> Dict[str, str]:
    return {p: runner.file_sha(ROOT / p) for p in SOURCES}


def _backend(home: Path, state):
    cfg = AppConfig.from_home(home)
    sf = inv.source_format_of(state)       # trusted: Node B's committed format facet
    reg, orch = inv.build_detector_backend(cfg, include_imports_table=True, include_structure=True, source_format=sf)
    return cfg, sf, reg, orch


def prepare(out: Path, *, set_name: str, arm: str, seed: int, kind: str, cohort: Path = COHORT,
            aliases: Optional[List[str]] = None, ollama_info=None) -> Dict[str, Any]:
    if out.exists():
        raise FileExistsError(f"NEW_VERSION_REQUIRED: {out}")
    if seed not in SEEDS or arm not in ARMS or kind not in KINDS:
        raise ValueError("ARM_SEED_OR_KIND_NOT_IN_PROTOCOL")
    mock_info = (ollama_info or {}).get("status") == "MOCK"
    if not mock_info:
        ollama_info = runner.probe_ollama()
        check_qwen(ollama_info)
    git = git_state()
    if kind == FROZEN_KIND and git["tracked_dirty"]:
        raise RuntimeError("FROZEN_PREPARE_REQUIRES_CLEAN_TRACKED_TREE")
    man = runner.read(cohort / "cohort_manifest.json")
    ref = {c["alias"]: c for c in runner.read(cohort / "EVALUATOR_ONLY" / "reference.json")["cases"]}
    cases = [c for c in man["cases"] if c["set"] == set_name and (aliases is None or c["alias"] in aliases)]
    if not cases:
        raise ValueError("EMPTY_SELECTION")
    run_key = hashlib.sha256(str(out.resolve()).encode()).hexdigest()[:16]
    rows, parity = [], []
    out.mkdir(parents=True)
    for c in cases:
        data = cohort_mod.load_record(c)                       # runtime-only, SHA-verified vs manifest
        FR.parse_bytes(data)                                   # feature-only, strict
        slot = RUNTIME / run_key / hashlib.sha256((run_key + c["alias"]).encode()).hexdigest()[:16]
        target = slot / "targets" / "target.bin"
        target.parent.mkdir(parents=True)
        target.write_bytes(data)
        if runner.file_sha(target) != c["record_sha256"]:
            raise ValueError("STAGING_SHA_MISMATCH")
        home = slot / "home"
        t0 = time.monotonic()
        it = app.intake_file(str(target), AppConfig.from_home(home))
        path = cm.case_path(AppConfig.from_home(home).cases_dir, it["case_id"])
        cfg, sf, reg, orch = _backend(home, cm.read_json(path))
        rec = inv.run_static_prediction(cfg, orch, path, cm.read_json(path), source_format=sf)
        state = cm.read_json(path)
        pred = (inv.read_prediction_evidence(state) or {}).get("value")
        name = f"{c['alias']}_initial_state.json"
        runner.write_new(out / name, state)
        rows.append({"alias": c["alias"], "case_path": str(path), "home": str(home), "staged_path": str(target),
                     "record_sha256": c["record_sha256"], "source_format": sf, "initial_file": name,
                     "prediction_outcome": rec.outcome, "static_latency_s": round(time.monotonic() - t0, 3)})
        r = ref[c["alias"]]
        parity.append({"alias": c["alias"], "reference_score": r["raw_score"],
                       "pipeline_score": pred["raw_score"] if pred else None,
                       "match": bool(pred) and abs(pred["raw_score"] - r["raw_score"]) < 1e-9})
        runner.write_new(out / "EVALUATOR_ONLY" / f"{c['alias']}_leakage.json",
                         {"tokens": [t for t in (r.get("avclass"), r.get("appeared")) if t and len(str(t)) >= 4]})
    runner.write_new(out / "cases.json", rows)
    runner.write_new(out / "EVALUATOR_ONLY" / "score_parity.json", parity)
    mm = inv.load_model_manifest()
    freeze = {"harness_version": HARNESS_VERSION, "arm": arm, "seed": seed, "set": set_name, "kind": kind,
              "track": FR.TRACK, "identity_strength": "PARTIAL", "question": QUESTION,
              "agent_config": AGENT, "arm_spec": ARMS[arm], "cohort_manifest_sha256": runner.file_sha(cohort / "cohort_manifest.json"),
              "source_hashes": sources(), "git": git, "ollama": ollama_info,
              "expected_qwen": EXPECTED_QWEN if not mock_info else "MOCK",
              "model_sha256": mm["model_sha256"], "threshold": mm["threshold_selection"]["primary_threshold"],
              "initial_hashes": {r["initial_file"]: runner.file_sha(out / r["initial_file"]) for r in rows},
              "prediction_source": "replay adapter: LightGBM on the vector built from the EMBER record (TASK 05C method)"}
    runner.write_new(out / "freeze.json", freeze)
    return {"freeze": freeze, "parity_all_match": all(p["match"] for p in parity), "n": len(rows)}


def validate_freeze(out: Path, *, allow_mock: bool) -> Dict[str, Any]:
    f = runner.read(out / "freeze.json")
    if f["source_hashes"] != sources():
        raise ValueError("SOURCE_DRIFT")
    for name, h in f["initial_hashes"].items():
        if runner.file_sha(out / name) != h:
            raise ValueError(f"INPUT_DRIFT {name}")
    if not allow_mock:
        check_qwen(runner.probe_ollama())
    return f


def isolation(report, initial, tokens) -> Dict[str, Any]:
    turns = report.get("turns", [])
    blob = json.dumps([t["context"]["facts"] for t in turns], ensure_ascii=False).lower()
    resolved = (report.get("verification") or {}).get("resolved_sources", [])
    pred_ids = {e["evidence_id"] for e in initial["evidence"] if e["facet"] == "static.pe_malware_prediction"}
    checks = {"same_initial_state": report.get("initial_state") == initial,
              "question_in_every_turn": all(t["context"]["facts"]["question"] == QUESTION for t in turns),
              "detector_not_citable": not any(s.get("evidence_id") in pred_ids for s in resolved),
              "no_evaluator_tokens": not any(str(t).lower() in blob for t in tokens),
              "no_label_field": '"label"' not in blob and '"avclass"' not in blob}
    return dict(checks, passed=all(checks.values()))


def run(out: Path, *, authorized_by: Optional[str] = None,
        planner_factory: Optional[Callable[[str], Any]] = None) -> Dict[str, Any]:
    is_mock = planner_factory is not None
    if not is_mock and not authorized_by:
        raise PermissionError("Owner authorization string required for a live Qwen run")
    f = validate_freeze(out, allow_mock=is_mock)
    cfg_a, dec, v4 = make(f["arm"], f["seed"])
    done = []
    for row in runner.read(out / "cases.json"):
        alias = row["alias"]
        dest = out / f"{alias}_{f['arm']}.json"
        if dest.exists():
            continue
        if not is_mock:
            check_qwen(runner.probe_ollama())
        path = Path(row["case_path"])
        state, initial = cm.read_json(path), runner.read(out / row["initial_file"])
        base = {"arm": f["arm"], "alias": alias, "seed": f["seed"], "question": QUESTION, "track": FR.TRACK,
                "identity_strength": "PARTIAL", "source_format": row["source_format"], "authorized_by": authorized_by,
                "harness_version": HARNESS_VERSION, "evaluation_kind": f["kind"],
                "planner_kind": "MOCK_LLM" if is_mock else "LOCAL_QWEN", "prediction_source": f["prediction_source"]}
        if state != initial or runner.file_sha(Path(row["staged_path"])) != row["record_sha256"]:
            rec = dict(base, status="INFRA_INTERRUPTED", failure="STATE_OR_TARGET_CHANGED_NO_RETRY", turns=[], final=None)
            runner.write_new(dest, rec)
            done.append((alias, rec["status"], None))
            continue
        events: List[Dict[str, Any]] = []
        try:
            _cfg, _sf, reg, orch = _backend(Path(row["home"]), state)
            policy = audit.attach(orch, events)
            planner = planner_factory(alias) if is_mock else v4w.V4Planner(cfg_a, dec)
            report = v4w.run(path, cfg_a, v4, reg, orch, policy, question=QUESTION, planner=planner, decoding=dec,
                             events=events, tools=TOOLS)
        except Exception as exc:
            report = {"status": "HARNESS_EXCEPTION", "failure": f"{type(exc).__name__}: {exc}",
                      "traceback": traceback.format_exc(), "turns": [], "final": None, "initial_state": initial,
                      "final_state": cm.read_json(path), "events": events, "latency_s": None}
        report.update(base)
        tokens = runner.read(out / "EVALUATOR_ONLY" / f"{alias}_leakage.json")["tokens"]
        if report["status"] != "HARNESS_EXCEPTION":
            report["isolation_checks"] = isolation(report, initial, tokens)
        runner.write_new(dest, report)
        done.append((alias, report["status"], (report.get("isolation_checks") or {}).get("passed")))
        print(alias, f["arm"], f["seed"], report["status"], (report.get("failure") or "")[:120],
              "isolation", done[-1][2], flush=True)
    return {"arm": f["arm"], "seed": f["seed"], "planner": "MOCK_LLM" if is_mock else "LOCAL_QWEN", "runs": done}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--set", dest="set_name", choices=["COHORT", "DEV_SMOKE"], required=True)
    p.add_argument("--arm", default="AGENT", choices=list(ARMS))
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--kind", required=True, choices=list(KINDS))
    r = sub.add_parser("run")
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--authorized-by", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        res = prepare(a.out, set_name=a.set_name, arm=a.arm, seed=a.seed, kind=a.kind)
        print(json.dumps({"n": res["n"], "parity_all_match": res["parity_all_match"]}))
    else:
        print(json.dumps(run(a.out, authorized_by=a.authorized_by), default=str)[:2000])


if __name__ == "__main__":
    main()
