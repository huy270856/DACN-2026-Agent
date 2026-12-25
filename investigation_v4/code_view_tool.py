"""TASK 22A: D2 installer + D7 validator for `static.code_view_rea` 0.1.0, and the trusted runner ("Xem sâu").

The tool runs rea/Ghidra on the admitted, SHA-256-bound target through D1-D9 like every analyzer. Effects:
reads_target + writes_isolated_scratch (isolated-scratch-v1: D4 denies it unless the identity is also in
PolicyConfig.scratch_write_tools; D5 deletes <run>/scratch). Arguments are fixed by this module (code-view-input-v1
has const values); the model/Agent never calls this tool, and nothing it says reaches the adapter.

When it runs: only when the user asks for the code view of one scanned file (dashboard "Xem sâu"). Never in the
fast scan. Files up to 8 MiB. Missing/changed toolchain -> NOT_AVAILABLE without running anything.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import uuid

import case_manager as cm
from d0.validate import canonical_json_bytes, digest, validate
from orchestrator.execution_adapter import make_artifact_reader, _read_stdout_payload, wire_error
from orchestrator.result_validator import ResultValidationError, validate_tool_result
from orchestrator.execution_control import adapter_interpreter as _adapter_interpreter, interpreter_pins as _interpreter_pins

from . import code_rules as R
from . import rea_tools as RT
from .imports_table_tool import file_sha

TOOL_ID = FACET = "static.code_view_rea"
VERSION = "0.2.0"   # TASK 22E: output v2 (code_sections)
PROVIDER_ID = "dacn_code_view_rea"
INPUT_SCHEMA, OUTPUT_SCHEMA = "code-view-input-v1", "code-view-output-v2"
ARGUMENTS = {"select_version": R.SELECT_VERSION, "chain_version": R.CHAIN_VERSION}
LIMITS = {"timeout_ms": 240000, "max_output_bytes": 262144, "max_artifact_bytes": 524288, "max_concurrency": 1}
MAX_TARGET_BYTES = 8 * 1024 * 1024
EFFECTS = {"reads_target": True, "executes_foreign_code": False, "writes_filesystem": False,
           "writes_isolated_scratch": True, "mutates_target": False, "requires_human_approval": False,
           "cleanup_required": True}
STATES = ("RUNNING", "DONE", "NOT_AVAILABLE", "TIMEOUT", "TOO_LARGE", "UNSUPPORTED", "FAILED")


def identity(spec):
    return (spec["tool_id"], spec["tool_version"], spec["provider"]["id"])


def install(registry, installation, tools=None):
    """Raises rea_tools.NotAvailable when the toolchain is missing or differs from the manifest (fail closed)."""
    from orchestrator.executor import PinnedAdapter
    tools = tools or RT.load()
    here = Path(__file__).resolve().parent
    script = here / "code_view_adapter.py"
    code = [script, here / "code_rules.py", here / "low_integrity.py",
            Path(__file__).resolve().parents[1] / "orchestrator" / "execution_control.py"]
    pins = [(str(p), file_sha(p)) for p in [*_interpreter_pins(), *code]]
    pins += [(p, s) for p, s in tools["pins"]] + [(tools["local_path"], file_sha(tools["local_path"]))]
    command = (str(_adapter_interpreter()), "-I", str(script), "--tools", tools["local_path"])
    adapter = PinnedAdapter(PROVIDER_ID, VERSION, PROVIDER_ID + "_adapter", command, tuple(pins))
    spec = {"schema_version": "d0-v1", "tool_id": TOOL_ID, "tool_version": VERSION, "capability": FACET,
            "description": "Static code view for a human reader: up to 8 functions (code-select-v1), pseudocode as "
                           "untrusted text and deterministic behaviour chains (code-chain-rules-v1); not a verdict",
            "input_schema_id": INPUT_SCHEMA, "output_schema_id": OUTPUT_SCHEMA, "provider": adapter.provider(),
            "effects": dict(EFFECTS), "limits": dict(LIMITS), "supported_targets": ["FILE"], "enabled": True}
    registry.register_tool(spec)
    installation.install(provider_id=PROVIDER_ID, version=VERSION, adapter_id=PROVIDER_ID + "_adapter",
                         command=adapter.command, pins=list(adapter.pins))
    return spec


def check_payload(payload):
    ids = [f["id"] for f in payload["functions"]]
    if ids != [f"K{i}" for i in range(1, len(ids) + 1)]:
        raise ValueError("function ids must be K1..Kn in order")
    for c in payload["chains"]:
        if c["function_id"] not in ids:
            raise ValueError("chain refers to an unknown function")
        if c["rule_id"] not in R.CHAIN_RULES or c["text_vi"] != R.CHAIN_TEXT_VI[c["rule_id"]]:
            raise ValueError("unknown chain rule or text")
    if payload["status"] != "OK" and (payload["functions"] or payload["chains"]):
        raise ValueError("a non-OK code view carries no functions")


def normalize(payload, receipt, call, spec, *, error=None, artifact_reader=None):
    payload, receipt, call, spec = deepcopy((payload, receipt, call, spec))

    def reject(code, message):
        raise ResultValidationError(code, message)
    try:
        for name, value in (("execution_receipt", receipt), ("tool_call", call), ("tool_spec", spec)):
            validate(name, value)
        if (spec["tool_id"], spec["input_schema_id"], spec["output_schema_id"]) != (TOOL_ID, INPUT_SCHEMA, OUTPUT_SCHEMA):
            raise ValueError("Wrong code-view contracts")
        if spec["provider"]["id"] != PROVIDER_ID:
            raise ValueError("Code-view provider differs")
        validate(INPUT_SCHEMA, call["arguments"])
        if call["arguments"] != ARGUMENTS:
            raise ValueError("Code-view arguments differ from the pinned rules")
    except ValueError as exc:
        reject("RESULT_INVALID", str(exc))
    status = receipt["outcome"]
    if status == "SUCCESS" and (payload is None or error is not None):
        reject("RESULT_INVALID", "Successful analyzer requires payload without error")
    if status != "SUCCESS" and payload is not None:
        reject("RESULT_INVALID", "Failed analyzer cannot carry successful observations")
    observations = []
    if payload is not None:
        try:
            validate(OUTPUT_SCHEMA, payload)
            encoded = canonical_json_bytes(payload)
            check_payload(payload)
        except ValueError as exc:
            reject("RESULT_INVALID", str(exc))
        if len(encoded) > min(call["budget"]["max_output_bytes"], spec["limits"]["max_output_bytes"]):
            reject("BUDGET_EXCEEDED", "Code-view payload exceeds output budget")
        binding = receipt["target_binding"]
        requested, observed = call["target_ref"], binding["observed_ref"]
        if binding["status"] != "VERIFIED" or requested["kind"] != "FILE" or observed["kind"] != "FILE":
            reject("TARGET_CHANGED", "Code view requires verified file binding")
        if not requested.get("verified_digest") or not observed.get("verified_digest"):
            reject("TARGET_CHANGED", "Missing file digests")
        if not payload["target_sha256"] == requested["verified_digest"]["value"] == observed["verified_digest"]["value"]:
            reject("TARGET_CHANGED", "Code-view hash differs from admitted target")
        observations.append({"facet": FACET, "status": "SUCCESS", "coverage": "PARTIAL", "value": payload,
                             "limitations": payload["limitations"], "content_origin": "provider_output",
                             "trust_level": "UNTRUSTED_CONTENT", "artifact_ref": None})
    result = {"schema_version": "d0-v1",
              **{k: receipt[k] for k in ("run_id", "call_id", "case_id", "tool_id", "tool_version", "provider")},
              "target_ref": call["target_ref"], "status": status, "observations": observations,
              "receipt_sha256": digest(receipt), "raw_artifacts": [], "error": error}
    return validate_tool_result(result, receipt, call, spec, artifact_reader=artifact_reader)


def from_execution(output, call, spec, *, artifact_root):
    reader = make_artifact_reader(artifact_root)
    payload = _read_stdout_payload(output, reader) if output.receipt["outcome"] == "SUCCESS" else None
    return normalize(payload, output.receipt, call, spec, error=wire_error(output.error), artifact_reader=reader)


# ------------------------------------------------------------------------------------------------ runner
def build_orchestrator(config, tools=None):
    from orchestrator.registry import ToolRegistry
    from orchestrator.policy_engine import PolicyEngine, PolicyConfig
    from orchestrator.trust import TrustedSigner, InMemoryKeyProvider
    from orchestrator.provider_install import ProviderInstallation
    from orchestrator.case_bridge import CaseBridge
    from orchestrator.core import Orchestrator
    config.ensure_dirs()
    registry, installation = ToolRegistry(), ProviderInstallation()
    spec = install(registry, installation, tools)
    ident = frozenset({identity(spec)})
    policy = PolicyEngine(PolicyConfig(tool_allowlist=ident, scratch_write_tools=ident, policy_version="policy-v1.1",
                                       budget_caps={"timeout_ms": LIMITS["timeout_ms"], "max_output_bytes": 262144,
                                                    "max_artifact_bytes": 524288, "max_concurrency": 1}))
    orch = Orchestrator(registry=registry, policy=policy, signer=TrustedSigner(InMemoryKeyProvider()),
                        installation=installation, bridge=CaseBridge(audit_ledger_root=config.ledgers_dir),
                        artifact_root=config.artifacts_dir, run_ledger_path=config.run_ledger_path,
                        result_adapters={TOOL_ID: from_execution})
    return spec, orch


def tool_call(state):
    return {"schema_version": "d0-v1", "call_id": "CALL-codeview-" + uuid.uuid4().hex[:16],
            "case_id": state["case_id"], "expected_revision": state.get("revision", 1),
            "tool_id": TOOL_ID, "tool_version": VERSION, "provider_id": PROVIDER_ID,
            "target_ref": deepcopy(state["target_ref"]), "arguments": dict(ARGUMENTS),
            "reason": "TASK 22 code view requested by the user", "requested_by": "workflow",
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "budget": {"timeout_ms": LIMITS["timeout_ms"], "max_output_bytes": LIMITS["max_output_bytes"]}}


def _now():
    return datetime.now(timezone.utc).isoformat()


def status_path(config, case_id) -> Path:
    if not isinstance(case_id, str) or not cm.CASE_RE.fullmatch(case_id):
        raise ValueError("Invalid case_id")
    d = Path(config.home) / "code_views"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{case_id}.json"


def write_status(config, case_id, row):
    p = status_path(config, case_id)
    tmp = p.with_name(p.name + "." + uuid.uuid4().hex[:8] + ".tmp")
    tmp.write_text(json.dumps(row, ensure_ascii=False), encoding="utf-8")
    # TASK 24 E2E: on Windows the replace is refused while the dashboard is reading the same file; a row left at
    # RUNNING is later shown as "interrupted". Retry briefly, then raise as before.
    for attempt in range(20):
        try:
            os.replace(tmp, p)
            return
        except PermissionError:
            if attempt == 19:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.05)


def read_status(config, case_id):
    p = status_path(config, case_id)
    try:
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() and p.stat().st_size < 65536 else None
    except (OSError, ValueError):
        return None


def committed_view(state):
    """Latest committed code-view evidence in Node C (value = code-view-output-v1 or -v2), or None."""
    best = None
    for e in state.get("evidence", []):
        if e.get("facet") == FACET and e.get("status") == "SUCCESS" and isinstance(e.get("value"), dict):
            best = {"evidence_id": e.get("evidence_id"), "value": e["value"]}
    return best


def run(config, case_id, *, tools_loader=RT.load, orchestrator_factory=build_orchestrator):
    """Run the code view for one case. Writes the status file first (RUNNING) and last. Never raises for an
    expected outcome; the final row says DONE / NOT_AVAILABLE / TIMEOUT / TOO_LARGE / UNSUPPORTED / FAILED."""
    t0 = time.monotonic()
    case_file = cm.case_path(config.cases_dir, case_id)
    row = {"case_id": case_id, "state": "RUNNING", "started_at": _now(), "finished_at": None, "error": None,
           "duration_s": None, "evidence_id": None}
    write_status(config, case_id, row)

    def finish(state, error=None, **extra):
        row.update(state=state, error=error, finished_at=_now(), duration_s=round(time.monotonic() - t0, 1), **extra)
        write_status(config, case_id, row)
        return row
    try:
        state = cm.validate_case(cm.read_json(case_file))
        size = ((state.get("target_ref") or {}).get("snapshot") or {}).get("size_bytes")
        if not isinstance(size, int) or size > MAX_TARGET_BYTES:
            return finish("TOO_LARGE", "Chỉ xem sâu file tối đa 8 MiB.")
        try:
            tools = tools_loader()
        except RT.NotAvailable as exc:
            return finish("NOT_AVAILABLE", str(exc))
        _, orch = orchestrator_factory(config, tools)
        record = orch.run_tool_call(tool_call(state), case_file)
        if record.phase != "COMMITTED":
            return finish("FAILED", f"{record.phase}: {record.reason_code}")
        view = committed_view(cm.validate_case(cm.read_json(case_file)))
        if record.outcome == "TIMEOUT" or record.error == "TIMEOUT":
            return finish("TIMEOUT", "Quá 240 giây, đã dừng.")
        if record.outcome != "SUCCESS" or view is None:
            return finish("FAILED", f"{record.outcome}: {record.error}")
        status = view["value"]["status"]
        mapped = {"OK": "DONE", "TIMEOUT": "TIMEOUT", "UNSUPPORTED": "UNSUPPORTED"}.get(status, "FAILED")
        return finish(mapped, view["value"].get("error_code"), evidence_id=view["evidence_id"])
    except Exception as exc:   # recorded, never silent
        return finish("FAILED", f"{type(exc).__name__}: {str(exc)[:200]}")
