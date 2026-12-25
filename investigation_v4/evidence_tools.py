"""TASK 09B: D2 installers + tool-specific D7 validators for four read-only evidence tools.

  static.pe_strings 0.1.0, static.signature 0.1.1, static.version_info 0.1.0, context.file_location 0.1.0

All run the pinned `evidence_adapter.py` (tool name fixed on the command line by the trusted
installer). Each needs an explicit D4 allowlist entry added by the backend (opt-in); unknown tools
stay default-deny. context.file_location is a Node B context fact: its original path is taken by
trusted code from the Node B-committed `target_ref.observed.path`, pinned at install time, and the
adapter re-verifies that the file at that path still hashes to the admitted target (fail-closed).
"""
from copy import deepcopy
import sys
from pathlib import Path

from d0.validate import canonical_json_bytes, digest, validate
from orchestrator.execution_adapter import make_artifact_reader, _read_stdout_payload, wire_error
from orchestrator.result_validator import ResultValidationError, validate_tool_result

from . import evidence_adapter as EA
from .imports_table_tool import file_sha
from orchestrator.execution_control import adapter_interpreter as _adapter_interpreter, interpreter_pins as _interpreter_pins

VERSION = "0.1.0"
# TASK 27: signature 0.1.1 / signature-v0.2 reads names as UTF-8. Statuses and mapping are unchanged.
VERSIONS = {"static.signature": "0.1.1"}
TOOLS = {
    "static.pe_strings": ("pe-strings", "Bounded ASCII/UTF-16 strings with deterministic regex categories (S1..Sn); untrusted data"),
    "static.signature": ("signature", "Authenticode status (embedded and catalog), signer and issuer; read-only"),
    "static.version_info": ("version-info", "VS_VERSIONINFO CompanyName/ProductName/OriginalFilename/FileDescription; self-declared"),
    "context.file_location": ("file-location", "Node B source location bucket, Mark-of-the-Web zone, NAME_MASQUERADE heuristic"),
}
LIMITS = {"timeout_ms": 30000, "max_output_bytes": 65536, "max_artifact_bytes": 131072, "max_concurrency": 1}


def version(tool_id):
    return VERSIONS.get(tool_id, VERSION)


def arguments(tool_id):
    return dict(EA.ARGS[tool_id])


def schemas(tool_id):
    base = TOOLS[tool_id][0]
    return base + "-input-v1", base + "-output-v1"


def provider_id(tool_id):
    return "dacn_" + tool_id.replace(".", "_")


def original_path_of(state):
    """Trusted: Node B's committed source path for the admitted target (never model-supplied)."""
    path = (state.get("target_ref") or {}).get("observed", {}).get("path")
    if not path:
        raise ValueError("Node B target_ref has no source path")
    return str(path)


def install(tool_id, registry, installation, *, original_path=None):
    if tool_id not in TOOLS:
        raise ValueError("unknown evidence tool")
    from orchestrator.executor import PinnedAdapter
    here = Path(__file__).resolve().parent
    script = here / "evidence_adapter.py"
    interpreter = _adapter_interpreter()
    paths = [*_interpreter_pins(), script]
    if tool_id == "static.version_info":
        import lief
        paths += [Path(lief.__file__).resolve(), Path(lief._lief.__file__).resolve()]
    if tool_id == "static.signature" and EA.POWERSHELL.exists():
        paths.append(EA.POWERSHELL.resolve())
    command = [str(interpreter), "-I", str(script), "--tool", tool_id]
    if tool_id == "context.file_location":
        if not original_path:
            raise ValueError("context.file_location requires the Node B source path")
        command += ["--original-path", str(original_path)]
        paths.append(Path(original_path))   # executor requires absolute args pinned: also binds its digest
    pid = provider_id(tool_id)
    adapter = PinnedAdapter(pid, version(tool_id), pid + "_adapter", tuple(command),
                            tuple((str(p), file_sha(p)) for p in paths))
    inp, out = schemas(tool_id)
    spec = {"schema_version": "d0-v1", "tool_id": tool_id, "tool_version": version(tool_id), "capability": tool_id,
            "description": TOOLS[tool_id][1], "input_schema_id": inp, "output_schema_id": out,
            "provider": adapter.provider(),
            "effects": {"reads_target": True, "executes_foreign_code": False, "writes_filesystem": False,
                        "mutates_target": False, "requires_human_approval": False, "cleanup_required": False},
            "limits": dict(LIMITS), "supported_targets": ["FILE"], "enabled": True}
    registry.register_tool(spec)
    installation.install(provider_id=pid, version=version(tool_id), adapter_id=pid + "_adapter",
                         command=adapter.command, pins=list(adapter.pins))
    return spec


def check_payload(tool_id, payload):
    if payload["rules_version"] != EA.ARGS[tool_id]["rules_version"]:
        raise ValueError("rules_version differs from the pinned version")
    if tool_id == "static.pe_strings":
        items = payload["items"]
        if [i["id"] for i in items] != [f"S{n}" for n in range(1, len(items) + 1)]:
            raise ValueError("string handles must be S1..Sn in order")
        if len(items) > EA.MAX_ITEMS or any(len(i["value"]) > EA.MAX_CHARS for i in items):
            raise ValueError("string limits exceeded")
        if any(i["run_key"] and i["category"] != "REGISTRY" for i in items):
            raise ValueError("run_key only applies to REGISTRY strings")
    elif tool_id == "static.signature":
        s = payload["status"]
        if s == "NOT_CHECKED" and payload["signer"] is not None:
            raise ValueError("NOT_CHECKED cannot carry a signer")
        if s == "VALID" and payload["signature_type"] not in ("CATALOG", "EMBEDDED"):
            raise ValueError("VALID requires an embedded or catalog signature type")
    elif tool_id == "static.version_info":
        if not payload["present"] and any(v is not None for v in payload["fields"].values()):
            raise ValueError("absent version info cannot carry fields")
    elif tool_id == "context.file_location":
        f = payload["flags"]
        if ("NAME_MASQUERADE" in f) != (payload["file_name"].lower() in EA.SYSTEM_NAMES
                                         and payload["location_bucket"] != "SYSTEM_DIR"):
            raise ValueError("NAME_MASQUERADE inconsistent with name/location")
        m = payload["motw"]
        if ("MOTW_INTERNET" in f) != bool(m["present"] and (m["zone_id"] or 0) >= 3):
            raise ValueError("MOTW_INTERNET inconsistent with zone")


def normalize(payload, receipt, call, spec, *, tool_id, error=None, artifact_reader=None):
    payload, receipt, call, spec = deepcopy((payload, receipt, call, spec))

    def reject(code, message):
        raise ResultValidationError(code, message)
    inp, out = schemas(tool_id)
    try:
        for name, value in (("execution_receipt", receipt), ("tool_call", call), ("tool_spec", spec)):
            validate(name, value)
        if (spec["tool_id"], spec["input_schema_id"], spec["output_schema_id"]) != (tool_id, inp, out):
            raise ValueError("Wrong evidence tool contracts")
        if spec["provider"]["id"] != provider_id(tool_id):
            raise ValueError("Provider differs from the trusted installation")
        validate(inp, call["arguments"])
        if call["arguments"] != arguments(tool_id):
            raise ValueError("Arguments differ from the pinned rules version")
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
            validate(out, payload)
            encoded = canonical_json_bytes(payload)
            check_payload(tool_id, payload)
        except ValueError as exc:
            reject("RESULT_INVALID", str(exc))
        if len(encoded) > min(call["budget"]["max_output_bytes"], spec["limits"]["max_output_bytes"]):
            reject("BUDGET_EXCEEDED", "Evidence payload exceeds output budget")
        binding = receipt["target_binding"]
        requested, observed = call["target_ref"], binding["observed_ref"]
        if binding["status"] != "VERIFIED" or requested["kind"] != "FILE" or observed["kind"] != "FILE":
            reject("TARGET_CHANGED", "Evidence analyzer requires verified file binding")
        if not requested.get("verified_digest") or not observed.get("verified_digest"):
            reject("TARGET_CHANGED", "Missing file digests")
        if not payload["target_sha256"] == requested["verified_digest"]["value"] == observed["verified_digest"]["value"]:
            reject("TARGET_CHANGED", "Evidence hash differs from admitted target")
        observations.append({"facet": tool_id, "status": "SUCCESS", "coverage": "COMPLETE", "value": payload,
                             "limitations": payload["limitations"], "content_origin": "provider_output",
                             "trust_level": "UNTRUSTED_CONTENT", "artifact_ref": None})
    result = {"schema_version": "d0-v1",
              **{k: receipt[k] for k in ("run_id", "call_id", "case_id", "tool_id", "tool_version", "provider")},
              "target_ref": call["target_ref"], "status": status, "observations": observations,
              "receipt_sha256": digest(receipt), "raw_artifacts": [], "error": error}
    return validate_tool_result(result, receipt, call, spec, artifact_reader=artifact_reader)


def from_execution_for(tool_id):
    def from_execution(output, call, spec, *, artifact_root):
        reader = make_artifact_reader(artifact_root)
        payload = _read_stdout_payload(output, reader) if output.receipt["outcome"] == "SUCCESS" else None
        return normalize(payload, output.receipt, call, spec, tool_id=tool_id,
                         error=wire_error(output.error), artifact_reader=reader)
    return from_execution
