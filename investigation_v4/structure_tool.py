"""TASK 08: D2 installer + tool-specific D7 validator for `static.pe_structure` 0.1.0.

The source format (RAW_PE | EMBER_FEATURE_RECORD) is chosen by the TRUSTED backend from Node B's
format facet and pinned on the adapter command line; the model cannot select it. Read-only effects.
"""
from copy import deepcopy
import sys
from pathlib import Path

from d0.validate import canonical_json_bytes, digest, validate
from orchestrator.execution_adapter import make_artifact_reader, _read_stdout_payload, wire_error
from orchestrator.result_validator import ResultValidationError, validate_tool_result

from . import feature_record, structure_rules
from .imports_table_tool import file_sha
from orchestrator.execution_control import adapter_interpreter as _adapter_interpreter, interpreter_pins as _interpreter_pins

TOOL_ID = FACET = "static.pe_structure"
VERSION = "0.1.0"
ARGUMENTS = {"rules_version": structure_rules.RULES_VERSION}          # EMBER_FEATURE_RECORD replay (TASK 08)
ARGUMENTS_RAW = {"rules_version": structure_rules.RULES_VERSION_14}  # RAW_PE (TASK 15B; v1.1-v1.3 history only)


def arguments_for(source_format):
    return dict(ARGUMENTS_RAW if source_format == "RAW_PE" else ARGUMENTS)
INPUT_SCHEMA, OUTPUT_SCHEMA = "pe-structure-input-v1", "pe-structure-output-v1"
LIMITS = {"timeout_ms": 30000, "max_output_bytes": 65536, "max_artifact_bytes": 131072, "max_concurrency": 1}
SOURCE_FORMATS = ("RAW_PE", feature_record.FORMAT)
EXPECTED = {"RAW_PE": ("RAW_PE_E2E", "STRONG"), feature_record.FORMAT: (feature_record.TRACK, "PARTIAL")}


def provider_id(source_format):
    return {"RAW_PE": "dacn_pe_structure_raw", feature_record.FORMAT: "dacn_pe_structure_record"}[source_format]


def install(registry, installation, source_format):
    if source_format not in SOURCE_FORMATS:
        raise ValueError("unknown source format")
    from orchestrator.executor import PinnedAdapter
    here = Path(__file__).resolve().parent
    script = here / "structure_adapter.py"
    interpreter = _adapter_interpreter()
    paths = [*_interpreter_pins(), script, here / "structure_rules.py", here / "feature_record.py"]
    if source_format == "RAW_PE":
        import lief
        from research.independent_static_ml import pe_extractor, ember_v2
        paths += [Path(pe_extractor.__file__).resolve(), Path(ember_v2.__file__).resolve(),
                  Path(lief.__file__).resolve(), Path(lief._lief.__file__).resolve()]
    pid = provider_id(source_format)
    adapter = PinnedAdapter(pid, VERSION, pid + "_adapter",
                            (str(interpreter), "-I", str(script), "--source-format", source_format),
                            tuple((str(p), file_sha(p)) for p in paths))
    spec = {"schema_version": "d0-v1", "tool_id": TOOL_ID, "tool_version": VERSION, "capability": FACET,
            "description": "Deterministic structural indicator facts (sections, imports summary, header, string counts); observations, not a verdict",
            "input_schema_id": INPUT_SCHEMA, "output_schema_id": OUTPUT_SCHEMA, "provider": adapter.provider(),
            "effects": {"reads_target": True, "executes_foreign_code": False, "writes_filesystem": False,
                        "mutates_target": False, "requires_human_approval": False, "cleanup_required": False},
            "limits": dict(LIMITS), "supported_targets": ["FILE"], "enabled": True}
    registry.register_tool(spec)
    installation.install(provider_id=pid, version=VERSION, adapter_id=pid + "_adapter",
                         command=adapter.command, pins=list(adapter.pins))
    return spec


def check_payload(payload, source_format):
    if payload["source_format"] != source_format:
        raise ValueError("structure payload source_format differs from the installed adapter")
    if (payload["track"], payload["identity_strength"]) != EXPECTED[source_format]:
        raise ValueError("track/identity_strength inconsistent with source format")
    if payload["rules_version"] != arguments_for(source_format)["rules_version"]:
        raise ValueError("rules_version differs from the version pinned for this source format")
    if (payload["claimed_pe_sha256"] is None) != (source_format == "RAW_PE"):
        raise ValueError("claimed_pe_sha256 present exactly for feature records")
    for i, f in enumerate(payload["facts"], 1):
        if f["id"] != f"F{i}":
            raise ValueError("fact ids must be F1..Fn in order")
        if (f["rule_id"] not in structure_rules.RULE_IDS
                or f["description"] != structure_rules.descriptions(payload["rules_version"])[f["rule_id"]]):
            raise ValueError("unknown rule or description")


def normalize(payload, receipt, call, spec, *, source_format, error=None, artifact_reader=None):
    payload, receipt, call, spec = deepcopy((payload, receipt, call, spec))

    def reject(code, message):
        raise ResultValidationError(code, message)
    try:
        for name, value in (("execution_receipt", receipt), ("tool_call", call), ("tool_spec", spec)):
            validate(name, value)
        if (spec["tool_id"], spec["input_schema_id"], spec["output_schema_id"]) != (TOOL_ID, INPUT_SCHEMA, OUTPUT_SCHEMA):
            raise ValueError("Wrong structure contracts")
        if spec["provider"]["id"] != provider_id(source_format):
            raise ValueError("Structure provider differs from the trusted source format")
        validate(INPUT_SCHEMA, call["arguments"])
        if call["arguments"] != arguments_for(source_format):
            raise ValueError("Structure arguments differ from the trusted rules version for this source")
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
            check_payload(payload, source_format)
        except ValueError as exc:
            reject("RESULT_INVALID", str(exc))
        if len(encoded) > min(call["budget"]["max_output_bytes"], spec["limits"]["max_output_bytes"]):
            reject("BUDGET_EXCEEDED", "Structure payload exceeds output budget")
        binding = receipt["target_binding"]
        requested, observed = call["target_ref"], binding["observed_ref"]
        if binding["status"] != "VERIFIED" or requested["kind"] != "FILE" or observed["kind"] != "FILE":
            reject("TARGET_CHANGED", "Structure analyzer requires verified file binding")
        if not requested.get("verified_digest") or not observed.get("verified_digest"):
            reject("TARGET_CHANGED", "Missing file digests")
        if not payload["target_sha256"] == requested["verified_digest"]["value"] == observed["verified_digest"]["value"]:
            reject("TARGET_CHANGED", "Structure hash differs from admitted target")
        observations.append({"facet": FACET, "status": "SUCCESS", "coverage": "COMPLETE", "value": payload,
                             "limitations": payload["limitations"], "content_origin": "provider_output",
                             "trust_level": "UNTRUSTED_CONTENT", "artifact_ref": None})
    result = {"schema_version": "d0-v1",
              **{k: receipt[k] for k in ("run_id", "call_id", "case_id", "tool_id", "tool_version", "provider")},
              "target_ref": call["target_ref"], "status": status, "observations": observations,
              "receipt_sha256": digest(receipt), "raw_artifacts": [], "error": error}
    return validate_tool_result(result, receipt, call, spec, artifact_reader=artifact_reader)


def from_execution_for(source_format):
    def from_execution(output, call, spec, *, artifact_root):
        reader = make_artifact_reader(artifact_root)
        payload = _read_stdout_payload(output, reader) if output.receipt["outcome"] == "SUCCESS" else None
        return normalize(payload, output.receipt, call, spec, source_format=source_format,
                         error=wire_error(output.error), artifact_reader=reader)
    return from_execution
