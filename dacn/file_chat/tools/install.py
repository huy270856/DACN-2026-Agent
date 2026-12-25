"""Installs the two analyzers of the file research AI behind the unchanged D1-D9 path (`file-chat-policy-v1`).

The schemas are registered in this process only. D4 stays default-deny: each analyzer has its own allowlist entry, and only
the Ghidra one may write to its isolated scratch folder. The SLM supplies at most short literal search words; an address
is accepted only if an earlier result already showed it (checked in case_tools.py), and again by the schema here.
"""
from copy import deepcopy
from pathlib import Path

from agent.config import AgentConfig
from d0 import validate as D0
from investigation_v4 import code_view_tool as CV, evidence_adapter as EA, rea_tools as RT
from investigation_v4.controller import ToolBinding, V4Controller
from investigation_v4.imports_table_tool import file_sha
from orchestrator.execution_adapter import _read_stdout_payload, make_artifact_reader, wire_error
from orchestrator.execution_control import adapter_interpreter, interpreter_pins
from orchestrator.result_validator import ResultValidationError, validate_tool_result

HERE = Path(__file__).resolve().parent
STRINGS, CODE = "static.strings_search", "static.code_read_rea"
# The version follows the analyzer code, so evidence saved by older code is never reused.
VERSION = "0.1." + str(int(file_sha(HERE / "code_adapter.py")[:4] + file_sha(HERE / "strings_adapter.py")[:4], 16))
STRINGS_RULES, CODE_RULES = "strings-search-v1", "code-read-v1"
MAX_PAGE = 5000


def _obj(props, required=None, extra=False):
    return {"type": "object", "additionalProperties": extra, "required": required or list(props), "properties": props}


_INT, _STR = {"type": "integer", "minimum": 0}, {"type": "string"}
_SHA = {"type": "string", "pattern": "^[a-f0-9]{64}$"}
_UNTRUSTED = {"const": "UNTRUSTED_CONTENT"}
_ADDR = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]{4,16}$"}
REGIONS = ("DATA", "CODE_SECTION", "OTHER_SECTION", "RESOURCE", "VERSION_INFO", "MANIFEST", "DOTNET_METADATA", "DEBUG_INFO", "EXPORT_TABLE",
           "OVERLAY", "IMPORT_TABLE", "HEADER", "CERTIFICATE_TABLE", "UNKNOWN")
_TERMS = {"type": "array", "maxItems": 4, "items": {"type": "string", "pattern": "^[\\x21-\\x7e]([\\x20-\\x7e]{0,38}[\\x21-\\x7e])?$"}}
_COUNTS = {"type": "object", "propertyNames": {"enum": list(REGIONS)}, "additionalProperties": _INT}
_CATS = [c for c, _ in EA.CATEGORIES]
SCHEMAS = {
    "file-strings-input-v1": _obj({"rules_version": {"const": STRINGS_RULES}, "terms": _TERMS,
                                     "page": {"type": "integer", "minimum": 1, "maximum": MAX_PAGE}}),
    "file-strings-output-v1": _obj({
        "schema_version": {"const": "file-strings-output-v1"}, "rules_version": {"const": STRINGS_RULES}, "target_sha256": _SHA,
        "terms": _TERMS, "page": _INT, "pages": _INT, "page_size": {"const": 20}, "total_strings": _INT, "matched": _INT, "min_len": _INT,
        "other_program_text": _INT, "regions_scanned": _COUNTS, "regions_matched": _COUNTS, "limitations": {"type": "array", "items": _STR},
        "items": {"type": "array", "maxItems": 20, "items": _obj({
            "id": _STR, "offset": _INT, "encoding": {"enum": ["ASCII", "UTF16LE"]}, "region": {"enum": list(REGIONS)},
            "section": {"type": ["string", "null"], "maxLength": 8}, "category": {"enum": [None, *_CATS]},
            "value": {"type": "string", "maxLength": 160}, "truncated": {"type": "boolean"}, "trust_level": _UNTRUSTED})}}),
    "file-code-input-v1": _obj({"rules_version": {"const": CODE_RULES}, "mode": {"enum": ["SCAN", "FUNCTION"]}, "address": _ADDR}),
}
_code = deepcopy(D0.SCHEMAS["code-view-output-v2"])     # the product contract plus the fields added here
_code["$id"] = "https://example.invalid/dacn/file-chat/file-code-output-v1.schema.json"
_code["properties"].update(
    schema_version={"const": "file-code-output-v1"}, rules_version={"const": CODE_RULES}, mode={"enum": ["SCAN", "FUNCTION"]}, address=_ADDR,
    neighbours_left_out=_INT, neighbours={"type": "array", "maxItems": 40, "items": _obj({
        "address": {"type": "string", "pattern": "^0x[0-9a-f]{4,16}$"}, "link": {"enum": ["CALLER", "CALLEE"]},
        "of": {"type": "string", "pattern": "^K[1-8]$"}, "text": {"type": "string", "maxLength": 8000}, "original_chars": _INT,
        "trust_level": _UNTRUSTED})})
_code["required"] = [*_code["required"], "rules_version", "mode", "address", "neighbours", "neighbours_left_out"]


def _raise_text_limit(node):
    if isinstance(node, dict):
        if node.get("maxLength") == 8000 and node is not _code["properties"]["neighbours"]["items"]["properties"]["text"]:
            node["maxLength"] = 60000
        for v in node.values():
            _raise_text_limit(v)
    elif isinstance(node, list):
        for v in node:
            _raise_text_limit(v)


_raise_text_limit(_code)
SCHEMAS["file-code-output-v1"] = _code
D0.SCHEMAS.update(SCHEMAS)

LIMITS = {STRINGS: {"timeout_ms": 30000, "max_output_bytes": 65536, "max_artifact_bytes": 131072, "max_concurrency": 1},
          CODE: dict(CV.LIMITS)}
CONTRACT = {STRINGS: ("file-strings-input-v1", "file-strings-output-v1"), CODE: ("file-code-input-v1", "file-code-output-v1")}


def strings_args(terms, page):
    return {"rules_version": STRINGS_RULES, "terms": list(terms), "page": page}


def code_args(address=None):
    return {"rules_version": CODE_RULES, "mode": "FUNCTION" if address else "SCAN", "address": address}


def _install(tool, registry, installation):
    from orchestrator.executor import PinnedAdapter
    repo, v4 = HERE.parents[2], Path(CV.__file__).resolve().parent
    pid = "dacn_file_chat_" + tool.split(".")[1]
    if tool == STRINGS:
        script, extra, tail = HERE / "strings_adapter.py", [v4 / "evidence_adapter.py"], []
        pins = []
    else:
        t = RT.load()
        script = HERE / "code_adapter.py"
        extra = [v4 / "code_view_adapter.py", v4 / "code_rules.py", v4 / "low_integrity.py", repo / "orchestrator" / "execution_control.py"]
        tail, pins = ["--tools", t["local_path"]], [*t["pins"], (t["local_path"], file_sha(t["local_path"]))]
    pins = [(str(p), file_sha(p)) for p in [*interpreter_pins(), script, *extra]] + pins
    adapter = PinnedAdapter(pid, VERSION, pid + "_adapter", (str(adapter_interpreter()), "-I", str(script), *tail), tuple(pins))
    effects = dict(CV.EFFECTS) if tool == CODE else {"reads_target": True, "executes_foreign_code": False, "writes_filesystem": False,
                                                     "mutates_target": False, "requires_human_approval": False, "cleanup_required": False}
    spec = {"schema_version": "d0-v1", "tool_id": tool, "tool_version": VERSION, "capability": tool,
            "description": "Read-only analyzer of the file research AI", "input_schema_id": CONTRACT[tool][0], "output_schema_id": CONTRACT[tool][1],
            "provider": adapter.provider(), "effects": effects, "limits": LIMITS[tool], "supported_targets": ["FILE"], "enabled": True}
    registry.register_tool(spec)
    installation.install(provider_id=pid, version=VERSION, adapter_id=pid + "_adapter", command=adapter.command, pins=list(adapter.pins))
    return spec


def check_payload(tool, v, args):
    if tool == STRINGS:
        if (v["terms"], v["page"]) != (args["terms"], args["page"]):
            raise ValueError("answer is for another search")
        first = (v["page"] - 1) * v["page_size"] + 1
        if [i["id"] for i in v["items"]] != [f"T{n}" for n in range(first, first + len(v["items"]))]:
            raise ValueError("string ids out of order")
        if sum(v["regions_matched"].values()) != v["matched"] or sum(v["regions_scanned"].values()) != v["total_strings"]:
            raise ValueError("region counts do not add up")
    else:
        if (v["mode"], v["address"]) != (args["mode"], args["address"]):
            raise ValueError("answer is for another function")
        CV.check_payload(v)


def from_execution_for(tool):
    def from_execution(output, call, spec, *, artifact_root):
        reader = make_artifact_reader(artifact_root)
        receipt, observations, status = output.receipt, [], output.receipt["outcome"]
        payload = _read_stdout_payload(output, reader) if status == "SUCCESS" else None
        if payload is not None:
            try:
                D0.validate(spec["input_schema_id"], call["arguments"])
                D0.validate(CONTRACT[tool][1], payload)
                check_payload(tool, payload, call["arguments"])
                seen = receipt["target_binding"]
                want = call["target_ref"]["verified_digest"]["value"]
                if seen["status"] != "VERIFIED" or not payload["target_sha256"] == want == seen["observed_ref"]["verified_digest"]["value"]:
                    raise ValueError("target hash differs")
            except (ValueError, KeyError, TypeError) as exc:
                raise ResultValidationError("RESULT_INVALID", str(exc)) from exc
            if len(D0.canonical_json_bytes(payload)) > call["budget"]["max_output_bytes"]:
                raise ResultValidationError("BUDGET_EXCEEDED", "payload exceeds the output budget")
            observations.append({"facet": tool, "status": "SUCCESS", "coverage": "PARTIAL", "value": payload, "limitations": payload["limitations"],
                                 "content_origin": "provider_output", "trust_level": "UNTRUSTED_CONTENT", "artifact_ref": None})
        result = {"schema_version": "d0-v1", **{k: receipt[k] for k in ("run_id", "call_id", "case_id", "tool_id", "tool_version", "provider")},
                  "target_ref": call["target_ref"], "status": status, "observations": observations, "receipt_sha256": D0.digest(receipt),
                  "raw_artifacts": [], "error": wire_error(output.error)}
        return validate_tool_result(result, receipt, call, spec, artifact_reader=reader)
    return from_execution


def build(config, tool):
    """One orchestrator per analyzer. Raises rea_tools.NotAvailable if the Ghidra toolchain is missing."""
    from orchestrator.case_bridge import CaseBridge
    from orchestrator.core import Orchestrator
    from orchestrator.policy_engine import PolicyConfig, PolicyEngine
    from orchestrator.provider_install import ProviderInstallation
    from orchestrator.registry import ToolRegistry
    from orchestrator.trust import InMemoryKeyProvider, TrustedSigner
    registry, installation = ToolRegistry(), ProviderInstallation()
    spec = _install(tool, registry, installation)
    ident = frozenset({(spec["tool_id"], spec["tool_version"], spec["provider"]["id"])})
    policy = PolicyEngine(PolicyConfig(tool_allowlist=ident, scratch_write_tools=ident if tool == CODE else frozenset(),
                                       policy_version="file-chat-policy-v1", budget_caps=dict(LIMITS[tool])))
    orch = Orchestrator(registry=registry, policy=policy, signer=TrustedSigner(InMemoryKeyProvider()), installation=installation,
                        bridge=CaseBridge(audit_ledger_root=config.ledgers_dir), artifact_root=config.artifacts_dir,
                        run_ledger_path=config.run_ledger_path, result_adapters={tool: from_execution_for(tool)})
    return registry, orch


class ArgController(V4Controller):
    """Controller for one call with checked arguments. The base class blocks a tool whose facet is already in the case;
    here the same analyzer may run again with OTHER arguments, and the agent refuses exact repeats."""

    def __init__(self, registry, orch, state, tool, args, timeout_ms=None):
        self._timeout_ms = timeout_ms                        # only ever shortens the limit of the tool
        super().__init__(registry, orch, AgentConfig(), state, orch._policy, [ToolBinding(tool, tool, args)])
        self._seen_toolcalls.clear()

    def _build_toolcall(self, tool, state):
        call = super()._build_toolcall(tool, state)
        lim = self._registry.get_tool(tool["tool_id"], tool["tool_version"], require_enabled=True)["limits"]
        call["budget"] = {k: lim[k] for k in ("timeout_ms", "max_output_bytes")}
        if self._timeout_ms:
            call["budget"]["timeout_ms"] = max(1, min(lim["timeout_ms"], int(self._timeout_ms)))
        return call
