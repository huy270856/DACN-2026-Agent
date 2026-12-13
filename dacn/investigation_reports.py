"""Bounded, identity-bound report reads shared by jobs and read-only views.

A report file is historical data, not an authority that can replace Node C's
verified target identity. Missing identity is never a successful binding here.
"""
import json
import re
from bc_contracts import same_target_ref
import case_manager as cm

MAX_REPORT_BYTES=8*1024*1024

_TIMEOUT_MARKERS = ("timeouterror", "timed out", "timeout", "shared_budget_exhausted")
_VALIDATION_MARKERS = (
    "validation_repair_exhausted", "model_output_truncated", "validation_error",
    "v4_json", "v4_schema",
)
_OLLAMA_MARKERS = (
    "ollama", "empty content", "connectionrefused", "connection refused",
    "connection aborted", "connection reset", "connection", "urlerror",
    "httperror", "winerror 10061", "11434", "unreachable",
)


def final_validation_error(report):
    final = report.get("final") if isinstance(report, dict) else None
    if final is None:
        return None
    from investigation_v4 import contract
    version = report.get("schema_version", contract.VERSION_52)
    if version not in (contract.VERSION_50, contract.VERSION_51, contract.VERSION_52):
        return "V4_SCHEMA: unsupported persisted report contract"
    f1 = contract.f1_schema_v52() if version == contract.VERSION_52 else contract.f1_schema()
    f2 = contract.f2_schema_v52() if version == contract.VERSION_52 else contract.f2_schema_v5()
    try:
        if not isinstance(final, dict):
            raise ValueError("V4_SCHEMA: persisted final must be an object")
        allowed = set(f2["properties"]) | {"analysis_f1", "findings"}
        if set(final) != allowed:
            raise ValueError("V4_SCHEMA: persisted final fields do not match F1/F2 contract")
        contract.parse(json.dumps({"analysis": final["analysis_f1"], "findings": final["findings"]}), f1)
        contract.parse(json.dumps({k: final[k] for k in f2["properties"]}), f2)
    except (ValueError, TypeError) as exc:
        return str(exc)
    return None


def has_valid_final(report):
    return isinstance(report, dict) and report.get("final") is not None and final_validation_error(report) is None


def blocking_flags(report):
    rec = report.get("effective_recommendation") if isinstance(report, dict) else None
    fc = rec.get("flag_classes") if isinstance(rec, dict) else None
    if not isinstance(fc, dict):
        return []
    raw = list(fc.get("blocking") or []) + list(fc.get("unknown_as_blocking") or [])
    return sorted({str(x) for x in raw})


def extract_failure(report):
    if not isinstance(report, dict):
        return None
    failure = report.get("failure")
    if isinstance(failure, str) and failure.strip():
        return failure.strip()
    if failure is not None and not isinstance(failure, str):
        return str(failure)
    invalid = final_validation_error(report)
    if invalid:
        return invalid
    if not has_valid_final(report):
        turns = report.get("turns")
        if isinstance(turns, list):
            for turn in reversed(turns):
                if not isinstance(turn, dict):
                    continue
                for key in ("error", "validation_error"):
                    val = turn.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
                meta = turn.get("meta")
                if isinstance(meta, dict) and meta.get("done_reason") == "length":
                    return "MODEL_OUTPUT_TRUNCATED"
    return None


def classify_failure(failure_text, *, turns=(), blocking=(), status=None, has_final=False):
    txt = str(failure_text or "").strip()
    low = txt.lower()
    if txt:
        if any(m in low for m in _TIMEOUT_MARKERS):
            return "TIMEOUT"
        if any(m in low for m in _VALIDATION_MARKERS):
            return "VALIDATION"
        if any(m in low for m in _OLLAMA_MARKERS):
            return "OLLAMA"
        for turn in reversed(list(turns or ())):
            if not isinstance(turn, dict):
                continue
            verr = turn.get("validation_error")
            if isinstance(verr, str) and verr.strip() == txt:
                return "VALIDATION"
        return "RUNTIME"
    for turn in reversed(list(turns or ())):
        if not isinstance(turn, dict):
            continue
        if isinstance(turn.get("error"), str) and turn["error"].strip():
            return classify_failure(turn["error"])
        if isinstance(turn.get("validation_error"), str) and turn["validation_error"].strip():
            return "VALIDATION"
        meta = turn.get("meta")
        if isinstance(meta, dict) and meta.get("done_reason") == "length":
            return "VALIDATION"
    if has_final and (blocking or status == "FINISHED_FLAGGED"):
        return "VALIDATION"
    if not has_final or status == "INVESTIGATION_INCOMPLETE":
        return "RUNTIME"
    return None


def report_outcome(report):
    has_final = has_valid_final(report)
    raw_status = report.get("status") if isinstance(report, dict) else None
    blocking = blocking_flags(report)
    failure = extract_failure(report)
    turns = report.get("turns") if isinstance(report, dict) and isinstance(report.get("turns"), list) else ()
    kind = classify_failure(failure, turns=turns, blocking=blocking, status=raw_status, has_final=has_final)
    if (
        not has_final
        or failure is not None
        or raw_status == "INVESTIGATION_INCOMPLETE"
        or (raw_status is not None and raw_status not in ("FINISHED", "FINISHED_FLAGGED"))
    ):
        state = "FAILED"
        if kind is None:
            kind = "RUNTIME"
    elif raw_status == "FINISHED_FLAGGED" or blocking:
        state = "FLAGGED"
    else:
        state = "DONE"
        kind = None
    job_message = {
        "TIMEOUT": "Điều tra quá thời gian cho phép (AI phản hồi quá lâu). Kết quả quét không bị ảnh hưởng.",
        "OLLAMA": "AI (Ollama) gặp lỗi khi điều tra. Kết quả quét không bị ảnh hưởng.",
        "VALIDATION": "Phản hồi của AI không đúng định dạng hoặc bị cắt ngắn nên không dùng làm kết luận. Kết quả quét không bị ảnh hưởng.",
        "RUNTIME": "AI chưa hoàn tất điều tra do lỗi trong quá trình chạy. Kết quả quét không bị ảnh hưởng.",
    }.get(kind, "AI chưa hoàn tất điều tra.")
    return {
        "state": state,
        "has_final": has_final,
        "failure": failure,
        "failure_kind": kind,
        "blocking": blocking,
        "job_message": job_message,
    }


def read_bound_report(path,current):
    with path.open("rb") as handle:raw=handle.read(MAX_REPORT_BYTES+1)
    if len(raw)>MAX_REPORT_BYTES:raise ValueError("REPORT_SIZE_BUDGET")
    report=json.loads(raw.decode("utf-8-sig"))
    if not isinstance(report,dict) or report.get("case_id")!=current["case_id"]:raise ValueError("REPORT_CASE_MISMATCH")
    if report.get("schema_version") not in ("investigation-v5.0","investigation-v5.1","investigation-v5.2"):
        raise ValueError("REPORT_CONTRACT_MISMATCH")
    final=report.get("final_state")
    if not isinstance(final,dict):raise ValueError("REPORT_FINAL_CASE_MISSING")
    cm.validate_case(final)
    if (final["case_id"]!=current["case_id"] or type(report.get("final_revision")) is not int
        or report["final_revision"]<0 or report["final_revision"]!=final.get("revision")
        or report["final_revision"]>current["revision"]):raise ValueError("REPORT_REVISION_MISMATCH")
    refs=[final["target_ref"],current["target_ref"]]
    digests=[]
    for ref in refs:
        digest=ref.get("verified_digest")
        if (ref.get("identity_strength") not in ("STRONG","PARTIAL") or not isinstance(digest,dict)
            or digest.get("algorithm")!="sha256" or not isinstance(digest.get("value"),str)
            or not re.fullmatch(r"[A-Fa-f0-9]{64}",digest["value"])):
            raise ValueError("REPORT_VERIFIED_SHA_REQUIRED")
        digests.append(digest["value"].lower())
    if digests[0]!=digests[1] or not same_target_ref(*refs):raise ValueError("REPORT_TARGET_MISMATCH")
    return report
