"""Bounded, identity-bound report reads shared by jobs and read-only views.

A report file is historical data, not an authority that can replace Node C's
verified target identity. Missing identity is never a successful binding here.
"""
import json
import re
from bc_contracts import same_target_ref
import case_manager as cm

MAX_REPORT_BYTES=8*1024*1024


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
