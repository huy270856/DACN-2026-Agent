"""response-audit-v3: native observations and historical native approval.

Validation is not native-key verification and never creates OS authority. Native
host verifies creation seal; D8 signs the immutable outbox delivery envelope.
"""
from datetime import datetime
import hashlib
import json
import re

from bc_contracts import validate_target_ref
from .contract import canonical, fingerprint, typed_id

VERSION = "response-audit-v3"


def validate_native_receipt(receipt):
    required = {"schema_version","receipt_id","action_id","action","case_id","target_ref","identity",
                "approved_at_revision","approval_event","challenge_id","operation_digest","mode","status",
                "verification_method","before_acl_digest","recorded_at","restores_receipt_id","native_evidence"}
    if not isinstance(receipt,dict) or set(receipt) != required or receipt["schema_version"] != VERSION:
        raise ValueError("INVALID_NATIVE_RESPONSE_RECEIPT")
    for name,kind in (("receipt_id","RCP"),("action_id","ACT"),("challenge_id","CHL")):
        typed_id(receipt[name],kind)
    if receipt["mode"] != "WINDOWS_NATIVE" or receipt["action"] not in ("BLOCK_FILE_EXECUTION","ROLLBACK_BLOCK_EXECUTION"):
        raise ValueError("NATIVE_MODE_ACTION_REQUIRED")
    if receipt["status"] not in ("BLOCKED_ACCESSCHECK_VERIFIED","RESTORED_ACCESSCHECK_VERIFIED","RECOVERY_REQUIRED"):
        raise ValueError("NATIVE_OUTCOME_REQUIRED")
    expected = "BLOCKED_ACCESSCHECK_VERIFIED" if receipt["action"] == "BLOCK_FILE_EXECUTION" else "RESTORED_ACCESSCHECK_VERIFIED"
    if receipt["status"] != "RECOVERY_REQUIRED" and receipt["status"] != expected:
        raise ValueError("NATIVE_ACTION_OUTCOME_MISMATCH")
    event = receipt["approval_event"]
    event_fields = {"schema_version","decision","case_id","action_id","case_revision","action_digest_sha256",
                    "authentication_method","authenticated_subject","session_id","expires_at"}
    if (not isinstance(event,dict) or set(event) != event_fields or event.get("schema_version") != "native-control-approval-v1"
        or event.get("authentication_method") != "NATIVE_WINDOWS_LOGON_EXACT_SID" or event.get("decision") != "APPROVED"
        or event.get("action_id") != receipt["action_id"] or event.get("case_id") != receipt["case_id"]
        or event.get("case_revision") != receipt["approved_at_revision"]
        or event.get("action_digest_sha256") != receipt["operation_digest"]
        or not re.fullmatch(r"S-1-(?:\d+-)*\d+",str(event.get("authenticated_subject")))):
        raise ValueError("NATIVE_APPROVAL_BINDING_REQUIRED")
    if type(receipt["approved_at_revision"]) is not int or receipt["approved_at_revision"] < 1:
        raise ValueError("NATIVE_APPROVAL_BASE_REVISION_REQUIRED")
    evidence = receipt["native_evidence"]
    if not isinstance(evidence,dict) or set(evidence) != {"request","approval","sealed_payload","native_seal"}:
        raise ValueError("NATIVE_CREATION_EVIDENCE_REQUIRED")
    if not re.fullmatch(r"[a-f0-9]{64}",str(evidence["native_seal"])) or not isinstance(evidence["sealed_payload"],str):
        raise ValueError("NATIVE_CREATION_SEAL_REQUIRED")
    request = evidence["request"]
    if (request.get("schema_version") != "native-approval-request-v1" or request.get("action_id") != receipt["action_id"]
        or fingerprint({k:v for k,v in request.items() if k != "action_digest"}) != request.get("action_digest")
        or request["action_digest"] != receipt["operation_digest"] or request.get("target_ref") != receipt["target_ref"]
        or request.get("case_id") != receipt["case_id"] or request.get("approval_base_revision") != receipt["approved_at_revision"]
        or request.get("challenge_id") != receipt["challenge_id"] or request.get("action") != receipt["action"]
        or request.get("restores_receipt_id") != receipt["restores_receipt_id"] or request.get("policy_version") != "native-managed-actions-v1"):
        raise ValueError("NATIVE_IMMUTABLE_REQUEST_MISMATCH")
    approval = evidence["approval"]
    if (set(approval) != {"action_digest","nonce","authenticated_sid","session_id","authority_id","expires","native_seal"}
        or approval.get("action_digest") != receipt["operation_digest"] or approval.get("nonce") != request["nonce"]
        or approval.get("authenticated_sid") != event["authenticated_subject"] or approval.get("session_id") != request["requester_session"]
        or event["authenticated_subject"] != request["requester_sid"] or event["authenticated_subject"] != request["target_sid"]
        or type(event["session_id"]) is not int or event["session_id"] != approval["session_id"]
        or not re.fullmatch(r"AUTH-[a-f0-9]{64}",str(approval["authority_id"]))
        or not re.fullmatch(r"[a-f0-9]{64}",str(approval["native_seal"]))
        or datetime.fromisoformat(event["expires_at"]).tzinfo is None
        or abs(datetime.fromisoformat(event["expires_at"]).timestamp()-approval["expires"]) > 0.000001
        or approval["expires"] > request["expires"]):
        raise ValueError("NATIVE_HISTORICAL_APPROVAL_MISMATCH")
    payload = json.loads(evidence["sealed_payload"])
    if (set(payload) != {"schema_version","action_id","action_digest","receipt_id","request_id","lease_id","authority_id","outcome"}
        or not re.fullmatch(r"LEASE-[a-f0-9]{32}",str(payload.get("lease_id")))
        or payload.get("schema_version") != "native-effect-observation-v1" or payload.get("action_id") != receipt["action_id"]
        or payload.get("action_digest") != receipt["operation_digest"] or payload.get("receipt_id") != receipt["receipt_id"]
        or payload.get("request_id") != request["request_id"] or payload.get("authority_id") != approval.get("authority_id")
        or payload.get("outcome",{}).get("status") != receipt["status"]):
        raise ValueError("NATIVE_SEALED_OBSERVATION_MISMATCH")
    identity = receipt["identity"]
    if not isinstance(identity,dict) or set(identity) != {"root_id","volume_id","file_id","sha256","target_sid","path"}:
        raise ValueError("NATIVE_TARGET_IDENTITY_REQUIRED")
    typed_id(identity["root_id"],"ROOT")
    validate_target_ref(receipt["target_ref"])
    ref = receipt["target_ref"]
    native = request["native_preflight"]
    if (ref["kind"] != "FILE" or (ref.get("verified_digest") or {}).get("value") != identity["sha256"]
        or identity["root_id"] != request["root_id"] or identity["path"] != native["target_path"]
        or identity["sha256"] != native["sha256"] or identity["target_sid"] != native["target_sid"] or identity["target_sid"] != event["authenticated_subject"]
        or identity["volume_id"] != native["identity"]["volume_id"] or identity["file_id"] != native["identity"]["file_id"]
        or receipt["before_acl_digest"] != native["before_acl_digest"] or native.get("mode") != "READ_ONLY" or native.get("can_apply") is not False
        or not re.fullmatch(r"[a-f0-9]{64}",str(identity["sha256"]))
        or any(type(identity[k]) is not int or not 0 <= identity[k] < 2**64 for k in ("volume_id","file_id"))
        or type(request["requester_session"]) is not int or request["requester_session"] < 1):
        raise ValueError("NATIVE_TARGET_REFERENCE_MISMATCH")
    outcome = payload["outcome"]
    before, planned = native.get("security_descriptor_sddl"),native.get("planned_after_sddl")
    if (not isinstance(before,str) or not isinstance(planned,str)
        or hashlib.sha256(before.encode()).hexdigest() != native["before_acl_digest"]):
        raise ValueError("NATIVE_BEFORE_PLAN_DIGEST_MISMATCH")
    if receipt["status"] != "RECOVERY_REQUIRED":
        if (outcome.get("sha256") != identity["sha256"] or outcome.get("volume_id") != identity["volume_id"]
            or outcome.get("file_id") != identity["file_id"] or outcome.get("target_sid") != identity["target_sid"]
            or outcome.get("target_execute_allowed") is not (receipt["action"] == "ROLLBACK_BLOCK_EXECUTION")
            or outcome.get("before_sddl") != before or outcome.get("after_sddl") != planned
            or outcome.get("before_acl_digest") != native["before_acl_digest"]
            or outcome.get("after_acl_digest") != hashlib.sha256(planned.encode()).hexdigest()
            or outcome.get("verification_method",receipt["verification_method"]) != receipt["verification_method"]
            or receipt["verification_method"] != "WIN32_ACCESSCHECK_VERIFIED_INTERACTIVE_PEER_TOKEN"):
            raise ValueError("NATIVE_ACCESSCHECK_OUTCOME_MISMATCH")
    elif receipt["verification_method"] != "NATIVE_EFFECT_UNCONFIRMED":
        raise ValueError("UNCONFIRMED_EFFECT_MUST_REQUIRE_RECOVERY")
    elif (("before_sddl" in outcome and outcome["before_sddl"] != before)
          or ("planned_after_sddl" in outcome and outcome["planned_after_sddl"] != planned)
          or "target_execute_allowed" in outcome):
        raise ValueError("UNCONFIRMED_NATIVE_OBSERVATION_CONTRADICTS_PLAN")
    if receipt["action"] == "ROLLBACK_BLOCK_EXECUTION": typed_id(receipt["restores_receipt_id"],"RCP")
    elif receipt["restores_receipt_id"] is not None: raise ValueError("BLOCK_CANNOT_RESTORE")
    if datetime.fromisoformat(receipt["recorded_at"]).tzinfo is None: raise ValueError("NATIVE_RECEIPT_TIMEZONE_REQUIRED")
    return receipt
