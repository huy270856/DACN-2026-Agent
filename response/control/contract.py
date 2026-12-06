"""Pure response-audit-v2 contract; no filesystem effects, authority or keys."""
import hashlib
import json
import re
from datetime import datetime

VERSION = "response-audit-v2"
ID = {kind: re.compile(kind + r"-[0-9a-f]{32}\Z") for kind in ("ACT", "RCP", "CHL", "ROOT")}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def typed_id(value, kind):
    if not isinstance(value, str) or not ID[kind].fullmatch(value):
        raise ValueError("INVALID_" + kind + "_ID")
    return value


def validate_mock_approval(event):
    """Separate contract; production d0-v1 approval validation still rejects it."""
    fields = {"schema_version", "request_id", "case_id", "action_id", "decision", "authenticated_subject",
              "authentication_method", "decided_at", "expires_at", "case_revision", "action_digest_sha256"}
    if (not isinstance(event, dict) or set(event) != fields
            or event["schema_version"] != "control-mock-approval-v1"
            or event["authentication_method"] != "MOCK_INTERACTIVE"
            or not str(event["authenticated_subject"]).startswith("MOCK-ANALYST-")
            or event["decision"] not in ("APPROVED", "REJECTED")
            or type(event["case_revision"]) is not int or event["case_revision"] < 1):
        raise ValueError("INVALID_MOCK_APPROVAL_EVENT")
    typed_id(event["action_id"], "ACT")
    for field in ("decided_at", "expires_at"):
        if datetime.fromisoformat(event[field]).tzinfo is None:
            raise ValueError("MOCK_APPROVAL_TIMEZONE_REQUIRED")
    if not re.fullmatch(r"[0-9a-f]{64}", str(event["action_digest_sha256"])):
        raise ValueError("INVALID_MOCK_APPROVAL_DIGEST")
    return event


def validate_receipt(receipt):
    if isinstance(receipt,dict) and receipt.get("schema_version") == "response-audit-lab-v1":
        from .lab_contract import validate_lab_receipt
        return validate_lab_receipt(receipt)
    if isinstance(receipt,dict) and receipt.get("schema_version") == "response-audit-v3":
        from .native_contract import validate_native_receipt
        return validate_native_receipt(receipt)
    from bc_contracts import validate_target_ref
    from d0.validate import digest
    required = {"schema_version", "receipt_id", "action_id", "action", "case_id", "target_ref", "identity",
                "approved_at_revision", "approval_event", "challenge_id", "operation_digest", "mode", "status",
                "verification_method", "before_acl_digest", "recorded_at", "restores_receipt_id"}
    if not isinstance(receipt, dict) or set(receipt) != required or receipt["schema_version"] != VERSION:
        raise ValueError("INVALID_RESPONSE_RECEIPT")
    for field, kind in (("receipt_id", "RCP"), ("action_id", "ACT"), ("challenge_id", "CHL")):
        typed_id(receipt[field], kind)
    if receipt["action"] not in ("BLOCK_FILE_EXECUTION", "ROLLBACK_BLOCK_EXECUTION"):
        raise ValueError("UNSUPPORTED_CONTROL_ACTION")
    if receipt["mode"] != "MOCK" or receipt["verification_method"] != "MOCK_STATE_ONLY":
        raise ValueError("LIVE_CONTROL_NOT_IMPLEMENTED")
    expected = "MOCK_APPLIED" if receipt["action"] == "BLOCK_FILE_EXECUTION" else "MOCK_RESTORED"
    if receipt["status"] != expected or receipt["before_acl_digest"] is not None:
        raise ValueError("INVALID_MOCK_OUTCOME")
    if type(receipt["approved_at_revision"]) is not int or receipt["approved_at_revision"] < 1:
        raise ValueError("INVALID_APPROVAL_BASE_REVISION")
    event = receipt["approval_event"]
    if not isinstance(event, dict) or event.get("decision") != "APPROVED" or not event.get("authenticated_subject"):
        raise ValueError("APPROVAL_REQUIRED")
    if event.get("case_revision") != receipt["approved_at_revision"] or event.get("action_id") != receipt["action_id"]:
        raise ValueError("APPROVAL_BINDING_MISMATCH")
    if event.get("case_id") != receipt["case_id"] or event.get("authentication_method") != "MOCK_INTERACTIVE":
        raise ValueError("MOCK_AUTH_BINDING_REQUIRED")
    validate_mock_approval(event)
    validate_target_ref(receipt["target_ref"])
    if receipt["action"] == "ROLLBACK_BLOCK_EXECUTION":
        typed_id(receipt["restores_receipt_id"], "RCP")
    elif receipt["restores_receipt_id"] is not None:
        raise ValueError("BLOCK_CANNOT_RESTORE")
    if not re.fullmatch(r"[0-9a-f]{64}", str(receipt["operation_digest"])):
        raise ValueError("INVALID_OPERATION_DIGEST")
    identity = receipt["identity"]
    if not isinstance(identity, dict) or set(identity) != {"root_id", "volume_id", "file_id", "sha256", "target_sid", "path"}:
        raise ValueError("INVALID_TARGET_IDENTITY")
    typed_id(identity["root_id"], "ROOT")
    if not isinstance(identity["target_sid"], str) or not identity["target_sid"].startswith("MOCK-SID-"):
        raise ValueError("MOCK_TARGET_SID_REQUIRED")
    if not re.fullmatch(r"[0-9a-f]{64}", str(identity["sha256"])):
        raise ValueError("INVALID_TARGET_SHA256")
    ref = receipt["target_ref"]
    if (ref["kind"] != "FILE" or (ref.get("verified_digest") or {}).get("value") != identity["sha256"]
            or ref["snapshot"].get("device") != identity["volume_id"]
            or ref["snapshot"].get("inode") != identity["file_id"]):
        raise ValueError("RECEIPT_TARGET_BINDING_MISMATCH")
    operation = {"action_id": receipt["action_id"], "action": receipt["action"], "case_id": receipt["case_id"],
                 "expected_revision": receipt["approved_at_revision"], "identity": identity, "target_ref": ref,
                 "restores_receipt_id": receipt["restores_receipt_id"]}
    if fingerprint(operation) != receipt["operation_digest"]:
        raise ValueError("RECEIPT_OPERATION_DIGEST_MISMATCH")
    approved = {"action_id": operation["action_id"], "action_type": operation["action"],
                "case_id": operation["case_id"], "expected_revision": operation["expected_revision"],
                "target_ref": ref, "effect_summary": "MOCK ONLY: " + canonical(operation)}
    if digest(approved) != event.get("action_digest_sha256"):
        raise ValueError("RECEIPT_APPROVAL_DIGEST_MISMATCH")
    return receipt
