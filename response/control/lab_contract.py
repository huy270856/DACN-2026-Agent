"""Versioned same-user academic lab receipt; distinct from MOCK and service v3."""
from datetime import datetime
import hashlib
import re
from .contract import canonical,fingerprint,typed_id
from bc_contracts import validate_target_ref

VERSION="response-audit-lab-v1"
APPROVAL="control-lab-approval-v1"
METHOD="NATIVE_SAME_USER_CONFIRMATION"
ACTIONS={"BLOCK_FILE_EXECUTION","ROLLBACK_BLOCK_EXECUTION"}


def sha(value):
    if not isinstance(value,str) or not re.fullmatch(r"[a-f0-9]{64}",value):raise ValueError("LAB_SHA_REQUIRED")
    return value


def validate_operation(op):
    required={"schema_version","action_id","case_id","expected_revision","action","target_ref","identity","target_sid",
              "native_plan","restores_receipt_id","expires_at","nonce","policy_version"}
    if not isinstance(op,dict) or set(op)!=required or op["schema_version"]!="control-lab-operation-v1" or op["policy_version"]!="manual-benign-lab-actions-v1":raise ValueError("LAB_OPERATION_CONTRACT")
    typed_id(op["action_id"],"ACT")
    if not re.fullmatch(r"CASE-[a-f0-9]{32}",str(op["case_id"])) or type(op["expected_revision"]) is not int or op["expected_revision"]<1:raise ValueError("LAB_CASE_REVISION")
    if op["action"] not in ACTIONS:raise ValueError("LAB_ACTION_DENIED")
    validate_target_ref(op["target_ref"])
    identity=op["identity"]
    if not isinstance(identity,dict) or set(identity)!={"root_id","volume_id","file_id","sha256","target_sid","path"}:raise ValueError("LAB_IDENTITY")
    typed_id(identity["root_id"],"ROOT");sha(identity["sha256"])
    if not re.fullmatch(r"S-1-5-(?:[0-9]+-)*[0-9]+",str(op["target_sid"])) or identity["target_sid"]!=op["target_sid"]:raise ValueError("LAB_SID_BINDING")
    ref=op["target_ref"]
    if (ref["kind"]!="FILE" or ref["observed"]["path"]!=identity["path"] or (ref.get("verified_digest") or {}).get("algorithm")!="sha256"
        or (ref.get("verified_digest") or {}).get("value")!=identity["sha256"] or ref["snapshot"].get("device")!=identity["volume_id"]
        or ref["snapshot"].get("inode")!=identity["file_id"]):raise ValueError("LAB_NODE_B_IDENTITY_BINDING")
    plan=op["native_plan"]
    if not isinstance(plan,dict) or set(plan)!={"before_sddl","after_sddl","restore_before_sddl","restore_blocked_sddl"}:raise ValueError("LAB_ACL_PLAN")
    if any(not isinstance(plan[k],str) or not 1<=len(plan[k])<=65536 for k in ("before_sddl","after_sddl")):raise ValueError("LAB_ACL_BUDGET")
    if op["action"]=="ROLLBACK_BLOCK_EXECUTION":
        typed_id(op["restores_receipt_id"],"RCP")
        if any(not isinstance(plan[k],str) for k in ("restore_before_sddl","restore_blocked_sddl")):raise ValueError("LAB_RESTORE_BINDING")
    elif op["restores_receipt_id"] is not None or plan["restore_before_sddl"] is not None or plan["restore_blocked_sddl"] is not None:raise ValueError("LAB_BLOCK_CANNOT_RESTORE")
    if datetime.fromisoformat(op["expires_at"]).tzinfo is None:raise ValueError("LAB_EXPIRY_TIMEZONE")
    sha(op["nonce"])
    return op


def validate_lab_receipt(receipt):
    required={"schema_version","receipt_id","action_id","action","case_id","target_ref","identity","approved_at_revision",
              "approval_event","operation_digest","operation","mode","status","verification_method","outcome","restores_receipt_id","recorded_at"}
    if not isinstance(receipt,dict) or set(receipt)!=required or receipt["schema_version"]!=VERSION or receipt["mode"]!="LAB_REAL":raise ValueError("LAB_RECEIPT_CONTRACT")
    typed_id(receipt["receipt_id"],"RCP");op=validate_operation(receipt["operation"])
    for receipt_key,op_key in (("action_id","action_id"),("action","action"),("case_id","case_id"),("target_ref","target_ref"),
        ("identity","identity"),("approved_at_revision","expected_revision"),("restores_receipt_id","restores_receipt_id")):
        if receipt[receipt_key]!=op[op_key]:raise ValueError("LAB_RECEIPT_OPERATION_BINDING")
    if receipt["operation_digest"]!=fingerprint(op):raise ValueError("LAB_OPERATION_DIGEST")
    event=receipt["approval_event"]
    required_event={"schema_version","action_id","case_id","case_revision","operation_digest","authenticated_subject","authentication_method","decision","decided_at","expires_at","nonce"}
    if not isinstance(event,dict) or set(event)!=required_event or event["schema_version"]!=APPROVAL or event["authentication_method"]!=METHOD or event["decision"]!="APPROVED":raise ValueError("LAB_NATIVE_CONFIRMATION_REQUIRED")
    for key,value in {"action_id":op["action_id"],"case_id":op["case_id"],"case_revision":op["expected_revision"],"operation_digest":fingerprint(op),
        "authenticated_subject":op["target_sid"],"expires_at":op["expires_at"],"nonce":op["nonce"]}.items():
        if event[key]!=value:raise ValueError("LAB_APPROVAL_BINDING")
    decided=datetime.fromisoformat(event["decided_at"]);expires=datetime.fromisoformat(event["expires_at"])
    if decided.tzinfo is None or expires.tzinfo is None or decided>=expires:raise ValueError("LAB_CONFIRMATION_EXPIRED")
    out=receipt["outcome"];plan=op["native_plan"]
    if not isinstance(out,dict) or set(out)!={"schema_version","status","operation_digest","operator_sid","before_sddl","after_sddl","before_acl_digest","after_acl_digest","target_execute_allowed","verification_method"}:raise ValueError("LAB_OUTCOME_CONTRACT")
    if (out["schema_version"]!="control-lab-result-v1" or out["status"]!="VERIFIED" or out["operation_digest"]!=fingerprint(op)
        or out["operator_sid"]!=op["target_sid"] or out["before_sddl"]!=plan["before_sddl"] or out["after_sddl"]!=plan["after_sddl"]):raise ValueError("LAB_EFFECT_BINDING")
    for key in ("before","after"):
        if out[key+"_acl_digest"]!=hashlib.sha256(plan[key+"_sddl"].encode()).hexdigest():raise ValueError("LAB_ACL_DIGEST")
    expected=op["action"]=="ROLLBACK_BLOCK_EXECUTION"
    if type(out["target_execute_allowed"]) is not bool or out["target_execute_allowed"]!=expected or receipt["status"]!=("LAB_RESTORED_ACCESSCHECK_VERIFIED" if expected else "LAB_BLOCKED_ACCESSCHECK_VERIFIED"):raise ValueError("LAB_ACCESSCHECK_BINDING")
    if receipt["verification_method"]!="WIN32_ACCESSCHECK_CURRENT_USER_TOKEN" or out["verification_method"]!=receipt["verification_method"]:raise ValueError("LAB_VERIFICATION_METHOD")
    return receipt
