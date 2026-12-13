"""TASK 15C: `response-audit-live-v1` receipt contract (pure; no filesystem effect, authority or keys).

A historical audit of a live QUARANTINE_FILE / RESTORE_FILE that response/prevention/live.py already performed
after a D8 approval. Node C stores it through the signed receipt path (case_manager._response_receipt); it never
changes the case lifecycle and grants no OS authority. Independent of response/control (MOCK / LAB code).

Binding checked here:
* approval_event is a production D8 `d0-v1` event (record_decision; subject from the OS authenticator), APPROVED,
  for this case / action_id / approved_at_revision;
* event.action_digest_sha256 == digest(approved_action) and approved_action matches the receipt (action type,
  case, revision, target_ref) - the approved action cannot be swapped;
* target_sha256 == the SHA-256 Node B verified for target_ref;
* status is a verified engine outcome, or MANUAL_CHECK_REQUIRED (never presented as success).
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime

VERSION = "response-audit-live-v1"
ENGINE = "prevention-live-v1"
ACTIONS = {"QUARANTINE_FILE": "QUARANTINED_VERIFIED", "RESTORE_FILE": "RESTORED_VERIFIED"}
STATUSES = {"QUARANTINED_VERIFIED", "RESTORED_VERIFIED", "MANUAL_CHECK_REQUIRED"}
RCP = re.compile(r"RCP-[0-9a-f]{32}\Z")
QACT = re.compile(r"QACT-[0-9a-f]{32}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
FIELDS = {"schema_version", "engine_version", "receipt_id", "action_id", "action", "case_id", "target_ref",
          "target_sha256", "approved_at_revision", "approved_action", "approval_event", "status", "original_path",
          "quarantine_path", "processes_stopped", "restores_receipt_id", "recorded_at"}
PROC_FIELDS = {"pid", "name", "create_time", "result"}
PROC_RESULTS = {"TERMINATED", "KILLED", "ALREADY_EXITED"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def fingerprint(value):
    """Same canonical form as response.control.contract.fingerprint (Node C receipt_sha256)."""
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _fail(code):
    raise ValueError("LIVE_RECEIPT_" + code)


def _aware(text):
    try:
        t = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        _fail("TIME")
    if t.tzinfo is None:
        _fail("TIME")
    return t


def validate_live_receipt(receipt):
    from bc_contracts import validate_target_ref
    from d0.validate import digest, validate
    if not isinstance(receipt, dict) or set(receipt) != FIELDS or receipt["schema_version"] != VERSION \
            or receipt["engine_version"] != ENGINE:
        _fail("CONTRACT")
    if not RCP.fullmatch(str(receipt["receipt_id"])) or not QACT.fullmatch(str(receipt["action_id"])):
        _fail("ID")
    if receipt["action"] not in ACTIONS or receipt["status"] not in STATUSES:
        _fail("ACTION")
    if (receipt["status"] != "MANUAL_CHECK_REQUIRED" and receipt["status"] != ACTIONS[receipt["action"]]):
        _fail("STATUS_BINDING")
    restores = receipt["restores_receipt_id"]
    if (receipt["action"] == "RESTORE_FILE") != (restores is not None) or (restores is not None and not RCP.fullmatch(str(restores))):
        _fail("RESTORE_LINK")
    rev = receipt["approved_at_revision"]
    if type(rev) is not int or rev < 1:
        _fail("REVISION")
    tr = receipt["target_ref"]
    validate_target_ref(tr)
    if tr.get("kind") != "FILE" or not SHA.fullmatch(str(receipt["target_sha256"])) \
            or (tr.get("verified_digest") or {}).get("value") != receipt["target_sha256"]:
        _fail("TARGET_DIGEST")
    for key in ("original_path", "quarantine_path"):
        if not isinstance(receipt[key], str) or not receipt[key] or len(receipt[key]) > 4096:
            _fail("PATH")
    procs = receipt["processes_stopped"]
    if not isinstance(procs, list) or len(procs) > 256:
        _fail("PROCESSES")
    for p in procs:
        if (not isinstance(p, dict) or set(p) != PROC_FIELDS or type(p["pid"]) is not int or p["pid"] < 0
                or not isinstance(p["name"], (str, type(None))) or not isinstance(p["create_time"], (int, float))
                or isinstance(p["create_time"], bool) or p["result"] not in PROC_RESULTS):
            _fail("PROCESSES")
    if receipt["action"] == "RESTORE_FILE" and procs:
        _fail("PROCESSES")
    action = receipt["approved_action"]
    if not isinstance(action, dict) or set(action) != {"action_id", "action_type", "case_id", "expected_revision",
                                                       "target_ref", "effect_summary"}:
        _fail("APPROVED_ACTION")
    if (action["action_id"] != receipt["action_id"] or action["action_type"] != receipt["action"]
            or action["case_id"] != receipt["case_id"] or action["expected_revision"] != rev
            or action["target_ref"] != tr):
        _fail("APPROVED_ACTION")
    event = receipt["approval_event"]
    try:
        validate("approval_event", event)
    except Exception:
        _fail("APPROVAL_EVENT")
    if (event["schema_version"] != "d0-v1" or event["decision"] != "APPROVED"
            or event["authentication_method"] != "local_os_account"
            or event["case_id"] != receipt["case_id"] or event["action_id"] != receipt["action_id"]
            or event["case_revision"] != rev or event["action_digest_sha256"] != digest(action)
            or not isinstance(event["authenticated_subject"], str) or not event["authenticated_subject"].strip()):
        _fail("APPROVAL_BINDING")
    if _aware(event["decided_at"]) >= _aware(event["expires_at"]) or _aware(receipt["recorded_at"]) < _aware(event["decided_at"]):
        _fail("TIME")
    return receipt
