"""Protected native intent/lease/receipt lifecycle in the existing ControlStore.

No Windows effects live in Python. A private native host persists an intent,
releases the SQLite writer, performs its handle-bound effect, then submits its
sealed observation. Interrupted intents require inspection; never auto replay.
"""
from datetime import datetime, timezone
import json
import re
import secrets
import time
import uuid

import case_manager as cm
from .contract import canonical, fingerprint, validate_receipt
from .native_contract import VERSION


class NativeEffectLedger:
    def __init__(self, broker, service_instance):
        self.broker, self.store, self.instance = broker, broker.store, service_instance
        self._case_locks = {}
        with self.store.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS native_effect_intents (action_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, "
                       "lease_key TEXT NOT NULL, lease_id TEXT UNIQUE NOT NULL, receipt_id TEXT UNIQUE NOT NULL, "
                       "body TEXT NOT NULL, signature TEXT NOT NULL, state TEXT NOT NULL, owner TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS native_file_leases (file_key TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS native_blocks (file_key TEXT PRIMARY KEY, receipt_id TEXT UNIQUE NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS native_receipt_signatures (receipt_id TEXT PRIMARY KEY, signature TEXT NOT NULL)")
            db.execute("CREATE TRIGGER IF NOT EXISTS native_intent_immutable BEFORE UPDATE OF action_id,request_id,lease_key,lease_id,receipt_id,body,signature,owner ON native_effect_intents "
                       "BEGIN SELECT RAISE(ABORT,'IMMUTABLE_NATIVE_INTENT'); END")
            db.execute("CREATE TRIGGER IF NOT EXISTS native_receipt_sig_immutable BEFORE UPDATE ON native_receipt_signatures "
                       "BEGIN SELECT RAISE(ABORT,'IMMUTABLE_NATIVE_RECEIPT_SIGNATURE'); END")
            # A new native service lifetime cannot claim an old OS authority.
            # Keep its file lease; neither timeout nor restart permits replay.
            db.execute("UPDATE native_effect_intents SET state='RECOVERY_REQUIRED' WHERE state='INTENT_DURABLE' AND owner!=?", (self.instance,))

    def _intent(self, row):
        body = json.loads(row["body"])
        if self.broker._signature(body) != row["signature"]: raise ValueError("NATIVE_INTENT_TAMPERED")
        return body

    @staticmethod
    def _file_key(body):
        native = body["native_preflight"]
        return fingerprint({"volume":native["identity"]["volume_id"],"file":native["identity"]["file_id"]})

    def begin(self, request_id, peer):
        if not self.instance or self.instance == "UNBOUND": raise ValueError("PROTECTED_SERVICE_LIFETIME_REQUIRED")
        body = self.broker.read_request(request_id, peer)
        case_path = self.broker.cases_root / body["case_id"] / "case_state.json"
        case_lock = cm.locked_case(case_path)
        case_lock.__enter__()
        keep = False
        try:
            with self.store.transaction() as db:
                row = db.execute("SELECT * FROM native_requests WHERE id=?", (request_id,)).fetchone()
                request = self.broker._row(row)
                if row["state"] != "APPROVED_NATIVE_NO_EFFECT": raise ValueError("FRESH_NATIVE_APPROVAL_REQUIRED")
                approval = json.loads(row["approval"])
                if min(request["expires"],approval["expires"]) <= time.time(): raise ValueError("NATIVE_APPROVAL_EXPIRED")
                state = self.broker._load_case(request["case_id"])
                if (state["revision"] != request["approval_base_revision"] or state["target_ref"] != request["target_ref"]
                    or state["lifecycle_status"] == "CLOSED"):
                    raise ValueError("CASE_CHANGED_BEFORE_NATIVE_INTENT")
                native = request["native_preflight"]
                if not isinstance(native.get("security_descriptor_sddl"),str) or not isinstance(native.get("planned_after_sddl"),str):
                    raise ValueError("NATIVE_EXACT_ACL_PLAN_REQUIRED")
                file_key = self._file_key(request)
                if db.execute("SELECT 1 FROM native_file_leases WHERE file_key=?", (file_key,)).fetchone():
                    raise ValueError("NATIVE_FILE_BUSY_OR_RECOVERY_REQUIRED")
                active = db.execute("SELECT receipt_id FROM native_blocks WHERE file_key=?", (file_key,)).fetchone()
                restore = request.get("restores_receipt_id")
                if request["action"] == "BLOCK_FILE_EXECUTION" and active: raise ValueError("NATIVE_TARGET_ALREADY_BLOCKED")
                if request["action"] == "ROLLBACK_BLOCK_EXECUTION" and (not active or active["receipt_id"] != restore):
                    raise ValueError("NATIVE_RESTORE_ACTIVE_BLOCK_REQUIRED")
                lease,receipt = "LEASE-"+uuid.uuid4().hex,"RCP-"+uuid.uuid4().hex
                intent = {"schema_version":"native-effect-intent-v1","action_id":request["action_id"],"action_digest":request["action_digest"],
                          "request_id":request_id,"lease_id":lease,"receipt_id":receipt,"state":"INTENT_DURABLE",
                          "before_sddl":native["security_descriptor_sddl"],"planned_after_sddl":native["planned_after_sddl"],
                          "request":request,"approval":approval}
                db.execute("INSERT INTO native_effect_intents VALUES (?,?,?,?,?,?,?,?,?)",(request["action_id"],request_id,file_key,lease,receipt,
                           canonical(intent),self.broker._signature(intent),"INTENT_DURABLE",self.instance))
                db.execute("INSERT INTO native_file_leases VALUES (?,?)",(file_key,request["action_id"]))
                db.execute("UPDATE native_requests SET state='NATIVE_INTENT_DURABLE' WHERE id=?",(request_id,))
                self._case_locks[request["action_id"]] = case_lock
                keep = True
                return {k:v for k,v in intent.items() if k not in ("request","approval")}
        finally:
            if not keep: case_lock.__exit__(None,None,None)

    def commit(self, action_id, sealed_payload, native_seal):
        if not isinstance(sealed_payload,str) or len(sealed_payload.encode()) > 60000 or not re.fullmatch(r"[a-f0-9]{64}",str(native_seal)):
            raise ValueError("SEALED_NATIVE_OBSERVATION_REQUIRED")
        observation = json.loads(sealed_payload)
        try:
            with self.store.transaction() as db:
                row = db.execute("SELECT * FROM native_effect_intents WHERE action_id=?",(action_id,)).fetchone()
                if not row: raise ValueError("NATIVE_INTENT_REQUIRED")
                intent = self._intent(row)
                if row["state"] != "INTENT_DURABLE" or row["owner"] != self.instance:
                    raise ValueError("NATIVE_INTENT_REPLAY_OR_RECOVERY_REQUIRED")
                request,approval = intent["request"],intent["approval"]
                if (observation.get("schema_version") != "native-effect-observation-v1" or observation.get("action_id") != action_id
                    or observation.get("action_digest") != request["action_digest"] or observation.get("receipt_id") != intent["receipt_id"]
                    or observation.get("request_id") != request["request_id"] or observation.get("lease_id") != intent["lease_id"]
                    or observation.get("authority_id") != approval["authority_id"]):
                    raise ValueError("NATIVE_OBSERVATION_INTENT_MISMATCH")
                outcome = observation["outcome"]
                native = request["native_preflight"]
                recovery = outcome.get("status") == "RECOVERY_REQUIRED"
                if not recovery and (outcome.get("before_sddl") != intent["before_sddl"] or outcome.get("after_sddl") != intent["planned_after_sddl"]):
                    raise ValueError("NATIVE_OBSERVATION_PLAN_MISMATCH")
                event = {"schema_version":"native-control-approval-v1","decision":"APPROVED","case_id":request["case_id"],
                         "action_id":action_id,"case_revision":request["approval_base_revision"],"action_digest_sha256":request["action_digest"],
                         "authentication_method":"NATIVE_WINDOWS_LOGON_EXACT_SID","authenticated_subject":approval["authenticated_sid"],
                         "session_id":approval["session_id"],"expires_at":datetime.fromtimestamp(approval["expires"],timezone.utc).isoformat()}
                receipt = {"schema_version":VERSION,"receipt_id":intent["receipt_id"],"action_id":action_id,"action":request["action"],
                           "case_id":request["case_id"],"target_ref":request["target_ref"],"approved_at_revision":request["approval_base_revision"],
                           "approval_event":event,"challenge_id":request["challenge_id"],"operation_digest":request["action_digest"],"mode":"WINDOWS_NATIVE",
                           "status":outcome["status"],"verification_method":"NATIVE_EFFECT_UNCONFIRMED" if recovery else "WIN32_ACCESSCHECK_VERIFIED_INTERACTIVE_PEER_TOKEN",
                           "before_acl_digest":native["before_acl_digest"],"recorded_at":datetime.now(timezone.utc).isoformat(),
                           "restores_receipt_id":request.get("restores_receipt_id"),
                           "identity":{"root_id":request["root_id"],"volume_id":native["identity"]["volume_id"],"file_id":native["identity"]["file_id"],
                                       "sha256":native["sha256"],"target_sid":native["target_sid"],"path":native["target_path"]},
                           "native_evidence":{"request":request,"approval":approval,"sealed_payload":sealed_payload,"native_seal":native_seal}}
                validate_receipt(receipt)
                raw,sha = canonical(receipt),fingerprint(receipt)
                db.execute("INSERT INTO receipts VALUES (?,?,?,?)",(intent["receipt_id"],action_id,sha,raw))
                db.execute("INSERT INTO outbox VALUES (?,?,?)",(intent["receipt_id"],sha,raw))
                db.execute("INSERT INTO native_receipt_signatures VALUES (?,?)",(intent["receipt_id"],self.broker._signature(receipt)))
                db.execute("UPDATE native_effect_intents SET state=? WHERE action_id=?",("RECOVERY_REQUIRED" if recovery else "RECEIPTED",action_id))
                db.execute("UPDATE native_requests SET state=? WHERE id=?",("RECOVERY_REQUIRED" if recovery else "NATIVE_RECEIPTED",request["request_id"]))
                if not recovery:
                    db.execute("DELETE FROM native_file_leases WHERE action_id=?",(action_id,))
                    if request["action"] == "BLOCK_FILE_EXECUTION": db.execute("INSERT INTO native_blocks VALUES (?,?)",(row["lease_key"],intent["receipt_id"]))
                    else: db.execute("DELETE FROM native_blocks WHERE file_key=? AND receipt_id=?",(row["lease_key"],request["restores_receipt_id"]))
                return receipt
        finally:
            lock = self._case_locks.pop(action_id,None)
            if lock: lock.__exit__(None,None,None)

    def close(self):
        for lock in list(self._case_locks.values()): lock.__exit__(None,None,None)
        self._case_locks.clear()
