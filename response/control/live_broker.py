"""Protected D8 worker request/approval ledger, sharing the single ControlStore.

Only the protected native host calls this over its inherited private channel.
No credentials, native authority signing key, Windows policy or arbitrary tool
commands enter Python. Native effects remain unavailable until the next backend.
"""
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import time
import uuid

from .contract import canonical, fingerprint, typed_id
from .store import ControlStore


class LiveControlBroker:
    def __init__(self, store_path, cases_root, roots, audit_key, *, service_instance="UNBOUND"):
        if not isinstance(audit_key, bytes) or len(audit_key) != 32:
            raise ValueError("BROKER_AUDIT_KEY_REQUIRED")
        self.store, self.cases_root, self.roots = ControlStore(store_path), Path(cases_root), roots
        self.__audit_key = audit_key
        with self.store.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS native_requests (id TEXT PRIMARY KEY, idem TEXT UNIQUE NOT NULL, "
                       "body TEXT NOT NULL, signature TEXT NOT NULL, state TEXT NOT NULL, approval TEXT)")
            if "expires" not in {r[1] for r in db.execute("PRAGMA table_info(native_requests)")}:
                db.execute("ALTER TABLE native_requests ADD COLUMN expires REAL NOT NULL DEFAULT 0")
            db.execute("CREATE TRIGGER IF NOT EXISTS native_request_body_immutable BEFORE UPDATE OF id,idem,body,signature ON native_requests "
                       "BEGIN SELECT RAISE(ABORT,'IMMUTABLE_NATIVE_REQUEST'); END")
        from .live_effects import NativeEffectLedger
        self.effects = NativeEffectLedger(self, service_instance)

    def _signature(self, body):
        return hmac.new(self.__audit_key, canonical(body).encode(), hashlib.sha256).hexdigest()

    def status(self):
        with self.store.transaction() as db:
            pending = db.execute("SELECT COUNT(*) FROM native_requests WHERE state='PENDING_NATIVE_APPROVAL' AND expires>?", (time.time(),)).fetchone()[0]
            mock_blocks = db.execute("SELECT COUNT(*) FROM mock_blocks").fetchone()[0]
            outbox = db.execute("SELECT COUNT(*) FROM outbox LEFT JOIN delivery USING(receipt_id) WHERE delivery.receipt_id IS NULL").fetchone()[0]
            native_blocks = db.execute("SELECT COUNT(*) FROM native_blocks").fetchone()[0]
            unresolved = db.execute("SELECT COUNT(*) FROM native_effect_intents WHERE state IN ('INTENT_DURABLE','RECOVERY_REQUIRED')").fetchone()[0]
            return {"schema_version":"native-control-status-v1", "can_apply":False,
                    "effect_backend":"NOT_AVAILABLE", "pending_native_requests":pending,
                    "outstanding_blocks":mock_blocks+native_blocks, "pending_audit_receipts":outbox,"unresolved_native_intents":unresolved,
                    "safe_to_uninstall":not (pending or mock_blocks or native_blocks or outbox or unresolved)}

    def _row(self, row):
        body = json.loads(row["body"])
        if not hmac.compare_digest(self._signature(body), row["signature"]):
            raise ValueError("NATIVE_REQUEST_TAMPERED")
        return body

    def _load_case(self, cid):
        import case_manager as cm
        if not re.fullmatch(r"CASE-[0-9a-f]{32}", str(cid)): raise ValueError("INVALID_CASE_ID")
        path = self.cases_root / cid / "case_state.json"
        try: return cm.validate_case(cm.read_json(path))
        except ValueError as error:
            if "8 MiB" in str(error): raise ValueError("CASE_SIZE_BUDGET") from error
            raise

    def resolve_target(self, command, peer):
        # This preview is not an approval/receipt and grants no authority.
        cid, root_id = command["case_id"], command["root_id"]
        if not re.fullmatch(r"CASE-[0-9a-f]{32}", str(cid)) or root_id not in self.roots:
            raise ValueError("REGISTERED_CASE_ROOT_REQUIRED")
        state = self._load_case(cid)
        if state.get("case_id") != cid or state.get("lifecycle_status") == "CLOSED": raise ValueError("CASE_UNAVAILABLE")
        ref = state["target_ref"]
        result = {"case_id": cid, "revision": state["revision"], "target_path": ref["observed"]["path"],
                  "expected_sha256": (ref.get("verified_digest") or {}).get("value"), "root_id": root_id}
        if command.get("restores_receipt_id"):
            prior = self.native_receipt(command["restores_receipt_id"])
            if prior["case_id"] != cid or prior["identity"]["root_id"] != root_id or prior["action"] != "BLOCK_FILE_EXECUTION" or prior["identity"]["target_sid"] != peer["sid"]:
                raise ValueError("SEPARATE_NATIVE_RESTORE_BINDING_REQUIRED")
            outcome = json.loads(prior["native_evidence"]["sealed_payload"])["outcome"]
            result.update(restore_before_sddl=outcome["before_sddl"],restore_blocked_sddl=outcome["after_sddl"])
        return result

    def request(self, command, peer):
        required = {"operation", "case_id", "root_id", "idempotency_key", "restores_receipt_id", "native_preflight"}
        if not isinstance(command, dict) or set(command) != required or command["operation"] not in ("REQUEST_BLOCK", "REQUEST_RESTORE"):
            raise ValueError("TYPED_NATIVE_REQUEST_REQUIRED")
        if set(peer) != {"sid", "session_id", "pid"} or not re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", str(peer["sid"])):
            raise ValueError("NATIVE_VERIFIED_PEER_REQUIRED")
        if type(peer["session_id"]) is not int or peer["session_id"] < 1 or type(peer["pid"]) is not int or peer["pid"] < 1:
            raise ValueError("INTERACTIVE_PEER_REQUIRED")
        cid, root_id = command["case_id"], typed_id(command["root_id"], "ROOT")
        if not re.fullmatch(r"CASE-[0-9a-f]{32}", str(cid)) or root_id not in self.roots:
            raise ValueError("CASE_OR_REGISTERED_ROOT_DENIED")
        if not re.fullmatch(r"[A-Za-z0-9-]{16,100}", str(command["idempotency_key"])):
            raise ValueError("INVALID_NATIVE_IDEMPOTENCY_KEY")
        if command["operation"] == "REQUEST_RESTORE":
            typed_id(command["restores_receipt_id"], "RCP")
            self.resolve_target(command,peer)  # Validate original immutable native receipt, not a block approval reuse.
        elif command["restores_receipt_id"] is not None:
            raise ValueError("BLOCK_CANNOT_RESTORE")
        state = self._load_case(cid)
        if state.get("schema_version") != "casestate-v1" or state.get("case_id") != cid or state.get("lifecycle_status") == "CLOSED":
            raise ValueError("CASE_NOT_OPEN_FOR_NATIVE_REQUEST")
        ref = state["target_ref"]
        if ref.get("kind") != "FILE" or not ref.get("verified_digest") or (state.get("assessment") or {}).get("validity") == "STALE_CONFLICT":
            raise ValueError("VERIFIED_CURRENT_FILE_CASE_REQUIRED")
        selected = Path(ref["observed"]["path"]).resolve(strict=True)
        root = Path(self.roots[root_id]["path"]).resolve(strict=True)
        if not selected.is_relative_to(root) or selected == root:
            raise ValueError("TARGET_OUTSIDE_REGISTERED_ROOT")
        native = command["native_preflight"]
        if (not isinstance(native, dict) or native.get("mode") != "READ_ONLY" or native.get("can_apply") is not False
            or native.get("sha256") != ref["verified_digest"]["value"] or native.get("target_sid") != peer["sid"]
            or Path(native.get("target_path", "")) != selected or native.get("case_revision") != state["revision"]):
            raise ValueError("NATIVE_PREFLIGHT_BINDING_REQUIRED")
        expected_root = self.roots[root_id]
        if (native.get("root_identity", {}).get("volume_id") != expected_root["volume_id"]
            or native.get("root_identity", {}).get("file_id") != expected_root["file_id"]):
            raise ValueError("REGISTERED_NATIVE_ROOT_CHANGED")
        semantic = {"command": {k:v for k,v in command.items() if k != "native_preflight"},
                    "target_sid": peer["sid"], "session_id": peer["session_id"]}
        with self.store.transaction() as db:
            old = db.execute("SELECT * FROM native_requests WHERE idem=?", (command["idempotency_key"],)).fetchone()
            if old:
                body = self._row(old)
                if body["semantic"] != semantic: raise ValueError("NATIVE_IDEMPOTENCY_CONFLICT")
                return dict(body, state=old["state"])
            if db.execute("SELECT COUNT(*) FROM native_requests WHERE state='PENDING_NATIVE_APPROVAL' AND expires>?", (time.time(),)).fetchone()[0] >= 32:
                raise ValueError("NATIVE_PENDING_QUEUE_FULL")
            rid = "NREQ-" + uuid.uuid4().hex
            body = {"schema_version": "native-approval-request-v1", "request_id": rid,
                    "action_id": "ACT-"+uuid.uuid4().hex, "challenge_id":"CHL-"+uuid.uuid4().hex,
                    "policy_version":"native-managed-actions-v1", "action": "BLOCK_FILE_EXECUTION" if command["operation"] == "REQUEST_BLOCK" else "ROLLBACK_BLOCK_EXECUTION", "semantic": semantic,
                    "case_id": cid, "approval_base_revision": state["revision"], "target_ref": ref,
                    "target_path": str(selected), "root_id": root_id, "target_sid": peer["sid"],
                    "native_preflight": native,
                    "restores_receipt_id":command["restores_receipt_id"],
                    "requester_sid": peer["sid"], "requester_session": peer["session_id"],
                    "nonce": secrets.token_hex(32), "expires": time.time()+120, "created_at": datetime.now(timezone.utc).isoformat()}
            body["action_digest"] = fingerprint(body)
            db.execute("INSERT INTO native_requests (id,idem,body,signature,state,approval,expires) VALUES (?,?,?,?,?,NULL,?)",
                       (rid, command["idempotency_key"], canonical(body), self._signature(body), "PENDING_NATIVE_APPROVAL", body["expires"]))
            return dict(body, state="PENDING_NATIVE_APPROVAL")

    def read_request(self, request_id, peer):
        if not re.fullmatch(r"NREQ-[0-9a-f]{32}", str(request_id)):
            raise ValueError("INVALID_NATIVE_REQUEST_ID")
        with self.store.transaction() as db:
            row = db.execute("SELECT * FROM native_requests WHERE id=?", (request_id,)).fetchone()
            if row is None: raise ValueError("UNKNOWN_NATIVE_REQUEST")
            body = self._row(row)
            if (body["requester_sid"], body["requester_session"]) != (peer["sid"], peer["session_id"]):
                raise ValueError("NATIVE_REQUEST_PEER_MISMATCH")
            return dict(body, state=row["state"])

    def record_native_approval(self, request_id, attestation, peer):
        # Only native host's authenticated private channel reaches here. The
        # opaque native capability is not an audit key and never becomes OS effects in Python.
        required = {"action_digest", "nonce", "authenticated_sid", "session_id", "authority_id", "expires", "native_seal"}
        if not isinstance(attestation, dict) or set(attestation) != required:
            raise ValueError("NATIVE_APPROVAL_ATTESTATION_REQUIRED")
        with self.store.transaction() as db:
            row = db.execute("SELECT * FROM native_requests WHERE id=?", (request_id,)).fetchone()
            if row is None: raise ValueError("UNKNOWN_NATIVE_REQUEST")
            body = self._row(row)
            if row["state"] != "PENDING_NATIVE_APPROVAL": raise ValueError("NATIVE_APPROVAL_REPLAY")
            if time.time() >= min(body["expires"], attestation["expires"]): raise ValueError("NATIVE_APPROVAL_EXPIRED")
            if (attestation["action_digest"] != body["action_digest"] or attestation["nonce"] != body["nonce"]
                or attestation["authenticated_sid"] != peer["sid"] or peer["sid"] != body["requester_sid"]
                or attestation["session_id"] != peer["session_id"] or peer["session_id"] != body["requester_session"]):
                raise ValueError("NATIVE_APPROVAL_BINDING_MISMATCH")
            state = self._load_case(body["case_id"])
            if state["revision"] != body["approval_base_revision"] or state["target_ref"] != body["target_ref"] or state["lifecycle_status"] == "CLOSED":
                raise ValueError("CASE_CHANGED_BEFORE_NATIVE_APPROVAL")
            if not re.fullmatch(r"AUTH-[0-9a-f]{64}", str(attestation["authority_id"])) or not re.fullmatch(r"[0-9a-f]{64}", str(attestation["native_seal"])):
                raise ValueError("NATIVE_AUTHORITY_ID_INVALID")
            db.execute("UPDATE native_requests SET state='APPROVED_NATIVE_NO_EFFECT',approval=? WHERE id=?",
                       (canonical(attestation), request_id))
            return {"request_id": request_id, "state": "APPROVED_NATIVE_NO_EFFECT", "can_apply": False,
                    "effect_status": "NATIVE_EFFECT_BACKEND_NOT_AVAILABLE"}

    def native_receipt(self, receipt_id):
        from .contract import validate_receipt
        typed_id(receipt_id,"RCP")
        with self.store.transaction() as db:
            row = db.execute("SELECT r.*,s.signature FROM receipts r JOIN native_receipt_signatures s USING(receipt_id) WHERE receipt_id=?",(receipt_id,)).fetchone()
            if not row: raise ValueError("NATIVE_RECEIPT_NOT_FOUND")
            receipt = validate_receipt(json.loads(row["payload"]))
            if receipt["schema_version"] != "response-audit-v3" or row["digest"] != fingerprint(receipt) or not hmac.compare_digest(row["signature"],self._signature(receipt)):
                raise ValueError("NATIVE_RECEIPT_TAMPERED")
            return receipt

    def pending_native_audit(self):
        with self.store.transaction() as db:
            return {"receipt_ids":[r[0] for r in db.execute("SELECT o.receipt_id FROM outbox o JOIN native_receipt_signatures s USING(receipt_id) "
                    "LEFT JOIN delivery d USING(receipt_id) WHERE d.receipt_id IS NULL ORDER BY o.rowid LIMIT 16")]}

    def deliver_native_receipt(self, receipt_id):
        # Native host has verified the creation seal before this private call.
        # This is a historical D8 audit capability, never an OS reapproval.
        from orchestrator.trust import ResponseAuditSigner
        from orchestrator.case_bridge import CaseBridge
        receipt = self.native_receipt(receipt_id)
        key = self.__audit_key
        class PrivateAuditKeyProvider:
            def approval_key(self): return key
            def tool_key(self): raise ValueError("AUDIT_KEY_IS_NOT_TOOL_AUTHORITY")
        result = CaseBridge().commit_response_receipt(self.cases_root / receipt["case_id"] / "case_state.json",receipt,
                                                       signer=ResponseAuditSigner(PrivateAuditKeyProvider()))
        with self.store.transaction() as db:
            db.execute("INSERT OR IGNORE INTO delivery VALUES (?,?)",(receipt_id,result["revision"]))
        return result
