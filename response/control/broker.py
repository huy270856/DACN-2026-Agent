"""First vertical slice: trusted MOCK approval/effect/receipt/outbox, not Windows control.

No live authority or bool-approval interface exists here. Native implementation
must use a distinct OS authority; an audit envelope can never authorize effects.
"""
import copy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import secrets
import time
import uuid

import case_manager as cm
from orchestrator.case_bridge import CaseBridge
from orchestrator.trust import MockResponseApprovalService, InMemoryKeyProvider, ResponseAuditSigner
from .contract import VERSION, canonical, fingerprint, typed_id, validate_receipt
from .store import ControlStore


def new_id(kind):
    return kind + "-" + uuid.uuid4().hex


class MockInteractiveAuthenticator:
    """Explicit synthetic authenticator. Cannot be used by a live broker."""
    def __init__(self, subject):
        if not isinstance(subject, str) or not subject.startswith("MOCK-ANALYST-"):
            raise ValueError("MOCK_SUBJECT_REQUIRED")
        self.subject = subject

    def authenticate(self):
        return self.subject, "MOCK_INTERACTIVE"


class MockControlBroker:
    mode = "MOCK"

    def __init__(self, store_path, cases_root, managed_root, *, target_sid="MOCK-SID-user", ttl_s=120):
        self.store = ControlStore(store_path)
        self.cases_root, self.root = Path(cases_root), Path(managed_root).resolve(strict=True)
        if not self.root.is_dir() or not isinstance(target_sid, str) or not target_sid.startswith("MOCK-SID-"):
            raise ValueError("INVALID_MANAGED_ROOT_OR_MOCK_TARGET")
        self.target_sid, self.approvals = target_sid, MockResponseApprovalService(ttl_seconds=ttl_s)
        self.root_id = "ROOT-" + uuid.uuid5(uuid.NAMESPACE_URL, str(self.root)).hex
        # Keys stay inside trusted broker/D8/D9; no web/coordinator key-export API.
        self.__audit = ResponseAuditSigner(InMemoryKeyProvider())

    def _case_path(self, case_id):
        return cm.case_path(self.cases_root, case_id)

    def _state(self, path):
        state = cm.validate_case(cm.read_json(path))
        if state["lifecycle_status"] not in ("INVESTIGATING", "AWAITING_APPROVAL"):
            raise ValueError("CASE_NOT_OPEN_FOR_CONTROL")
        if (state.get("assessment") or {}).get("validity") == "STALE_CONFLICT":
            raise ValueError("STALE_ASSESSMENT")
        return state

    def _identity(self, state):
        ref = state["target_ref"]
        if ref["kind"] != "FILE" or not ref.get("verified_digest"):
            raise ValueError("VERIFIED_FILE_REQUIRED")
        path = Path(ref["observed"]["path"])
        resolved = path.resolve(strict=True)
        # This is a MOCK preflight only; the native backend must pin all handles.
        if not resolved.is_relative_to(self.root) or resolved == self.root:
            raise ValueError("TARGET_OUTSIDE_MANAGED_ROOT")
        for part in [path, *path.parents]:
            if part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 0x400:
                raise ValueError("REPARSE_TARGET_DENIED")
        before = path.stat()
        if not path.is_file() or before.st_size > 8 * 1024 * 1024:
            raise ValueError("TARGET_BUDGET_OR_TYPE")
        value = hashlib.sha256(path.read_bytes()).hexdigest()
        after = path.stat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError("TARGET_CHANGED_DURING_CHECK")
        snap = ref["snapshot"]
        if value != ref["verified_digest"]["value"] or any(
                snap.get(k) != v for k, v in (("device", after.st_dev), ("inode", after.st_ino))):
            raise ValueError("TARGET_IDENTITY_MISMATCH")
        return {"root_id": self.root_id, "volume_id": after.st_dev, "file_id": after.st_ino,
                "sha256": value, "target_sid": self.target_sid, "path": str(resolved)}

    @staticmethod
    def _operation(row):
        payload = json.loads(row["payload"])
        if fingerprint(payload) != row["digest"]:
            raise ValueError("OPERATION_DIGEST_MISMATCH")
        return payload

    @staticmethod
    def _view(db, row):
        payload = MockControlBroker._operation(row)
        c = db.execute("SELECT * FROM challenges WHERE action_id=? ORDER BY rowid DESC LIMIT 1",
                       (row["action_id"],)).fetchone()
        return {"mode": "MOCK", "action_id": row["action_id"], "operation_digest": fingerprint(payload["operation"]),
                "state": row["state"], "challenge_id": c["challenge_id"], "nonce": c["nonce"],
                "expires": c["expires"], "effect_summary": payload["request"]["effect_summary"]}

    def request(self, case_id, action, *, idempotency_key, restores_receipt_id=None):
        if action not in ("BLOCK_FILE_EXECUTION", "ROLLBACK_BLOCK_EXECUTION"):
            raise ValueError("ACTION_NOT_SUPPORTED")
        if not isinstance(idempotency_key, str) or not 16 <= len(idempotency_key) <= 128:
            raise ValueError("INVALID_IDEMPOTENCY_KEY")
        path = self._case_path(case_id)
        with cm.locked_case(path), self.store.transaction() as db:
            old = db.execute("SELECT * FROM operations WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if old:
                op = self._operation(old)["operation"]
                if (op["case_id"], op["action"], op["restores_receipt_id"]) != (case_id, action, restores_receipt_id):
                    raise ValueError("IDEMPOTENCY_KEY_CONFLICT")
                return self._view(db, old)
            state = self._state(path)
            identity = self._identity(state)
            if action == "ROLLBACK_BLOCK_EXECUTION":
                typed_id(restores_receipt_id, "RCP")
                prior = db.execute("SELECT payload FROM receipts WHERE receipt_id=?", (restores_receipt_id,)).fetchone()
                if not prior:
                    raise ValueError("BLOCK_RECEIPT_NOT_FOUND")
                prior = validate_receipt(json.loads(prior["payload"]))
                if prior["action"] != "BLOCK_FILE_EXECUTION" or prior["identity"] != identity or prior["case_id"] != case_id:
                    raise ValueError("RESTORE_TARGET_MISMATCH")
            elif restores_receipt_id is not None:
                raise ValueError("BLOCK_CANNOT_RESTORE")
            aid = new_id("ACT")
            op = {"action_id": aid, "action": action, "case_id": case_id, "expected_revision": state["revision"],
                  "identity": identity, "target_ref": copy.deepcopy(state["target_ref"]),
                  "restores_receipt_id": restores_receipt_id}
            req = self.approvals.create_request(state, action_id=aid, action_type=action,
                        target_ref=state["target_ref"], effect_summary="MOCK ONLY: " + canonical(op),
                        risk="MEDIUM", reason="Explicit operator request; no Windows effect")
            payload = {"operation": op, "request": req}
            db.execute("INSERT INTO operations VALUES (?,?,?,?,?)", (aid, idempotency_key, canonical(payload),
                                                                    fingerprint(payload), "PENDING"))
            db.execute("INSERT INTO challenges VALUES (?,?,?,?,0)",
                       (new_id("CHL"), aid, secrets.token_hex(32), datetime.fromisoformat(req["expires_at"]).timestamp()))
            return self._view(db, db.execute("SELECT * FROM operations WHERE action_id=?", (aid,)).fetchone())

    def approve(self, action_id, *, challenge_id, nonce, confirmed_digest, authenticator):
        typed_id(action_id, "ACT")
        typed_id(challenge_id, "CHL")
        if type(authenticator) is not MockInteractiveAuthenticator:
            raise ValueError("EXPLICIT_MOCK_AUTHENTICATOR_REQUIRED")
        with self.store.transaction() as db:
            row = db.execute("SELECT * FROM operations WHERE action_id=?", (action_id,)).fetchone()
            if not row:
                raise ValueError("UNKNOWN_ACTION")
            case_id = self._operation(row)["operation"]["case_id"]
        path = self._case_path(case_id)
        # Stable lock order: case then DB. All processes use SQLite's writer lock;
        # MOCK state+receipt+outbox are atomic, not a claim of exactly-once OS effects.
        with cm.locked_case(path), self.store.transaction() as db:
            row = db.execute("SELECT * FROM operations WHERE action_id=?", (action_id,)).fetchone()
            payload = self._operation(row)
            op, req = payload["operation"], payload["request"]
            c = db.execute("SELECT * FROM challenges WHERE challenge_id=? AND action_id=?",
                           (challenge_id, action_id)).fetchone()
            if row["state"] != "PENDING" or not c or c["used"]:
                raise ValueError("CHALLENGE_ALREADY_USED_OR_MISMATCH")
            if not isinstance(nonce, str) or not secrets.compare_digest(nonce, c["nonce"]):
                raise ValueError("CHALLENGE_NONCE_MISMATCH")
            if time.time() >= c["expires"]:
                raise ValueError("CHALLENGE_EXPIRED")
            if confirmed_digest != fingerprint(op):
                raise ValueError("CONFIRM_DIGEST_MISMATCH")
            state = self._state(path)
            if state["revision"] != op["expected_revision"] or self._identity(state) != op["identity"]:
                raise ValueError("STALE_APPROVAL_OR_TARGET")
            event = self.approvals.record_decision(req, "APPROVED", authenticator)
            self.approvals.validate_mock_binding(state, req, event)
            rid, file_key = new_id("RCP"), fingerprint(op["identity"])
            if op["action"] == "BLOCK_FILE_EXECUTION":
                if db.execute("SELECT 1 FROM mock_blocks WHERE file_key=?", (file_key,)).fetchone():
                    raise ValueError("TARGET_ALREADY_MOCK_BLOCKED")
                db.execute("INSERT INTO mock_blocks VALUES (?,?)", (file_key, rid))
                status = "MOCK_APPLIED"
            else:
                deleted = db.execute("DELETE FROM mock_blocks WHERE file_key=? AND receipt_id=?",
                                     (file_key, op["restores_receipt_id"])).rowcount
                if deleted != 1:
                    raise ValueError("RESTORE_BLOCK_NO_LONGER_ACTIVE")
                status = "MOCK_RESTORED"
            receipt = {"schema_version": VERSION, "receipt_id": rid, "action_id": action_id, "action": op["action"],
                       "case_id": case_id, "target_ref": op["target_ref"], "identity": op["identity"],
                       "approved_at_revision": op["expected_revision"], "approval_event": event,
                       "challenge_id": challenge_id, "operation_digest": fingerprint(op), "mode": "MOCK",
                       "status": status, "verification_method": "MOCK_STATE_ONLY", "before_acl_digest": None,
                       "recorded_at": cm.now(), "restores_receipt_id": op["restores_receipt_id"]}
            validate_receipt(receipt)
            raw, sha = canonical(receipt), fingerprint(receipt)
            db.execute("UPDATE challenges SET used=1 WHERE challenge_id=?", (challenge_id,))
            db.execute("UPDATE operations SET state='RECEIPTED' WHERE action_id=?", (action_id,))
            db.execute("INSERT INTO receipts VALUES (?,?,?,?)", (rid, action_id, sha, raw))
            db.execute("INSERT INTO outbox VALUES (?,?,?)", (rid, sha, raw))
            return receipt

    def deliver(self, receipt_id):
        """Retry audit delivery only. Never consumes/reissues OS approval or invokes effects."""
        typed_id(receipt_id, "RCP")
        with self.store.transaction() as db:
            row = db.execute("SELECT * FROM outbox WHERE receipt_id=?", (receipt_id,)).fetchone()
            if not row:
                raise ValueError("UNKNOWN_RECEIPT")
            receipt = validate_receipt(json.loads(row["payload"]))
            if fingerprint(receipt) != row["digest"]:
                raise ValueError("RECEIPT_DIGEST_MISMATCH")
        # No DB writer lock held while D9 waits for Node C's lock.
        result = CaseBridge().commit_response_receipt(self._case_path(receipt["case_id"]), receipt, signer=self.__audit)
        with self.store.transaction() as db:
            db.execute("INSERT OR IGNORE INTO delivery VALUES (?,?)", (receipt_id, result["revision"]))
        return result
