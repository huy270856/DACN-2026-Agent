"""Actual SQLite/Node C plumbing with explicit MOCK authentication and effects.

Fixtures are inert text files, never PE execution. Process workers test real
cross-process contention; no Windows ACL/service/credential changes occur.
"""
import copy
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import sqlite3
import time

import pytest

import case_manager as cm
import case_state as cs
from orchestrator.case_bridge import CaseBridge
from orchestrator.trust import InMemoryKeyProvider, ResponseAuditSigner
from response.control.broker import MockControlBroker, MockInteractiveAuthenticator
from response.control.contract import fingerprint


@pytest.fixture
def system(tmp_path):
    root = tmp_path / "managed"
    root.mkdir()
    target = root / "inert.txt"
    target.write_bytes(b"inert control fixture, never executed")
    st = target.stat()
    ctx = {"schema_version": "context-v1", "collection_id": "COL-control", "collector_version": "1.2.0",
           "target_type": "FILE", "target": {"path": str(target)}, "status": "SUCCESS", "facets": {
               "file_identity": {"status": "SUCCESS", "value": {"device": st.st_dev, "inode": st.st_ino,
                                  "size_bytes": st.st_size, "mtime_ns": st.st_mtime_ns}},
               "file_unchanged_during_collection": {"status": "SUCCESS", "value": True},
               "sha256": {"status": "SUCCESS", "value": hashlib.sha256(target.read_bytes()).hexdigest()}},
           "errors": [], "limitations": []}
    state = cs.build_case_state(ctx)
    cases = tmp_path / "cases"
    path = cs.save_case_state(state, cases)
    cm.apply_update(path, "action", {"event_id": "START", "action": "START_INVESTIGATION", "actor": "fixture"})
    db = tmp_path / "control.sqlite3"
    return MockControlBroker(db, cases, root), state["case_id"], path, target


def request(broker, cid, **kwargs):
    return broker.request(cid, "BLOCK_FILE_EXECUTION", idempotency_key="fixture-idempotency-001", **kwargs)


def approve(broker, q):
    return broker.approve(q["action_id"], challenge_id=q["challenge_id"], nonce=q["nonce"],
                          confirmed_digest=q["operation_digest"],
                          authenticator=MockInteractiveAuthenticator("MOCK-ANALYST-one"))


def _worker_approve(args):
    db, cases, root, q = args
    try:
        return ("ok", approve(MockControlBroker(db, cases, root), q)["receipt_id"])
    except ValueError as exc:
        return ("denied", str(exc))


def _worker_deliver(args):
    db, cases, root, rid = args
    return MockControlBroker(db, cases, root).deliver(rid)


def test_block_restore_have_separate_approvals_and_node_c_receipts(system):
    broker, cid, path, target = system
    original = target.read_bytes()
    q = request(broker, cid)
    block = approve(broker, q)
    base = block["approved_at_revision"]
    assert cm.read_json(path)["response_history"] == []  # effect receipt durable before audit delivery
    assert broker.store.pending()[0]["receipt_id"] == block["receipt_id"]
    assert broker.deliver(block["receipt_id"])["duplicate"] is False
    restore_q = broker.request(cid, "ROLLBACK_BLOCK_EXECUTION", idempotency_key="fixture-restore-001",
                               restores_receipt_id=block["receipt_id"])
    assert restore_q["challenge_id"] != q["challenge_id"]
    with pytest.raises(ValueError, match="CHALLENGE"):
        broker.approve(restore_q["action_id"], challenge_id=q["challenge_id"], nonce=q["nonce"],
                       confirmed_digest=restore_q["operation_digest"],
                       authenticator=MockInteractiveAuthenticator("MOCK-ANALYST-one"))
    restored = approve(broker, restore_q)
    broker.deliver(restored["receipt_id"])
    state = cm.read_json(path)
    assert len(state["response_history"]) == 2
    assert state["response_history"][0]["approved_at_revision"] == base
    assert state["response_history"][0]["audit_commit_revision"] == base + 1
    assert restored["status"] == "MOCK_RESTORED" and target.read_bytes() == original
    assert broker.store.pending() == []


def test_ack_loss_and_restart_retry_no_history_or_revision_change(system, monkeypatch):
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    original = CaseBridge.commit_response_receipt

    def lose_ack(*args, **kwargs):
        original(*args, **kwargs)
        raise ConnectionError("synthetic ACK loss after Node C commit")

    monkeypatch.setattr(CaseBridge, "commit_response_receipt", lose_ack)
    with pytest.raises(ConnectionError): broker.deliver(receipt["receipt_id"])
    before = path.read_bytes()
    assert len(broker.store.pending()) == 1
    monkeypatch.setattr(CaseBridge, "commit_response_receipt", original)
    restarted = MockControlBroker(broker.store.path, broker.cases_root, broker.root)
    assert restarted.deliver(receipt["receipt_id"])["duplicate"] is True
    assert path.read_bytes() == before and restarted.store.pending() == []


def test_concurrent_processes_consume_challenge_once(system):
    broker, cid, _, _ = system
    q = request(broker, cid)
    args = (broker.store.path, broker.cases_root, broker.root, q)
    with ProcessPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_worker_approve, [args, args]))
    assert sorted(r[0] for r in results) == ["denied", "ok"]
    assert len(broker.store.pending()) == 1


def test_concurrent_processes_deliver_same_receipt_once(system):
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    before = cm.read_json(path)["revision"]
    args = (broker.store.path, broker.cases_root, broker.root, receipt["receipt_id"])
    with ProcessPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_worker_deliver, [args, args]))
    assert sorted(r["duplicate"] for r in results) == [False, True]
    state = cm.read_json(path)
    assert state["revision"] == before + 1 and len(state["response_history"]) == 1


def test_receipt_same_id_conflicting_body_is_denied(system):
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    broker.deliver(receipt["receipt_id"])
    bad = copy.deepcopy(receipt)
    bad["recorded_at"] = "2026-01-01T00:00:00+00:00"
    before = path.read_bytes()
    with pytest.raises(ValueError, match="ID_CONFLICT"):
        CaseBridge().commit_response_receipt(path, bad, signer=ResponseAuditSigner(InMemoryKeyProvider()))
    assert path.read_bytes() == before


def test_late_outbox_uses_current_cas_without_renewing_operation_approval(system, monkeypatch):
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    base = receipt["approved_at_revision"]
    cm.apply_update(path, "action", {"event_id": "LATER", "action": "NOTE", "actor": "fixture"})
    before = cm.read_json(path)["revision"]
    # Original human approval expired. Fresh audit envelope timestamps are issued
    # at delivery, while immutable event expiry/base and MOCK effect stay unchanged.
    monkeypatch.setattr("orchestrator.trust._now", lambda: __import__("datetime").datetime(2099, 1, 1,
                                                      tzinfo=__import__("datetime").timezone.utc))
    result = broker.deliver(receipt["receipt_id"])
    row = cm.read_json(path)["response_history"][0]
    assert result["revision"] == before + 1 and row["approved_at_revision"] == base
    assert row["receipt"] == receipt and row["receipt"]["approval_event"]["expires_at"].startswith("2026-")


@pytest.mark.parametrize("bad_field", ["nonce", "confirmed_digest", "challenge_id"])
def test_wrong_approval_inputs_cannot_change_state(system, bad_field):
    broker, cid, _, _ = system
    q = request(broker, cid)
    args = {"challenge_id": q["challenge_id"], "nonce": q["nonce"], "confirmed_digest": q["operation_digest"]}
    args[bad_field] = "CHL-" + "f" * 32 if bad_field == "challenge_id" else "wrong"
    with pytest.raises(ValueError):
        broker.approve(q["action_id"], authenticator=MockInteractiveAuthenticator("MOCK-ANALYST-one"), **args)
    assert broker.store.pending() == []
    assert approve(broker, q)["status"] == "MOCK_APPLIED"


def test_expiry_stale_revision_changed_target_and_mock_auth_required(system, monkeypatch):
    broker, cid, path, target = system
    q = request(broker, cid)
    with pytest.raises(ValueError, match="AUTHENTICATOR"):
        broker.approve(q["action_id"], challenge_id=q["challenge_id"], nonce=q["nonce"],
                       confirmed_digest=q["operation_digest"], authenticator=True)
    with monkeypatch.context() as m:
        m.setattr("response.control.broker.time.time", lambda: q["expires"] + 1)
        with pytest.raises(ValueError, match="EXPIRED"): approve(broker, q)
    target.write_bytes(b"changed")
    with pytest.raises(ValueError, match="IDENTITY_MISMATCH"): approve(broker, q)
    target.write_bytes(b"inert control fixture, never executed")
    cm.apply_update(path, "action", {"event_id": "ADVANCE", "action": "NOTE", "actor": "fixture"})
    with pytest.raises(ValueError, match="STALE_APPROVAL"): approve(broker, q)
    assert broker.store.pending() == []


def test_receipt_and_outbox_are_immutable_and_transaction_rolls_back_on_fault(system):
    broker, cid, _, _ = system
    q = request(broker, cid)
    with broker.store.transaction() as db:
        db.execute("CREATE TRIGGER fixture_fault BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'fixture'); END")
    with pytest.raises(sqlite3.IntegrityError): approve(broker, q)
    with broker.store.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM mock_blocks").fetchone()[0] == 0
        assert db.execute("SELECT used FROM challenges").fetchone()[0] == 0
        db.execute("DROP TRIGGER fixture_fault")
    receipt = approve(broker, q)
    for table in ("receipts", "outbox"):
        with pytest.raises(sqlite3.IntegrityError, match="IMMUTABLE"):
            with broker.store.transaction() as db:
                db.execute(f"UPDATE {table} SET digest='changed' WHERE receipt_id=?", (receipt["receipt_id"],))


def test_idempotency_conflict_and_replay_are_denied(system):
    broker, cid, _, _ = system
    q = request(broker, cid)
    assert request(broker, cid) == q
    with pytest.raises(ValueError, match="IDEMPOTENCY_KEY_CONFLICT"):
        broker.request(cid, "ROLLBACK_BLOCK_EXECUTION", idempotency_key="fixture-idempotency-001",
                       restores_receipt_id="RCP-" + "f" * 32)
    approve(broker, q)
    with pytest.raises(ValueError, match="ALREADY_USED"): approve(broker, q)


def test_closed_case_audit_delivery_remains_pending_for_explicit_recovery(system):
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    cm.apply_update(path, "assessment", {"verdict": "UNKNOWN", "confidence": 0.0, "evidence_ids": [],
                                        "rationale": "Synthetic fixture; no research verdict"})
    cm.apply_update(path, "action", {"event_id": "CLOSE", "action": "CLOSE_CASE", "actor": "fixture"})
    before = path.read_bytes()
    with pytest.raises(ValueError, match="closed and immutable"): broker.deliver(receipt["receipt_id"])
    assert len(broker.store.pending()) == 1 and path.read_bytes() == before


def test_forged_stale_and_replayed_audit_envelopes_are_denied(system):
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    signer = ResponseAuditSigner(InMemoryKeyProvider())
    signed = signer.historical_receipt_envelope(cm.read_json(path), receipt)
    stale = copy.deepcopy(signed)
    stale["authorization"]["issued_at"] = time.time() - 600
    with pytest.raises(PermissionError, match="expired"):
        cm.apply_update(path, "response", stale["payload"], authorization=stale["authorization"], trusted_keys=stale["trusted_keys"])
    bad = copy.deepcopy(signed)
    bad["payload"]["receipt"]["mode"] = "LIVE"
    with pytest.raises(PermissionError, match="MAC"):
        cm.apply_update(path, "response", bad["payload"], authorization=bad["authorization"], trusted_keys=bad["trusted_keys"])
    cm.apply_update(path, "response", signed["payload"], authorization=signed["authorization"], trusted_keys=signed["trusted_keys"])
    before = path.read_bytes()
    with pytest.raises(PermissionError, match="replay"):
        cm.apply_update(path, "response", signed["payload"], authorization=signed["authorization"], trusted_keys=signed["trusted_keys"])
    assert path.read_bytes() == before


def test_mock_event_cannot_be_used_as_production_approval(system):
    from d0.validate import ContractError, validate
    from orchestrator.trust import ApprovalService
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    event = receipt["approval_event"]
    assert event["schema_version"] == "control-mock-approval-v1"
    with pytest.raises(ContractError): validate("approval_event", event)
    with pytest.raises(ContractError): ApprovalService()._validate_event(event)


def test_mock_approval_service_cannot_sign_or_commit_a_legacy_response(system, monkeypatch):
    from orchestrator.trust import ApprovalMismatchError
    broker, cid, path, _ = system
    receipt = approve(broker, request(broker, cid))
    with broker.store.transaction() as db:
        req = json.loads(db.execute("SELECT payload FROM operations").fetchone()[0])["request"]

    def no_signing(*args, **kwargs):
        pytest.fail("MOCK binding validation must not invoke any signer")

    monkeypatch.setattr(cm, "sign_for_trusted_boundary", no_signing)
    assert broker.approvals.validate_mock_binding(cm.read_json(path), req, receipt["approval_event"]) is None
    legacy = {"status": "APPROVED", "description": "must not authorize legacy", "human_approved": True,
              "approver": receipt["approval_event"]["authenticated_subject"]}
    with pytest.raises(ApprovalMismatchError, match="CANNOT_AUTHORIZE_LEGACY"):
        broker.approvals.authorize_response(cm.read_json(path), legacy, req, receipt["approval_event"], InMemoryKeyProvider())
    with pytest.raises(PermissionError):
        cm.apply_update(path, "response", legacy)
    assert cm.read_json(path)["response_history"] == []


def test_different_actions_on_same_file_are_serialized_without_second_effect(system):
    broker, cid, _, _ = system
    first = request(broker, cid)
    second = broker.request(cid, "BLOCK_FILE_EXECUTION", idempotency_key="fixture-other-idempotency")
    args = [(broker.store.path, broker.cases_root, broker.root, q) for q in (first, second)]
    with ProcessPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_worker_approve, args))
    assert sorted(r[0] for r in results) == ["denied", "ok"]
    assert any("TARGET_ALREADY_MOCK_BLOCKED" in r[1] for r in results)
    with broker.store.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM mock_blocks").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 1
