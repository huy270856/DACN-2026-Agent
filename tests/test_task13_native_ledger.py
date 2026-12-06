"""SQLite private-native lifecycle with synthetic observations; no Windows effect.

Native creation-seal verification occurs in C#, not this unit-test adapter.
"""
import hashlib
import copy
import json

import pytest

from test_task13_live_control import domain, attestation
from response.control.contract import canonical, fingerprint, validate_receipt
from response.control.live_effects import NativeEffectLedger
from orchestrator.trust import ResponseAuditSigner, InMemoryKeyProvider
from orchestrator.case_bridge import CaseBridge
import case_manager as cm


def prepared(domain):
    broker, command, peer, _ = domain
    native=command["native_preflight"]
    native["identity"]={"volume_id":1,"file_id":99,"size_bytes":50,"links":1}
    native["security_descriptor_sddl"]="O:SYG:SYD:P(A;;FA;;;SY)(A;;FRFX;;;"+peer["sid"]+")"
    native["planned_after_sddl"]="O:SYG:SYD:P(D;;FX;;;"+peer["sid"]+")(A;;FA;;;SY)(A;;FRFX;;;"+peer["sid"]+")"
    native["before_acl_digest"]=hashlib.sha256(native["security_descriptor_sddl"].encode()).hexdigest()
    body=broker.request(command,peer)
    approval=attestation(body,peer)
    broker.record_native_approval(body["request_id"],approval,peer)
    ledger=NativeEffectLedger(broker,"SYNTHETIC_PRIVATE_LIFETIME_1")
    return broker,ledger,body,approval,peer


def observation(body,approval,intent):
    native=body["native_preflight"]
    outcome={"status":"BLOCKED_ACCESSCHECK_VERIFIED","receipt_id":intent["receipt_id"],
             "before_sddl":native["security_descriptor_sddl"],"after_sddl":native["planned_after_sddl"],
             "before_acl_digest":native["before_acl_digest"],"after_acl_digest":hashlib.sha256(native["planned_after_sddl"].encode()).hexdigest(),
             "sha256":native["sha256"],"volume_id":1,"file_id":99,"target_sid":native["target_sid"],"target_execute_allowed":False}
    return {"schema_version":"native-effect-observation-v1","action_id":body["action_id"],"action_digest":body["action_digest"],
            "receipt_id":intent["receipt_id"],"request_id":body["request_id"],"lease_id":intent["lease_id"],
            "authority_id":approval["authority_id"],"outcome":outcome}


def test_intent_persists_before_effect_without_holding_sqlite_writer_and_receipt_outbox_atomic(domain):
    broker,ledger,body,approval,peer=prepared(domain)
    try:
        intent=ledger.begin(body["request_id"],peer)
        # Independent connection can acquire a writer while native would run.
        with broker.store.transaction() as db:
            assert db.execute("SELECT state FROM native_effect_intents").fetchone()[0] == "INTENT_DURABLE"
            assert db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 0
        receipt=ledger.commit(body["action_id"],canonical(observation(body,approval,intent)),"b"*64)
        validate_receipt(receipt)
        assert receipt["schema_version"] == "response-audit-v3" and receipt["mode"] == "WINDOWS_NATIVE"
        with broker.store.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM native_file_leases").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM native_blocks").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM native_receipt_signatures").fetchone()[0] == 1
    finally: ledger.close()


def test_restart_never_replays_intent_or_releases_file_lease(domain):
    broker,ledger,body,approval,peer=prepared(domain)
    ledger.begin(body["request_id"],peer)
    ledger.close()  # orderly stand-in for lost service lifetime, no OS effect run
    restarted=NativeEffectLedger(broker,"SYNTHETIC_PRIVATE_LIFETIME_2")
    try:
        with broker.store.transaction() as db:
            assert db.execute("SELECT state FROM native_effect_intents").fetchone()[0] == "RECOVERY_REQUIRED"
            assert db.execute("SELECT COUNT(*) FROM native_file_leases").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 0
        with pytest.raises(ValueError,match="FRESH_NATIVE_APPROVAL"):
            restarted.begin(body["request_id"],peer)
    finally: restarted.close()


def test_unconfirmed_effect_retains_recovery_lease_and_never_claims_blocked(domain):
    broker,ledger,body,approval,peer=prepared(domain)
    try:
        intent=ledger.begin(body["request_id"],peer)
        data=observation(body,approval,intent)
        data["outcome"]={"status":"RECOVERY_REQUIRED","receipt_id":intent["receipt_id"],"reason":"SYNTHETIC_READBACK_LOSS"}
        receipt=ledger.commit(body["action_id"],canonical(data),"b"*64)
        assert receipt["status"] == "RECOVERY_REQUIRED" and receipt["verification_method"] == "NATIVE_EFFECT_UNCONFIRMED"
        with broker.store.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM native_file_leases").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM native_blocks").fetchone()[0] == 0
    finally: ledger.close()


def test_receipt_binding_failure_rolls_back_without_losing_recovery_intent(domain):
    broker,ledger,body,approval,peer=prepared(domain)
    try:
        intent=ledger.begin(body["request_id"],peer)
        data=observation(body,approval,intent)
        data["outcome"]["target_execute_allowed"]=True
        with pytest.raises(ValueError,match="ACCESSCHECK_OUTCOME"):
            ledger.commit(body["action_id"],canonical(data),"b"*64)
        with broker.store.transaction() as db:
            assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
            assert db.execute("SELECT state FROM native_effect_intents").fetchone()[0] == "INTENT_DURABLE"
            assert db.execute("SELECT COUNT(*) FROM native_file_leases").fetchone()[0] == 1
    finally: ledger.close()


def completed(domain):
    broker,ledger,body,approval,peer=prepared(domain)
    try:
        intent=ledger.begin(body["request_id"],peer)
        return ledger.commit(body["action_id"],canonical(observation(body,approval,intent)),"b"*64)
    finally: ledger.close()


def test_native_v3_d9_delivery_deduplicates_lost_ack_under_node_c_lock(domain):
    receipt=completed(domain)
    signer=ResponseAuditSigner(InMemoryKeyProvider())
    path=domain[3]
    first=CaseBridge().commit_response_receipt(path,receipt,signer=signer)
    raw=path.read_bytes()
    second=CaseBridge().commit_response_receipt(path,receipt,signer=signer)
    assert first["duplicate"] is False and second["duplicate"] is True
    assert second["revision"] == first["revision"] and path.read_bytes() == raw
    assert cm.read_json(path)["response_history"][0]["receipt"]["mode"] == "WINDOWS_NATIVE"


@pytest.mark.parametrize("mutation",["event_session","event_expiry","target_sid","event_subject","before_sddl",
                                    "after_sddl","before_digest","after_digest","method","action","restore"])
def test_validator_and_d8_signer_independently_reject_contradictory_native_receipts(domain,mutation):
    receipt=copy.deepcopy(completed(domain))
    if mutation == "event_session": receipt["approval_event"]["session_id"] += 1
    elif mutation == "event_expiry": receipt["approval_event"]["expires_at"] = "2099-01-01T00:00:00+00:00"
    elif mutation == "target_sid": receipt["identity"]["target_sid"] += "1"
    elif mutation == "event_subject": receipt["approval_event"]["authenticated_subject"] += "1"
    elif mutation == "method": receipt["verification_method"] = "MOCK_STATE_ONLY"
    elif mutation == "action": receipt["action"] = "ROLLBACK_BLOCK_EXECUTION"
    elif mutation == "restore": receipt["restores_receipt_id"] = "RCP-"+"a"*32
    else:
        payload=json.loads(receipt["native_evidence"]["sealed_payload"])
        key={"before_sddl":"before_sddl","after_sddl":"after_sddl","before_digest":"before_acl_digest","after_digest":"after_acl_digest"}[mutation]
        payload["outcome"][key] = "contradictory-synthetic-observation"
        receipt["native_evidence"]["sealed_payload"]=canonical(payload)
    with pytest.raises(ValueError): validate_receipt(receipt)
    with pytest.raises(ValueError):
        ResponseAuditSigner(InMemoryKeyProvider()).historical_receipt_envelope(cm.read_json(domain[3]),receipt)
