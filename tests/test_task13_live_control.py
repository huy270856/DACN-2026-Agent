"""Private-worker domain tests with synthetic native observations/attestations.

These are NOT Windows authentication, a production service deployment, or ACL
effects. Actual Windows reauthentication remains gated on the reviewed VM kit.
"""
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

import pytest

import case_manager as cm
import case_state as cs
from response.control.live_broker import LiveControlBroker
from response.control import control_worker


@pytest.fixture
def domain(tmp_path):
    root = tmp_path / "managed"
    root.mkdir()
    target = root / "inert.txt"
    target.write_bytes(b"inert native domain fixture, never executed")
    st = target.stat()
    context = {"schema_version":"context-v1", "collection_id":"COL-native-domain", "collector_version":"1.2.0",
               "target_type":"FILE", "target":{"path":str(target)}, "status":"SUCCESS", "errors":[], "limitations":[],
               "facets":{"sha256":{"status":"SUCCESS","value":hashlib.sha256(target.read_bytes()).hexdigest()},
                         "file_identity":{"status":"SUCCESS","value":{"device":st.st_dev,"inode":st.st_ino,
                             "size_bytes":st.st_size,"mtime_ns":st.st_mtime_ns}},
                         "file_unchanged_during_collection":{"status":"SUCCESS","value":True}}}
    case = cs.build_case_state(context)
    cases = tmp_path / "cases"
    path = cs.save_case_state(case, cases)
    state = cm.read_json(path)
    rid = "ROOT-"+"1"*32
    broker = LiveControlBroker(tmp_path / "control.sqlite3", cases, {rid:{"path":str(root),"volume_id":1,"file_id":2}}, b"T"*32)
    peer = {"sid":"S-1-5-21-100-200-300-1001","session_id":1,"pid":123}
    native = {"mode":"READ_ONLY","can_apply":False,"sha256":context["facets"]["sha256"]["value"],
              "target_sid":peer["sid"],"target_path":str(target.resolve()),"case_revision":state["revision"],
              "root_identity":{"volume_id":1,"file_id":2},"before_acl_digest":"b"*64}
    command = {"operation":"REQUEST_BLOCK","case_id":state["case_id"],"root_id":rid,
               "idempotency_key":"native-domain-test-0001","restores_receipt_id":None,"native_preflight":native}
    return broker, command, peer, path


def attestation(body, peer):
    return {"action_digest":body["action_digest"],"nonce":body["nonce"],"authenticated_sid":peer["sid"],
            "session_id":peer["session_id"],"authority_id":"AUTH-"+"a"*64,"expires":time.time()+30,"native_seal":"b"*64}


def test_private_request_survives_restart_and_native_approval_has_no_effect(domain):
    broker, command, peer, _ = domain
    body = broker.request(command, peer)
    restarted = LiveControlBroker(broker.store.path, broker.cases_root, broker.roots, b"T"*32)
    assert restarted.request(command, peer)["request_id"] == body["request_id"]
    result = restarted.record_native_approval(body["request_id"], attestation(body,peer), peer)
    assert result["state"] == "APPROVED_NATIVE_NO_EFFECT" and result["can_apply"] is False
    with pytest.raises(ValueError, match="REPLAY"):
        restarted.record_native_approval(body["request_id"], attestation(body,peer), peer)
    assert cm.read_json(domain[3])["response_history"] == []


@pytest.mark.parametrize("mutation", ["digest","nonce","sid","session","expiry"])
def test_private_attestation_binding_and_expiry_fail_closed(domain, mutation):
    broker, command, peer, _ = domain
    body = broker.request(command,peer)
    approval = attestation(body,peer)
    if mutation == "digest": approval["action_digest"] = "c"*64
    elif mutation == "nonce": approval["nonce"] = "c"*64
    elif mutation == "sid": approval["authenticated_sid"] += "1"
    elif mutation == "session": approval["session_id"] += 1
    else: approval["expires"] = 0
    with pytest.raises(ValueError, match="BINDING|EXPIRED"):
        broker.record_native_approval(body["request_id"],approval,peer)


def test_case_growth_at_approval_is_bounded_and_stale_case_denied(domain):
    broker, command, peer, path = domain
    body = broker.request(command,peer)
    original = path.read_bytes()
    path.write_bytes(b" "*(8*1024*1024+1))
    with pytest.raises(ValueError, match="CASE_SIZE_BUDGET"):
        broker.record_native_approval(body["request_id"],attestation(body,peer),peer)
    path.write_bytes(original)
    cm.apply_update(path,"action",{"event_id":"START","action":"START_INVESTIGATION","actor":"fixture"})
    with pytest.raises(ValueError, match="CASE_CHANGED"):
        broker.record_native_approval(body["request_id"],attestation(body,peer),peer)


def test_untrusted_public_fields_and_root_mismatch_cannot_enter_private_request(domain):
    broker, command, peer, _ = domain
    for forbidden in ("approved","attestation","native_seal","credentials","path","sddl"):
        with pytest.raises(ValueError, match="TYPED_NATIVE_REQUEST"):
            broker.request(dict(command, **{forbidden:True}), peer)
    bad = copy.deepcopy(command)
    bad["native_preflight"]["root_identity"]["file_id"] = 999
    with pytest.raises(ValueError, match="REGISTERED_NATIVE_ROOT_CHANGED"):
        broker.request(bad,peer)
    with pytest.raises(ValueError, match="PEER_MISMATCH"):
        body = broker.request(command,peer)
        broker.read_request(body["request_id"],dict(peer,session_id=2))


def test_pending_queue_is_bounded_inside_database_transaction(domain):
    broker, command, peer, _ = domain
    for i in range(32): broker.request(dict(command,idempotency_key="native-pending-"+str(i).zfill(8)),peer)
    with pytest.raises(ValueError, match="PENDING_QUEUE_FULL"):
        broker.request(dict(command,idempotency_key="native-pending-over-budget"),peer)
    # Idempotent replay never allocates another row when the queue is full.
    assert broker.request(dict(command,idempotency_key="native-pending-00000000"),peer)["request_id"]


def test_private_worker_framing_rejects_duplicates_and_oversized_frames():
    for raw in (b'{"peer":1,"peer":2}', b'{"a":1,"\\u0061":2}'):
        with pytest.raises(ValueError,match="DUPLICATE"):
            control_worker.read_frame(io.BytesIO(struct.pack("<I",len(raw))+raw))
    with pytest.raises(ValueError,match="FRAME_BUDGET"):
        control_worker.read_frame(io.BytesIO(struct.pack("<I",65537)))


def test_actual_isolated_worker_rejects_unregistered_unprivileged_bootstrap_without_payload_leak():
    script = Path(control_worker.__file__).resolve()
    secret_marker = "DO_NOT_LOG_PRIVATE_FRAME_SENTINEL"
    raw = json.dumps({"schema_version":"private-control-bootstrap-v1","audit_key":secret_marker}).encode()
    result = subprocess.run([sys.executable,"-I","-S","-B",str(script)],
                            input=struct.pack("<I",len(raw))+raw,capture_output=True,timeout=10)
    assert result.returncode == 4 and not result.stderr and secret_marker.encode() not in result.stdout
    response = control_worker.read_frame(io.BytesIO(result.stdout))
    assert response == {"status":"DENIED","reason":"PROTECTED_WORKER_START_DENIED"}
