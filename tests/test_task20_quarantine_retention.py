"""TASK 20: encoded quarantine vault (prevention-live-v2), permanent delete (PURGED) and retention auto purge.

Benign files only: small temp files and COPIES of Windows' PING.EXE in a temp home. No suspicious file is executed.
Approvals use StaticAuthenticator (unit test of the D8 plumbing, not a human click); the native dialog is never shown.
"""
import hashlib
import json
import os
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import case_manager as cm
from dacn import mvp
from dacn.config import AppConfig
from orchestrator.trust import StaticAuthenticator
from response.prevention import live as L
from tests.test_task12_web import running  # noqa: F401  (fixture)

PING = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
pytestmark = pytest.mark.skipif(os.name != "nt" or not PING.exists(), reason="Windows host required")
CASE = "CASE-" + "b" * 32
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def aid():
    return "QACT-" + uuid.uuid4().hex


def code(fn, *a, **k):
    with pytest.raises(L.LiveError) as e:
        fn(*a, **k)
    return e.value.code


@pytest.fixture(autouse=True)
def no_real_dialog(monkeypatch):
    import dacn.commands as C
    monkeypatch.setattr(C, "native_confirm", lambda text: (_ for _ in ()).throw(AssertionError("real dialog")))


@pytest.fixture
def eng(tmp_path):
    (tmp_path / "fakewin").mkdir()
    work = tmp_path / "work"
    work.mkdir()
    return L.LiveQuarantine(tmp_path / "home", system_root=tmp_path / "fakewin"), work


def qreq(target, action_id=None):
    return L.QuarantineRequest(action_id or aid(), CASE, str(target), sha(target), "DESKTOP\\owner")


# ------------------------------------------------------------------ encoding
def test_keystream_round_trip_and_vault_is_not_a_pe(eng):
    engine, work = eng
    key = os.urandom(32)
    data = os.urandom(3 * L.CHUNK + 17)
    enc = b"".join(L._keystream_xor(key, i, data[o:o + L.CHUNK]) for i, o in enumerate(range(0, len(data), L.CHUNK)))
    assert enc != data and len(enc) == len(data)
    assert b"".join(L._keystream_xor(key, i, enc[o:o + L.CHUNK])
                    for i, o in enumerate(range(0, len(enc), L.CHUNK))) == data
    f = work / "fakeping.exe"
    shutil.copyfile(PING, f)
    r = qreq(f)
    out = engine.apply(r)
    dest = Path(out["quarantine_path"])
    assert out["version"] == "prevention-live-v2" and out["move"] == "ENCODE_VERIFY_DELETE"
    assert out["verification"]["status"] == "QUARANTINED_VERIFIED" and not f.exists()
    raw = dest.read_bytes()
    assert raw.startswith(L.MAGIC) and b"MZ" != raw[:2] and b"This program cannot be run" not in raw
    assert sha(dest) == out["vault_sha256"] != r.verified_digest
    assert L.decoded_sha256(dest, bytes.fromhex(out["encoding"]["key_hex"])) == r.verified_digest
    intent = json.loads(engine._paths(r.action_id)[0].read_text(encoding="utf-8"))
    assert intent["encoding"]["key_hex"] == out["encoding"]["key_hex"]          # key durable before encoding
    back = engine.restore(r.action_id, "u")
    assert back["verification"]["status"] == "RESTORED_VERIFIED" and sha(f) == r.verified_digest
    assert not dest.exists() and not list(engine.qdir.glob("*.restore"))


def test_restore_sha_mismatch_puts_nothing_back(eng):
    engine, work = eng
    f = work / "a.exe"
    f.write_bytes(b"MZ" + os.urandom(5000))
    r = qreq(f)
    dest = Path(engine.apply(r)["quarantine_path"])
    engine._icacls(dest, "/remove:d", L.EVERYONE_SID)   # let the test flip one byte of the vault file
    b = bytearray(dest.read_bytes())
    b[len(L.MAGIC) + 10] ^= 0xFF
    dest.write_bytes(bytes(b))
    assert engine.verify(r.action_id)["status"] == "MANUAL_CHECK_REQUIRED"
    assert code(engine.restore, r.action_id, "u") == "RESTORE_FAILED"
    assert not f.exists() and dest.exists() and not list(engine.qdir.glob("*.restore"))
    meta = json.loads(engine._paths(r.action_id)[2].read_text(encoding="utf-8"))
    assert meta["state"] == "QUARANTINED"                                    # still in the vault, not "restored"


@pytest.mark.parametrize("where", ["verify", "publish", "delete"])
def test_failure_in_the_middle_leaves_the_original(eng, monkeypatch, where):
    engine, work = eng
    f = work / "a.exe"
    body = b"MZ" + os.urandom(4000)
    f.write_bytes(body)
    r = qreq(f)
    boom = lambda *a, **k: (_ for _ in ()).throw(OSError("injected"))   # noqa: E731
    if where == "verify":
        monkeypatch.setattr(L, "decoded_sha256", boom)
    elif where == "publish":
        real = L.os.replace
        monkeypatch.setattr(L.os, "replace", lambda a, b: boom() if str(a).endswith(".part") else real(a, b))
    else:
        monkeypatch.setattr(L._ExclusiveSource, "delete", boom)
    assert code(engine.apply, r) == "MOVE_FAILED"
    assert f.read_bytes() == body                                            # original untouched, in place
    _, dest, meta = engine._paths(r.action_id)
    assert not dest.exists() and not dest.with_name(dest.name + ".part").exists() and not meta.exists()
    v = engine.verify(r.action_id)
    assert v["status"] == "MANUAL_CHECK_REQUIRED" and v["phase"] == "FAILED_MOVE" and v["original_present"] is True


def test_original_still_present_keeps_the_vault_copy(eng, monkeypatch):
    """Review M1: if the original is still visible after the delete, the vault copy is kept (never lose both)."""
    engine, work = eng
    f = work / "a.exe"
    f.write_bytes(b"MZ" + os.urandom(100))
    monkeypatch.setattr(L._ExclusiveSource, "delete", lambda self: None)   # delete silently not taking effect
    r = qreq(f)
    assert code(engine.apply, r) == "MOVE_FAILED"
    _, dest, _ = engine._paths(r.action_id)
    assert f.exists() and dest.exists()
    v = engine.verify(r.action_id)
    assert v["status"] == "MANUAL_CHECK_REQUIRED" and v["original_present"] and v["quarantine_present"]


def test_source_is_locked_against_writes_while_encoding(eng, monkeypatch):
    engine, work = eng
    f = work / "a.exe"
    f.write_bytes(b"MZ" + os.urandom(100))
    seen = {}
    real = L._keystream_xor

    def spy(key, i, data):
        if "write" not in seen:   # first call = encoding, source still open (later calls run after the delete)
            try:
                with open(f, "r+b"):
                    seen["write"] = "allowed"
            except PermissionError:
                seen["write"] = "denied"
        return real(key, i, data)
    monkeypatch.setattr(L, "_keystream_xor", spy)
    engine.apply(qreq(f))
    assert seen["write"] == "denied" and not f.exists()


# ------------------------------------------------------------------ v1 items
def _make_v1_item(engine, f):
    """What prevention-live-v1 left on disk (TASK 15/18 live items): raw bytes + deny Execute + v1 metadata."""
    a = aid()
    intent_p, dest, meta_p = engine._paths(a)
    digest = sha(f)
    intent_p.write_text(json.dumps({"version": "prevention-live-v1", "action_id": a, "phase": "DONE",
                                    "original_path": str(f), "sha256": digest}), encoding="utf-8")
    os.replace(f, dest)
    engine._icacls(dest, "/deny", f"{L.EVERYONE_SID}:(X)")
    meta_p.write_text(json.dumps({"version": "prevention-live-v1", "action": "QUARANTINE_FILE", "action_id": a,
                                  "case_id": CASE, "state": "QUARANTINED", "original_path": str(f),
                                  "quarantine_path": str(dest), "sha256": digest,
                                  "quarantined_at": NOW.isoformat(), "approver": "u", "processes_stopped": [],
                                  "move": "RENAME", "acl": "deny"}), encoding="utf-8")
    return a, dest, digest


def test_v1_item_restores_unchanged_and_can_be_purged(eng):
    engine, work = eng
    f = work / "old.exe"
    shutil.copyfile(PING, f)
    a, dest, digest = _make_v1_item(engine, f)
    assert dest.read_bytes()[:2] == b"MZ"                                    # v1 vault = raw bytes
    assert engine.verify(a)["status"] == "QUARANTINED_VERIFIED"
    back = engine.restore(a, "u")
    assert back["verification"]["status"] == "RESTORED_VERIFIED" and sha(f) == digest
    g = work / "old2.exe"
    shutil.copyfile(PING, g)
    b, dest2, _ = _make_v1_item(engine, g)
    out = engine.purge(b, "u")
    assert out["verification"]["status"] == "PURGED_VERIFIED" and not dest2.exists()


# ------------------------------------------------------------------ purge (engine)
def test_purge_removes_bytes_and_key_keeps_receipt(eng):
    engine, work = eng
    f = work / "a.exe"
    f.write_bytes(b"MZ" + os.urandom(100))
    r = qreq(f)
    q = engine.apply(r)
    out = engine.purge(r.action_id, "DESKTOP\\owner")
    intent_p, dest, meta_p = engine._paths(r.action_id)
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    assert out["verification"]["status"] == "PURGED_VERIFIED" and not dest.exists()
    assert meta["state"] == "PURGED" and "key_hex" not in meta["encoding"] and meta["encoding"]["key_destroyed"]
    assert "key_hex" not in json.loads(intent_p.read_text(encoding="utf-8"))["encoding"]
    assert meta["sha256"] == r.verified_digest and meta["original_path"] == str(f.resolve())
    assert meta["quarantined_at"] == q["quarantined_at"] and meta["deleted_at"] and meta["deleted_by"] == "DESKTOP\\owner"
    assert engine.purge(r.action_id, "x")["state"] == "PURGED"               # idempotent
    assert code(engine.restore, r.action_id, "u") == "NOT_QUARANTINED"


def test_purge_refuses_link_in_vault_and_unknown_items(eng, tmp_path):
    engine, work = eng
    assert code(engine.purge, "../../x", "u") == "INVALID_REQUEST"
    assert code(engine.purge, aid(), "u") == "NOT_QUARANTINED"
    f = work / "a.exe"
    f.write_bytes(b"MZ1")
    r = qreq(f)
    engine.apply(r)
    _, dest, _ = engine._paths(r.action_id)
    engine._icacls(dest, "/remove:d", L.EVERYONE_SID)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    dest.unlink()
    try:
        os.symlink(victim, dest)
    except OSError:
        pytest.skip("symlink creation needs Developer Mode or admin")
    assert code(engine.purge, r.action_id, "u") == "REPARSE_POINT_REJECTED"
    assert victim.read_text() == "keep" and os.path.islink(dest)


# ------------------------------------------------------------------ mvp level (real local scan of a ping copy)
@pytest.fixture
def env(tmp_path):
    cfg = AppConfig.from_home(tmp_path / "home")
    work = tmp_path / "work"
    work.mkdir()
    target = work / "fakeping.exe"
    shutil.copyfile(PING, target)
    try:
        rec = mvp.scan_file_fast(cfg, str(target))
    except Exception as exc:   # detector model lives outside Git
        pytest.skip(f"local detector unavailable: {exc}")
    return cfg, target, rec


def _quarantine(cfg, cid):
    r = mvp.request_quarantine(cfg, cid, requester="USER", requester_subject="alice")
    out = mvp.approve(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                      mode="live")
    assert out["result"]["status"] == "QUARANTINED_VERIFIED"
    return r


def _journal(cfg):
    return [json.loads(x) for x in (cfg.home / "mvp" / "journal.jsonl").read_text(encoding="utf-8").splitlines()]


def test_manual_delete_purges_and_unblocks_task18_delete(env):
    cfg, target, rec = env
    cid = rec["case_id"]
    digest = sha(target)
    r = _quarantine(cfg, cid)
    first = mvp.delete_scans(cfg, [rec["scan_id"]])
    assert first["deleted"] == [] and first["skipped"][0]["reason"] == "QUARANTINE_ACTIVE"
    with pytest.raises(mvp.MvpError, match="REQUESTER_UNSUPPORTED"):
        mvp.purge_quarantine(cfg, r["request_id"], requester="AGENT")
    with mvp._request_lock(cfg, r["request_id"]):   # a restore in progress holds this lock
        with pytest.raises(mvp.MvpError, match="REQUEST_BUSY"):
            mvp.purge_quarantine(cfg, r["request_id"], by="alice")
    out = mvp.purge_quarantine(cfg, r["request_id"], by="alice")
    assert out["state"] == "PURGED" and out["sha256"] == digest and out["original_name"] == "fakeping.exe"
    assert out["quarantined_at"] and out["deleted_at"] and out["status"] == "PURGED_VERIFIED"
    stored = cm.read_json(cfg.home / "mvp" / "requests" / f"{r['request_id']}.json")
    assert stored["state"] == "PURGED" and stored["results"][-1]["reason_code"] == "PURGED_BY_USER"
    assert not list((cfg.home / "quarantine").glob("*.quarantined*"))
    j = [x for x in _journal(cfg) if x["op"] == "purge"]
    assert len(j) == 1 and j[0]["requester"] == "USER" and j[0]["by"] == "alice" and j[0]["sha256"] == digest
    with pytest.raises(mvp.MvpError, match="NOTHING_TO_DELETE"):
        mvp.purge_quarantine(cfg, r["request_id"], by="alice")
    with pytest.raises(mvp.MvpError, match="NOTHING_TO_RESTORE"):
        mvp.rollback(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"))
    second = mvp.delete_scans(cfg, [rec["scan_id"]])                       # TASK 18 delete now allowed
    assert second["deleted"] == [rec["scan_id"]] and second["cases_removed"] == [cid]


def test_restore_still_needs_d8_and_native_confirm(env):
    cfg, target, rec = env
    r = _quarantine(cfg, rec["case_id"])
    with pytest.raises(mvp.MvpError, match="NATIVE_CONFIRMATION_DECLINED"):
        mvp.rollback(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                     confirmer=lambda text: False)
    back = mvp.rollback(cfg, r["request_id"], confirm=r["confirm_code"], authenticator=StaticAuthenticator("alice"),
                        confirmer=lambda text: True)
    assert back["result"]["status"] == "RESTORED_VERIFIED" and back["audit"]["state"] == "IN_NODE_C"
    assert target.exists()


# ------------------------------------------------------------------ retention
def test_purge_due_age_logic():
    assert mvp.purge_due(NOW - timedelta(days=29), 30, NOW) == "KEEP"
    assert mvp.purge_due(NOW - timedelta(days=31), 30, NOW) == "DUE"
    assert mvp.purge_due(NOW - timedelta(days=30), 30, NOW) == "DUE"
    assert mvp.purge_due(None, 30, NOW) == "MISSING_TIMESTAMP"
    assert mvp.purge_due(NOW + timedelta(minutes=5), 30, NOW) == "FUTURE_TIMESTAMP"


def test_retention_config_validation(tmp_path):
    cfg = AppConfig.from_home(tmp_path / "home")
    assert mvp.get_retention(cfg) == {"days": 30, "default": True}
    for good in (1, 7, 365):
        assert mvp.set_retention(cfg, good, by="u")["days"] == good
        assert mvp.get_retention(cfg) == {"days": good, "default": False}
    for bad in (0, 366, -1, True, "30", 30.0, None):
        with pytest.raises(mvp.MvpError, match="RETENTION_OUT_OF_RANGE"):
            mvp.set_retention(cfg, bad, by="u")
    assert mvp.get_retention(cfg)["days"] == 365
    (cfg.home / "mvp" / "quarantine_retention.json").write_text('{"version": "quarantine-retention-v1", "days": 0}')
    with pytest.raises(mvp.MvpError, match="RETENTION_CONFIG_UNREADABLE"):
        mvp.get_retention(cfg)
    out = mvp.purge_expired(cfg, now=NOW)                                   # corrupt setting: nothing is purged
    assert out["days"] is None and out["purged"] == [] and out["errors"]


def _set_qat(cfg, rid, value):
    rec = cm.read_json(cfg.home / "mvp" / "requests" / f"{rid}.json")
    p = cfg.home / "quarantine" / f"{rec['request']['action_id']}.json"
    meta = json.loads(p.read_text(encoding="utf-8"))
    if value is None:
        meta.pop("quarantined_at")
    else:
        meta["quarantined_at"] = value
    p.write_text(json.dumps(meta), encoding="utf-8")


def test_auto_purge_by_age_with_injected_clock(env, tmp_path):
    cfg, target, rec = env
    items = {}
    for name in ("old", "young", "missing", "future"):
        f = target.with_name(f"{name}.exe")
        shutil.copyfile(PING, f)
        r = mvp.scan_file_fast(cfg, str(f))
        items[name] = _quarantine(cfg, r["case_id"])["request_id"]
    _set_qat(cfg, items["old"], (NOW - timedelta(days=31)).isoformat())
    _set_qat(cfg, items["young"], (NOW - timedelta(days=29)).isoformat())
    _set_qat(cfg, items["missing"], None)
    _set_qat(cfg, items["future"], (NOW + timedelta(days=2)).isoformat())
    out = mvp.purge_expired(cfg, now=NOW)
    assert [p["request_id"] for p in out["purged"]] == [items["old"]] and out["errors"] == []
    assert sorted((s["request_id"], s["reason"]) for s in out["skipped"]) == sorted(
        [(items["missing"], "MISSING_TIMESTAMP"), (items["future"], "FUTURE_TIMESTAMP")])
    state = {k: cm.read_json(cfg.home / "mvp" / "requests" / f"{v}.json")["state"] for k, v in items.items()}
    assert state == {"old": "PURGED", "young": "APPROVED_USED", "missing": "APPROVED_USED", "future": "APPROVED_USED"}
    j = [x for x in _journal(cfg) if x["op"] == "purge"]
    assert len(j) == 1 and j[0]["requester"] == "retention-policy" and j[0]["by"] == "retention-policy"
    mvp.set_retention(cfg, 1, by="u")                                        # shorter period: young is due now
    assert [p["request_id"] for p in mvp.purge_expired(cfg, now=NOW)["purged"]] == [items["young"]]


def test_half_done_purge_is_completed_by_retention(env):
    """Review M3: crash after the engine purge but before the request was recorded: the next pass finishes it."""
    cfg, target, rec = env
    r = _quarantine(cfg, rec["case_id"])
    aid = cm.read_json(cfg.home / "mvp" / "requests" / f"{r['request_id']}.json")["request"]["action_id"]
    mvp._live_engine(cfg).purge(aid, "alice")          # request record still says APPROVED_USED
    out = mvp.purge_expired(cfg, now=datetime.now(timezone.utc))
    assert [p["request_id"] for p in out["purged"]] == [r["request_id"]] and out["skipped"] == []
    assert cm.read_json(cfg.home / "mvp" / "requests" / f"{r['request_id']}.json")["state"] == "PURGED"


def test_api_view_shows_countdown_and_purged_state(env):
    from dacn.web.api import Api
    cfg, target, rec = env
    r = _quarantine(cfg, rec["case_id"])
    api = Api(cfg)
    try:
        q = next(x for x in api._requests()[0] if x["request_id"] == r["request_id"])
        assert q["deletable"] and q["restorable"] and q["auto_delete_text"] == "Tự xóa sau 30 ngày"
        _set_qat(cfg, r["request_id"], (datetime.now(timezone.utc) - timedelta(days=30, hours=1)).isoformat())
        q = next(x for x in api._requests()[0] if x["request_id"] == r["request_id"])
        assert q["auto_delete_text"] == "Tự xóa hôm nay"
        out = api.run_retention()
        assert [p["request_id"] for p in out["purged"]] == [r["request_id"]]
        q = next(x for x in api._requests()[0] if x["request_id"] == r["request_id"])
        assert q["state"] == "PURGED" and not q["deletable"] and not q["restorable"] and q["deleted_by_policy"]
        assert q["state_text"] == "Tự xóa vĩnh viễn do hết hạn giữ"
    finally:
        api.shutdown()


# ------------------------------------------------------------------ API guard
def _post(req, port, token, path, body, **over):
    from dacn.web import server as S
    h = {"Origin": f"http://127.0.0.1:{port}", S.TOKEN_HEADER: token, "Content-Type": "application/json", **over}
    return req("POST", path, {k: v for k, v in h.items() if v is not None}, json.dumps(body).encode())


@pytest.fixture
def cfg(tmp_path):
    c = AppConfig.from_home(tmp_path / "home")
    c.ensure_dirs()
    return c


def test_api_guards_and_validation(running):
    from dacn.web import server as S
    api, req, token, port = running()
    rid = "APR-" + uuid.uuid4().hex
    for path, body in (("/api/v2/quarantine/delete", {"request_id": rid}), ("/api/v2/quarantine/retention", {"days": 7})):
        assert _post(req, port, token, path, body, **{S.TOKEN_HEADER: None})[0].status == 403
        assert _post(req, port, token, path, body, **{S.TOKEN_HEADER: "bad"})[0].status == 403
        assert _post(req, port, token, path, body, Origin="http://evil.test")[0].status == 403
        assert _post(req, port, token, path, body, Origin=None)[0].status == 403
    assert not (api.config.home / "mvp" / "quarantine_retention.json").exists()
    for bad in ({"days": 0}, {"days": 366}, {"days": "30"}, {"days": True}, {"days": 7.5}, {"days": 7, "x": 1}, {}):
        assert _post(req, port, token, "/api/v2/quarantine/retention", bad)[0].status == 400, bad
    r, body = _post(req, port, token, "/api/v2/quarantine/retention", {"days": 45})
    assert r.status == 202 and body["retention"]["days"] == 45
    assert mvp.get_retention(api.config)["days"] == 45
    for bad in ({"request_id": "../x"}, {"request_id": 1}, {}):
        assert _post(req, port, token, "/api/v2/quarantine/delete", bad)[0].status == 400, bad
    assert _post(req, port, token, "/api/v2/quarantine/delete", {"request_id": rid})[0].status == 404
