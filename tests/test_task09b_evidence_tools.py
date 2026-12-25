"""TASK 09B: static.pe_strings / static.signature / static.version_info / context.file_location (D1-D9)."""
import copy
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

import case_manager as cm
from d0.validate import validate
from investigation_v4 import evidence_adapter as EA, evidence_tools as ET

NOTEPAD = Path("C:/Windows/System32/notepad.exe")
win = pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows benign PE required")


def _crafted_pe():
    body = (b"MZ" + b"\0" * 62 + b"xx http://example.test/a.php \0 HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
            + "powershell -enc AAAA\0".encode("utf-16-le") + b"\0 10.1.2.3 \0" + b"A" * 300 + b"\0" + b"Q2hhbmdlTWU" * 8 + b"\0")
    return body


def test_strings_categories_and_limits(tmp_path):
    p = tmp_path / "t.bin"
    p.write_bytes(_crafted_pe())
    out = EA.build("static.pe_strings", str(p))
    validate("pe-strings-output-v1", out)
    ET.check_payload("static.pe_strings", out)
    cats = {i["category"] for i in out["items"]}
    assert {"URL", "REGISTRY", "COMMAND", "IP", "BASE64_LONG"} <= cats
    reg = next(i for i in out["items"] if i["category"] == "REGISTRY")
    assert reg["run_key"] and reg["trust_level"] == "UNTRUSTED_CONTENT"
    assert any(i["encoding"] == "UTF16LE" for i in out["items"] if i["category"] == "COMMAND")
    assert all(len(i["value"]) <= EA.MAX_CHARS for i in out["items"])
    # item cap
    many = b"MZ" + b"\0" * 62 + b"".join(b"http://h%d.test/x\0" % n for n in range(200))
    p.write_bytes(many)
    big = EA.build("static.pe_strings", str(p))
    assert len(big["items"]) == EA.MAX_ITEMS and big["items_truncated"] and big["category_counts"]["URL"] == 200
    bad = copy.deepcopy(big)
    bad["items"][0]["id"] = "S9"
    with pytest.raises(ValueError):
        ET.check_payload("static.pe_strings", bad)


def test_strings_rejects_non_pe(tmp_path):
    p = tmp_path / "t.bin"
    p.write_bytes(b"not a pe at all" * 10)
    with pytest.raises(ValueError):
        EA.build("static.pe_strings", str(p))


def test_signature_fail_closed(monkeypatch, tmp_path):
    p = tmp_path / "t.bin"
    p.write_bytes(b"MZ" + b"\0" * 100)
    monkeypatch.setattr(EA.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(EA.subprocess.TimeoutExpired("x", 1)))
    out = EA.build("static.signature", str(p))
    validate("signature-output-v1", out)
    assert out["status"] == "NOT_CHECKED" and out["signer"] is None
    bad = dict(out, status="VALID")
    with pytest.raises(ValueError):
        ET.check_payload("static.signature", bad)   # VALID needs a signature type
    with pytest.raises(ValueError):
        ET.check_payload("static.signature", dict(out, signer="CN=x"))


@win
def test_signature_and_version_info_on_notepad(tmp_path):
    p = tmp_path / "target.bin"
    shutil.copyfile(NOTEPAD, p)
    sig = EA.build("static.signature", str(p))
    validate("signature-output-v1", sig)
    assert sig["status"] == "VALID" and sig["signature_type"] == "CATALOG" and "Microsoft" in sig["signer"]
    vi = EA.build("static.version_info", str(p))
    validate("version-info-output-v1", vi)
    assert vi["present"] and vi["fields"]["OriginalFilename"].upper() == "NOTEPAD.EXE"


def test_location_buckets():
    b = EA.location_bucket
    assert b(r"C:\Windows\System32\svchost.exe") == "SYSTEM_DIR"
    assert b(r"C:\Program Files (x86)\App\a.exe") == "PROGRAM_FILES"
    assert b(r"C:\Users\u\Downloads\a.exe") == "USER_DOWNLOADS"
    assert b(r"C:\Users\u\AppData\Local\Temp\a.exe") == "TEMP"
    assert b(r"D:\x\a.exe") == "OTHER"


@win
def test_file_location_masquerade_motw_and_hash_binding(tmp_path):
    fake = tmp_path / "svchost.exe"
    shutil.copyfile(NOTEPAD, fake)
    with open(str(fake) + ":Zone.Identifier", "w") as f:
        f.write("[ZoneTransfer]\nZoneId=3\nHostUrl=https://example.test/x\n")
    out = EA.build("context.file_location", str(fake), str(fake))
    validate("file-location-output-v1", out)
    ET.check_payload("context.file_location", out)
    assert set(out["flags"]) == {"NAME_MASQUERADE", "MOTW_INTERNET"} and out["motw"]["zone_id"] == 3
    with pytest.raises(ValueError):
        ET.check_payload("context.file_location", dict(out, flags=["MOTW_INTERNET"]))
    other = tmp_path / "other.bin"
    other.write_bytes(b"MZ" + b"\0" * 64)
    with pytest.raises(ValueError):           # original path must hold the admitted bytes
        EA.build("context.file_location", str(other), str(fake))
    with pytest.raises(ValueError):
        EA.build("context.file_location", str(fake), None)


def _call(path, tool):
    s = cm.read_json(path)
    return {"schema_version": "d0-v1", "call_id": "CALL-t09b-" + uuid.uuid4().hex[:12], "case_id": s["case_id"],
            "expected_revision": s["revision"], "tool_id": tool, "tool_version": ET.version(tool),
            "provider_id": ET.provider_id(tool), "target_ref": copy.deepcopy(s["target_ref"]),
            "arguments": ET.arguments(tool), "reason": "test", "requested_by": "workflow",
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "budget": {k: ET.LIMITS[k] for k in ("timeout_ms", "max_output_bytes")}}


@win
def test_e2e_d1_d9_and_d4_default_deny(tmp_path):
    from dacn import application as app, investigation as inv
    from dacn.config import AppConfig
    cfg = AppConfig.from_home(tmp_path / "home")
    path = cm.case_path(cfg.cases_dir, app.intake_file(str(NOTEPAD), cfg)["case_id"])
    st = cm.read_json(path)
    tools = tuple(ET.TOOLS)
    reg, orch = inv.build_detector_backend(cfg, evidence_tools=tools, original_path=ET.original_path_of(st))
    for t in tools:
        rec = orch.run_tool_call(_call(path, t), path)
        assert rec.outcome == "SUCCESS", (t, rec.reason_code)
    ev = {e["facet"]: e["value"] for e in cm.read_json(path)["evidence"] if e["status"] == "SUCCESS"}
    assert ev["static.signature"]["status"] == "VALID"
    assert ev["context.file_location"]["location_bucket"] == "SYSTEM_DIR" and ev["context.file_location"]["flags"] == []
    # D4: a backend without the evidence tools denies them (default-deny), and an unknown tool is denied.
    reg2, orch2 = inv.build_detector_backend(cfg)
    assert orch2.run_tool_call(_call(path, "static.pe_strings"), path).outcome != "SUCCESS"
    unknown = dict(_call(path, "static.pe_strings"), tool_id="static.pe_unknown", provider_id="dacn_static_pe_unknown")
    assert orch.run_tool_call(unknown, path).outcome != "SUCCESS"
    # Model cannot change arguments: a different rules_version fails.
    tampered = dict(_call(path, "static.version_info"), arguments={"rules_version": "x"})
    assert orch.run_tool_call(tampered, path).outcome != "SUCCESS"


def test_file_location_requires_original_path():
    from orchestrator.registry import ToolRegistry
    from orchestrator.provider_install import ProviderInstallation
    with pytest.raises(ValueError):
        ET.install("context.file_location", ToolRegistry(), ProviderInstallation())
    with pytest.raises(ValueError):
        ET.original_path_of({"target_ref": {"observed": {}}})
