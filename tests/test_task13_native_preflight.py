"""Compile and execute the readonly C# helper on inert fixtures, no ACL changes."""
import hashlib
import os
from pathlib import Path

import pytest

from response.control.native_client import build_preflight

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native preflight")


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    compiler = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file(): pytest.skip("installed .NET Framework compiler unavailable")
    return build_preflight(tmp_path_factory.mktemp("native-build"))


def test_capabilities_are_actual_readonly_and_never_claim_auth_or_apply(native):
    caps = native.capabilities()
    assert caps["exit_code"] == 0 and caps["mode"] == "READ_ONLY" and caps["can_apply"] is False
    assert caps["caller_sid"].startswith("S-1-") and caps["session_id"] >= 0
    assert caps["interactive_authentication"] == "NOT_IMPLEMENTED"


def test_readonly_target_identity_acl_and_accesscheck(native, tmp_path):
    target = tmp_path / "inert.txt"
    target.write_bytes(b"native readonly fixture")
    caps = native.capabilities()
    result = native.preflight(tmp_path, target, caps["caller_sid"])
    assert result["exit_code"] == 0, result
    assert result["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert result["filesystem"] == "NTFS" and result["identity"]["file_id"] > 0
    assert len(result["before_acl_digest"]) == 64 and result["security_descriptor_sddl"]
    assert result["target_execute_access"]["status"] == "OBSERVED"
    assert result["can_apply"] is False and target.read_bytes() == b"native readonly fixture"


def test_outside_ads_and_unknown_operation_deny(native, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    target = tmp_path / "inert.txt"
    target.write_bytes(b"fixture")
    sid = native.capabilities()["caller_sid"]
    assert native.preflight(root, target, sid)["status"] == "DENIED"
    assert native.preflight(root, str(target) + ":Zone.Identifier", sid)["status"] == "DENIED"
    assert native._run(["--apply", "true"])["reason"] == "OPERATION_DENIED_NO_OS_AUTHORITY"


def test_binary_identity_mismatch_fails_before_launch(native, monkeypatch):
    from response.control.native_client import ReadOnlyNativeClient
    bad = ReadOnlyNativeClient(native.executable, "0" * 64)
    with pytest.raises(RuntimeError, match="IDENTITY_CHANGED"): bad.capabilities()


def test_hardlinks_and_drive_roots_deny_and_other_sid_is_not_impersonated(native, tmp_path):
    target = tmp_path / "fixture.txt"
    target.write_bytes(b"fixture")
    sid = native.capabilities()["caller_sid"]
    assert native.preflight(Path(tmp_path.anchor), target, sid)["reason"] == "DRIVE_ROOT_DENIED"
    # No token was obtained for SYSTEM; this must remain NOT_RUN rather than an
    # access decision inferred from its SID or from the caller's token.
    other = native.preflight(tmp_path, target, "S-1-5-18")
    assert other["exit_code"] == 0 and other["target_execute_access"]["status"] == "NOT_RUN_NO_TARGET_TOKEN"
    os.link(target, tmp_path / "alias.txt")
    assert native.preflight(tmp_path, target, sid)["reason"] == "HARDLINK_TARGET_DENIED"


def test_protected_root_and_target_budget_deny(native, tmp_path):
    sid = native.capabilities()["caller_sid"]
    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    assert native.preflight(windows, windows / "nonexistent-task13-fixture", sid)["reason"] == "PROTECTED_ROOT_DENIED"
    target = tmp_path / "oversized-inert.txt"
    with target.open("wb") as f: f.truncate(8 * 1024 * 1024 + 1)
    assert native.preflight(tmp_path, target, sid)["reason"] == "TARGET_BUDGET_EXCEEDED"


def test_reparse_target_denied_when_unprivileged_symlinks_available(native, tmp_path):
    target = tmp_path / "inert.txt"
    target.write_bytes(b"fixture")
    alias = tmp_path / "alias.txt"
    try:
        alias.symlink_to(target)
    except OSError as exc:
        pytest.skip("unprivileged symlink fixture unavailable: " + str(exc.winerror))
    assert native.preflight(tmp_path, alias, native.capabilities()["caller_sid"])["reason"] == "REPARSE_DENIED"
