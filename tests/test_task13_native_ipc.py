"""Actual Windows named-pipe transport in explicit READ_ONLY development mode.

No installed service, native login prompt, protected key or ACL mutation.
"""
import json
import os
from pathlib import Path
import subprocess
import struct
import time
import uuid

import pytest

from response.control.native_client import build_service_host, build_preflight

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native pipe transport")


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    if not Path(os.environ.get("SystemRoot", r"C:\Windows"), "Microsoft.NET/Framework64/v4.0.30319/csc.exe").is_file():
        pytest.skip("Framework csc unavailable")
    return build_service_host(tmp_path_factory.mktemp("native-ipc-build"))


@pytest.fixture(scope="module")
def caps(tmp_path_factory):
    return build_preflight(tmp_path_factory.mktemp("native-caps-build")).capabilities()


def server(native, caps, *, session=None, flag="--dev-readonly-server"):
    name = "DACN-Control-" + uuid.uuid4().hex
    proc = subprocess.Popen([str(native.executable), flag, name, caps["caller_sid"],
                             str(caps["session_id"] if session is None else session)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    assert proc.stdout.readline().strip() == "READY_DEV_READONLY"
    return proc, name


def stop(proc):
    if proc.poll() is None: proc.terminate()
    proc.communicate(timeout=5)


def run(native, *args):
    result = subprocess.run([str(native.executable), *args], capture_output=True, text=True, timeout=8,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return result.returncode, json.loads(result.stdout.lstrip("\ufeff"))


def test_actual_local_pipe_has_verified_peer_and_no_os_authority(native, caps):
    proc, name = server(native, caps)
    try:
        code, response = run(native, "--dev-readonly-client", name, "CAPABILITIES")
        assert code == 0 and response["mode"] == "DEV_READ_ONLY", response
        assert response["can_apply"] is False and response["can_approve"] is False
        assert response["capabilities"]["caller_sid"] == caps["caller_sid"]
        assert proc.wait(timeout=5) == 0
    finally: stop(proc)


def test_pipe_squatting_and_wrong_session_fail_closed(native, caps):
    proc, name = server(native, caps)
    try:
        code, denied = run(native, "--dev-readonly-server", name, caps["caller_sid"], str(caps["session_id"]))
        assert code == 4 and "PIPE_CREATE_DENIED" in denied["reason"]
    finally: stop(proc)
    proc, name = server(native, caps, session=caps["session_id"] + 1)
    try:
        _, denied = run(native, "--dev-readonly-client", name, "CAPABILITIES")
        assert denied["status"] == "DENIED" and denied["reason"] == "PIPE_PEER_IDENTITY_DENIED"
    finally: stop(proc)


def test_native_effect_and_production_fallback_are_unavailable(native, caps):
    proc, name = server(native, caps)
    try:
        _, denied = run(native, "--dev-readonly-client", name, "APPLY")
        assert denied["status"] == "DENIED" and denied["can_apply"] is False
    finally: stop(proc)
    code, denied = run(native, "--client", "DACN-Control-" + "a"*32, "CAPABILITIES")
    assert code == 4 and denied["status"] == "DENIED" and denied["can_apply"] is False
    assert "INSTALL" in denied["reason"]  # never silently downgrades production to DEV


@pytest.mark.parametrize("fragment", [b"\x01", struct.pack("<I",100)+b"{"])
def test_partial_header_and_body_exit_within_operation_budget(native, caps, fragment):
    proc, name = server(native, caps)
    started = time.monotonic()
    try:
        with open("\\\\.\\pipe\\"+name, "r+b", buffering=0) as pipe:
            pipe.write(fragment)
            assert proc.wait(timeout=8) == 4
        assert time.monotonic() - started < 8
    finally: stop(proc)


def test_client_no_reply_and_server_backpressure_are_bounded(native, caps):
    proc, name = server(native, caps, flag="--dev-no-reply-server")
    started = time.monotonic()
    try:
        code, denied = run(native, "--dev-readonly-client", name, "CAPABILITIES")
        assert code == 4 and denied["reason"] == "FRAME_TIMEOUT"
        assert time.monotonic() - started < 8
    finally: stop(proc)
    proc, name = server(native, caps)
    try:
        with open("\\\\.\\pipe\\"+name, "r+b", buffering=0) as pipe:
            body = json.dumps({"request_id": "REQ-"+"a"*32, "operation": "BACKPRESSURE_FIXTURE"}).encode()
            pipe.write(struct.pack("<I",len(body))+body)
            # No response read: server must cancel its pending write and exit.
            assert proc.wait(timeout=8) == 4
    finally: stop(proc)
