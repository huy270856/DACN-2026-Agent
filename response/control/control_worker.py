"""Protected service child, isolated stdlib bootstrap + bounded inherited frames.

No TCP listener, credential fields, environment authorization or OS effects.
Never launch this as an ordinary UI worker. Native service verifies/pins the
runtime before starting it; this bootstrap independently verifies its parent.
"""
import base64
import ctypes
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import threading

MAX = 65536


def read_frame(stream):
    def exact(n):
        out = bytearray()
        while len(out) < n:
            part = stream.read(n-len(out))
            if not part: raise EOFError()
            out.extend(part)
        return bytes(out)
    size = struct.unpack("<I", exact(4))[0]
    if not 2 <= size <= MAX: raise ValueError("PRIVATE_FRAME_BUDGET")
    def unique(pairs):
        obj = {}
        for k, value in pairs:
            if k in obj: raise ValueError("DUPLICATE_FIELD")
            obj[k] = value
        return obj
    result = json.loads(exact(size), object_pairs_hook=unique)
    if not isinstance(result, dict): raise ValueError("PRIVATE_OBJECT_REQUIRED")
    return result


def write_frame(value):
    raw = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX: raise ValueError("PRIVATE_FRAME_BUDGET")
    sys.stdout.buffer.write(struct.pack("<I", len(raw)) + raw)
    sys.stdout.buffer.flush()


def current_sid():
    adv, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = W.HANDLE
    adv.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, ctypes.POINTER(W.HANDLE)]
    adv.GetTokenInformation.argtypes = [W.HANDLE, W.DWORD, W.LPVOID, W.DWORD, ctypes.POINTER(W.DWORD)]
    adv.ConvertSidToStringSidW.argtypes = [W.LPVOID, ctypes.POINTER(W.LPWSTR)]
    kernel.CloseHandle.argtypes = [W.HANDLE]
    kernel.LocalFree.argtypes = [W.HLOCAL]
    token, size = W.HANDLE(), W.DWORD()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)): raise OSError("TOKEN_QUERY_DENIED")
    try:
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)): raise OSError("TOKEN_QUERY_DENIED")
        sid = ctypes.cast(buf, ctypes.POINTER(W.LPVOID))[0]
        value = W.LPWSTR()
        if not adv.ConvertSidToStringSidW(sid, ctypes.byref(value)): raise OSError("TOKEN_SID_DENIED")
        try: return value.value
        finally: kernel.LocalFree(value)
    finally: kernel.CloseHandle(token)


def verify_bootstrap(bootstrap):
    if os.name != "nt" or not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise ValueError("ISOLATED_SERVICE_WORKER_REQUIRED")
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\DACN\Control") as key:
        manifest = Path(winreg.QueryValueEx(key, "ManifestPath")[0])
        expected = winreg.QueryValueEx(key, "ManifestSha256")[0]
    with manifest.open("rb") as handle: raw = handle.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024: raise ValueError("PROTECTED_MANIFEST_BUDGET")
    if hashlib.sha256(raw).hexdigest() != expected: raise ValueError("PROTECTED_MANIFEST_MISMATCH")
    config = json.loads(raw)
    if bootstrap.get("schema_version") != "private-control-bootstrap-v1" or bootstrap.get("manifest_sha256") != expected:
        raise ValueError("PRIVATE_BOOTSTRAP_MISMATCH")
    # SCM-derived virtual service SID is added by native host separately; verify
    # exact process-token identity, not a caller-provided username or env flag.
    if current_sid() != bootstrap["service_sid"] or not bootstrap["service_sid"].startswith("S-1-5-80-"):
        raise ValueError("VIRTUAL_SERVICE_IDENTITY_REQUIRED")
    class Basic(ctypes.Structure):
        _fields_ = [("reserved", W.LPVOID), ("peb", W.LPVOID), ("r1", W.LPVOID), ("r2", W.LPVOID),
                    ("pid", W.LPVOID), ("parent", W.LPVOID)]
    kernel, nt = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    kernel.GetCurrentProcess.restype = W.HANDLE
    nt.NtQueryInformationProcess.argtypes = [W.HANDLE, W.ULONG, W.LPVOID, W.ULONG, W.LPVOID]
    info = Basic()
    if nt.NtQueryInformationProcess(kernel.GetCurrentProcess(), 0, ctypes.byref(info), ctypes.sizeof(info), None) != 0:
        raise ValueError("WORKER_PARENT_QUERY_DENIED")
    if info.parent != bootstrap["parent_pid"]: raise ValueError("WORKER_PARENT_MISMATCH")
    kernel.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    kernel.OpenProcess.restype = W.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, ctypes.POINTER(W.DWORD)]
    kernel.GetProcessTimes.argtypes = [W.HANDLE, W.LPVOID, W.LPVOID, W.LPVOID, W.LPVOID]
    kernel.CloseHandle.argtypes = [W.HANDLE]
    process = kernel.OpenProcess(0x1000, False, bootstrap["parent_pid"])
    if not process: raise ValueError("WORKER_PARENT_QUERY_DENIED")
    try:
        name, size = ctypes.create_unicode_buffer(32768), W.DWORD(32768)
        if not kernel.QueryFullProcessImageNameW(process, 0, name, ctypes.byref(size)): raise ValueError("PARENT_IMAGE_DENIED")
        expected_parent = Path(config["install_root"]) / config["service_image"]
        if Path(name.value) != expected_parent: raise ValueError("PARENT_IMAGE_MISMATCH")
        created, exited, kt, ut = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
        if not kernel.GetProcessTimes(process, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(kt), ctypes.byref(ut)):
            raise ValueError("PARENT_START_QUERY_DENIED")
        if str(created.value) != bootstrap["parent_start_ticks"]: raise ValueError("PARENT_PROCESS_REUSED")
    finally: kernel.CloseHandle(process)
    runtime = Path(config["install_root"]) / config["python_image"]
    if Path(sys.executable) != runtime: raise ValueError("PINNED_BROKER_RUNTIME_REQUIRED")
    return config


def main():
    bootstrap = read_frame(sys.stdin.buffer)
    config = verify_bootstrap(bootstrap)
    package_root = Path(config["install_root"]) / "app"
    vendor_root = Path(config["install_root"]) / "vendor"
    sys.path.insert(0,str(vendor_root))
    sys.path.insert(0, str(package_root))
    # Preserve actual D8/D9 JSON Schema validation. Missing pinned dependencies
    # fail startup; never fall back to a reduced validator or user site packages.
    from orchestrator.trust import ResponseAuditSigner
    from orchestrator.case_bridge import CaseBridge
    from response.control.live_broker import LiveControlBroker
    key = base64.b64decode(bootstrap["audit_key"], validate=True)
    broker = LiveControlBroker(Path(config["data_root"]) / "control.sqlite3", config["cases_root"], config["managed_roots"], key,
                               service_instance=str(bootstrap["parent_pid"])+":"+bootstrap["parent_start_ticks"])
    del key, bootstrap
    write_frame({"status": "READY_PRIVATE_D8", "schema_version": "private-control-worker-v1"})
    while True:
        try: command = read_frame(sys.stdin.buffer)
        except EOFError:
            broker.effects.close()
            return 0
        try:
            # Only native host's fixed framing reaches this interface. Credentials
            # are not an accepted field and are never copied into Python.
            if set(command) != {"operation", "request", "peer"}: raise ValueError("PRIVATE_COMMAND_SCHEMA")
            if command["operation"] == "RESOLVE_TARGET": result = broker.resolve_target(command["request"], command["peer"])
            elif command["operation"] == "STATUS": result = broker.status()
            elif command["operation"] == "REQUEST": result = broker.request(command["request"], command["peer"])
            elif command["operation"] == "READ_REQUEST": result = broker.read_request(command["request"]["request_id"], command["peer"])
            elif command["operation"] == "RECORD_NATIVE_APPROVAL":
                result = broker.record_native_approval(command["request"]["request_id"], command["request"]["attestation"], command["peer"])
            elif command["operation"] == "BEGIN_EFFECT": result = broker.effects.begin(command["request"]["request_id"],command["peer"])
            elif command["operation"] == "COMMIT_EFFECT":
                result = broker.effects.commit(command["request"]["action_id"],command["request"]["sealed_payload"],command["request"]["native_seal"])
            elif command["operation"] == "READ_NATIVE_RECEIPT": result = broker.native_receipt(command["request"]["receipt_id"])
            elif command["operation"] == "PENDING_NATIVE_AUDIT": result = broker.pending_native_audit()
            elif command["operation"] == "DELIVER_NATIVE_RECEIPT": result = broker.deliver_native_receipt(command["request"]["receipt_id"])
            else: raise ValueError("PRIVATE_COMMAND_DENIED")
            write_frame({"status": "OK", "result": result})
        except Exception:
            write_frame({"status": "DENIED", "reason": "BROKER_REQUEST_DENIED"})


if __name__ == "__main__":
    try: raise SystemExit(main())
    except Exception:
        # No payload, credential, key or traceback in stdout/stderr.
        write_frame({"status": "DENIED", "reason": "PROTECTED_WORKER_START_DENIED"})
        raise SystemExit(4)
