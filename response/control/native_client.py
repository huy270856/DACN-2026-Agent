"""Pinned local readonly C# helper client; no native mutation or auth capability."""
import hashlib
import json
import os
from pathlib import Path
import subprocess


def build_preflight(output_dir):
    """Compile checked-in benign source with installed .NET Framework csc, no downloads."""
    if os.name != "nt":
        raise RuntimeError("WINDOWS_REQUIRED")
    compiler = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file():
        raise RuntimeError("FRAMEWORK_COMPILER_UNAVAILABLE")
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    exe = output / "dacn-control-preflight.exe"
    source = Path(__file__).parent / "native/Preflight.cs"
    result = subprocess.run([str(compiler), "/nologo", "/optimize+", "/r:System.Web.Extensions.dll", "/out:" + str(exe),
                             str(source)], capture_output=True, text=True, timeout=30,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode or not exe.is_file():
        raise RuntimeError("NATIVE_BUILD_FAILED: " + (result.stdout + result.stderr)[-2000:])
    return ReadOnlyNativeClient(exe, hashlib.sha256(exe.read_bytes()).hexdigest())


def build_service_host(output_dir):
    """Compile native service/IPC source only; never installs or starts a service."""
    if os.name != "nt": raise RuntimeError("WINDOWS_REQUIRED")
    compiler = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file(): raise RuntimeError("FRAMEWORK_COMPILER_UNAVAILABLE")
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    exe = output / "dacn-control-host.exe"
    native = Path(__file__).parent / "native"
    result = subprocess.run([str(compiler), "/nologo", "/optimize+", "/main:Dacn.Control.ServiceHost",
                             "/r:System.Web.Extensions.dll", "/r:System.ServiceProcess.dll", "/r:System.Security.dll",
                             "/out:"+str(exe), str(native / "Preflight.cs"), str(native / "ServiceHost.cs"), str(native / "NativeRuntime.cs"), str(native / "NativeCredentials.cs"), str(native / "NativeEffects.cs"), str(native / "NativeNtfs.cs"), str(native / "CaseRootAccess.cs"), str(native / "AttestationAccess.cs"), str(native / "NativeTokenHandoff.cs"), str(native / "NativeCaseIO.cs")],
                            capture_output=True, text=True, timeout=30, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode or not exe.is_file():
        raise RuntimeError("NATIVE_BUILD_FAILED: " + (result.stdout+result.stderr)[-2000:])
    return ReadOnlyNativeClient(exe, hashlib.sha256(exe.read_bytes()).hexdigest())


class ReadOnlyNativeClient:
    def __init__(self, executable, sha256):
        self.executable, self.sha256 = Path(executable).resolve(), sha256

    def _run(self, args):
        if hashlib.sha256(self.executable.read_bytes()).hexdigest() != self.sha256:
            raise RuntimeError("NATIVE_HELPER_IDENTITY_CHANGED")
        result = subprocess.run([str(self.executable), *args], capture_output=True, encoding="utf-8-sig", timeout=15,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if len(result.stdout) > 1024 * 1024:
            raise RuntimeError("NATIVE_OUTPUT_BUDGET")
        payload = json.loads(result.stdout)
        if payload.get("schema_version") != "native-control-preflight-v1" or payload.get("can_apply") is not False:
            raise RuntimeError("NATIVE_CONTRACT_MISMATCH")
        return {"exit_code": result.returncode, **payload}

    def capabilities(self):
        return self._run(["--capabilities"])

    def preflight(self, root, target, target_sid):
        return self._run(["--preflight", str(root), str(target), target_sid])
