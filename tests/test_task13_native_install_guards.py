"""Compile actual native install guards; pure ACL fixtures never SetAccessControl.

This does not install a service or verify a deployed production boundary.
"""
import os
from pathlib import Path
import subprocess

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native install ACL guards")

PROBE = r'''
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Runtime.InteropServices;
using System.Reflection;
namespace Dacn.Control {
    sealed class ThrowingSecretStream : Stream {
        int calls; internal byte[] Captured;
        public override int Read(byte[] buffer,int offset,int count) {
            calls++;
            if(calls==1) { Buffer.BlockCopy(BitConverter.GetBytes(8),0,buffer,offset,4); return 4; }
            if(calls==2) { Captured=buffer; buffer[offset]=11; buffer[offset+1]=22; return 2; }
            throw new IOException("SYNTHETIC_CREDENTIAL_CHANNEL_INTERRUPTION");
        }
        public override bool CanRead {get{return true;}} public override bool CanSeek {get{return false;}}
        public override bool CanWrite {get{return false;}} public override long Length {get{throw new NotSupportedException();}}
        public override long Position {get{throw new NotSupportedException();}set{throw new NotSupportedException();}}
        public override void Flush(){} public override long Seek(long o,SeekOrigin s){throw new NotSupportedException();}
        public override void SetLength(long v){throw new NotSupportedException();} public override void Write(byte[] b,int o,int n){throw new NotSupportedException();}
    }
    static class GuardProbe {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateHardLink(string name,string existing,IntPtr reserved);
        public static int Main(string[] args) {
            try {
                if(args[0]=="selector") {
                    var config=new Dictionary<string,object>{{"install_root",@"C:\Program Files\DACNControl"},
                        {"python_image",args[1]},{"files",new Dictionary<string,object>{{@"runtime\python.exe",new String('a',64)}}}};
                    Console.WriteLine(InstalledBoundary.PinnedSelector(config,"python_image"));
                } else if(args[0]=="acl") {
                    var acl=new DirectorySecurity();
                    var rights=(FileSystemRights)Int32.Parse(args[1]);
                    acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-11"),rights,
                        InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,
                        args[4]=="inherit"?PropagationFlags.InheritOnly:PropagationFlags.None,AccessControlType.Allow));
                    InstalledBoundary.CheckRules(acl,"S-1-5-80-1-2-3-4-5",args[2]=="data",args[3]=="ancestor");
                    Console.WriteLine("PASS_PURE_ACL");
                } else if(args[0]=="object") {
                    InstalledBoundary.ProtectedObject(args[1],"S-1-5-80-1-2-3-4-5",args[2]=="data",false);
                } else if(args[0]=="buffer") {
                    byte[] frozen=File.ReadAllBytes(args[1]); string expected;
                    using(var sha=SHA256.Create()) expected=BitConverter.ToString(sha.ComputeHash(frozen)).Replace("-","").ToLowerInvariant();
                    File.WriteAllText(args[1],"{\"schema_version\":\"attacker-replaced-file\"}");
                    var config=InstalledBoundary.ManifestBuffer(frozen,expected);
                    Console.WriteLine(config["schema_version"]);
                    try { InstalledBoundary.ManifestBuffer(File.ReadAllBytes(args[1]),expected); return 9; }
                    catch(InvalidOperationException) {}
                } else if(args[0]=="pin-new-link") {
                    var method=typeof(CaseRootAccess).GetMethod("Pin",BindingFlags.Static|BindingFlags.NonPublic);
                    using(var pinned=(IDisposable)method.Invoke(null,new object[]{args[1],args[4]=="directory",false})) {
                        bool linked=CreateHardLink(args[3],args[2],IntPtr.Zero);
                        Console.WriteLine(linked?"NEW_LINK_CREATED":"NEW_LINK_DENIED_"+Marshal.GetLastWin32Error());
                    }
                } else if(args[0]=="case-root") {
                    var excluded=new List<string>(); for(int i=2;i<args.Length;i++) excluded.Add(args[i]);
                    Console.WriteLine(InstalledBoundary.CaseRoot(args[1],excluded.ToArray()));
                } else if(args[0]=="secret-failure") {
                    var broken=new ThrowingSecretStream();
                    try { NativeCredentials.ReadSecretBounded(broken); return 9; } catch {}
                    if(broken.Captured==null) return 9;
                    foreach(byte value in broken.Captured) if(value!=0) return 9;
                    Console.WriteLine("PARTIAL_SECRET_CLEARED");
                } else if(args[0]=="duplicate") Framing.UniqueFields("{\"a\":1,\"\\u0061\":2}");
                else return 9;
                return 0;
            } catch(Exception e) { Console.WriteLine(e.GetBaseException().Message); return 4; }
        }
    }
}
'''


@pytest.fixture(scope="module")
def guard(tmp_path_factory):
    compiler = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file(): pytest.skip("Framework csc unavailable")
    root = tmp_path_factory.mktemp("native-guard-build")
    source, exe = root / "GuardProbe.cs", root / "GuardProbe.exe"
    source.write_text(PROBE, encoding="utf-8")
    native = Path(__file__).resolve().parents[1] / "response/control/native"
    result = subprocess.run([str(compiler), "/nologo", "/target:exe", "/main:Dacn.Control.GuardProbe",
                             "/r:System.Web.Extensions.dll", "/r:System.ServiceProcess.dll", "/r:System.Security.dll",
                             "/out:"+str(exe), str(source), *map(str, native.glob("*.cs"))],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    return exe


def run(guard, *args):
    result = subprocess.run([str(guard), *args], capture_output=True, text=True, timeout=8)
    return result.returncode, result.stdout.strip()


@pytest.mark.parametrize("value", [r"C:\outside\python.exe", r"\runtime\python.exe", r"runtime\..\python.exe",
                                 r"runtime\.\python.exe", r"runtime/python.exe", r"runtime\unlisted.exe",
                                 r"runtime\python.exe ", "runtime\\\\python.exe"])
def test_executable_selector_cannot_escape_or_bypass_manifest(guard, value):
    code, reason = run(guard, "selector", value)
    assert code == 4 and reason in ("CANONICAL_PINNED_SELECTOR_REQUIRED", "SELECTOR_NOT_PINNED")


def test_listed_canonical_runtime_is_resolved_inside_root(guard):
    code, selected = run(guard, "selector", r"runtime\python.exe")
    assert code == 0 and selected == r"C:\Program Files\DACNControl\runtime\python.exe"


def test_manifest_hash_and_parse_use_the_same_frozen_buffer(guard, tmp_path):
    manifest = tmp_path / "install.json"
    manifest.write_text('{"schema_version":"control-install-v1"}', encoding="utf-8")
    assert run(guard, "buffer", str(manifest)) == (0, "control-install-v1")


@pytest.mark.parametrize("rights,mode,where,propagation,denied", [
    (0x200a9, "code", "child", "effective", False),  # Users read/execute is not a write.
    (4, "code", "ancestor", "effective", False),    # C:\ authenticated users may create unrelated directories.
    (0x40, "code", "ancestor", "effective", True),  # DeleteChild can replace a protected descendant.
    (0x10000, "code", "ancestor", "effective", True),  # DELETE on the ancestor itself can rename it.
    (0x40000, "code", "ancestor", "effective", True),
    (0x80000, "code", "ancestor", "effective", True),
    (0x40, "code", "ancestor", "inherit", False),  # InheritOnly does not apply to this ancestor.
    (2, "code", "child", "effective", True),
    (1, "data", "child", "effective", True),       # No operator read of keys, DB, WAL/SHM.
    (2, "data", "child", "effective", True),
])
def test_effective_acl_distinguishes_sibling_creation_and_secret_data(guard, rights, mode, where, propagation, denied):
    code, message = run(guard, "acl", str(rights), mode, where, propagation)
    assert code == (4 if denied else 0), message


@pytest.mark.parametrize("name", ["worker.py", "control.sqlite3", "control.sqlite3-wal", "control.sqlite3-shm", "child-dir"])
def test_untrusted_runtime_or_data_object_owner_is_rejected(guard, tmp_path, name):
    path = tmp_path / name
    if name == "child-dir": path.mkdir()
    else: path.write_text("inert guard fixture", encoding="utf-8")
    code, reason = run(guard, "object", str(path), "data" if name != "worker.py" else "code")
    assert code == 4 and reason == "UNTRUSTED_INSTALL_OWNER"


def test_escaped_duplicate_key_is_not_silently_overwritten(guard):
    assert run(guard, "duplicate") == (4, "DUPLICATE_JSON_FIELD")


def test_partial_credential_frame_is_cleared_on_ioexception(guard):
    assert run(guard, "secret-failure") == (0, "PARTIAL_SECRET_CLEARED")


def test_dedicated_case_root_validation_precedes_any_installer_mutation(guard, tmp_path):
    cases = tmp_path / "product-home" / "cases"
    cases.mkdir(parents=True)
    assert run(guard, "case-root", str(cases))[0] == 0
    # No granting broad runtime/build/home/profile access by accepting arbitrary directories.
    assert run(guard, "case-root", str(cases.parent))[0] == 4
    assert run(guard, "case-root", str(cases), str(cases / "runtime"))[0] == 4
    (cases / "unrelated-private-document.txt").write_text("inert scope fixture")
    assert run(guard, "case-root", str(cases))[0] == 4


def test_case_root_rejects_evaluator_namespace_and_validates_case_identity(guard, tmp_path):
    raw_cases = tmp_path / "evaluation" / "cases"
    raw_cases.mkdir(parents=True)
    assert run(guard, "case-root", str(raw_cases))[0] == 4
    cases = tmp_path / "home" / "cases"
    cid = "CASE-"+"a"*32
    case = cases / cid
    case.mkdir(parents=True)
    state = case / "case_state.json"
    state.write_text('{"schema_version":"casestate-v1","case_id":"'+cid+'"}')
    assert run(guard, "case-root", str(cases))[0] == 0
    state.write_text('{"schema_version":"casestate-v1","case_id":"wrong"}')
    assert run(guard, "case-root", str(cases))[0] == 4


def test_case_root_reparse_cannot_grant_service_access_outside_cases(guard, tmp_path):
    cases = tmp_path / "home" / "cases"
    cases.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    try: (cases / ("CASE-"+"b"*32)).symlink_to(outside, target_is_directory=True)
    except OSError: pytest.skip("Unprivileged symlink fixture unsupported")
    assert run(guard, "case-root", str(cases))[0] == 4


def test_case_root_hardlink_cannot_propagate_service_acl_to_outside_file(guard, tmp_path):
    cases=tmp_path / "home" / "cases"
    cid="CASE-"+"c"*32
    case=cases / cid
    case.mkdir(parents=True)
    outside=tmp_path / "outside-state.json"
    outside.write_text('{"schema_version":"casestate-v1","case_id":"'+cid+'"}')
    os.link(outside,case / "case_state.json")
    before=outside.read_bytes()
    code,reason=run(guard,"case-root",str(cases))
    assert code == 4 and reason == "CASE_ROOT_PIN_DENIED"
    assert outside.read_bytes() == before  # Readonly validation, no Grant/SetSecurityInfo invoked.


def test_directory_pin_does_not_prevent_new_hardlink_entry(guard, tmp_path):
    directory=tmp_path / "pinned-directory"
    directory.mkdir()
    outside=tmp_path / "outside-inert.txt"
    outside.write_text("inert new-link fixture")
    assert run(guard,"pin-new-link",str(directory),str(outside),str(directory / "late-link.txt"),"directory") == (0,"NEW_LINK_CREATED")
    assert outside.stat().st_nlink == 2


def test_file_pin_also_does_not_prevent_new_alias_during_grant(guard,tmp_path):
    canonical=tmp_path / "case_state.json"
    canonical.write_text("inert canonical metadata")
    code,reason=run(guard,"pin-new-link",str(canonical),str(canonical),str(tmp_path / "late-alias.txt"),"file")
    # Negative evidence: FileShare.Read does not freeze the set of hardlinks.
    # This must not be treated as proof that elevated metadata ACL grants are safe.
    assert code == 0 and reason == "NEW_LINK_CREATED",reason
    assert canonical.stat().st_nlink == 2
