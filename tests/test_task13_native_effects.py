"""Compile real NTFS effect module, exercise descriptors ONLY (no host SetAcl).

Runtime native reauth/OS authority/effect/restore require the reviewed VM kit.
"""
import json
import os
from pathlib import Path
import subprocess

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native descriptor policy")
SID = "S-1-5-21-100-200-300-1001"
BEFORE = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FRFX;;;"+SID+")(A;;FRFX;;;BU)"

PROBE = r'''
using System;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Reflection;
using System.Web.Script.Serialization;
namespace Dacn.Control {
    static class EffectProbe {
        static int Main(string[] args) {
            try {
                if(args[0]=="block") Console.WriteLine(NativeAclPolicy.Block(args[1],args[2]));
                else if(args[0]=="restore") Console.WriteLine(NativeAclPolicy.Restore(args[1],args[2],args[3],args[4]));
                else if(args[0]=="normalize") Console.WriteLine(NativeAclPolicy.Normalize(args[1]));
                else if(args[0]=="no-authority") NativeEffects.Execute(null,null,new Dictionary<string,object>());
                else if(args[0]=="no-identity") NativeOSAuthority.Mint(null,null,new Dictionary<string,object>());
                else if(args[0]=="expire-after-redeem") {
                    // Reflection is a test-only fixture for the private object;
                    // never authenticates a user or invokes filesystem effects.
                    var body=new Dictionary<string,object>{{"action_id","ACT-test"},{"action_digest","digest-test"},
                        {"expires",(DateTime.UtcNow-new DateTime(1970,1,1)).TotalSeconds+30}};
                    var authority=(NativeOSAuthority)Activator.CreateInstance(typeof(NativeOSAuthority),BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{body,null},null);
                    var intent=(PreparedEffectIntent)Activator.CreateInstance(typeof(PreparedEffectIntent),BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{"ACT-test","digest-test","RCP-test","LEASE-test"},null);
                    authority.Redeem(intent); authority.AssertValidForEffect(intent);
                    typeof(NativeOSAuthority).GetField("expires",BindingFlags.Instance|BindingFlags.NonPublic).SetValue(authority,0.0);
                    authority.AssertValidForEffect(intent);
                }
                else if(args[0]=="inspect") {
                    var sd=new RawSecurityDescriptor(args[1]); var rules=new List<object>();
                    foreach(GenericAce ace in sd.DiscretionaryAcl) {
                        var common=ace as CommonAce; if(common==null) return 9;
                        rules.Add(new {sid=common.SecurityIdentifier.Value,mask=common.AccessMask,flags=(int)common.AceFlags,qualifier=common.AceQualifier.ToString()});
                    }
                    Console.WriteLine(new JavaScriptSerializer().Serialize(new {owner=sd.Owner.Value,group=sd.Group.Value,aces=rules}));
                } else return 9;
                return 0;
            } catch(Exception e) { Console.WriteLine(e.GetBaseException().Message); return 4; }
        }
    }
}
'''


@pytest.fixture(scope="module")
def effects(tmp_path_factory):
    compiler = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file(): pytest.skip("Framework csc unavailable")
    root = tmp_path_factory.mktemp("native-effects-build")
    source, exe = root / "EffectProbe.cs", root / "EffectProbe.exe"
    source.write_text(PROBE, encoding="utf-8")
    native = Path(__file__).resolve().parents[1] / "response/control/native"
    result = subprocess.run([str(compiler), "/nologo", "/target:exe", "/main:Dacn.Control.EffectProbe",
                             "/r:System.Web.Extensions.dll", "/r:System.ServiceProcess.dll", "/r:System.Security.dll",
                             "/out:"+str(exe),str(source),*map(str,native.glob("*.cs"))],capture_output=True,text=True,timeout=30)
    assert result.returncode == 0, result.stdout+result.stderr
    return exe


def run(effects, *args):
    result = subprocess.run([str(effects),*args],capture_output=True,text=True,timeout=8)
    return result.returncode,result.stdout.strip()


def test_plan_adds_one_owned_deny_preserving_owner_group_and_other_aces(effects):
    code, blocked = run(effects,"block",BEFORE,SID)
    assert code == 0, blocked
    prior = json.loads(run(effects,"inspect",BEFORE)[1])
    result = json.loads(run(effects,"inspect",blocked)[1])
    assert result["owner"] == prior["owner"] and result["group"] == prior["group"]
    added = result["aces"][0]
    assert added == {"sid":SID,"mask":0x20,"flags":0,"qualifier":"AccessDenied"}
    assert result["aces"][1:] == prior["aces"]
    assert run(effects,"restore",blocked,BEFORE,blocked,SID) == run(effects,"normalize",BEFORE)


@pytest.mark.parametrize("sddl", [
    "O:SYG:SYD:P(D;;FR;;;"+SID+")(A;;FA;;;SY)",
    "O:SYG:SYD:P(D;ID;FX;;;"+SID+")(A;;FA;;;SY)",
])
def test_preexisting_target_denies_are_ambiguous_and_never_adopted(effects,sddl):
    code, reason = run(effects,"block",sddl,SID)
    assert code == 4 and reason in ("PREEXISTING_TARGET_DENY_AMBIGUOUS","NONCANONICAL_DACL_DENIED")


@pytest.mark.parametrize("sddl", ["O:SYG:SY", "O:SYG:SYD:P(A;;FA;;;SY)(D;;FX;;;"+SID+")"])
def test_null_or_noncanonical_acl_fails_closed(effects,sddl):
    code, reason = run(effects,"block",sddl,SID)
    assert code == 4 and reason in ("NULL_DACL_DENIED","NONCANONICAL_DACL_DENIED")


def test_restore_refuses_acl_or_owner_drift_and_cannot_reset_unrelated_permissions(effects):
    _, blocked = run(effects,"block",BEFORE,SID)
    for current in (blocked+"(A;;FR;;;WD)",blocked.replace("O:SY","O:BA"),BEFORE):
        code, reason = run(effects,"restore",current,BEFORE,blocked,SID)
        assert code == 4 and reason == "ACL_DRIFT_RECOVERY_REQUIRED"


def test_mock_or_audit_data_cannot_replace_typed_native_authority(effects):
    assert run(effects,"no-authority") == (4,"OPAQUE_NATIVE_AUTHORITY_REQUIRED")
    assert run(effects,"no-identity") == (4,"VERIFIED_NATIVE_AUTHORITY_REQUIRED")


def test_authority_expiring_after_redeem_is_rejected_at_immediate_effect_gate(effects):
    assert run(effects,"expire-after-redeem") == (4,"NATIVE_AUTHORITY_EXPIRED_BEFORE_EFFECT")


