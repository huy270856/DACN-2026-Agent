"""Actual lab helper compile/framing + pure policy. NO dialogs or target ACL writes."""
import json
import os
from pathlib import Path
import struct
import subprocess
import pytest
from response.control.contract import canonical
from response.control.lab_client import build_lab_helper

pytestmark=pytest.mark.skipif(os.name!="nt",reason="Windows Framework compiler")

PROBE=r'''
using System;
using System.Collections.Generic;
using System.Text;
using System.Web.Script.Serialization;
namespace Dacn.Control {
static class LabProbe {
 static int Main(string[] args) {
  Console.OutputEncoding=new UTF8Encoding(false);var json=new JavaScriptSerializer();
  try {
   if(args[0]=="canonical")Console.Write(LabMain.Canonical(json.DeserializeObject(args[1])));
   else if(args[0]=="identity") {
    var body=json.Deserialize<Dictionary<string,object>>(args[1]);
    LabMain.AssertIdentity((Dictionary<string,object>)body["op"],(Dictionary<string,object>)body["registration"],(Dictionary<string,object>)body["observed"],"S-1-5-21-1001");Console.Write("BOUND");
   } else if(args[0]=="fresh") {LabMain.Fresh(json.Deserialize<Dictionary<string,object>>(args[1]));Console.Write("FRESH");}
   else return 9;
   return 0;
  }catch(Exception e){Console.Write(e.GetBaseException().Message);return 4;}
 }
}}
'''


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    directory=tmp_path_factory.mktemp("lab-native")
    client=build_lab_helper(directory)
    probe=directory/"LabProbe.cs";probe.write_text(PROBE,encoding="utf-8");exe=directory/"LabProbe.exe"
    compiler=Path(os.environ["SystemRoot"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    sources=Path(__file__).resolve().parents[1]/"response/control/native"
    r=subprocess.run([str(compiler),"/nologo","/main:Dacn.Control.LabProbe","/r:System.Web.Extensions.dll","/out:"+str(exe),str(probe),
        *[str(sources/name) for name in ("Preflight.cs","NativeNtfs.cs","LabMain.cs")]],capture_output=True,text=True,timeout=30)
    assert r.returncode==0,r.stdout+r.stderr
    return client,exe


@pytest.mark.parametrize("value",[{"folder":"user's lab/A&B","name":"Tiếng Việt 😀"},{"z":"a\r\n\t\b\f\u0000\\\"","a":[1,True,None]},
    {"identity":{"file_id":1844674407370955161,"volume_id":4294967295},"path":"C:\\lab\\x.exe"}])
def test_native_python_canonical_bytes_match(native,value):
    r=subprocess.run([str(native[1]),"canonical",json.dumps(value,ensure_ascii=False)],capture_output=True,encoding="utf-8",timeout=5)
    assert r.returncode==0 and r.stdout==canonical(value)


@pytest.mark.parametrize("change",[None,"file_id","volume_id","volume_high_bits","root_id","path","target_sid"])
def test_approved_native_identity_must_match_current_object_even_same_sha_acl(native,change):
    identity={"root_id":"ROOT-original","file_id":101,"volume_id":50,"path":r"C:\lab\x.exe","sha256":"f"*64,"target_sid":"S-1-5-21-1001"}
    body={"op":{"identity":dict(identity),"target_sid":"S-1-5-21-1001"},"registration":{"root":{"root_id":"ROOT-original"}},
        "observed":{"identity":{"file_id":101,"volume_id":50,"volume_serial_64":50},"target_path":identity["path"],"sha256":"f"*64}}
    if change=='volume_high_bits':body['op']['identity']['volume_id']=50+(1<<32)
    elif change:body["op"]["identity"][change]="changed" if change in ("root_id","path","target_sid") else 102
    r=subprocess.run([str(native[1]),"identity",json.dumps(body)],capture_output=True,text=True,timeout=5)
    assert r.returncode==(4 if change else 0)
    assert r.stdout==("LAB_APPROVED_IDENTITY_CHANGED" if change else "BOUND")


@pytest.mark.parametrize("raw",[b"",struct.pack("<I",262145),struct.pack("<I",10)+b"{}",struct.pack("<I",2)+b"[]"])
def test_actual_helper_rejects_eof_oversize_truncated_or_wrong_shape_before_dialog(native,raw):
    done=subprocess.run([str(native[0].executable),"--session"],input=raw,capture_output=True,timeout=8)
    assert done.returncode==4
    size=struct.unpack("<I",done.stdout[:4])[0];body=json.loads(done.stdout[4:4+size])
    assert body["status"]=="DENIED_OR_RECOVERY_REQUIRED"


def test_actual_native_readonly_volume64_and_file_id_match_node_b_stat(tmp_path):
    from response.control.native_client import build_preflight
    import ctypes
    from ctypes import wintypes
    target=tmp_path/'inert.txt';target.write_text('inert identity fixture')
    current=ctypes.windll.advapi32
    # SID is obtained read-only by the helper's capabilities, never caller identity claims.
    client=build_preflight(tmp_path/'helper');sid=client.capabilities()['caller_sid']
    observed=client.preflight(tmp_path,target,sid)
    assert observed['exit_code']==0
    assert observed['identity']['volume_serial_64']==target.stat().st_dev
    assert observed['identity']['file_id']==target.stat().st_ino


@pytest.mark.parametrize('change',[None,'schema_version','policy_version','expires_at'])
def test_native_immediate_gate_rejects_future_contract_policy_and_expired_intent(native,change):
    op={'schema_version':'control-lab-operation-v1','action_id':'ACT-'+'a'*32,'case_id':'CASE-'+'b'*32,'expected_revision':1,
        'action':'BLOCK_FILE_EXECUTION','target_ref':{},'identity':{},'target_sid':'S-1-5-21-1001','native_plan':{},'restores_receipt_id':None,
        'expires_at':'2099-01-01T00:00:00+00:00','nonce':'f'*64,'policy_version':'manual-benign-lab-actions-v1'}
    if change:op[change]='2020-01-01T00:00:00+00:00' if change=='expires_at' else 'unknown-future-version'
    done=subprocess.run([str(native[1]),'fresh',json.dumps(op)],capture_output=True,text=True,timeout=5)
    assert done.returncode==(4 if change else 0)
    assert done.stdout==('LAB_APPROVAL_EXPIRED' if change=='expires_at' else 'LAB_POLICY_CONTRACT_REQUIRED' if change else 'FRESH')
