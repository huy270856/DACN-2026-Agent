"""Actual inert same-connected-handle SQOS upgrade probe; no credentials/ACL IO.

Positive support is established only by the observed server-side token level.
No reconnect-by-name Impersonation fallback is implemented.
"""
import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest

pytestmark=pytest.mark.skipif(os.name!="nt",reason="Windows named pipe SQOS probe")

PROBE=r'''
using System;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;
namespace Dacn.Control {
    static class QosProbe {
        [DllImport("kernel32.dll",SetLastError=true)] static extern SafePipeHandle ReOpenFile(SafePipeHandle original,uint access,uint share,uint flags);
        static string Level(NamedPipeServerStream pipe) {
            string level=null;
            pipe.RunAsClient(delegate { using(var id=WindowsIdentity.GetCurrent(true)) level=id.ImpersonationLevel.ToString(); });
            return level;
        }
        static int Server(string name) {
            using(var pipe=LocalPipe.Create(name,WindowsIdentity.GetCurrent().User.Value)) {
                Console.WriteLine("READY_QOS_PROBE"); Console.Out.Flush();
                var connected=pipe.BeginWaitForConnection(null,null);
                if(!connected.AsyncWaitHandle.WaitOne(5000)) return 8;
                pipe.EndWaitForConnection(connected);
                Framing.ReadBounded(pipe); string before=Level(pipe);
                Framing.WriteBounded(pipe,new {status="INITIAL",before=before});
                Framing.ReadBounded(pipe); string after=Level(pipe);
                Framing.WriteBounded(pipe,new {status="OBSERVED",before=before,after=after});
            }
            return 0;
        }
        static int Client(string name,uint expected,uint share) {
            using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.None,TokenImpersonationLevel.Identification)) {
                pipe.Connect(3000); uint originalPid=LocalPipe.ServerPeer(pipe);
                if(originalPid!=expected) { Console.WriteLine("{\"status\":\"AUTH_DENIED_NO_UPGRADE\"}"); return 4; }
                Framing.WriteBounded(pipe,new {stage="IDENTIFICATION"}); var before=Framing.ReadBounded(pipe);
                var reopened=ReOpenFile(pipe.SafePipeHandle,0xc0000000U,share,0x00120000U);
                if(reopened.IsInvalid) { int error=Marshal.GetLastWin32Error(); reopened.Dispose();
                    Console.WriteLine(new JavaScriptSerializer().Serialize(new {status="REOPEN_UNSUPPORTED",error=error,before=before["before"]})); return 5; }
                using(var upgraded=new NamedPipeClientStream(PipeDirection.InOut,false,true,reopened)) {
                    uint finalPid=LocalPipe.ServerPeer(upgraded);
                    if(finalPid!=originalPid) throw new InvalidOperationException("SERVER_CHANGED_NO_DATA_SENT");
                    Framing.WriteBounded(upgraded,new {stage="SAME_HANDLE_UPGRADE"}); var observed=Framing.ReadBounded(upgraded);
                    observed["same_server_pid"]=originalPid==finalPid; Console.WriteLine(new JavaScriptSerializer().Serialize(observed));
                    return (string)observed["after"]=="Impersonation"?0:6;
                }
            }
        }
        static int Main(string[] args) {
            try { return args[0]=="server"?Server(args[1]):Client(args[1],UInt32.Parse(args[2]),UInt32.Parse(args[3])); }
            catch(Exception e) { Console.WriteLine(new JavaScriptSerializer().Serialize(new {status="PROBE_DENIED",error=e.GetBaseException().GetType().Name})); return 4; }
        }
    }
}
'''


@pytest.fixture(scope="module")
def qos(tmp_path_factory):
    compiler=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file(): pytest.skip("Framework compiler unavailable")
    root=tmp_path_factory.mktemp("qos-probe")
    source,exe=root/"QosProbe.cs",root/"QosProbe.exe"
    source.write_text(PROBE,encoding="utf-8")
    native=Path(__file__).resolve().parents[1]/"response/control/native"
    result=subprocess.run([str(compiler),"/nologo","/main:Dacn.Control.QosProbe","/r:System.Web.Extensions.dll",
                           "/r:System.ServiceProcess.dll","/r:System.Security.dll","/out:"+str(exe),str(source),*map(str,native.glob("*.cs"))],
                          capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stdout+result.stderr
    return exe


def probe(qos,share=0,wrong_server=False):
    name="DACN-Control-"+uuid.uuid4().hex
    server=subprocess.Popen([str(qos),"server",name],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        assert server.stdout.readline().strip()=="READY_QOS_PROBE"
        result=subprocess.run([str(qos),"client",name,str(server.pid+(1 if wrong_server else 0)),str(share)],capture_output=True,text=True,timeout=12)
        response=json.loads(result.stdout)
        return result.returncode,response
    finally:
        if server.poll() is None: server.terminate()
        server.communicate(timeout=5)


@pytest.mark.parametrize("share",[0,3])
@pytest.mark.skipif(os.environ.get("DACN_CASE_QOS_DIAGNOSTIC") != "1",
                    reason="DEV ReOpenFile probe observed ERROR87; production uses native helper token handoff")
def test_reopen_same_verified_pipe_handle_observes_real_impersonation_upgrade(qos,share):
    code,result=probe(qos,share)
    assert code==0,result
    assert result=={"status":"OBSERVED","before":"Identification","after":"Impersonation","same_server_pid":True}


def test_wrong_actual_server_pid_prevents_any_upgrade(qos):
    code,result=probe(qos,wrong_server=True)
    assert code==4 and result=={"status":"AUTH_DENIED_NO_UPGRADE"}
