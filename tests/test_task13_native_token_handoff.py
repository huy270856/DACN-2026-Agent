"""Actual inert native handoff mechanics under the current test user's identity.

No credential prompt, target ACL, installed service or separate-SID isolation.
Fixture self-grants must be NOOP; production helper ACL needs VM verification.
"""
import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest

pytestmark=pytest.mark.skipif(os.name!="nt",reason="Windows original peer token handoff")

PROBE=r'''
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
namespace Dacn.Control {
    static class HandoffProbe {
        static string OwnSid {get{return WindowsIdentity.GetCurrent().User.Value;}}
        static Dictionary<string,object> Config() {
            string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;
            return new Dictionary<string,object>{{"install_root",Path.GetDirectoryName(exe)},{"service_image",Path.GetFileName(exe)},
                {"files",new Dictionary<string,object>{{Path.GetFileName(exe),InstalledBoundary.Hash(exe)}}}};
        }
        static int Server(string name,string mutation) {
            using(var pipe=LocalPipe.Create(name,OwnSid)) {
                Console.WriteLine("READY_HANDOFF_PROBE");Console.Out.Flush();
                var connected=pipe.BeginWaitForConnection(null,null); if(!connected.AsyncWaitHandle.WaitOne(5000)) return 8;pipe.EndWaitForConnection(connected);
                Framing.ReadBounded(pipe); var peer=LocalPipe.InteractivePeer(pipe,OwnSid);
                string nonce=new String('a',64); Framing.WriteBounded(pipe,new {nonce=nonce});
                var offer=Framing.ReadBounded(pipe);
                if(mutation=="nonce") offer["nonce"]=new String('b',64);
                if(mutation=="started") offer["helper_started"]="1";
                if(mutation=="session") peer["session_id"]=(int)peer["session_id"]+1;
                if(mutation=="parent") offer["parent_started"]="1";
                using(var token=OriginalPeerToken.Pull(pipe,Config(),peer,nonce,offer)) {
                    token.CheckActive();
                    Framing.WriteBounded(pipe,new {status="ACTUAL_TOKEN_MATCH",sid=token.Sid,owner=token.OwnerSid,session=token.Session,
                        same_original_security_context=true,python_received_token=false});
                }
            }
            return 0;
        }
        static int Client(string name,uint expected) {
            Process helper=null;
            try {
                using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.None,TokenImpersonationLevel.Identification)) {
                    pipe.Connect(3000); if(LocalPipe.ServerPeer(pipe)!=expected) {Console.WriteLine("{\"status\":\"WRONG_SERVER_NO_HELPER\"}");return 4;}
                    using(var grant=new EphemeralProcessGrant(OwnSid,0x1000)) {
                        if(grant.Changed) throw new InvalidOperationException("UNEXPECTED_FIXTURE_ACL_WRITE");
                        Framing.WriteBounded(pipe,new {request_id="REQ-test"});var challenge=Framing.ReadBounded(pipe);
                        var start=new ProcessStartInfo(System.Reflection.Assembly.GetExecutingAssembly().Location,"helper "+(string)challenge["nonce"]) {
                            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
                        helper=Process.Start(start);var ready=Task.Factory.StartNew(delegate{return helper.StandardOutput.ReadLine();});
                        if(!ready.Wait(5000)) throw new InvalidOperationException("HELPER_TIMEOUT");
                        var offer=new JavaScriptSerializer().DeserializeObject(ready.Result) as Dictionary<string,object>;
                        Framing.WriteBounded(pipe,offer);var response=Framing.ReadBounded(pipe);
                        Console.WriteLine(new JavaScriptSerializer().Serialize(response));return 0;
                    }
                }
            } finally {
                if(helper!=null) {try {if(!helper.HasExited){helper.StandardInput.WriteLine("EXIT");helper.StandardInput.Flush();if(!helper.WaitForExit(3000))helper.Kill();}}finally{helper.Dispose();}}
            }
        }
        static int Main(string[] args) {
            try {
                if(args[0]=="helper") {
                    using(var probe=new EphemeralProcessGrant(OwnSid,0x1040)) {
                        if(probe.Changed)throw new InvalidOperationException("UNEXPECTED_FIXTURE_ACL_WRITE");
                        return NativeTokenHandoff.RunMinimalHelper(OwnSid,args[1]);
                    }
                }
                return args[0]=="server"?Server(args[1],args[2]):Client(args[1],UInt32.Parse(args[2]));
            } catch(Exception e) {
                var code=e.GetBaseException().Message;Console.WriteLine(new JavaScriptSerializer().Serialize(new {status="DENIED",reason=code}));
                return 4;
            }
        }
    }
}
'''


@pytest.fixture(scope="module")
def handoff(tmp_path_factory):
    compiler=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file():pytest.skip("Framework compiler unavailable")
    root=tmp_path_factory.mktemp("handoff-probe")
    source,exe=root/"HandoffProbe.cs",root/"HandoffProbe.exe"
    source.write_text(PROBE,encoding="utf-8")
    native=Path(__file__).resolve().parents[1]/"response/control/native"
    result=subprocess.run([str(compiler),"/nologo","/main:Dacn.Control.HandoffProbe","/r:System.Web.Extensions.dll",
                           "/r:System.ServiceProcess.dll","/r:System.Security.dll","/out:"+str(exe),str(source),*map(str,native.glob("*.cs"))],
                          capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stdout+result.stderr
    return exe


def execute(handoff,mutation="none",wrong_server=False):
    name="DACN-Control-"+uuid.uuid4().hex
    server=subprocess.Popen([str(handoff),"server",name,mutation],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        assert server.stdout.readline().strip()=="READY_HANDOFF_PROBE"
        client=subprocess.run([str(handoff),"client",name,str(server.pid+(1 if wrong_server else 0))],capture_output=True,text=True,timeout=12)
        remaining,_=server.communicate(timeout=8)
        return client.returncode,json.loads(client.stdout),server.returncode,remaining
    finally:
        if server.poll() is None:server.terminate()
        server.communicate(timeout=5)


@pytest.mark.parametrize("repeat",range(5))
def test_actual_original_identification_peer_matches_restricted_helper_token(handoff,repeat):
    code,response,server,output=execute(handoff)
    assert code==0 and server==0,(response,server,output)
    assert response["status"]=="ACTUAL_TOKEN_MATCH" and response["same_original_security_context"] is True
    assert response["python_received_token"] is False


@pytest.mark.parametrize("mutation",["nonce","started","session","parent"])
def test_wrong_nonce_pid_start_or_session_is_rejected_before_io(handoff,mutation):
    code,response,server,output=execute(handoff,mutation)
    assert code==4 and server==4,(response,output)
    assert '"status":"DENIED"' in output


def test_wrong_server_never_starts_token_offer_helper(handoff):
    code,response,_,_=execute(handoff,wrong_server=True)
    assert code==4 and response=={"status":"WRONG_SERVER_NO_HELPER"}
