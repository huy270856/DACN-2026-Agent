using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.IO.Pipes;
using System.Security.Principal;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Dacn.Control {
    sealed class NativeCustody : IDisposable {
        byte[] material;
        internal NativeCustody(Dictionary<string,object> config) {
            string path=Path.Combine((string)config["data_root"],"d8-native-key.dpapi");
            byte[] entropy=Encoding.UTF8.GetBytes("DACNControl-native-custody-v1/"+(string)config["service_sid"]);
            if(File.Exists(path)) {
                byte[] encrypted;
                using(var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    if(input.Length<1||input.Length>65536) throw new InvalidOperationException("BROKER_CUSTODY_KEY_BUDGET");
                    encrypted=new byte[(int)input.Length]; int offset=0,n;
                    while(offset<encrypted.Length&&(n=input.Read(encrypted,offset,encrypted.Length-offset))>0) offset+=n;
                    if(offset!=encrypted.Length) throw new InvalidOperationException("BROKER_CUSTODY_KEY_TRUNCATED");
                }
                try { material=ProtectedData.Unprotect(encrypted,entropy,DataProtectionScope.CurrentUser); }
                finally { Array.Clear(encrypted,0,encrypted.Length); }
            }
            else {
                material=new byte[64]; using(var rng=RandomNumberGenerator.Create()) rng.GetBytes(material);
                byte[] encrypted=ProtectedData.Protect(material,entropy,DataProtectionScope.CurrentUser);
                using(var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)) {
                    stream.Write(encrypted,0,encrypted.Length); stream.Flush(true);
                }
                Array.Clear(encrypted,0,encrypted.Length);
            }
            if(material.Length!=64) throw new InvalidOperationException("BROKER_CUSTODY_KEY_LENGTH");
            // Protected data-root ACL is verified before construction; no same-user
            // operator access or automatic reset on corrupt/unreadable key.
        }
        internal string AuditKeyForPrivateWorker() {
            byte[] key=new byte[32]; Buffer.BlockCopy(material,0,key,0,32);
            try { return Convert.ToBase64String(key); } finally { Array.Clear(key,0,key.Length); }
        }
        internal string NativeSeal(string value) {
            byte[] key=new byte[32]; Buffer.BlockCopy(material,32,key,0,32);
            try { using(var h=new HMACSHA256(key)) return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(value))).Replace("-","").ToLowerInvariant(); }
            finally { Array.Clear(key,0,key.Length); }
        }
        internal bool VerifySeal(string payload,string signature) {
            string actual=NativeSeal(payload);
            if(signature==null||actual.Length!=signature.Length) return false;
            int difference=0; for(int i=0;i<actual.Length;i++) difference|=actual[i]^signature[i]; return difference==0;
        }
        public void Dispose() { if(material!=null) Array.Clear(material,0,material.Length); }
    }

    sealed class PrivateWorker : IDisposable {
        readonly Process process;
        readonly object gate=new object();
        bool disposed;
        internal PrivateWorker(Dictionary<string,object> config,NativeCustody keys) {
            string root=(string)config["install_root"], python=InstalledBoundary.PinnedSelector(config,"python_image"),
                script=InstalledBoundary.PinnedSelector(config,"worker_script");
            if(python.Contains("\"")||script.Contains("\"")) throw new InvalidOperationException("PINNED_RUNTIME_PATH_DENIED");
            var start=new ProcessStartInfo(python,"-I -S -B \""+script+"\"") {
                UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=root,
                RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true
            };
            start.EnvironmentVariables.Clear();
            start.EnvironmentVariables["SystemRoot"]=Environment.GetEnvironmentVariable("SystemRoot");
            // No caller environment, PYTHONPATH, Ollama, API credentials, agent
            // configuration or user .pth execution enters this protected worker.
            process=Process.Start(start);
            try {
                var bootstrap=new {schema_version="private-control-bootstrap-v1",parent_pid=Process.GetCurrentProcess().Id,
                    parent_start_ticks=Process.GetCurrentProcess().StartTime.ToUniversalTime().ToFileTimeUtc().ToString(),
                    service_sid=config["service_sid"],manifest_sha256=config["manifest_sha256"],
                    audit_key=keys.AuditKeyForPrivateWorker()};
                Framing.WriteBounded(process.StandardInput.BaseStream,bootstrap);
                var ready=Framing.ReadBounded(process.StandardOutput.BaseStream);
                if(!ready.ContainsKey("status")||(string)ready["status"]!="READY_PRIVATE_D8"||
                    !ready.ContainsKey("case_io_version")||(string)ready["case_io_version"]!="native-case-io-v1")
                    throw new InvalidOperationException("PROTECTED_WORKER_START_DENIED");
            } catch { Dispose(); throw; }
        }
        internal Dictionary<string,object> Call(string operation,object request,object peer,NativeCaseIO caseIO=null) {
            lock(gate) {
                if(disposed||process.HasExited)throw new InvalidOperationException("PROTECTED_WORKER_EXITED");
                string call="PWRK-"+Guid.NewGuid().ToString("N");
                Framing.WriteBounded(process.StandardInput.BaseStream,new {schema_version="private-control-command-v2",call_id=call,operation=operation,request=request,peer=peer});
                int callbacks=0;var deadline=Stopwatch.StartNew();
                while(true) {
                    var response=Framing.ReadBounded(process.StandardOutput.BaseStream);
                    if(response.ContainsKey("status")&&(string)response["status"]=="NATIVE_CASE_IO") {
                        if(caseIO==null||++callbacks>64||deadline.ElapsedMilliseconds>20000) {
                            Dispose();throw new InvalidOperationException("PRIVATE_CASE_IO_SCOPE_OR_BUDGET_DENIED");
                        }
                        try {caseIO.Handle(response,call,process.Id,process.StandardOutput.BaseStream,process.StandardInput.BaseStream);}
                        catch {Dispose();throw;}
                        continue;
                    }
                    if(!response.ContainsKey("call_id")||(string)response["call_id"]!=call) {Dispose();throw new InvalidOperationException("PRIVATE_COMMAND_CORRELATION_DENIED");}
                    if(!response.ContainsKey("status")||(string)response["status"]!="OK")throw new InvalidOperationException("BROKER_REQUEST_DENIED");
                    return (Dictionary<string,object>)response["result"];
                }
            }
        }
        public void Dispose() {
            if(process==null||disposed)return;disposed=true;
            try { process.StandardInput.Close(); if(!process.WaitForExit(3000)) { process.Kill(); process.WaitForExit(3000); } }
            finally { process.Dispose(); }
        }
    }

    sealed class NativeServiceContext : IDisposable {
        readonly Dictionary<string,object> config;
        readonly NativeCustody custody;
        readonly PrivateWorker worker;
        NativeCaseIO activeIO;
        // Native authority never leaves this process. A D8 audit receipt or a
        // browser boolean is not a substitute for this once-only native object.
        readonly Dictionary<string,Dictionary<string,object>> authorities=new Dictionary<string,Dictionary<string,object>>();
        bool EffectsEnabled {
            get {
                if(!config.ContainsKey("enable_native_effects")||!(config["enable_native_effects"] is bool)||!(bool)config["enable_native_effects"]||
                    !config.ContainsKey("validation_machine")||!String.Equals((string)config["validation_machine"],Environment.MachineName,StringComparison.OrdinalIgnoreCase)) return false;
                using(var bios=Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS"))
                    return bios!=null&&Convert.ToString(bios.GetValue("SystemProductName")).IndexOf("VirtualBox",StringComparison.OrdinalIgnoreCase)>=0;
            }
        }
        internal NativeServiceContext(Dictionary<string,object> verifiedConfig) {
            if(WindowsIdentity.GetCurrent().User.Value!=(string)verifiedConfig["service_sid"])
                throw new InvalidOperationException("DEDICATED_VIRTUAL_SERVICE_ACCOUNT_REQUIRED");
            config=verifiedConfig; custody=new NativeCustody(config);
            try { worker=new PrivateWorker(config,custody); }
            catch { custody.Dispose(); throw; }
        }
        static void Fields(Dictionary<string,object> request,params string[] keys) {
            if(request.Count!=keys.Length) throw new InvalidOperationException("PUBLIC_COMMAND_SCHEMA_DENIED");
            foreach(string key in keys) if(!request.ContainsKey(key)) throw new InvalidOperationException("PUBLIC_COMMAND_SCHEMA_DENIED");
        }
        static bool Id(object value,string prefix,int length) {
            return value is string&&System.Text.RegularExpressions.Regex.IsMatch((string)value,"\\A"+prefix+"-[a-f0-9]{"+length+"}\\z");
        }
        Dictionary<string,object> Observe(Dictionary<string,object> body,Dictionary<string,object> peer) {
            var roots=(Dictionary<string,object>)config["managed_roots"];
            var root=(Dictionary<string,object>)roots[(string)body["root_id"]];
            var observation=new JavaScriptSerializer().DeserializeObject(new JavaScriptSerializer().Serialize(
                Preflight.Inspect((string)root["path"],(string)body["target_path"],(string)peer["sid"]))) as Dictionary<string,object>;
            if((string)observation["sha256"]!=(string)body["expected_sha256"])
                throw new InvalidOperationException("NATIVE_TARGET_CHANGED");
            string before=NativeAclPolicy.Normalize((string)observation["security_descriptor_sddl"]);
            observation["security_descriptor_sddl"]=before;
            if(body.ContainsKey("restore_before_sddl")) {
                observation["restore_before_sddl"]=body["restore_before_sddl"];
                observation["restore_blocked_sddl"]=body["restore_blocked_sddl"];
                observation["planned_after_sddl"]=NativeAclPolicy.Restore(before,(string)body["restore_before_sddl"],(string)body["restore_blocked_sddl"],(string)peer["sid"]);
            } else observation["planned_after_sddl"]=NativeAclPolicy.Block(before,(string)peer["sid"]);
            observation["case_revision"]=body["revision"]; return observation;
        }
        Dictionary<string,object> Call(string operation,object request,object peer) {return worker.Call(operation,request,peer,activeIO);}
        internal object Dispatch(Dictionary<string,object> request,Dictionary<string,object> peer,NamedPipeServerStream pipe) {
            string operation=request.ContainsKey("operation")?request["operation"] as string:null;
            bool needsIO=operation=="REQUEST_BLOCK"||operation=="REQUEST_RESTORE"||operation=="AUTHENTICATE"||operation=="RETRY_AUDIT"||operation=="RECONCILE";
            if(!needsIO)return DispatchCore(request,peer,pipe);
            if(activeIO!=null)throw new InvalidOperationException("NATIVE_CASE_IO_REENTRANCY_DENIED");
            string nonce=RandomHex();
            Framing.WriteBounded(pipe,new {schema_version="native-case-token-challenge-v1",status="TOKEN_OFFER_REQUIRED",request_id=request["request_id"],nonce=nonce,scope="CANONICAL_CASE_IO_ONLY"});
            var offer=Framing.ReadBounded(pipe,15000);
            var original=OriginalPeerToken.Pull(pipe,config,peer,nonce,offer);
            using(var io=new NativeCaseIO(config,original,pipe)) {
                activeIO=io;
                try {Framing.WriteBounded(pipe,new {status="TOKEN_OFFER_ACCEPTED",request_id=request["request_id"]});return DispatchCore(request,peer,pipe);}
                finally {activeIO=null;}
            }
        }
        object DispatchCore(Dictionary<string,object> request,Dictionary<string,object> peer,NamedPipeServerStream pipe) {
            if(!request.ContainsKey("operation")||!request.ContainsKey("request_id")||!Id(request["request_id"],"REQ",32))
                throw new InvalidOperationException("TYPED_PUBLIC_REQUEST_REQUIRED");
            string operation=request["operation"] as string;
            if(operation=="STATUS") { Fields(request,"operation","request_id"); return Call("STATUS",new {},peer); }
            if(operation=="CAPABILITIES") {
                Fields(request,"operation","request_id");
                return new {schema_version="native-control-ipc-v1",mode="INSTALLED_NATIVE",can_approve=true,can_apply=EffectsEnabled,
                    authentication="NATIVE_WINDOWS_LOGON_EXACT_SID",effect_status=EffectsEnabled?"NATIVE_VM_BACKEND_AVAILABLE":"NATIVE_EFFECT_VM_GATE_DISABLED",
                    effect_available=EffectsEnabled};
            }
            if(operation=="RETRY_AUDIT") {
                Fields(request,"operation","request_id","receipt_id");
                if(!Id(request["receipt_id"],"RCP",32)) throw new InvalidOperationException("TYPED_RECEIPT_REQUIRED");
                var pending=Call("READ_NATIVE_RECEIPT",new {receipt_id=request["receipt_id"]},peer);
                DeliverVerified(pending,peer);
                return new {schema_version="native-audit-retry-v1",receipt_id=request["receipt_id"],audit_delivered=true,can_apply=false};
            }
            if(operation=="REQUEST_BLOCK"||operation=="REQUEST_RESTORE") {
                if(operation=="REQUEST_BLOCK") Fields(request,"operation","request_id","case_id","root_id","idempotency_key");
                else { Fields(request,"operation","request_id","case_id","root_id","idempotency_key","restores_receipt_id");
                    if(!Id(request["restores_receipt_id"],"RCP",32)) throw new InvalidOperationException("SEPARATE_RESTORE_RECEIPT_REQUIRED"); }
                if(!Id(request["case_id"],"CASE",32)||!Id(request["root_id"],"ROOT",32)||!(request["idempotency_key"] is string)||
                    !System.Text.RegularExpressions.Regex.IsMatch((string)request["idempotency_key"],@"\A[A-Za-z0-9-]{16,100}\z"))
                    throw new InvalidOperationException("TYPED_ACTION_IDS_REQUIRED");
                object restores=operation=="REQUEST_RESTORE"?request["restores_receipt_id"]:null;
                var target=Call("RESOLVE_TARGET",new {case_id=request["case_id"],root_id=request["root_id"],restores_receipt_id=restores},peer);
                var native=Observe(target,peer);
                return Call("REQUEST",new {operation=operation,case_id=request["case_id"],root_id=request["root_id"],
                    idempotency_key=request["idempotency_key"],restores_receipt_id=restores,native_preflight=native},peer);
            }
            if(operation=="READ_REQUEST"||operation=="AUTHENTICATE") {
                if(operation=="READ_REQUEST") Fields(request,"operation","request_id","native_request_id");
                else Fields(request,"operation","request_id","native_request_id","action_digest");
                if(!Id(request["native_request_id"],"NREQ",32)) throw new InvalidOperationException("TYPED_NATIVE_REQUEST_REQUIRED");
                var body=Call("READ_REQUEST",new {request_id=request["native_request_id"]},peer);
                if(operation=="READ_REQUEST") return body;
                if(!(request["action_digest"] is string)||(string)request["action_digest"]!=(string)body["action_digest"]||
                    (string)body["state"]!="PENDING_NATIVE_APPROVAL"||Convert.ToDouble(body["expires"])<=UnixNow())
                    throw new InvalidOperationException("CANONICAL_ACTION_EXPIRED_OR_CHANGED");
                // Public JSON cannot supply peer/native observation/attestation.
                // Native packed credentials are read separately, never serialized
                // into the private Python channel or stored in the ledger.
                var verified=NativeCredentials.VerifiedIdentity.ValidatePacked(NativeCredentials.ReadSecretBounded(pipe),(string)peer["sid"]);
                var preview=Call("RESOLVE_TARGET",new {case_id=body["case_id"],root_id=body["root_id"],restores_receipt_id=body["restores_receipt_id"]},peer);
                var current=Observe(preview,peer);
                var old=(Dictionary<string,object>)body["native_preflight"];
                foreach(string key in new[]{"sha256","before_acl_digest","case_revision"})
                    if(Convert.ToString(current[key])!=Convert.ToString(old[key])) throw new InvalidOperationException("NATIVE_TARGET_CHANGED");
                foreach(string key in new[]{"volume_id","file_id","size_bytes","links"})
                    if(Convert.ToString(((Dictionary<string,object>)current["identity"])[key])!=Convert.ToString(((Dictionary<string,object>)old["identity"])[key]))
                        throw new InvalidOperationException("NATIVE_FILE_ID_CHANGED");
                var authority=new Dictionary<string,object>{{"action_digest",body["action_digest"]},{"nonce",body["nonce"]},
                    {"authenticated_sid",verified.Sid},{"session_id",peer["session_id"]},{"authority_id","AUTH-"+RandomHex()},
                    {"expires",Math.Min(Convert.ToDouble(body["expires"]),UnixNow()+60)}};
                authority["native_seal"]=custody.NativeSeal(new JavaScriptSerializer().Serialize(authority));
                var result=Call("RECORD_NATIVE_APPROVAL",new {request_id=body["request_id"],attestation=authority},peer);
                if(EffectsEnabled) {
                    using(var peerToken=VerifiedPeerToken.Capture(pipe,(string)peer["sid"],Convert.ToInt32(peer["session_id"])))
                    using(var osAuthority=NativeOSAuthority.Mint(verified,peerToken,body)) {
                        var persisted=Call("BEGIN_EFFECT",new {request_id=body["request_id"]},peer);
                        var intent=PreparedEffectIntent.FromPrivateWorker(osAuthority,persisted);
                        var root=(Dictionary<string,object>)((Dictionary<string,object>)config["managed_roots"])[(string)body["root_id"]];
                        Dictionary<string,object> outcome;
                        try { outcome=NativeEffects.Execute(osAuthority,intent,root,
                            current.ContainsKey("restore_before_sddl")?(string)current["restore_before_sddl"]:null,
                            current.ContainsKey("restore_blocked_sddl")?(string)current["restore_blocked_sddl"]:null); }
                        catch { outcome=new Dictionary<string,object>{{"status","RECOVERY_REQUIRED"},{"receipt_id",intent.ReceiptId},
                            {"reason","NATIVE_EFFECT_DID_NOT_RETURN_CONFIRMED_OUTCOME"}}; }
                        string sealedPayload=new JavaScriptSerializer().Serialize(new {schema_version="native-effect-observation-v1",action_id=body["action_id"],
                            action_digest=body["action_digest"],receipt_id=intent.ReceiptId,request_id=body["request_id"],lease_id=intent.LeaseId,
                            authority_id=authority["authority_id"],outcome=outcome});
                        string seal=custody.NativeSeal(sealedPayload);
                        var receipt=Call("COMMIT_EFFECT",new {action_id=body["action_id"],sealed_payload=sealedPayload,native_seal=seal},peer);
                        bool delivered=false;
                        try { DeliverVerified(receipt,peer); delivered=true; } catch {}
                        return new {schema_version="native-control-result-v1",receipt=receipt,audit_delivered=delivered,can_apply=false};
                    }
                }
                // Effects are deliberately unavailable in 2C1. The server-held
                // capability is retained only until expiry and is never returned.
                foreach(string key in new System.Collections.Generic.List<string>(authorities.Keys))
                    if(Convert.ToDouble(authorities[key]["expires"])<=UnixNow()) authorities.Remove(key);
                authorities[(string)authority["authority_id"]]=authority;
                return result;
            }
            throw new InvalidOperationException("NATIVE_OPERATION_NOT_AVAILABLE");
        }
        static double UnixNow() { return (DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds; }
        void DeliverVerified(Dictionary<string,object> receipt,Dictionary<string,object> peer) {
            var evidence=(Dictionary<string,object>)receipt["native_evidence"];
            if(!custody.VerifySeal((string)evidence["sealed_payload"],(string)evidence["native_seal"]))
                throw new InvalidOperationException("NATIVE_RECEIPT_CREATION_SEAL_INVALID");
            Call("DELIVER_NATIVE_RECEIPT",new {receipt_id=receipt["receipt_id"]},peer);
        }
        static string RandomHex() { byte[] value=new byte[32]; using(var random=RandomNumberGenerator.Create()) random.GetBytes(value); return BitConverter.ToString(value).Replace("-","").ToLowerInvariant(); }
        public void Dispose() { worker.Dispose(); custody.Dispose(); authorities.Clear(); }
    }
}
