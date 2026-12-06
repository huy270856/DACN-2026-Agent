// TASK13 native NTFS effects. No public JSON/CLI reaches these methods directly.
// OSAuthority requires actual Windows reauthentication AND a verified pipe-peer
// token; a durable private-worker intent is required before touching a DACL.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Dacn.Control {
    sealed class VerifiedPeerToken : SafeHandleZeroOrMinusOneIsInvalid {
        internal readonly string Sid;
        internal readonly int SessionId;
        internal readonly uint ProcessId;
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool DuplicateToken(IntPtr token,int level,out IntPtr duplicate);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr token);
        private VerifiedPeerToken(IntPtr token,string sid,int session,uint pid) : base(true) {
            SetHandle(token); Sid=sid; SessionId=session; ProcessId=pid;
        }
        internal static VerifiedPeerToken Capture(NamedPipeServerStream pipe,string expectedSid,int expectedSession) {
            uint pid=LocalPipe.ClientPeer(pipe,expectedSid,expectedSession);
            IntPtr duplicate=IntPtr.Zero;
            try {
                pipe.RunAsClient(delegate {
                    using(var identity=WindowsIdentity.GetCurrent(true)) {
                        if(identity.User.Value!=expectedSid) throw new InvalidOperationException("TARGET_PEER_TOKEN_SID_MISMATCH");
                        // Identification is sufficient for AccessCheck. Never
                        // impersonate this token for filesystem work or launch.
                        if(!DuplicateToken(identity.Token,1,out duplicate)) throw new Win32Exception();
                    }
                });
                return new VerifiedPeerToken(duplicate,expectedSid,expectedSession,pid);
            } catch { if(duplicate!=IntPtr.Zero) CloseHandle(duplicate); throw; }
        }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    sealed class NativeOSAuthority : IDisposable {
        readonly Dictionary<string,object> request;
        internal readonly VerifiedPeerToken TargetToken;
        readonly double expires;
        int used;
        private NativeOSAuthority(Dictionary<string,object> body,VerifiedPeerToken target) {
            request=body; TargetToken=target; expires=Math.Min(Convert.ToDouble(body["expires"]),Now()+60);
        }
        internal static NativeOSAuthority Mint(NativeCredentials.VerifiedIdentity approver,VerifiedPeerToken target,Dictionary<string,object> body) {
            if(approver==null||target==null||target.IsInvalid||target.IsClosed||approver.Sid!=(string)body["requester_sid"]||
                target.Sid!=(string)body["target_sid"]||target.SessionId!=Convert.ToInt32(body["requester_session"])||
                Convert.ToDouble(body["expires"])<=Now()) throw new InvalidOperationException("VERIFIED_NATIVE_AUTHORITY_REQUIRED");
            string action=body["action"] as string;
            if(action!="BLOCK_FILE_EXECUTION"&&action!="ROLLBACK_BLOCK_EXECUTION") throw new InvalidOperationException("D4_MANAGED_ACTION_DENIED");
            return new NativeOSAuthority(body,target);
        }
        internal object Field(string name) { return request[name]; }
        internal void Redeem(PreparedEffectIntent intent) {
            if(intent==null||intent.ActionId!=(string)request["action_id"]||intent.Digest!=(string)request["action_digest"]||
                expires<=Now()||Interlocked.Exchange(ref used,1)!=0)
                throw new InvalidOperationException("NATIVE_AUTHORITY_EXPIRED_OR_ALREADY_REDEEMED");
        }
        internal void AssertValidForEffect(PreparedEffectIntent intent) {
            if(used!=1||intent==null||intent.ActionId!=(string)request["action_id"]||intent.Digest!=(string)request["action_digest"]||expires<=Now())
                throw new InvalidOperationException("NATIVE_AUTHORITY_EXPIRED_BEFORE_EFFECT");
        }
        static double Now() { return (DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds; }
        public void Dispose() { TargetToken.Dispose(); }
    }

    sealed class PreparedEffectIntent {
        internal readonly string ActionId,Digest,ReceiptId,LeaseId;
        private PreparedEffectIntent(string action,string digest,string receipt,string lease) {
            ActionId=action; Digest=digest; ReceiptId=receipt; LeaseId=lease;
        }
        internal static PreparedEffectIntent FromPrivateWorker(NativeOSAuthority authority,Dictionary<string,object> ack) {
            if(authority==null||(string)ack["schema_version"]!="native-effect-intent-v1"||(string)ack["state"]!="INTENT_DURABLE"||
                (string)ack["action_id"]!=(string)authority.Field("action_id")||(string)ack["action_digest"]!=(string)authority.Field("action_digest")||
                !System.Text.RegularExpressions.Regex.IsMatch(Convert.ToString(ack["receipt_id"]),@"\ARCP-[a-f0-9]{32}\z")||
                !System.Text.RegularExpressions.Regex.IsMatch(Convert.ToString(ack["lease_id"]),@"\ALEASE-[a-f0-9]{32}\z"))
                throw new InvalidOperationException("DURABLE_PRIVATE_INTENT_REQUIRED");
            return new PreparedEffectIntent((string)ack["action_id"],(string)ack["action_digest"],(string)ack["receipt_id"],(string)ack["lease_id"]);
        }
    }


    static class NativeEffects {
        internal static Dictionary<string,object> Execute(NativeOSAuthority authority,PreparedEffectIntent intent,Dictionary<string,object> root,string restoreBefore=null,string restoreBlocked=null) {
            if(authority==null) throw new InvalidOperationException("OPAQUE_NATIVE_AUTHORITY_REQUIRED");
            authority.Redeem(intent);
            var bound=(Dictionary<string,object>)authority.Field("native_preflight");
            using(var target=new PinnedNativeTarget(root,bound)) {
                string before=NativeAclPolicy.Normalize(target.Sddl()),after;
                if(NativeAclPolicy.Digest(before)!=(string)bound["before_acl_digest"]) throw new InvalidOperationException("APPROVED_ACL_CHANGED");
                string action=(string)authority.Field("action");
                if(action=="BLOCK_FILE_EXECUTION") {
                    if(!target.CanTargetExecute(authority.TargetToken.DangerousGetHandle())) throw new InvalidOperationException("TARGET_EXECUTION_ALREADY_DENIED");
                    after=NativeAclPolicy.Block(before,authority.TargetToken.Sid);
                } else if(action=="ROLLBACK_BLOCK_EXECUTION"&&restoreBefore!=null&&restoreBlocked!=null)
                    after=NativeAclPolicy.Restore(before,restoreBefore,restoreBlocked,authority.TargetToken.Sid);
                else throw new InvalidOperationException("SEPARATE_RESTORE_AUTHORITY_REQUIRED");
                bool attempted=false;
                try {
                    if(target.Hash()!=target.Sha256) throw new InvalidOperationException("TARGET_CHANGED_BEFORE_EFFECT");
                    authority.AssertValidForEffect(intent);
                    attempted=true; target.SetDacl(after);
                    string observed=NativeAclPolicy.Normalize(target.Sddl());
                    bool allowed=target.CanTargetExecute(authority.TargetToken.DangerousGetHandle());
                    if(observed!=after||target.Hash()!=target.Sha256||allowed!=(action=="ROLLBACK_BLOCK_EXECUTION"))
                        throw new InvalidOperationException("NATIVE_READBACK_RECOVERY_REQUIRED");
                    return new Dictionary<string,object>{{"status",action=="BLOCK_FILE_EXECUTION"?"BLOCKED_ACCESSCHECK_VERIFIED":"RESTORED_ACCESSCHECK_VERIFIED"},
                        {"receipt_id",intent.ReceiptId},{"before_sddl",before},{"after_sddl",observed},{"before_acl_digest",NativeAclPolicy.Digest(before)},
                        {"after_acl_digest",NativeAclPolicy.Digest(observed)},{"target_execute_allowed",allowed},
                        {"verification_method","WIN32_ACCESSCHECK_VERIFIED_INTERACTIVE_PEER_TOKEN"},{"target_sid",authority.TargetToken.Sid},
                        {"target_session",authority.TargetToken.SessionId},{"sha256",target.Sha256},{"volume_id",target.Volume},{"file_id",target.FileId}};
                } catch {
                    if(attempted) return new Dictionary<string,object>{{"status","RECOVERY_REQUIRED"},{"receipt_id",intent.ReceiptId},
                        {"before_sddl",before},{"planned_after_sddl",after},{"reason","NATIVE_EFFECT_ATTEMPTED_READBACK_UNCONFIRMED"}};
                    throw;
                }
            }
        }
    }
}
