// Native storage only; Node C/D9 still author, validate, sign and CAS CaseState.
// Every filesystem operation uses the original verified operator token. No case
// ACL is granted to the service, and no token/credential is passed to Python.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Dacn.Control {
    sealed class NativeCaseIO : IDisposable {
        internal const int Maximum=8*1024*1024;
        readonly Dictionary<string,object> config;
        readonly OriginalPeerToken token;
        readonly NamedPipeServerStream connection;
        readonly string serviceSid;
        readonly Dictionary<string,HeldLock> locks=new Dictionary<string,HeldLock>();
        sealed class HeldLock { internal string Id,Path; internal FileStream Stream; }
        [StructLayout(LayoutKind.Sequential)] struct Info {
            public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
            public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool ImpersonateLoggedOnUser(IntPtr token);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool RevertToSelf();
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file,out Info info);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool PeekNamedPipe(SafePipeHandle pipe,IntPtr data,uint size,IntPtr read,out uint available,IntPtr left);
        [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle file,int type,uint flags,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
        [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(SafeFileHandle file,int type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
        [DllImport("advapi32.dll")] static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr acl,out bool defaulted);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ReplaceFile(string replaced,string replacement,string backup,uint flags,IntPtr exclude,IntPtr reserved);
        const AccessControlSections Sections=AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access;
        internal NativeCaseIO(Dictionary<string,object> verifiedConfig,OriginalPeerToken original,NamedPipeServerStream pipe) {
            config=verifiedConfig;token=original;connection=pipe;serviceSid=(string)config["service_sid"];
            AssertService();
        }
        void AssertService() {
            using(var current=WindowsIdentity.GetCurrent()) if(current.User.Value!=serviceSid) throw new InvalidOperationException("SERVICE_IDENTITY_NOT_RESTORED");
            using(var thread=WindowsIdentity.GetCurrent(true)) if(thread!=null) throw new InvalidOperationException("SERVICE_THREAD_STILL_IMPERSONATING");
        }
        T AsPeer<T>(Func<T> operation) {
            AssertService(); token.CheckActive(); uint available;
            if(!PeekNamedPipe(connection.SafePipeHandle,IntPtr.Zero,0,IntPtr.Zero,out available,IntPtr.Zero)) throw new InvalidOperationException("ORIGINAL_PEER_DISCONNECTED");
            if(!ImpersonateLoggedOnUser(token.DangerousGetHandle())) throw new InvalidOperationException("ORIGINAL_PEER_IMPERSONATION_DENIED");
            try {
                using(var current=WindowsIdentity.GetCurrent(true)) {
                    var facts=TokenFacts.Read(current.Token);
                    if(facts.Key!=token.Fingerprint) throw new InvalidOperationException("ACTIVE_ORIGINAL_TOKEN_CHANGED");
                }
                return operation();
            } finally {
                // Fail-stop: never run SQLite, signing, custody or private-worker
                // messaging if restoration cannot be established.
                if(!RevertToSelf()) Environment.FailFast("NATIVE_CASE_IO_REVERT_FAILED");
                try { AssertService(); } catch { Environment.FailFast("NATIVE_CASE_IO_SERVICE_IDENTITY_LOST"); }
            }
        }
        static string Hash(byte[] bytes) { using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant(); }
        static SafeFileHandle Pin(string path,bool directory,uint access=0x20000,uint share=1) {
            var file=CreateFile(path,access,share,IntPtr.Zero,3,0x00200000U|(directory?0x02000000U:0),IntPtr.Zero);
            if(file.IsInvalid) {file.Dispose();throw new InvalidOperationException("CANONICAL_CASE_OPEN_DENIED");}
            Info info;
            if(!GetFileInformationByHandle(file,out info)||(info.Attributes&0x400)!=0||directory!=((info.Attributes&0x10)!=0)||(!directory&&info.Links!=1)) {
                file.Dispose();throw new InvalidOperationException("CASE_ALIAS_OR_REPARSE_DENIED");
            }
            return file;
        }
        static RawSecurityDescriptor Security(SafeFileHandle file) {
            IntPtr owner,group,dacl,sacl,sd;uint error=GetSecurityInfo(file,1,7,out owner,out group,out dacl,out sacl,out sd);
            if(error!=0)throw new Win32Exception((int)error);
            try {uint size=GetSecurityDescriptorLength(sd);if(size==0||size>65536)throw new InvalidOperationException("CASE_SECURITY_BUDGET");
                byte[] bytes=new byte[size];Marshal.Copy(sd,bytes,0,bytes.Length);return new RawSecurityDescriptor(bytes,0);
            } finally {LocalFree(sd);}
        }
        string Canonical(string cid,List<SafeFileHandle> pins) {
            if(!System.Text.RegularExpressions.Regex.IsMatch(cid,@"\ACASE-[a-f0-9]{32}\z"))throw new InvalidOperationException("CANONICAL_CASE_ID_REQUIRED");
            string root=Path.GetFullPath((string)config["cases_root"]);
            for(var parent=new DirectoryInfo(root);parent!=null;parent=parent.Parent)pins.Add(Pin(parent.FullName,true));
            Info info;if(!GetFileInformationByHandle(pins[0],out info))throw new Win32Exception();
            var registered=(Dictionary<string,object>)config["case_root_identity"];
            if(info.Volume!=Convert.ToUInt32(registered["volume_id"])||(((ulong)info.IndexHigh<<32)|info.IndexLow)!=Convert.ToUInt64(registered["file_id"]))
                throw new InvalidOperationException("REGISTERED_CASE_ROOT_CHANGED");
            string directory=Path.Combine(root,cid);pins.Add(Pin(directory,true));return Path.Combine(directory,"case_state.json");
        }
        byte[] Read(string path,out Dictionary<string,object> snapshot) {
            using(var file=Pin(path,false,0x80020000,5))using(var stream=new FileStream(file,FileAccess.Read)) {
                Info info;if(!GetFileInformationByHandle(file,out info)||info.SizeHigh!=0||info.SizeLow>Maximum)throw new InvalidOperationException("CASE_SIZE_BUDGET");
                var sd=Security(file);
                if(sd.Owner==null||sd.Owner.Value!=token.OwnerSid)throw new InvalidOperationException("CASE_OWNER_DIFFERS_FROM_ORIGINAL_TOKEN_OWNER");
                byte[] bytes=new byte[(int)info.SizeLow];int offset=0,n;
                while(offset<bytes.Length&&(n=stream.Read(bytes,offset,bytes.Length-offset))>0)offset+=n;
                if(offset!=bytes.Length||stream.ReadByte()!=-1)throw new InvalidOperationException("CASE_CHANGED_DURING_READ");
                var state=new JavaScriptSerializer{MaxJsonLength=Maximum,RecursionLimit=128}.DeserializeObject(new UTF8Encoding(false,true).GetString(bytes).TrimStart('\ufeff')) as Dictionary<string,object>;
                if(state==null||(string)state["schema_version"]!="casestate-v1")throw new InvalidOperationException("CASE_STORAGE_SCHEMA_DENIED");
                snapshot=new Dictionary<string,object>{{"volume_id",info.Volume},{"file_id",((ulong)info.IndexHigh<<32)|info.IndexLow},
                    {"sha256",Hash(bytes)},{"owner_sid",sd.Owner.Value},{"group_sid",sd.Group==null?null:sd.Group.Value},
                    {"sddl",sd.GetSddlForm(Sections)},{"case_id",state["case_id"]},{"revision",state["revision"]}};
                return bytes;
            }
        }
        object Lock(string cid,string path,int workerPid) {
            if(locks.ContainsKey(cid))throw new InvalidOperationException("DOUBLE_NODE_C_LOCK_DENIED");
            string name=path+".lock";DateTime deadline=DateTime.UtcNow.AddSeconds(5);FileStream stream;
            while(true) {
                token.CheckActive();
                try {stream=new FileStream(name,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read,4096,FileOptions.WriteThrough|FileOptions.DeleteOnClose);break;}
                catch(IOException) {if(DateTime.UtcNow>=deadline)throw new InvalidOperationException("NODE_C_CASE_BUSY_OR_STALE_LOCK");Thread.Sleep(50);}
            }
            string id="NLOCK-"+Guid.NewGuid().ToString("N");
            try {byte[] marker=Encoding.UTF8.GetBytes("pid="+workerPid+" created="+DateTime.UtcNow.ToString("o")+"\n");stream.Write(marker,0,marker.Length);stream.Flush(true);
                locks.Add(cid,new HeldLock{Id=id,Path=name,Stream=stream});return new {lock_id=id};
            } catch {stream.Dispose();throw;}
        }
        object Unlock(string cid,string id) {
            HeldLock held;if(!locks.TryGetValue(cid,out held)||held.Id!=id)throw new InvalidOperationException("NODE_C_LOCK_SCOPE_MISMATCH");
            held.Stream.Dispose();locks.Remove(cid);return new {unlocked=true};
        }
        object Write(string cid,string path,Dictionary<string,object> expected,byte[] bytes) {
            if(!locks.ContainsKey(cid))throw new InvalidOperationException("NODE_C_WRITE_REQUIRES_HELD_LOCK");
            Dictionary<string,object> current;Read(path,out current);
            foreach(string key in new[]{"volume_id","file_id","sha256","owner_sid","group_sid","revision","case_id"})
                if(!expected.ContainsKey(key)||Convert.ToString(expected[key])!=Convert.ToString(current[key]))throw new InvalidOperationException("NODE_C_STORAGE_CAS_MISMATCH");
            if(bytes.Length>Maximum)throw new InvalidOperationException("CASE_SIZE_BUDGET");
            var next=new JavaScriptSerializer{MaxJsonLength=Maximum,RecursionLimit=128}.DeserializeObject(new UTF8Encoding(false,true).GetString(bytes)) as Dictionary<string,object>;
            if(next==null||(string)next["case_id"]!=cid||Convert.ToInt32(next["revision"])!=Convert.ToInt32(current["revision"])+1)
                throw new InvalidOperationException("NODE_C_CANONICAL_REVISION_REQUIRED");
            string temporary=Path.Combine(Path.GetDirectoryName(path),".case-"+Guid.NewGuid().ToString("N")+".tmp");bool moved=false,aclWritten=false;
            try {
                using(var stream=new FileStream(temporary,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough)) {
                    var sd=Security(stream.SafeFileHandle);var previous=new RawSecurityDescriptor((string)current["sddl"]);
                    if(sd.Owner.Value!=previous.Owner.Value||(sd.Group==null?null:sd.Group.Value)!=(previous.Group==null?null:previous.Group.Value))
                        throw new InvalidOperationException("ORIGINAL_OWNER_GROUP_CANNOT_BE_PRESERVED");
                    if(sd.GetSddlForm(AccessControlSections.Access)!=previous.GetSddlForm(AccessControlSections.Access)) {
                        byte[] binary=new byte[previous.BinaryLength];previous.GetBinaryForm(binary,0);var pin=GCHandle.Alloc(binary,GCHandleType.Pinned);
                        try {bool present,defaulted;IntPtr acl;
                            if(!GetSecurityDescriptorDacl(pin.AddrOfPinnedObject(),out present,out acl,out defaulted)||!present||acl==IntPtr.Zero)throw new InvalidOperationException("NULL_CASE_DACL_DENIED");
                            uint flags=4|((previous.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0?0x80000000U:0x20000000U);
                            uint error=SetSecurityInfo(stream.SafeFileHandle,1,flags,IntPtr.Zero,IntPtr.Zero,acl,IntPtr.Zero);if(error!=0)throw new Win32Exception((int)error);aclWritten=true;
                        } finally {pin.Free();}
                    }
                    stream.Write(bytes,0,bytes.Length);stream.Flush(true);
                }
                Dictionary<string,object> latest;Read(path,out latest);
                if((string)latest["sha256"]!=(string)expected["sha256"]||Convert.ToString(latest["file_id"])!=Convert.ToString(expected["file_id"]))
                    throw new InvalidOperationException("NODE_C_STORAGE_CHANGED_BEFORE_REPLACE");
                token.CheckActive();
                // Both files already have the same owner/group/DACL. Do not
                // assume ReplaceFile preserves owner, set owner or ignore ACL errors.
                if(!ReplaceFile(path,temporary,null,0,IntPtr.Zero,IntPtr.Zero))throw new Win32Exception();moved=true;
                Dictionary<string,object> readback;Read(path,out readback);
                if((string)readback["sha256"]!=Hash(bytes)||(string)readback["owner_sid"]!=(string)expected["owner_sid"]||
                    (string)readback["sddl"]!=(string)current["sddl"])throw new InvalidOperationException("NODE_C_REPLACE_READBACK_RECOVERY_REQUIRED");
                return new {written=true,owner_preserved=true,acl_write_performed=aclWritten};
            } finally {if(!moved&&File.Exists(temporary))File.Delete(temporary);}
        }
        internal void Handle(Dictionary<string,object> request,string callId,int workerPid,Stream input,Stream output) {
            if((string)request["call_id"]!=callId||(string)request["schema_version"]!="native-case-io-v1"||
                !System.Text.RegularExpressions.Regex.IsMatch(Convert.ToString(request["callback_id"]),@"\ACBIO-[a-f0-9]{32}\z"))
                throw new InvalidOperationException("PRIVATE_CASE_CALLBACK_CORRELATION_DENIED");
            string operation=(string)request["operation"],cid=(string)request["case_id"];byte[] incoming=null,outgoing=null;
            var allowed=new HashSet<string>(new[]{"schema_version","status","call_id","callback_id","operation","case_id"});
            if(operation=="CASE_WRITE_ATOMIC"){allowed.Add("byte_length");allowed.Add("expected_snapshot");}
            if(operation=="CASE_UNLOCK")allowed.Add("lock_id");
            if(request.Count!=allowed.Count||(string)request["status"]!="NATIVE_CASE_IO")throw new InvalidOperationException("PRIVATE_CASE_CALLBACK_FIELDS_DENIED");
            foreach(string key in request.Keys)if(!allowed.Contains(key))throw new InvalidOperationException("PRIVATE_CASE_CALLBACK_FIELDS_DENIED");
            if(operation=="CASE_WRITE_ATOMIC")incoming=BinaryRead(input,Convert.ToInt32(request["byte_length"]));
            object result;
            try {result=AsPeer<object>(delegate {
                var pins=new List<SafeFileHandle>();try {
                    string path=Canonical(cid,pins);
                    if(operation=="CASE_READ") {Dictionary<string,object> snapshot;outgoing=Read(path,out snapshot);if((string)snapshot["case_id"]!=cid)throw new InvalidOperationException("CASE_STORAGE_ID_MISMATCH");return snapshot;}
                    if(operation=="CASE_LOCK")return Lock(cid,path,workerPid);
                    if(operation=="CASE_UNLOCK")return Unlock(cid,(string)request["lock_id"]);
                    if(operation=="CASE_WRITE_ATOMIC")return Write(cid,path,(Dictionary<string,object>)request["expected_snapshot"],incoming);
                    throw new InvalidOperationException("CANONICAL_CASE_OPERATION_DENIED");
                } finally {foreach(var pin in pins)pin.Dispose();}
            });}catch(Exception error) {
                AssertService();
                Framing.WriteBounded(output,new {schema_version="native-case-io-v1",status="CASE_IO_ERROR",call_id=callId,callback_id=request["callback_id"],
                    reason=ServiceHost.ErrorCode(error),byte_length=0});return;
            }
            AssertService();
            Framing.WriteBounded(output,new {schema_version="native-case-io-v1",status="CASE_IO_OK",call_id=callId,callback_id=request["callback_id"],result=result,byte_length=outgoing==null?0:outgoing.Length});
            if(outgoing!=null)BinaryWrite(output,outgoing);
        }
        internal static byte[] BinaryRead(Stream stream,int count) {
            if(count<0||count>Maximum)throw new InvalidOperationException("CASE_BINARY_BUDGET");
            var task=Task.Factory.StartNew(delegate {byte[] body=new byte[count];int offset=0,n;while(offset<count){n=stream.Read(body,offset,count-offset);if(n==0)throw new EndOfStreamException();offset+=n;}return body;});
            if(!task.Wait(5000)){Framing.Cancel(stream);throw new System.TimeoutException("CASE_BINARY_TIMEOUT");}return task.Result;
        }
        internal static void BinaryWrite(Stream stream,byte[] body) {
            if(body.Length>Maximum)throw new InvalidOperationException("CASE_BINARY_BUDGET");
            var task=Task.Factory.StartNew(delegate {stream.Write(body,0,body.Length);stream.Flush();});
            if(!task.Wait(5000)){Framing.Cancel(stream);throw new System.TimeoutException("CASE_BINARY_TIMEOUT");}
        }
        public void Dispose() {
            // The original token requested DeleteOnClose at creation. Close only
            // already-owned handles after disconnect; never open another path.
            foreach(var held in locks.Values)held.Stream.Dispose();locks.Clear();token.Dispose();
        }
    }
}
