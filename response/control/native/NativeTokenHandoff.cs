// Original peer token handoff for canonical metadata IO ONLY. Public pipe stays
// Identification. A minimal short-lived companion offers QUERY|IMPERSONATE to
// the authenticated service, which pulls it. No token enters Python.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Dacn.Control {
    sealed class OriginalPeerToken : SafeHandleZeroOrMinusOneIsInvalid {
        internal readonly string Sid,OwnerSid,LogonSid,Fingerprint;
        internal readonly int Session;
        internal readonly uint ParentPid,HelperPid;
        internal readonly long ParentStarted,HelperStarted;
        internal readonly DateTime Deadline;
        private OriginalPeerToken(IntPtr token,TokenFacts facts,uint parent,long parentStarted,uint helper,long helperStarted) : base(true) {
            SetHandle(token); Sid=facts.Sid; OwnerSid=facts.Owner; LogonSid=facts.LogonSid; Fingerprint=facts.Key;
            Session=facts.Session; ParentPid=parent; ParentStarted=parentStarted; HelperPid=helper; HelperStarted=helperStarted;
            Deadline=DateTime.UtcNow.AddSeconds(30);
        }
        internal void CheckActive() {
            if(IsClosed||IsInvalid||DateTime.UtcNow>=Deadline||NativeTokenHandoff.Started(ParentPid)!=ParentStarted||
                NativeTokenHandoff.Started(HelperPid)!=HelperStarted) throw new InvalidOperationException("ORIGINAL_PEER_IO_LEASE_EXPIRED");
        }
        internal static OriginalPeerToken Pull(NamedPipeServerStream pipe,Dictionary<string,object> config,Dictionary<string,object> peer,string nonce,Dictionary<string,object> offer) {
            if(offer.Count!=7||(string)offer["schema_version"]!="native-case-token-offer-v1"||(string)offer["nonce"]!=nonce||
                (string)offer["scope"]!="CANONICAL_CASE_IO_ONLY") throw new InvalidOperationException("TOKEN_OFFER_BINDING_DENIED");
            uint parent=(uint)(int)peer["pid"],helper=Convert.ToUInt32(offer["helper_pid"]);
            long parentStarted=NativeTokenHandoff.Started(parent),helperStarted=NativeTokenHandoff.Started(helper);
            string expected=InstalledBoundary.PinnedSelector(config,"service_image");
            if(NativeTokenHandoff.Parent(helper)!=parent||LocalPipe.ProcessImage(parent)!=expected||LocalPipe.ProcessImage(helper)!=expected||
                Convert.ToInt64(offer["helper_started"])!=helperStarted||Convert.ToInt64(offer["parent_started"])!=parentStarted||
                DateTime.FromFileTimeUtc(helperStarted).AddSeconds(30)<=DateTime.UtcNow)
                throw new InvalidOperationException("MINIMAL_HELPER_IMAGE_ANCESTRY_DENIED");
            TokenFacts baseline=null;
            pipe.RunAsClient(delegate { using(var identity=WindowsIdentity.GetCurrent(true)) baseline=TokenFacts.Read(identity.Token); });
            if(baseline.Sid!=(string)peer["sid"]||baseline.Session!=(int)peer["session_id"])
                throw new InvalidOperationException("ACTUAL_IDENTIFICATION_PEER_MISMATCH");
            IntPtr source=NativeTokenHandoff.OpenProcess(0x1040,false,helper),token=IntPtr.Zero;
            if(source==IntPtr.Zero) throw new InvalidOperationException("HELPER_DUP_HANDLE_NOT_GRANTED");
            try {
                long raw; if(!Int64.TryParse((string)offer["token_handle"],out raw)||raw<=0) throw new InvalidOperationException("TOKEN_HANDLE_DENIED");
                if(!NativeTokenHandoff.DuplicateHandle(source,new IntPtr(raw),NativeTokenHandoff.GetCurrentProcess(),out token,12,false,0))
                    throw new InvalidOperationException("ORIGINAL_TOKEN_PULL_DENIED");
                var actual=TokenFacts.Read(token);
                if(actual.Key!=baseline.Key) throw new InvalidOperationException("TOKEN_DIFFERENT_"+actual.Difference(baseline));
                if(actual.Type!=2||actual.Level!=2) throw new InvalidOperationException("TOKEN_IMPERSONATION_LEVEL_DENIED");
                var result=new OriginalPeerToken(token,actual,parent,parentStarted,helper,helperStarted); token=IntPtr.Zero; return result;
            } finally { NativeTokenHandoff.CloseHandle(source); if(token!=IntPtr.Zero) NativeTokenHandoff.CloseHandle(token); }
        }
        protected override bool ReleaseHandle() { return NativeTokenHandoff.CloseHandle(handle); }
    }

    sealed class TokenFacts {
        [StructLayout(LayoutKind.Sequential)] struct Luid { public uint Low; public int High; public override string ToString(){return High.ToString("x8")+Low.ToString("x8");} }
        [StructLayout(LayoutKind.Sequential)] struct SidAttributes { public IntPtr Sid; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential)] struct Privilege { public Luid Id; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential)] struct Statistics {
            public Luid TokenId,AuthId; public long Expiration; public int Type,Level; public uint Charged,Available,Groups,Privileges; public Luid Modified;
        }
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int type,IntPtr data,uint size,out uint needed);
        internal string Sid,Owner,LogonSid,Key;
        internal int Session,Type,Level;
        internal string Difference(TokenFacts other) {
            string[] names={"USER","OWNER","AUTHID","SESSION","LOGON","INTEGRITY","ELEVATION_TYPE","ELEVATED","RESTRICTIONS","UIACCESS","POLICY","APPCONTAINER","GROUPS","RESTRICTED_GROUPS","PRIVILEGES"};
            string[] a=Key.Split('|'),b=other.Key.Split('|');var changed=new List<string>();
            for(int i=0;i<names.Length;i++) if(a[i]!=b[i]) changed.Add(names[i]); return String.Join("_",changed.ToArray());
        }
        static IntPtr Info(IntPtr token,int type) { uint written; return Info(token,type,out written); }
        static IntPtr Info(IntPtr token,int type,out uint written) {
            uint size; GetTokenInformation(token,type,IntPtr.Zero,0,out size);
            if(size==0||size>65536) throw new InvalidOperationException("TOKEN_INFO_BUDGET");
            uint capacity=Math.Max(size,4U); IntPtr data=Marshal.AllocHGlobal((int)capacity);
            // Class 21 is documented as DWORD but tested Windows returns one
            // BOOLEAN byte. Never read padding/unallocated bytes as token facts.
            for(int i=0;i<capacity;i++) Marshal.WriteByte(data,i,0);
            if(!GetTokenInformation(token,type,data,capacity,out written)||written==0||written>capacity) {
                Marshal.FreeHGlobal(data); throw new Win32Exception();
            }
            return data;
        }
        static string SidValue(IntPtr pointer) { return new SecurityIdentifier(pointer).Value; }
        static string Groups(IntPtr token,int type,out string logon) {
            IntPtr data=Info(token,type); logon=null;
            try {
                uint count=(uint)Marshal.ReadInt32(data); if(count>2048) throw new InvalidOperationException("TOKEN_GROUP_BUDGET");
                var values=new List<string>(); int stride=Marshal.SizeOf(typeof(SidAttributes)),offset=IntPtr.Size;
                for(int i=0;i<count;i++) {
                    var group=(SidAttributes)Marshal.PtrToStructure(IntPtr.Add(data,offset+i*stride),typeof(SidAttributes));
                    string sid=SidValue(group.Sid); values.Add(sid+":"+group.Attributes.ToString("x8"));
                    if((group.Attributes&0xc0000000)==0xc0000000) logon=sid;
                }
                values.Sort(StringComparer.Ordinal); return String.Join(";",values.ToArray());
            } finally { Marshal.FreeHGlobal(data); }
        }
        static int Number(IntPtr token,int type) {
            uint width; IntPtr data=Info(token,type,out width);
            try {
                if(width!=1&&width!=4) throw new InvalidOperationException("TOKEN_SCALAR_WIDTH_DENIED");
                int value=width==1?Marshal.ReadByte(data):Marshal.ReadInt32(data);
                if(type==20||type==21||type==26||type==29) return value==0?0:1;
                return value;
            } finally { Marshal.FreeHGlobal(data); }
        }
        internal static TokenFacts Read(IntPtr token) {
            var result=new TokenFacts();
            IntPtr user=Info(token,1),owner=Info(token,4),stats=Info(token,10),integrity=Info(token,25),privileges=Info(token,3);
            try {
                result.Sid=SidValue(Marshal.ReadIntPtr(user)); result.Owner=SidValue(Marshal.ReadIntPtr(owner));
                var stat=(Statistics)Marshal.PtrToStructure(stats,typeof(Statistics)); result.Type=stat.Type; result.Level=stat.Level;
                result.Session=Number(token,12);
                string logon,unused;
                string groups=Groups(token,2,out logon),restricted=Groups(token,11,out unused);
                if(String.IsNullOrEmpty(logon)) throw new InvalidOperationException("ORIGINAL_LOGON_SID_REQUIRED"); result.LogonSid=logon;
                uint count=(uint)Marshal.ReadInt32(privileges); if(count>256) throw new InvalidOperationException("TOKEN_PRIVILEGE_BUDGET");
                var rights=new List<string>(); int stride=Marshal.SizeOf(typeof(Privilege));
                for(int i=0;i<count;i++) { var p=(Privilege)Marshal.PtrToStructure(IntPtr.Add(privileges,4+i*stride),typeof(Privilege)); rights.Add(p.Id+":"+p.Attributes.ToString("x8")); }
                rights.Sort(StringComparer.Ordinal);
                // Exact equality is deliberately stricter than <=: no stronger
                // enabled/deny-only/restricted group, privilege or elevation.
                result.Key=String.Join("|",new[]{result.Sid,result.Owner,stat.AuthId.ToString(),result.Session.ToString(),logon,
                    SidValue(Marshal.ReadIntPtr(integrity)),Number(token,18).ToString(),Number(token,20).ToString(),Number(token,21).ToString(),
                    Number(token,26).ToString(),Number(token,27).ToString(),Number(token,29).ToString(),groups,restricted,String.Join(";",rights.ToArray())});
                return result;
            } finally { foreach(IntPtr p in new[]{user,owner,stats,integrity,privileges}) Marshal.FreeHGlobal(p); }
        }
    }

    static class NativeTokenHandoff {
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct ProcessEntry {
            public uint Size,Usage,Pid; public UIntPtr Heap; public uint Module,Threads,Parent; public int Priority; public uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Exe;
        }
        [DllImport("kernel32.dll",SetLastError=true)] internal static extern IntPtr OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport("kernel32.dll")] internal static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool DuplicateHandle(IntPtr source,IntPtr handle,IntPtr destination,out IntPtr copy,uint rights,bool inherit,uint options);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out long created,out long exited,out long kernel,out long user);
        [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool Process32First(IntPtr snapshot,ref ProcessEntry entry);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool Process32Next(IntPtr snapshot,ref ProcessEntry entry);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint rights,out IntPtr token);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool DuplicateTokenEx(IntPtr token,uint rights,IntPtr attributes,int level,int type,out IntPtr copy);
        internal static long Started(uint pid) {
            IntPtr process=OpenProcess(0x1000,false,pid); if(process==IntPtr.Zero) throw new InvalidOperationException("PEER_PROCESS_UNAVAILABLE");
            try { long c,e,k,u; if(!GetProcessTimes(process,out c,out e,out k,out u)) throw new Win32Exception(); return c; }
            finally { CloseHandle(process); }
        }
        internal static uint Parent(uint pid) {
            IntPtr snapshot=CreateToolhelp32Snapshot(2,0); if(snapshot==new IntPtr(-1)) throw new Win32Exception();
            try {
                var entry=new ProcessEntry(); entry.Size=(uint)Marshal.SizeOf(entry);
                if(Process32First(snapshot,ref entry)) do { if(entry.Pid==pid) return entry.Parent; } while(Process32Next(snapshot,ref entry));
                throw new InvalidOperationException("HELPER_PARENT_UNAVAILABLE");
            } finally { CloseHandle(snapshot); }
        }
        internal static int RunMinimalHelper(string serviceSid,string nonce) {
            if(!System.Text.RegularExpressions.Regex.IsMatch(nonce,@"\A[a-f0-9]{64}\z")) throw new InvalidOperationException("TOKEN_NONCE_REQUIRED");
            IntPtr primary,offered=IntPtr.Zero;
            if(!OpenProcessToken(GetCurrentProcess(),10,out primary)) throw new Win32Exception();
            try { if(!DuplicateTokenEx(primary,12,IntPtr.Zero,2,2,out offered)) throw new Win32Exception(); }
            finally { CloseHandle(primary); } // no full-token handle remains while service has DUP_HANDLE
            try {
                using(var grant=new EphemeralProcessGrant(serviceSid,0x1040)) {
                    uint parent=Parent((uint)Process.GetCurrentProcess().Id);
                    Console.WriteLine(new JavaScriptSerializer().Serialize(new {schema_version="native-case-token-offer-v1",scope="CANONICAL_CASE_IO_ONLY",
                        nonce=nonce,helper_pid=Process.GetCurrentProcess().Id,helper_started=Started((uint)Process.GetCurrentProcess().Id).ToString(),
                        parent_started=Started(parent).ToString(),token_handle=offered.ToInt64().ToString()})); Console.Out.Flush();
                    var finish=Task.Factory.StartNew(delegate { return Console.ReadLine(); });
                    if(!finish.Wait(30000)) return 4;
                    return finish.Result=="EXIT"?0:4;
                }
            } finally { if(offered!=IntPtr.Zero) CloseHandle(offered); }
        }
    }

    sealed class EphemeralProcessGrant : IDisposable {
        byte[] original; bool changed;
        internal bool Changed { get { return changed; } }
        [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,int type,uint flags,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
        [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(IntPtr handle,int type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
        [DllImport("advapi32.dll")] static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr acl,out bool defaulted);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
        internal EphemeralProcessGrant(string sid,int mask) {
            if(mask!=0x1000&&mask!=0x1040) throw new InvalidOperationException("HELPER_QUERY_DUP_ONLY");
            IntPtr owner,group,dacl,sacl,sd; uint error=GetSecurityInfo(NativeTokenHandoff.GetCurrentProcess(),6,4,out owner,out group,out dacl,out sacl,out sd);
            if(error!=0) throw new Win32Exception((int)error);
            try {
                uint length=GetSecurityDescriptorLength(sd); if(length==0||length>65536) throw new InvalidOperationException("HELPER_DACL_BUDGET");
                original=new byte[length]; Marshal.Copy(sd,original,0,original.Length);
            } finally { LocalFree(sd); }
            var descriptor=new RawSecurityDescriptor(original,0); var identity=new SecurityIdentifier(sid);
            foreach(GenericAce item in descriptor.DiscretionaryAcl) {
                var ace=item as QualifiedAce;
                if(ace!=null&&ace.SecurityIdentifier.Equals(identity)) {
                    if(ace.AceQualifier==AceQualifier.AccessDenied) throw new InvalidOperationException("HELPER_ACCESS_DENIED");
                    if(ace.AceQualifier==AceQualifier.AccessAllowed&&(ace.AccessMask&mask)==mask) return;
                }
            }
            var acl=new RawAcl(descriptor.DiscretionaryAcl.Revision,descriptor.DiscretionaryAcl.Count+1); bool added=false;
            foreach(GenericAce ace in descriptor.DiscretionaryAcl) {
                if(!added&&(ace.AceFlags&AceFlags.Inherited)!=0) {acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,mask,identity,false,null));added=true;}
                acl.InsertAce(acl.Count,ace);
            }
            if(!added) acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,mask,identity,false,null));
            descriptor.DiscretionaryAcl=acl; byte[] output=new byte[descriptor.BinaryLength];descriptor.GetBinaryForm(output,0); Set(output);changed=true;
        }
        static void Set(byte[] bytes) {
            var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
            try {
                bool present,defaulted;IntPtr acl;
                if(!GetSecurityDescriptorDacl(pin.AddrOfPinnedObject(),out present,out acl,out defaulted)||!present||acl==IntPtr.Zero) throw new InvalidOperationException("NULL_HELPER_DACL_DENIED");
                uint error=SetSecurityInfo(NativeTokenHandoff.GetCurrentProcess(),6,4,IntPtr.Zero,IntPtr.Zero,acl,IntPtr.Zero);
                if(error!=0) throw new Win32Exception((int)error);
            } finally {pin.Free();}
        }
        public void Dispose() { if(changed) Set(original); }
    }

    sealed class NativeTokenOfferLease : IDisposable {
        readonly Process helper;
        readonly EphemeralProcessGrant parentQuery;
        internal NativeTokenOfferLease(Dictionary<string,object> config,uint authenticatedServer,string nonce,NamedPipeClientStream connection) {
            // The credential-bearing parent exposes QUERY only, never DUP_HANDLE.
            parentQuery=new EphemeralProcessGrant((string)config["service_sid"],0x1000);
            try {
                if(LocalPipe.ServerPeer(connection)!=authenticatedServer)throw new InvalidOperationException("TOKEN_OFFER_SERVER_CHANGED");
                InstalledBoundary.AuthenticateServer(authenticatedServer,config);
                string image=InstalledBoundary.PinnedSelector(config,"service_image");
                var start=new ProcessStartInfo(image,"--offer-case-token "+authenticatedServer+" "+nonce) {
                    UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=(string)config["install_root"],
                    RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
                start.EnvironmentVariables.Clear();start.EnvironmentVariables["SystemRoot"]=Environment.GetEnvironmentVariable("SystemRoot");
                helper=Process.Start(start);
                var ready=Task.Factory.StartNew(delegate {
                    var text=new StringBuilder();int c;
                    while((c=helper.StandardOutput.Read())!=-1&&c!='\n') {if(text.Length>=4096)throw new InvalidOperationException("TOKEN_OFFER_OUTPUT_BUDGET");text.Append((char)c);}
                    return text.ToString();
                });
                if(!ready.Wait(10000))throw new System.TimeoutException("MINIMAL_TOKEN_HELPER_START_TIMEOUT");
                var offer=new JavaScriptSerializer().DeserializeObject(ready.Result) as Dictionary<string,object>;
                if(offer==null||(string)offer["nonce"]!=nonce)throw new InvalidOperationException("MINIMAL_TOKEN_HELPER_DENIED");
                if(LocalPipe.ServerPeer(connection)!=authenticatedServer)throw new InvalidOperationException("TOKEN_OFFER_SERVER_CHANGED");
                Framing.WriteBounded(connection,offer);
            } catch {Dispose();throw;}
        }
        public void Dispose() {
            try {if(helper!=null) {try {if(!helper.HasExited){helper.StandardInput.WriteLine("EXIT");helper.StandardInput.Flush();if(!helper.WaitForExit(3000))helper.Kill();}}finally{helper.Dispose();}}}
            finally {if(parentQuery!=null)parentQuery.Dispose();}
        }
    }
}
