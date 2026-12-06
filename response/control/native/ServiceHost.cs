// TASK13 native service/IPC boundary. DEV transport is READ_ONLY and cannot
// approve, issue OSAuthority, change ACLs, install services, or run a target.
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
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Dacn.Control {
    static class Framing {
        internal const int Maximum=65536;
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool CancelIoEx(SafePipeHandle handle,IntPtr overlap);
        internal static void Cancel(Stream stream) {
            var pipe=stream as PipeStream;
            if(pipe!=null&&!pipe.SafePipeHandle.IsClosed) CancelIoEx(pipe.SafePipeHandle,IntPtr.Zero);
            stream.Dispose();
        }
        static byte[] Exact(Stream stream,int n) {
            byte[] value=new byte[n]; int offset=0;
            while(offset<n) { int got=stream.Read(value,offset,n-offset); if(got<=0) throw new EndOfStreamException(); offset+=got; }
            return value;
        }
        internal static void UniqueFields(string text) {
            var objects=new Stack<HashSet<string>>();
            for(int i=0;i<text.Length;i++) {
                char c=text[i];
                if(c=='{'||c=='[') objects.Push(c=='{'?new HashSet<string>(StringComparer.Ordinal):null);
                else if(c=='}'||c==']') objects.Pop();
                else if(c=='"') {
                    int begin=i++;
                    while(i<text.Length) { if(text[i]=='\\') i+=2; else if(text[i]=='"') break; else i++; }
                    int after=i+1; while(after<text.Length&&Char.IsWhiteSpace(text[after])) after++;
                    if(after<text.Length&&text[after]==':'&&objects.Count>0&&objects.Peek()!=null) {
                        string key=new JavaScriptSerializer().Deserialize<string>(text.Substring(begin,i-begin+1));
                        if(!objects.Peek().Add(key)) throw new InvalidOperationException("DUPLICATE_JSON_FIELD");
                    }
                }
            }
        }
        internal static Dictionary<string,object> Read(Stream stream) {
            int size=BitConverter.ToInt32(Exact(stream,4),0);
            if(size<2||size>Maximum) throw new InvalidOperationException("FRAME_BUDGET_DENIED");
            string text=new UTF8Encoding(false,true).GetString(Exact(stream,size));
            var value=new JavaScriptSerializer{MaxJsonLength=Maximum,RecursionLimit=16}.DeserializeObject(text) as Dictionary<string,object>;
            if(value==null) throw new InvalidOperationException("OBJECT_FRAME_REQUIRED");
            UniqueFields(text);
            return value;
        }
        internal static Dictionary<string,object> ReadBounded(Stream stream,int milliseconds=5000) {
            var task=Task.Factory.StartNew(delegate { return Read(stream); });
            if(!task.Wait(milliseconds)) { Cancel(stream); throw new System.TimeoutException("FRAME_TIMEOUT"); }
            return task.Result;
        }
        internal static void Write(Stream stream,object value) {
            byte[] raw=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(value));
            if(raw.Length>Maximum) throw new InvalidOperationException("FRAME_BUDGET_DENIED");
            byte[] length=BitConverter.GetBytes(raw.Length); stream.Write(length,0,4); stream.Write(raw,0,raw.Length); stream.Flush();
        }
        internal static void WriteBounded(Stream stream,object value) {
            var task=Task.Factory.StartNew(delegate { Write(stream,value); });
            if(!task.Wait(5000)) { Cancel(stream); throw new System.TimeoutException("FRAME_WRITE_TIMEOUT"); }
        }
    }

    static class LocalPipe {
        [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl,uint revision,out IntPtr sd,out uint size);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafePipeHandle CreateNamedPipe(string name,uint openMode,uint pipeMode,uint instances,uint output,uint input,uint timeout,ref SecurityAttributes security);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr ptr);
        [DllImport("wtsapi32.dll",SetLastError=true)] static extern bool WTSQuerySessionInformation(IntPtr server,int session,int info,out IntPtr value,out uint length);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr value);
        [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageName(IntPtr process,uint flags,StringBuilder path,ref uint size);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        internal static string ProcessSid(uint pid) {
            IntPtr process=OpenProcess(0x1000,false,pid),token=IntPtr.Zero;
            if(process==IntPtr.Zero) throw new Win32Exception();
            try {
                if(!OpenProcessToken(process,8,out token)) throw new Win32Exception();
                using(var identity=new WindowsIdentity(token)) return identity.User.Value;
            } finally { if(token!=IntPtr.Zero) CloseHandle(token); CloseHandle(process); }
        }
        internal static bool ProcessHasGroup(uint pid,string required) {
            IntPtr process=OpenProcess(0x1000,false,pid),token=IntPtr.Zero;
            if(process==IntPtr.Zero) throw new Win32Exception();
            try {
                if(!OpenProcessToken(process,8,out token)) throw new Win32Exception();
                using(var identity=new WindowsIdentity(token)) {
                    foreach(var group in identity.Groups) if(group.Value==required) return true;
                    return false;
                }
            } finally { if(token!=IntPtr.Zero) CloseHandle(token); CloseHandle(process); }
        }
        internal static NamedPipeServerStream Create(string name,string allowedSid) {
            if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"\ADACN-Control-[a-f0-9]{32}\z"))
                throw new InvalidOperationException("PIPE_NAME_DENIED");
            new SecurityIdentifier(allowedSid);
            // Explicit DACL, deny network/anonymous, allow only SYSTEM/admin/operator.
            string sddl="D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;"+allowedSid+")";
            IntPtr sd; uint length;
            if(!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl,1,out sd,out length)) throw new Win32Exception();
            try {
                var attributes=new SecurityAttributes{Length=Marshal.SizeOf(typeof(SecurityAttributes)),Descriptor=sd,Inherit=0};
                // FIRST_PIPE_INSTANCE prevents accepting a squatted pipe; REJECT_REMOTE_CLIENTS is mandatory.
                var handle=CreateNamedPipe(@"\\.\pipe\"+name,3|0x80000|0x40000000,8,1,4096,4096,5000,ref attributes);
                if(handle.IsInvalid) { int error=Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error,"PIPE_CREATE_DENIED"); }
                return new NamedPipeServerStream(PipeDirection.InOut,true,false,handle);
            } finally { LocalFree(sd); }
        }
        internal static uint ClientPeer(NamedPipeServerStream pipe,string sid,int session) {
            uint pid;
            if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out pid)||pid==0) throw new Win32Exception();
            string impersonated=null;
            // Identification token only. No filesystem work occurs while impersonating.
            pipe.RunAsClient(delegate { using(var identity=WindowsIdentity.GetCurrent(true)) impersonated=identity.User.Value; });
            // Identity comes from the actual kernel pipe token. Querying the
            // caller's process-token DACL would require unrelated token rights;
            // PID/session are checked independently, handoff compares full facts.
            if(impersonated!=sid||Process.GetProcessById((int)pid).SessionId!=session)
                throw new InvalidOperationException("PIPE_PEER_IDENTITY_DENIED");
            return pid;
        }
        internal static Dictionary<string,object> InteractivePeer(NamedPipeServerStream pipe,string sid) {
            uint pid; if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out pid)||pid==0) throw new Win32Exception();
            int session=Process.GetProcessById((int)pid).SessionId;
            ClientPeer(pipe,sid,session);
            IntPtr state; uint size;
            if(session<1||!WTSQuerySessionInformation(IntPtr.Zero,session,8,out state,out size))
                throw new InvalidOperationException("ACTIVE_LOCAL_SESSION_REQUIRED");
            try { if(size!=4||Marshal.ReadInt32(state)!=0) throw new InvalidOperationException("ACTIVE_LOCAL_SESSION_REQUIRED"); }
            finally { WTSFreeMemory(state); }
            return new Dictionary<string,object>{{"sid",sid},{"session_id",session},{"pid",(int)pid}};
        }
        internal static Dictionary<string,object> ReadOnlyPeer(NamedPipeServerStream pipe,string operatorSid) {
            string sid=null; bool admin=false;
            pipe.RunAsClient(delegate { using(var identity=WindowsIdentity.GetCurrent(true)) {
                sid=identity.User.Value; admin=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }});
            if(sid!=operatorSid&&!admin) throw new InvalidOperationException("READONLY_ADMIN_OR_OPERATOR_REQUIRED");
            return InteractivePeer(pipe,sid);
        }
        internal static uint ServerPeer(NamedPipeClientStream pipe) {
            uint pid; if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out pid)||pid==0) throw new Win32Exception(); return pid;
        }
        internal static string ProcessImage(uint pid) {
            IntPtr process=OpenProcess(0x1000,false,pid); if(process==IntPtr.Zero) throw new Win32Exception();
            try { uint size=32768; var path=new StringBuilder((int)size);
                if(!QueryFullProcessImageName(process,0,path,ref size)) throw new Win32Exception();
                return Path.GetFullPath(path.ToString());
            } finally { CloseHandle(process); }
        }
    }

    static class InstalledBoundary {
        internal static string CaseRoot(string path,string[] excluded) {
            string root=Path.GetFullPath(path).TrimEnd('\\');
            var directory=new DirectoryInfo(root);
            if(!directory.Exists||directory.Name!="cases"||root.StartsWith(@"\\")||root.IndexOf(':',2)>=0)
                throw new InvalidOperationException("DEDICATED_CASES_DIRECTORY_REQUIRED");
            var forbidden=new List<string>(excluded);
            forbidden.Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            forbidden.Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            forbidden.Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            foreach(string item in forbidden) if(!String.IsNullOrEmpty(item)) {
                string full=Path.GetFullPath(item).TrimEnd('\\');
                if(root.Equals(full,StringComparison.OrdinalIgnoreCase)||root.StartsWith(full+"\\",StringComparison.OrdinalIgnoreCase)||full.StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("CASE_ROOT_OVERLAP_DENIED");
            }
            foreach(string component in root.Split('\\')) if(Array.IndexOf(new[]{"evaluation","research","collections","staging","samples","raw"},component.ToLowerInvariant())>=0)
                throw new InvalidOperationException("EVALUATOR_OR_SAMPLE_CASE_ROOT_DENIED");
            for(var parent=directory;parent!=null;parent=parent.Parent)
                if((parent.Attributes&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("CASE_ROOT_REPARSE_DENIED");
            foreach(var child in directory.GetFileSystemInfos()) {
                if(!(child is DirectoryInfo)||!System.Text.RegularExpressions.Regex.IsMatch(child.Name,@"\ACASE-[a-f0-9]{32}\z"))
                    throw new InvalidOperationException("CASE_ROOT_CONTENT_DENIED");
                CheckCaseChildren(child.FullName);
                string casePath=Path.Combine(child.FullName,"case_state.json");
                using(var handle=new FileStream(casePath,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    if(handle.Length>8*1024*1024) throw new InvalidOperationException("CASE_SIZE_BUDGET");
                    using(var reader=new StreamReader(handle,new UTF8Encoding(false,true),true)) {
                        var state=new JavaScriptSerializer{MaxJsonLength=8*1024*1024}.DeserializeObject(reader.ReadToEnd()) as Dictionary<string,object>;
                        if(state==null||(string)state["schema_version"]!="casestate-v1"||(string)state["case_id"]!=child.Name)
                            throw new InvalidOperationException("CASE_ROOT_SCHEMA_DENIED");
                    }
                }
            }
            return root;
        }
        static void CheckCaseChildren(string path) {
            if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("CASE_ROOT_REPARSE_DENIED");
            if((File.GetAttributes(path)&FileAttributes.Directory)!=0)
                foreach(string child in Directory.GetFileSystemEntries(path)) CheckCaseChildren(child);
            else CaseRootAccess.CheckSingleLinkReadonly(path);
        }
        internal const string ServiceName="DACNControl";
        [StructLayout(LayoutKind.Sequential)] struct Status { public uint Type,State,Accept,Exit,SpecificExit,CheckPoint,WaitHint,Pid,Flags; }
        [StructLayout(LayoutKind.Sequential)] struct ServiceConfig { public uint Type,Start,Error; public IntPtr Image,Group; public uint Tag; public IntPtr Dependencies,Account,Display; }
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out Status status,uint size,out uint needed);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryServiceConfig(IntPtr service,IntPtr config,uint size,out uint needed);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
        internal static uint ServicePid() {
            IntPtr scm=OpenSCManager(null,null,1),service=IntPtr.Zero;
            if(scm==IntPtr.Zero) throw new Win32Exception();
            try {
                service=OpenService(scm,ServiceName,4); if(service==IntPtr.Zero) throw new InvalidOperationException("CONTROL_SERVICE_NOT_INSTALLED");
                Status status; uint needed;
                if(!QueryServiceStatusEx(service,0,out status,(uint)Marshal.SizeOf(typeof(Status)),out needed)) throw new Win32Exception();
                if(status.State!=4||status.Pid==0) throw new InvalidOperationException("CONTROL_SERVICE_NOT_RUNNING");
                return status.Pid;
            } finally { if(service!=IntPtr.Zero) CloseServiceHandle(service); CloseServiceHandle(scm); }
        }
        internal static void VerifyDedicatedAccount() {
            IntPtr scm=OpenSCManager(null,null,1),service=IntPtr.Zero,buffer=IntPtr.Zero;
            if(scm==IntPtr.Zero) throw new Win32Exception();
            try {
                service=OpenService(scm,ServiceName,1); if(service==IntPtr.Zero) throw new InvalidOperationException("CONTROL_SERVICE_NOT_INSTALLED");
                uint needed; QueryServiceConfig(service,IntPtr.Zero,0,out needed);
                if(needed==0||needed>65536) throw new InvalidOperationException("SERVICE_ACCOUNT_QUERY_DENIED");
                buffer=Marshal.AllocHGlobal((int)needed);
                if(!QueryServiceConfig(service,buffer,needed,out needed)) throw new Win32Exception();
                var config=(ServiceConfig)Marshal.PtrToStructure(buffer,typeof(ServiceConfig));
                if(!String.Equals(Marshal.PtrToStringUni(config.Account),@"NT SERVICE\"+ServiceName,StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("DEDICATED_VIRTUAL_SERVICE_ACCOUNT_REQUIRED");
            } finally { if(buffer!=IntPtr.Zero) Marshal.FreeHGlobal(buffer); if(service!=IntPtr.Zero) CloseServiceHandle(service); CloseServiceHandle(scm); }
        }
        internal static string Hash(string path) {
            using(var stream=File.OpenRead(path)) using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant();
        }
        internal static void CheckRules(FileSystemSecurity security,string serviceSid,bool mutable,bool ancestor) {
            string installer=((SecurityIdentifier)new NTAccount("NT SERVICE","TrustedInstaller").Translate(typeof(SecurityIdentifier))).Value;
            foreach(FileSystemAccessRule rule in security.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                if(rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)||rule.AccessControlType!=AccessControlType.Allow) continue;
                string sid=((SecurityIdentifier)rule.IdentityReference).Value;
                const FileSystemRights writes=FileSystemRights.WriteData|FileSystemRights.AppendData|FileSystemRights.WriteAttributes|
                    FileSystemRights.WriteExtendedAttributes|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership|
                    FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles;
                const FileSystemRights replacement=FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership;
                // Creating an unrelated sibling below C:\ is not authority to
                // replace an existing, protected child. DeleteChild/DACL/owner is.
                FileSystemRights forbidden=ancestor?replacement:writes;
                if(mutable&&!ancestor) forbidden|=FileSystemRights.ReadData|FileSystemRights.ReadExtendedAttributes;
                if((rule.FileSystemRights&forbidden)!=0&&sid!="S-1-5-18"&&sid!="S-1-5-32-544"&&sid!=installer&&(!mutable||sid!=serviceSid))
                    throw new InvalidOperationException(mutable?"UNTRUSTED_DATA_ACCESS_DENIED":"USER_WRITABLE_INSTALL_DENIED");
            }
        }
        internal static void ProtectedObject(string path,string serviceSid,bool mutable,bool requireProtected,bool ancestor=false) {
            FileAttributes attributes=File.GetAttributes(path);
            if((attributes&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("INSTALL_REPARSE_DENIED");
            FileSystemSecurity security=(attributes&FileAttributes.Directory)!=0?
                (FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):
                (FileSystemSecurity)File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);
            string owner=security.GetOwner(typeof(SecurityIdentifier)).Value;
            string installer=((SecurityIdentifier)new NTAccount("NT SERVICE","TrustedInstaller").Translate(typeof(SecurityIdentifier))).Value;
            if(owner!="S-1-5-18"&&owner!="S-1-5-32-544"&&owner!=installer&&(!mutable||owner!=serviceSid))
                throw new InvalidOperationException("UNTRUSTED_INSTALL_OWNER");
            if(requireProtected&&!security.AreAccessRulesProtected) throw new InvalidOperationException("PROTECTED_DACL_REQUIRED");
            CheckRules(security,serviceSid,mutable,ancestor);
        }
        internal static void ProtectedTree(string path,string serviceSid,bool mutable) {
            var info=new DirectoryInfo(path);
            if(!info.Exists||(info.Attributes&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("PROTECTED_ROOT_REQUIRED");
            ProtectedObject(path,serviceSid,mutable,true);
        }
        internal static string PinnedSelector(Dictionary<string,object> config,string selector) {
            string value=config[selector] as string,root=Path.GetFullPath((string)config["install_root"]).TrimEnd('\\');
            if(String.IsNullOrEmpty(value)||Path.IsPathRooted(value)||value.Contains("/")||value.Contains(":"))
                throw new InvalidOperationException("CANONICAL_PINNED_SELECTOR_REQUIRED");
            foreach(string part in value.Split('\\')) if(part.Length==0||part=="."||part==".."||part.TrimEnd(' ','.')!=part)
                throw new InvalidOperationException("CANONICAL_PINNED_SELECTOR_REQUIRED");
            var files=config["files"] as Dictionary<string,object>;
            if(files==null||!files.ContainsKey(value)) throw new InvalidOperationException("SELECTOR_NOT_PINNED");
            string full=Path.GetFullPath(Path.Combine(root,value));
            if(!full.StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("SELECTOR_OUTSIDE_INSTALL");
            return full;
        }
        internal static Dictionary<string,object> ManifestBuffer(byte[] raw,string expected) {
            if(raw.Length==0||raw.Length>1024*1024) throw new InvalidOperationException("INSTALL_MANIFEST_BUDGET");
            string actual; using(var sha=SHA256.Create()) actual=BitConverter.ToString(sha.ComputeHash(raw)).Replace("-","").ToLowerInvariant();
            if(actual!=expected) throw new InvalidOperationException("INSTALL_MANIFEST_MISMATCH");
            string text=new UTF8Encoding(false,true).GetString(raw); Framing.UniqueFields(text);
            var config=new JavaScriptSerializer{MaxJsonLength=1024*1024,RecursionLimit=20}.DeserializeObject(text) as Dictionary<string,object>;
            if(config==null||(string)config["schema_version"]!="control-install-v1") throw new InvalidOperationException("INSTALL_SCHEMA_DENIED");
            return config;
        }
        static void ProtectedData(string path,string serviceSid) {
            ProtectedTree(path,serviceSid,true);
            // Parent rename/redirect rights are authority over all children. The
            // service may write its own data root, never its ancestors.
            for(var parent=new DirectoryInfo(path).Parent;parent!=null;parent=parent.Parent)
                ProtectedObject(parent.FullName,serviceSid,false,false,true);
            CheckDataChildren(path,serviceSid);
        }
        static void CheckDataChildren(string root,string serviceSid) {
            foreach(string path in Directory.GetFileSystemEntries(root)) {
                ProtectedObject(path,serviceSid,true,false);
                if((File.GetAttributes(path)&FileAttributes.Directory)!=0) CheckDataChildren(path,serviceSid);
            }
        }
        static IEnumerable<string> CodeFiles(string root,string serviceSid) {
            foreach(string path in Directory.GetFileSystemEntries(root)) {
                ProtectedObject(path,serviceSid,false,false);
                if((File.GetAttributes(path)&FileAttributes.Directory)!=0) {
                    foreach(string child in CodeFiles(path,serviceSid)) yield return child;
                } else yield return path;
            }
        }
        internal static Dictionary<string,object> Configuration(bool verifyPrivateData=false) {
            using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\DACN\Control")) {
                if(key==null) throw new InvalidOperationException("PROTECTED_INSTALL_NOT_REGISTERED");
                var registrySecurity=key.GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
                string registryOwner=registrySecurity.GetOwner(typeof(SecurityIdentifier)).Value;
                if((registryOwner!="S-1-5-18"&&registryOwner!="S-1-5-32-544")||!registrySecurity.AreAccessRulesProtected)
                    throw new InvalidOperationException("PROTECTED_REGISTRY_REQUIRED");
                foreach(RegistryAccessRule rule in registrySecurity.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                    string ruleSid=((SecurityIdentifier)rule.IdentityReference).Value;
                    const RegistryRights writes=RegistryRights.SetValue|RegistryRights.CreateSubKey|RegistryRights.Delete|RegistryRights.ChangePermissions|RegistryRights.TakeOwnership;
                    if(rule.AccessControlType==AccessControlType.Allow&&!rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)&&
                        (rule.RegistryRights&writes)!=0&&ruleSid!="S-1-5-18"&&ruleSid!="S-1-5-32-544") throw new InvalidOperationException("REGISTRY_WRITABLE_BY_UNTRUSTED_SUBJECT");
                }
                string manifest=(string)key.GetValue("ManifestPath"), expected=(string)key.GetValue("ManifestSha256");
                if(String.IsNullOrEmpty(manifest)) throw new InvalidOperationException("INSTALL_MANIFEST_MISMATCH");
                byte[] raw;
                using(var input=new FileStream(manifest,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    raw=new byte[1024*1024+1]; int size=0,n;
                    while(size<raw.Length&&(n=input.Read(raw,size,raw.Length-size))>0) size+=n;
                    Array.Resize(ref raw,size);
                }
                // Parse precisely the bounded bytes whose digest was checked.
            var config=ManifestBuffer(raw,expected);
                string root=Path.GetFullPath((string)config["install_root"]);
                string serviceSid=((SecurityIdentifier)new NTAccount("NT SERVICE",ServiceName).Translate(typeof(SecurityIdentifier))).Value;
                string programFiles=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\');
                if(!root.StartsWith(programFiles+"\\",StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("PROGRAM_FILES_INSTALL_REQUIRED");
                manifest=Path.GetFullPath(manifest);
                if(!manifest.StartsWith(root.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("MANIFEST_OUTSIDE_INSTALL");
                ProtectedTree(root,serviceSid,false);
                // The operator authenticates CODE/HKLM/SCM without opening the
                // private ledger or DPAPI directory. Only service bootstrap does.
                if(verifyPrivateData) ProtectedData((string)config["data_root"],serviceSid);
                for(var parent=new DirectoryInfo(root).Parent;parent!=null&&parent.FullName.Length>=programFiles.Length;parent=parent.Parent)
                    ProtectedObject(parent.FullName,serviceSid,false,false);
                foreach(var pair in (Dictionary<string,object>)config["files"]) {
                    string full=Path.GetFullPath(Path.Combine(root,pair.Key));
                    if(!full.StartsWith(root.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase)||pair.Key.EndsWith(".pth",StringComparison.OrdinalIgnoreCase)
                        ||Hash(full)!=(string)pair.Value) throw new InvalidOperationException("PINNED_CODE_MISMATCH");
                    for(var parent=new FileInfo(full).Directory;parent!=null&&parent.FullName.Length>=root.Length;parent=parent.Parent)
                        if((parent.Attributes&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("INSTALL_REPARSE_DENIED");
                    if((File.GetAttributes(full)&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("INSTALL_REPARSE_DENIED");
                }
                foreach(string full in CodeFiles(root,serviceSid)) {
                    if(String.Equals(full,manifest,StringComparison.OrdinalIgnoreCase)) continue; // separately pinned by protected HKLM SHA
                    string relative=full.Substring(root.Length).TrimStart('\\');
                    if(!((Dictionary<string,object>)config["files"]).ContainsKey(relative)) throw new InvalidOperationException("UNPINNED_RUNTIME_FILE");
                }
                // Resolve all executable selectors against the same verified
                // member set. Rooted/unlisted selectors never reach Process.Start.
                foreach(string selector in new[]{"python_image","worker_script","service_image"}) {
                    string selected=PinnedSelector(config,selector);
                    ProtectedObject(selected,serviceSid,false,false);
                    if(Hash(selected)!=(string)((Dictionary<string,object>)config["files"])[(string)config[selector]])
                        throw new InvalidOperationException("PINNED_CODE_MISMATCH");
                }
                ProtectedObject(manifest,serviceSid,false,false);
                for(var parent=new FileInfo(manifest).Directory;parent!=null&&parent.FullName.Length>=root.Length;parent=parent.Parent)
                    ProtectedObject(parent.FullName,serviceSid,false,false);
                config["service_sid"]=serviceSid; config["manifest_sha256"]=expected; return config;
            }
        }
        internal static void AuthenticateServer(uint connectedPid,Dictionary<string,object> config) {
            VerifyDedicatedAccount();
            if(connectedPid!=ServicePid()||LocalPipe.ProcessSid(connectedPid)!=(string)config["service_sid"])
                throw new InvalidOperationException("PIPE_SERVER_NOT_CONFIGURED_SERVICE");
            string expected=Path.GetFullPath(Path.Combine((string)config["install_root"],(string)config["service_image"]));
            if(!String.Equals(LocalPipe.ProcessImage(connectedPid),expected,StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("PIPE_SERVER_IMAGE_MISMATCH");
            if(LocalPipe.ProcessSid(connectedPid)!=(string)config["service_sid"] &&
                !LocalPipe.ProcessHasGroup(connectedPid,(string)config["service_sid"]))
                throw new InvalidOperationException("SERVICE_SID_TOKEN_ATTESTATION_DENIED");
        }
    }

    sealed class ControlService : ServiceBase {
        Thread worker; volatile bool stopping; NamedPipeServerStream current; NativeServiceContext context;
        internal ControlService() { ServiceName=InstalledBoundary.ServiceName; CanStop=true; AutoLog=false; }
        protected override void OnStart(string[] args) {
            var config=InstalledBoundary.Configuration(true);
            InstalledBoundary.VerifyDedicatedAccount();
            if(WindowsIdentity.GetCurrent().User.Value!=(string)config["service_sid"]) throw new InvalidOperationException("DEDICATED_VIRTUAL_SERVICE_ACCOUNT_REQUIRED");
            if(!String.Equals(System.Reflection.Assembly.GetExecutingAssembly().Location,InstalledBoundary.PinnedSelector(config,"service_image"),StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("SERVICE_EXECUTABLE_PIN_MISMATCH");
            // All install/data checks run before DPAPI key access or Python start.
            AttestationAccess.EnableInstalledOperatorQuery((string)config["operator_sid"]);
            context=new NativeServiceContext(config);
            worker=new Thread(delegate() { Serve(config); }); worker.IsBackground=true; worker.Start();
        }
        void Serve(Dictionary<string,object> config) {
            try {
                while(!stopping) using(var pipe=LocalPipe.Create((string)config["pipe_name"],(string)config["operator_sid"])) {
                    current=pipe;
                    var pending=pipe.BeginWaitForConnection(null,null);
                    while(!stopping&&!pending.AsyncWaitHandle.WaitOne(250)) {}
                    if(stopping) break;
                    pipe.EndWaitForConnection(pending);
                    try {
                        var request=Framing.ReadBounded(pipe);
                        bool readonlyStatus=request.Count==2&&request.ContainsKey("operation")&&
                            ((string)request["operation"]=="STATUS"||(string)request["operation"]=="CAPABILITIES");
                        var peer=readonlyStatus?LocalPipe.ReadOnlyPeer(pipe,(string)config["operator_sid"]):LocalPipe.InteractivePeer(pipe,(string)config["operator_sid"]);
                        Framing.WriteBounded(pipe,new {schema_version="native-control-ipc-v1",status="OK",result=context.Dispatch(request,peer,pipe)});
                    } catch(Exception error) {
                        try { Framing.WriteBounded(pipe,new {schema_version="native-control-ipc-v1",status="DENIED",reason=ServiceHost.ErrorCode(error),can_apply=false}); } catch {}
                    } finally { current=null; }
                }
            } catch { if(!stopping) { ExitCode=4; Stop(); } }
        }
        protected override void OnStop() {
            stopping=true; if(current!=null) current.Dispose();
            if(worker!=null&&worker!=Thread.CurrentThread&&!worker.Join(12000)) throw new InvalidOperationException("NATIVE_STOP_REQUIRES_RECOVERY");
            if(context!=null) context.Dispose();
        }
    }

    static class ServiceHost {
        internal static string ErrorCode(Exception error) {
            error=error.GetBaseException();
            return System.Text.RegularExpressions.Regex.IsMatch(error.Message,@"\A[A-Z0-9_]{3,80}\z")?error.Message:"NATIVE_REQUEST_DENIED";
        }
        static object Dispatch(Dictionary<string,object> request) {
            if(request.Count!=2||!request.ContainsKey("request_id")||!request.ContainsKey("operation") ||
                !System.Text.RegularExpressions.Regex.IsMatch(Convert.ToString(request["request_id"]),@"\AREQ-[a-f0-9]{32}\z"))
                throw new InvalidOperationException("TYPED_REQUEST_REQUIRED");
            if((string)request["operation"]=="BACKPRESSURE_FIXTURE")
                return new {schema_version="native-control-ipc-v1",mode="DEV_FAULT_FIXTURE",can_apply=false,padding=new String('x',60000)};
            if((string)request["operation"]!="CAPABILITIES") throw new InvalidOperationException("READONLY_TRANSPORT_OPERATION_DENIED");
            return new {schema_version="native-control-ipc-v1",request_id=request["request_id"],mode="DEV_READ_ONLY",
                can_approve=false,can_apply=false,os_authority="NOT_AVAILABLE",capabilities=Preflight.Capabilities()};
        }
        static int DevServer(string name,string peerSid,int session,bool noReply=false) {
            using(var pipe=LocalPipe.Create(name,peerSid)) {
                Console.WriteLine("READY_DEV_READONLY"); Console.Out.Flush();
                var pending=pipe.BeginWaitForConnection(null,null);
                if(!pending.AsyncWaitHandle.WaitOne(5000)) { Framing.Cancel(pipe); throw new System.TimeoutException("PIPE_CONNECT_TIMEOUT"); }
                pipe.EndWaitForConnection(pending);
                try {
                    var request=Framing.ReadBounded(pipe); // public bounded IDs only; no credential data in DEV transport
                    LocalPipe.ClientPeer(pipe,peerSid,session);
                    if(noReply) Thread.Sleep(10000); // explicit DEV-only timeout fixture, no production dispatch
                    Framing.WriteBounded(pipe,Dispatch(request));
                }
                catch(Exception e) {
                    try { Framing.WriteBounded(pipe,new {schema_version="native-control-ipc-v1",status="DENIED",reason=ErrorCode(e),can_apply=false}); }
                    catch { Console.WriteLine("DENIED:"+ErrorCode(e)); }
                    return 4;
                }
            }
            return 0;
        }
        static int Client(string name,string operation,bool development) {
            Dictionary<string,object> config=development?null:InstalledBoundary.Configuration();
            if(!development&&name!=(string)config["pipe_name"]) throw new InvalidOperationException("CONFIGURED_PIPE_REQUIRED");
            using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.None,TokenImpersonationLevel.Identification)) {
                pipe.Connect(3000); uint pid=LocalPipe.ServerPeer(pipe);
                if(development) {
                    if(LocalPipe.ProcessSid(pid)!=WindowsIdentity.GetCurrent().User.Value||
                        !String.Equals(LocalPipe.ProcessImage(pid),System.Reflection.Assembly.GetExecutingAssembly().Location,StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("DEV_SERVER_IMAGE_OR_SID_DENIED");
                } else InstalledBoundary.AuthenticateServer(pid,config);
                // Never exchange approval data/credentials before authenticating the connected server.
                Framing.WriteBounded(pipe,new {request_id="REQ-"+Guid.NewGuid().ToString("N"),operation=operation});
                Console.WriteLine(new JavaScriptSerializer().Serialize(Framing.ReadBounded(pipe)));
            }
            return 0;
        }
        static Dictionary<string,object> InstalledCall(Dictionary<string,object> config,Dictionary<string,object> command,byte[] secret=null) {
            using(var pipe=new NamedPipeClientStream(".",(string)config["pipe_name"],PipeDirection.InOut,PipeOptions.None,TokenImpersonationLevel.Identification)) {
                pipe.Connect(3000);uint server=LocalPipe.ServerPeer(pipe);InstalledBoundary.AuthenticateServer(server,config);
                command["request_id"]="REQ-"+Guid.NewGuid().ToString("N");
                Framing.WriteBounded(pipe,command);
                NativeTokenOfferLease lease=null;
                try {
                    var response=Framing.ReadBounded(pipe);
                    if(response.ContainsKey("status")&&(string)response["status"]=="TOKEN_OFFER_REQUIRED") {
                        if((string)response["request_id"]!=(string)command["request_id"]||
                            !System.Text.RegularExpressions.Regex.IsMatch(Convert.ToString(response["nonce"]),@"\A[a-f0-9]{64}\z"))throw new InvalidOperationException("TOKEN_CHALLENGE_BINDING_DENIED");
                        lease=new NativeTokenOfferLease(config,server,(string)response["nonce"],pipe);
                        response=Framing.ReadBounded(pipe);
                        if((string)response["status"]!="TOKEN_OFFER_ACCEPTED"||(string)response["request_id"]!=(string)command["request_id"])
                            throw new InvalidOperationException("ORIGINAL_TOKEN_NOT_ACCEPTED");
                        if(secret!=null)NativeCredentials.WriteSecretBounded(pipe,secret);
                        response=Framing.ReadBounded(pipe);
                    } else if(secret!=null)throw new InvalidOperationException("CREDENTIAL_CHANNEL_REQUIRES_VERIFIED_CASE_IO");
                    if(!response.ContainsKey("status")||(string)response["status"]!="OK")throw new InvalidOperationException("NATIVE_COMMAND_DENIED");
                    return (Dictionary<string,object>)response["result"];
                } finally {if(lease!=null)lease.Dispose();}
            }
        }
        static string CanonicalDisplay(Dictionary<string,object> body) {
            var display=new StringBuilder("Hành động: "+(string)body["action"]+"\n");
            foreach(string key in new[]{"request_id","action_id","action_digest","case_id","approval_base_revision","root_id","target_sid","target_path","expires"}) {
                display.Append(key).Append(": ");
                foreach(char c in Convert.ToString(body[key])) {
                    var category=Char.GetUnicodeCategory(c);
                    if(Char.IsControl(c)||category==System.Globalization.UnicodeCategory.Format||category==System.Globalization.UnicodeCategory.Surrogate)
                        display.Append("\\u").Append(((int)c).ToString("x4"));
                    else display.Append(c);
                }
                display.Append('\n');
            }
            display.Append("SHA-256: ").Append((string)((Dictionary<string,object>)body["native_preflight"])["sha256"]);
            return display.ToString();
        }
        static int InstalledAction(string[] args) {
            var config=InstalledBoundary.Configuration(); Dictionary<string,object> body;
            if(args[0]=="--request-block"&&args.Length==4)
                body=InstalledCall(config,new Dictionary<string,object>{{"operation","REQUEST_BLOCK"},{"case_id",args[1]},{"root_id",args[2]},{"idempotency_key",args[3]}});
            else if(args[0]=="--request-restore"&&args.Length==5)
                body=InstalledCall(config,new Dictionary<string,object>{{"operation","REQUEST_RESTORE"},{"case_id",args[1]},{"root_id",args[2]},
                    {"restores_receipt_id",args[3]},{"idempotency_key",args[4]}});
            else if(args[0]=="--retry-audit"&&args.Length==2)
                body=InstalledCall(config,new Dictionary<string,object>{{"operation","RETRY_AUDIT"},{"receipt_id",args[1]}});
            else if((args[0]=="--read-request"||args[0]=="--approve")&&args.Length==2) {
                body=InstalledCall(config,new Dictionary<string,object>{{"operation","READ_REQUEST"},{"native_request_id",args[1]}});
                if(args[0]=="--approve") {
                    // Native UI happens only after SCM/SID/image authentication.
                    // A fresh authenticated pipe is required before sending the
                    // packed Windows credentials; no Python process sees them.
                    byte[] packed=NativeCredentials.Prompt(CanonicalDisplay(body));
                    try { body=InstalledCall(config,new Dictionary<string,object>{{"operation","AUTHENTICATE"},{"native_request_id",args[1]},{"action_digest",body["action_digest"]}},packed); }
                    finally { Array.Clear(packed,0,packed.Length); }
                }
            } else throw new InvalidOperationException("TYPED_NATIVE_COMMAND_REQUIRED");
            Console.WriteLine(new JavaScriptSerializer().Serialize(new {schema_version="native-control-ipc-v1",status="OK",result=body})); return 0;
        }
        public static int Main(string[] args) {
            Console.OutputEncoding=new UTF8Encoding(false);
            try {
                if(args.Length==4&&args[0]=="--dev-readonly-server") return DevServer(args[1],args[2],Int32.Parse(args[3]));
                if(args.Length==4&&args[0]=="--dev-no-reply-server") return DevServer(args[1],args[2],Int32.Parse(args[3]),true);
                if(args.Length==3&&args[0]=="--dev-readonly-client") return Client(args[1],args[2],true);
                if(args.Length==3&&args[0]=="--client") return Client(args[1],args[2],false);
                if(args.Length==3&&args[0]=="--offer-case-token") {
                    var config=InstalledBoundary.Configuration();uint server=UInt32.Parse(args[1]);
                    InstalledBoundary.AuthenticateServer(server,config);
                    if(WindowsIdentity.GetCurrent().User.Value!=(string)config["operator_sid"])throw new InvalidOperationException("ORIGINAL_OPERATOR_HELPER_REQUIRED");
                    return NativeTokenHandoff.RunMinimalHelper((string)config["service_sid"],args[2]);
                }
                if(args.Length==2&&args[0]=="--root-info") { Console.WriteLine(new JavaScriptSerializer().Serialize(Preflight.RootInfo(args[1]))); return 0; }
                if(args.Length>=2&&args[0]=="--validate-case-root") {
                    var excluded=new List<string>(); for(int i=2;i<args.Length;i++) excluded.Add(args[i]);
                    Console.WriteLine(new JavaScriptSerializer().Serialize(new {schema_version="native-case-root-v1",can_apply=false,path=InstalledBoundary.CaseRoot(args[1],excluded.ToArray())})); return 0;
                }
                if(args.Length>0&&(args[0]=="--request-block"||args[0]=="--request-restore"||args[0]=="--read-request"||args[0]=="--approve"||args[0]=="--retry-audit")) return InstalledAction(args);
                if(args.Length==1&&args[0]=="--validate-installed") {
                    InstalledBoundary.Configuration(); InstalledBoundary.VerifyDedicatedAccount();
                    Console.WriteLine("{\"schema_version\":\"native-control-install-check-v1\",\"status\":\"PASS_CONFIG_ONLY\",\"can_apply\":false}"); return 0;
                }
                if(args.Length==0) { ServiceBase.Run(new ControlService()); return 0; }
                throw new InvalidOperationException("CONTROL_OPERATION_DENIED");
            } catch(Exception e) {
                Console.WriteLine(new JavaScriptSerializer().Serialize(new {schema_version="native-control-ipc-v1",status="DENIED",reason=ErrorCode(e),can_apply=false}));
                return 4;
            }
        }
    }
}
