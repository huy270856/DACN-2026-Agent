// TASK 13: actual Windows READ-ONLY preflight. No ACL write, process execution,
// credential input, service installation or OS authority issuance exists here.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Dacn.Control {
    static class Preflight {
        const uint GenericRead=0x80000000, ReadControl=0x20000, ShareRead=1, OpenExisting=3;
        const uint BackupSemantics=0x02000000, OpenReparsePoint=0x00200000, Reparse=0x400, Execute=0x20;
        [StructLayout(LayoutKind.Sequential)] struct FileInfo {
            public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
            public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)] struct Mapping { public uint Read,Write,Execute,All; }
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct VersionInfo {
            public uint Size,Major,Minor,Build,Platform;
            [MarshalAs(UnmanagedType.ByValTStr,SizeConst=128)] public string ServicePack;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string p,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileInfo info);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int infoClass,IntPtr buffer,uint size);
        [DllImport("advapi32.dll",SetLastError=true)] static extern uint GetSecurityInfo(SafeFileHandle h,int type,uint fields,
            out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
        [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr ptr);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool DuplicateToken(IntPtr token,int level,out IntPtr duplicate);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool AccessCheck(IntPtr sd,IntPtr token,uint desired,
            ref Mapping map,IntPtr privileges,ref uint privilegeLength,out uint granted,[MarshalAs(UnmanagedType.Bool)] out bool allowed);
        [DllImport("ntdll.dll",CharSet=CharSet.Unicode)] static extern int RtlGetVersion(ref VersionInfo v);

        static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant(); }
        static string Sha(byte[] bytes) { using(var sha=SHA256.Create()) return Hex(sha.ComputeHash(bytes)); }
        static SafeFileHandle Pin(string path,bool directory) {
            var h=CreateFile(path,ReadControl|(directory?0:GenericRead),ShareRead,IntPtr.Zero,OpenExisting,
                             OpenReparsePoint|(directory?BackupSemantics:0),IntPtr.Zero);
            if(h.IsInvalid) { h.Dispose(); throw new Win32Exception(Marshal.GetLastWin32Error(),"PIN_DENIED"); }
            FileInfo info; if(!GetFileInformationByHandle(h,out info)) { h.Dispose(); throw new Win32Exception(); }
            if((info.Attributes&Reparse)!=0) { h.Dispose(); throw new InvalidOperationException("REPARSE_DENIED"); }
            if(directory!=((info.Attributes&0x10)!=0)) { h.Dispose(); throw new InvalidOperationException("TARGET_KIND_MISMATCH"); }
            return h;
        }
        internal static ulong VolumeSerial64(SafeFileHandle h) {
            IntPtr buffer=Marshal.AllocHGlobal(24);
            try {
                if(!GetFileInformationByHandleEx(h,18,buffer,24))throw new Win32Exception();
                return unchecked((ulong)Marshal.ReadInt64(buffer));
            }finally{Marshal.FreeHGlobal(buffer);}
        }
        static object Identity(SafeFileHandle h) {
            FileInfo info; if(!GetFileInformationByHandle(h,out info)) throw new Win32Exception();
            return new {volume_id=info.Volume,volume_serial_64=VolumeSerial64(h),file_id=((ulong)info.IndexHigh<<32)|info.IndexLow,
                        size_bytes=((ulong)info.SizeHigh<<32)|info.SizeLow,links=info.Links};
        }
        internal static object Capabilities() {
            var version=new VersionInfo(); version.Size=(uint)Marshal.SizeOf(version); int error=RtlGetVersion(ref version);
            using(var identity=WindowsIdentity.GetCurrent()) {
                return new {schema_version="native-control-preflight-v1",mode="READ_ONLY",can_apply=false,
                    authority="NOT_IMPLEMENTED",os_version=error==0?version.Major+"."+version.Minor+"."+version.Build:"UNAVAILABLE",
                    runtime_version=Environment.Version.ToString(),caller_sid=identity.User.Value,
                    elevated_admin=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),
                    session_id=Process.GetCurrentProcess().SessionId,acl_mutation_supported=false,
                    interactive_authentication="NOT_IMPLEMENTED",ipc_peer_authentication="NOT_IMPLEMENTED"};
            }
        }
        internal static object Inspect(string rootArg,string targetArg,string targetSid) {
            var sid=new SecurityIdentifier(targetSid); // syntax check; does not claim user authentication
            string root=Path.GetFullPath(rootArg).TrimEnd('\\'), target=Path.GetFullPath(targetArg);
            if(root.StartsWith(@"\\")||target.StartsWith(@"\\")||root.IndexOf(':',2)>=0||target.IndexOf(':',2)>=0)
                throw new InvalidOperationException("REMOTE_OR_ADS_DENIED");
            if(root.Equals(Path.GetPathRoot(root).TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("DRIVE_ROOT_DENIED");
            if(!target.StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("TARGET_OUTSIDE_MANAGED_ROOT");
            string[] protectedRoots={Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)};
            foreach(string p in protectedRoots) if(!String.IsNullOrEmpty(p) &&
                (root.Equals(p,StringComparison.OrdinalIgnoreCase)||root.StartsWith(p+"\\",StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("PROTECTED_ROOT_DENIED");
            var pins=new List<SafeFileHandle>();
            try {
                // Keep every directory up to the volume root pinned; reject junctions/symlinks.
                for(var d=new DirectoryInfo(Path.GetDirectoryName(target));d!=null;d=d.Parent) pins.Add(Pin(d.FullName,true));
                var drive=new DriveInfo(Path.GetPathRoot(root));
                if(drive.DriveType!=DriveType.Fixed||drive.DriveFormat!="NTFS") throw new InvalidOperationException("LOCAL_NTFS_REQUIRED");
                using(var file=Pin(target,false)) {
                    FileInfo info; if(!GetFileInformationByHandle(file,out info)) throw new Win32Exception();
                    if(info.Links!=1) throw new InvalidOperationException("HARDLINK_TARGET_DENIED");
                    if(info.SizeHigh!=0||info.SizeLow>8*1024*1024) throw new InvalidOperationException("TARGET_BUDGET_EXCEEDED");
                    object ident=Identity(file);
                    // Keep this exact handle alive from hashing through SD/AccessCheck.
                    // FileStream owns the SafeFileHandle and closes only after the observation returns.
                    using(var stream=new FileStream(file,FileAccess.Read)) {
                        string hash; using(var sha=SHA256.Create()) hash=Hex(sha.ComputeHash(stream));
                        IntPtr owner,group,dacl,sacl,sd; uint rc=GetSecurityInfo(file,1,7,out owner,out group,out dacl,out sacl,out sd);
                        if(rc!=0) throw new Win32Exception((int)rc,"READ_SECURITY_DENIED");
                        try {
                            byte[] raw=new byte[GetSecurityDescriptorLength(sd)]; Marshal.Copy(sd,raw,0,raw.Length);
                            string sddl=new RawSecurityDescriptor(raw,0).GetSddlForm(AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access);
                            object executeCheck=new {status="NOT_RUN_NO_TARGET_TOKEN",allowed=(bool?)null,method="NONE"};
                            using(var current=WindowsIdentity.GetCurrent()) if(sid.Equals(current.User)) {
                                IntPtr token;
                                if(!DuplicateToken(current.Token,2,out token)) throw new Win32Exception();
                                try {
                                    var map=new Mapping{Read=0x120089,Write=0x120116,Execute=0x1200a0,All=0x1f01ff};
                                    uint bytes=4096,granted; bool allowed; IntPtr privileges=Marshal.AllocHGlobal((int)bytes);
                                    try {
                                        if(!AccessCheck(sd,token,Execute,ref map,privileges,ref bytes,out granted,out allowed)) throw new Win32Exception();
                                        executeCheck=new {status="OBSERVED",allowed=(bool?)allowed,method="WIN32_ACCESSCHECK_CURRENT_DUPLICATED_TOKEN"};
                                    } finally { Marshal.FreeHGlobal(privileges); }
                                } finally { CloseHandle(token); }
                            }
                            object rootIdentity; using(var rootHandle=Pin(root,true)) rootIdentity=Identity(rootHandle);
                            return new {schema_version="native-control-preflight-v1",mode="READ_ONLY",can_apply=false,
                                authority="NOT_IMPLEMENTED",target_path=target,managed_root=root,target_sid=sid.Value,
                                filesystem="NTFS",identity=ident,root_identity=rootIdentity,sha256=hash,before_acl_digest=Sha(Encoding.UTF8.GetBytes(sddl)),
                                security_descriptor_sddl=sddl,target_execute_access=executeCheck,
                                verification_method="READ_ONLY_PINNED_FILE_AND_SECURITY_DESCRIPTOR",
                                limitation="Observation only, not interactive authentication or permission to change ACLs"};
                        } finally { LocalFree(sd); }
                    }
                }
            } finally { foreach(var h in pins) h.Dispose(); }
        }
        internal static object RootInfo(string path) {
            string root=Path.GetFullPath(path).TrimEnd('\\');
            if(root.StartsWith(@"\\")||root==Path.GetPathRoot(root).TrimEnd('\\')||root.IndexOf(':',2)>=0)
                throw new InvalidOperationException("MANAGED_LOCAL_ROOT_REQUIRED");
            var drive=new DriveInfo(Path.GetPathRoot(root));
            if(drive.DriveType!=DriveType.Fixed||drive.DriveFormat!="NTFS") throw new InvalidOperationException("LOCAL_NTFS_REQUIRED");
            var pins=new List<SafeFileHandle>();
            try {
                for(var dir=new DirectoryInfo(root);dir!=null;dir=dir.Parent) pins.Add(Pin(dir.FullName,true));
                return new {schema_version="native-control-root-v1",can_apply=false,path=root,identity=Identity(pins[0])};
            } finally { foreach(var pin in pins) pin.Dispose(); }
        }
        public static int Main(string[] args) {
            Console.OutputEncoding=new UTF8Encoding(false); var serializer=new JavaScriptSerializer();
            try {
                object result;
                if(args.Length==1&&args[0]=="--capabilities") result=Capabilities();
                else if(args.Length==2&&args[0]=="--root-info") result=RootInfo(args[1]);
                else if(args.Length==4&&args[0]=="--preflight") result=Inspect(args[1],args[2],args[3]);
                else throw new InvalidOperationException("OPERATION_DENIED_NO_OS_AUTHORITY");
                Console.WriteLine(serializer.Serialize(result)); return 0;
            } catch(Exception e) {
                Console.WriteLine(serializer.Serialize(new {schema_version="native-control-preflight-v1",mode="READ_ONLY",
                    can_apply=false,status="DENIED",reason=e.Message,error_type=e.GetType().Name})); return 4;
            }
        }
    }
}
