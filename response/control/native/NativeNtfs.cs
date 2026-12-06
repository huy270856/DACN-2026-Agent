// Shared NTFS descriptor/handle primitives. No approval/authentication policy here.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace Dacn.Control {
    static class NativeAclPolicy {
        const AccessControlSections Sections=AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access;
        internal static string Normalize(string sddl) {
            var sd=new RawSecurityDescriptor(sddl);
            if(sd.DiscretionaryAcl==null||(sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0)
                throw new InvalidOperationException("NULL_DACL_DENIED");
            var common=new CommonSecurityDescriptor(false,false,sddl);
            if(!common.IsDiscretionaryAclCanonical) throw new InvalidOperationException("NONCANONICAL_DACL_DENIED");
            return sd.GetSddlForm(Sections);
        }
        internal static string Block(string before,string sid) {
            var sd=new RawSecurityDescriptor(Normalize(before)); var target=new SecurityIdentifier(sid);
            foreach(GenericAce ace in sd.DiscretionaryAcl) {
                var qualified=ace as QualifiedAce;
                if(qualified!=null&&qualified.AceQualifier==AceQualifier.AccessDenied&&qualified.SecurityIdentifier.Equals(target))
                    throw new InvalidOperationException("PREEXISTING_TARGET_DENY_AMBIGUOUS");
            }
            // FileSecurity.AddAccessRule reorders unrelated explicit allows.
            // Insert our one explicit deny and retain every other ACE byte/order.
            var acl=new RawAcl(sd.DiscretionaryAcl.Revision,sd.DiscretionaryAcl.Count+1);
            acl.InsertAce(0,new CommonAce(AceFlags.None,AceQualifier.AccessDenied,0x20,target,false,null));
            for(int i=0;i<sd.DiscretionaryAcl.Count;i++) acl.InsertAce(i+1,sd.DiscretionaryAcl[i]);
            sd.DiscretionaryAcl=acl; return Normalize(sd.GetSddlForm(Sections));
        }
        internal static string Restore(string current,string before,string blocked,string sid) {
            current=Normalize(current); before=Normalize(before); blocked=Normalize(blocked);
            if(current!=blocked||Block(before,sid)!=blocked) throw new InvalidOperationException("ACL_DRIFT_RECOVERY_REQUIRED");
            var sd=new RawSecurityDescriptor(current); var target=new SecurityIdentifier(sid); int count=0,index=-1;
            for(int i=0;i<sd.DiscretionaryAcl.Count;i++) {
                var ace=sd.DiscretionaryAcl[i] as QualifiedAce;
                if(ace!=null&&ace.SecurityIdentifier.Equals(target)&&ace.AceQualifier==AceQualifier.AccessDenied) {
                    var common=ace as CommonAce;
                    if(common==null||common.IsCallback||common.AccessMask!=0x20||common.AceFlags!=AceFlags.None)
                        throw new InvalidOperationException("OWNED_ACE_AMBIGUOUS_RECOVERY_REQUIRED");
                    count++; index=i;
                }
            }
            if(count!=1) throw new InvalidOperationException("OWNED_ACE_AMBIGUOUS_RECOVERY_REQUIRED");
            var acl=new RawAcl(sd.DiscretionaryAcl.Revision,sd.DiscretionaryAcl.Count-1);
            for(int i=0;i<sd.DiscretionaryAcl.Count;i++) if(i!=index) acl.InsertAce(acl.Count,sd.DiscretionaryAcl[i]);
            sd.DiscretionaryAcl=acl; string result=Normalize(sd.GetSddlForm(Sections));
            if(result!=before) throw new InvalidOperationException("RESTORE_WOULD_CHANGE_UNOWNED_ACL");
            return result;
        }
        internal static string Digest(string sddl) {
            using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Normalize(sddl)))).Replace("-","").ToLowerInvariant();
        }
    }

    sealed class PinnedNativeTarget : IDisposable {
        [StructLayout(LayoutKind.Sequential)] struct Info {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
            public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)] struct Mapping { public uint Read,Write,Execute,All; }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file,out Info info);
        [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle file,int type,uint flags,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
        [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(SafeFileHandle file,int type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
        [DllImport("advapi32.dll")] static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr dacl,out bool defaulted);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool AccessCheck(IntPtr sd,IntPtr token,uint desired,ref Mapping mapping,IntPtr privileges,ref uint size,out uint granted,[MarshalAs(UnmanagedType.Bool)]out bool allowed);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
        readonly List<SafeFileHandle> parents=new List<SafeFileHandle>();
        readonly FileStream file;
        internal readonly uint Volume;
        internal readonly ulong VolumeSerial64;
        internal readonly ulong FileId;
        internal readonly string Sha256;
        static SafeFileHandle Pin(string path,bool directory) {
            var handle=CreateFile(path,directory?0x20000U:0x80060000U,1,IntPtr.Zero,3,0x00200000U|(directory?0x02000000U:0),IntPtr.Zero);
            if(handle.IsInvalid) { handle.Dispose(); throw new Win32Exception(); }
            Info info;
            if(!GetFileInformationByHandle(handle,out info)||(info.Attributes&0x400)!=0||directory!=((info.Attributes&0x10)!=0)) {
                handle.Dispose(); throw new InvalidOperationException("PINNED_REPARSE_OR_KIND_DENIED");
            }
            return handle;
        }
        internal PinnedNativeTarget(Dictionary<string,object> root,Dictionary<string,object> bound) {
            string managed=Path.GetFullPath((string)root["path"]).TrimEnd('\\'),path=Path.GetFullPath((string)bound["target_path"]);
            if(path.StartsWith(@"\\")||managed.StartsWith(@"\\")||path.IndexOf(':',2)>=0||!path.StartsWith(managed+"\\",StringComparison.OrdinalIgnoreCase)||
                managed==Path.GetPathRoot(managed).TrimEnd('\\')) throw new InvalidOperationException("REGISTERED_LOCAL_TARGET_REQUIRED");
            foreach(string protectedRoot in new[]{Environment.GetFolderPath(Environment.SpecialFolder.Windows),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)})
                if(!String.IsNullOrEmpty(protectedRoot)&&(managed.Equals(protectedRoot,StringComparison.OrdinalIgnoreCase)||managed.StartsWith(protectedRoot+"\\",StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("PROTECTED_ROOT_DENIED");
            try {
                for(var parent=new DirectoryInfo(Path.GetDirectoryName(path));parent!=null;parent=parent.Parent) parents.Add(Pin(parent.FullName,true));
                var drive=new DriveInfo(Path.GetPathRoot(managed));
                if(drive.DriveType!=DriveType.Fixed||drive.DriveFormat!="NTFS") throw new InvalidOperationException("LOCAL_NTFS_REQUIRED");
                using(var rootHandle=Pin(managed,true)) {
                    Info ri; if(!GetFileInformationByHandle(rootHandle,out ri)||ri.Volume!=Convert.ToUInt32(root["volume_id"])||
                        (((ulong)ri.IndexHigh<<32)|ri.IndexLow)!=Convert.ToUInt64(root["file_id"])) throw new InvalidOperationException("REGISTERED_ROOT_ID_CHANGED");
                }
                var handle=Pin(path,false);
                try {
                    Info info; if(!GetFileInformationByHandle(handle,out info)||info.Links!=1||info.SizeHigh!=0||info.SizeLow>8*1024*1024)
                        throw new InvalidOperationException("TARGET_LINK_OR_SIZE_DENIED");
                    Volume=info.Volume; FileId=((ulong)info.IndexHigh<<32)|info.IndexLow;
                    VolumeSerial64=Preflight.VolumeSerial64(handle);
                    var identity=(Dictionary<string,object>)bound["identity"];
                    if(Volume!=Convert.ToUInt32(identity["volume_id"])||FileId!=Convert.ToUInt64(identity["file_id"])) throw new InvalidOperationException("TARGET_FILE_ID_CHANGED");
                    file=new FileStream(handle,FileAccess.Read); Sha256=Hash();
                    if(Sha256!=(string)bound["sha256"]) throw new InvalidOperationException("TARGET_SHA256_CHANGED");
                } catch { handle.Dispose(); throw; }
            } catch { Dispose(); throw; }
        }
        internal string Hash() {
            file.Position=0;
            using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(file)).Replace("-","").ToLowerInvariant();
        }
        internal byte[] Descriptor() {
            IntPtr owner,group,dacl,sacl,sd;
            uint error=GetSecurityInfo(file.SafeFileHandle,1,7,out owner,out group,out dacl,out sacl,out sd);
            if(error!=0) throw new Win32Exception((int)error);
            try {
                uint size=GetSecurityDescriptorLength(sd); if(size==0||size>65536) throw new InvalidOperationException("DESCRIPTOR_BUDGET");
                byte[] bytes=new byte[size]; Marshal.Copy(sd,bytes,0,bytes.Length); return bytes;
            } finally { LocalFree(sd); }
        }
        internal string Sddl() { return new RawSecurityDescriptor(Descriptor(),0).GetSddlForm(AccessControlSections.Owner|AccessControlSections.Group|AccessControlSections.Access); }
        internal bool CanTargetExecute(IntPtr targetToken) {
            byte[] descriptor=Descriptor(); var pin=GCHandle.Alloc(descriptor,GCHandleType.Pinned);
            IntPtr privileges=Marshal.AllocHGlobal(4096);
            try {
                uint bytes=4096,granted; bool allowed; var mapping=new Mapping{Read=0x120089,Write=0x120116,Execute=0x1200a0,All=0x1f01ff};
                if(!AccessCheck(pin.AddrOfPinnedObject(),targetToken,0x20,ref mapping,privileges,ref bytes,out granted,out allowed)) throw new Win32Exception();
                return allowed;
            } finally { pin.Free(); Marshal.FreeHGlobal(privileges); }
        }
        internal void SetDacl(string sddl) {
            var sd=new RawSecurityDescriptor(NativeAclPolicy.Normalize(sddl)); byte[] bytes=new byte[sd.BinaryLength]; sd.GetBinaryForm(bytes,0);
            var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
            try {
                bool present,defaulted; IntPtr acl;
                if(!GetSecurityDescriptorDacl(pin.AddrOfPinnedObject(),out present,out acl,out defaulted)||!present||acl==IntPtr.Zero) throw new InvalidOperationException("NULL_DACL_DENIED");
                uint flags=4|((sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0?0x80000000U:0x20000000U);
                uint error=SetSecurityInfo(file.SafeFileHandle,1,flags,IntPtr.Zero,IntPtr.Zero,acl,IntPtr.Zero);
                if(error!=0) throw new Win32Exception((int)error);
            } finally { pin.Free(); }
        }
        public void Dispose() { if(file!=null) file.Dispose(); foreach(var parent in parents) parent.Dispose(); parents.Clear(); }
    }

}

