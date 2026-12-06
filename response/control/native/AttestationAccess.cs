// Installed service grants the operator QUERY metadata, never VM_READ, token
// duplicate/impersonate/adjust, key access or authority over the process.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Dacn.Control {
    static class AttestationAccess {
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint rights,out IntPtr token);
        [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,int type,uint flags,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
        [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(IntPtr handle,int type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
        [DllImport("advapi32.dll")] static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr acl,out bool defaulted);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
        internal static string Plan(string sddl,string sid,int mask) {
            if(mask!=0x1000&&mask!=8) throw new InvalidOperationException("QUERY_ONLY_ATTESTATION_RIGHTS_REQUIRED");
            var descriptor=new RawSecurityDescriptor(sddl); var identity=new SecurityIdentifier(sid);
            if(descriptor.DiscretionaryAcl==null) throw new InvalidOperationException("NULL_PROCESS_DACL_DENIED");
            var acl=new RawAcl(descriptor.DiscretionaryAcl.Revision,descriptor.DiscretionaryAcl.Count+1); bool added=false;
            foreach(GenericAce ace in descriptor.DiscretionaryAcl) {
                var qualified=ace as QualifiedAce;
                if(qualified!=null&&qualified.SecurityIdentifier.Equals(identity)&&qualified.AceQualifier==AceQualifier.AccessDenied)
                    throw new InvalidOperationException("ATTESTATION_QUERY_DENY_REQUIRES_REVIEW");
                if(!added&&(ace.AceFlags&AceFlags.Inherited)!=0) { acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,mask,identity,false,null)); added=true; }
                acl.InsertAce(acl.Count,ace);
            }
            if(!added) acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,mask,identity,false,null));
            descriptor.DiscretionaryAcl=acl; return descriptor.GetSddlForm(AccessControlSections.Access);
        }
        static void Grant(IntPtr handle,string sid,int mask) {
            IntPtr owner,group,dacl,sacl,sd; uint error=GetSecurityInfo(handle,6,4,out owner,out group,out dacl,out sacl,out sd);
            if(error!=0) throw new Win32Exception((int)error);
            byte[] output;
            try {
                uint count=GetSecurityDescriptorLength(sd); if(count==0||count>65536) throw new InvalidOperationException("PROCESS_DACL_BUDGET");
                byte[] raw=new byte[count]; Marshal.Copy(sd,raw,0,raw.Length);
                var descriptor=new RawSecurityDescriptor(Plan(new RawSecurityDescriptor(raw,0).GetSddlForm(AccessControlSections.Access),sid,mask));
                output=new byte[descriptor.BinaryLength]; descriptor.GetBinaryForm(output,0);
            } finally { LocalFree(sd); }
            var pin=GCHandle.Alloc(output,GCHandleType.Pinned);
            try {
                bool present,defaulted; IntPtr acl;
                if(!GetSecurityDescriptorDacl(pin.AddrOfPinnedObject(),out present,out acl,out defaulted)||!present||acl==IntPtr.Zero) throw new InvalidOperationException("NULL_PROCESS_DACL_DENIED");
                error=SetSecurityInfo(handle,6,4,IntPtr.Zero,IntPtr.Zero,acl,IntPtr.Zero);
                if(error!=0) throw new Win32Exception((int)error);
            } finally { pin.Free(); }
        }
        internal static void EnableInstalledOperatorQuery(string operatorSid) {
            Grant(GetCurrentProcess(),operatorSid,0x1000);
            IntPtr token; if(!OpenProcessToken(GetCurrentProcess(),0x60008,out token)) throw new Win32Exception();
            try { Grant(token,operatorSid,8); } finally { CloseHandle(token); }
        }
    }
}
