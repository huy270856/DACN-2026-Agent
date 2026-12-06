// Readonly metadata scope checks. No service ACL grant exists on mutable cases.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Dacn.Control {
    static class CaseRootAccess {
        [StructLayout(LayoutKind.Sequential)] struct Info {
            public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
            public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle file,out Info info);
        static SafeFileHandle Pin(string path,bool directory,bool write) {
            if(write) throw new InvalidOperationException("CASE_SERVICE_ACL_GRANT_REMOVED");
            var file=CreateFile(path,0x20000,1,IntPtr.Zero,3,0x00200000U|(directory?0x02000000U:0),IntPtr.Zero);
            if(file.IsInvalid) { file.Dispose(); throw new Win32Exception(); }
            Info info;
            if(!GetFileInformationByHandle(file,out info)||(info.Attributes&0x400)!=0||directory!=((info.Attributes&0x10)!=0)||(!directory&&info.Links!=1)) {
                file.Dispose(); throw new InvalidOperationException("CASE_ROOT_PIN_DENIED");
            }
            return file;
        }
        internal static void CheckSingleLinkReadonly(string path) { using(var pin=Pin(path,false,false)) {} }
    }
}
