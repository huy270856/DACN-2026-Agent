using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;

namespace Dacn.Control {
    static class NativeCredentials {
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct PromptInfo {
            public int Size; public IntPtr Parent; public string Message,Caption; public IntPtr Banner;
        }
        [DllImport("credui.dll",CharSet=CharSet.Unicode)] static extern uint CredUIPromptForWindowsCredentials(
            ref PromptInfo info,uint error,ref uint package,IntPtr input,uint inputSize,out IntPtr output,out uint outputSize,ref bool save,uint flags);
        [DllImport("credui.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CredUnPackAuthenticationBuffer(
            uint flags,IntPtr auth,uint bytes,IntPtr user,ref uint userChars,IntPtr domain,ref uint domainChars,IntPtr password,ref uint passwordChars);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LogonUser(
            string user,string domain,IntPtr password,uint type,uint provider,out IntPtr token);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("ole32.dll")] static extern void CoTaskMemFree(IntPtr memory);
        static void Wipe(IntPtr address,int bytes) { if(address!=IntPtr.Zero) for(int i=0;i<bytes;i++) Marshal.WriteByte(address,i,0); }

        internal sealed class VerifiedIdentity {
            internal readonly string Sid;
            private VerifiedIdentity(string sid) { Sid=sid; }
            internal static VerifiedIdentity ValidatePacked(byte[] packed,string expectedSid) {
                IntPtr input=Marshal.AllocHGlobal(packed.Length),user=IntPtr.Zero,domain=IntPtr.Zero,password=IntPtr.Zero,token=IntPtr.Zero;
                uint un=0,dn=0,pn=0; int passwordBytes=0;
                try {
                    Marshal.Copy(packed,0,input,packed.Length);
                    CredUnPackAuthenticationBuffer(0,input,(uint)packed.Length,IntPtr.Zero,ref un,IntPtr.Zero,ref dn,IntPtr.Zero,ref pn);
                    if(un==0||un>1024||dn>1024||pn==0||pn>2048) throw new InvalidOperationException("NATIVE_CREDENTIAL_BUFFER_DENIED");
                    passwordBytes=(int)pn*2;
                    user=Marshal.AllocHGlobal((int)un*2); domain=Marshal.AllocHGlobal((int)Math.Max(dn,1)*2); password=Marshal.AllocHGlobal(passwordBytes);
                    if(!CredUnPackAuthenticationBuffer(0,input,(uint)packed.Length,user,ref un,domain,ref dn,password,ref pn))
                        throw new InvalidOperationException("NATIVE_CREDENTIAL_UNPACK_DENIED");
                    // Password stays unmanaged in this native process; no managed
                    // password string, Python frame, browser, DB, argv or log.
                    string username=Marshal.PtrToStringUni(user),domainName=Marshal.PtrToStringUni(domain);
                    if(!LogonUser(username,String.IsNullOrEmpty(domainName)?null:domainName,password,2,0,out token))
                        throw new InvalidOperationException("WINDOWS_REAUTHENTICATION_FAILED");
                    using(var identity=new WindowsIdentity(token)) {
                        if(identity.User.Value!=expectedSid) throw new InvalidOperationException("AUTHENTICATED_SID_MISMATCH");
                        return new VerifiedIdentity(identity.User.Value);
                    }
                } finally {
                    Wipe(input,packed.Length); Marshal.FreeHGlobal(input); Array.Clear(packed,0,packed.Length);
                    if(user!=IntPtr.Zero) Marshal.FreeHGlobal(user); if(domain!=IntPtr.Zero) Marshal.FreeHGlobal(domain);
                    if(password!=IntPtr.Zero) { Wipe(password,passwordBytes); Marshal.FreeHGlobal(password); }
                    if(token!=IntPtr.Zero) CloseHandle(token);
                }
            }
        }
        internal static byte[] Prompt(string canonicalDisplay) {
            var info=new PromptInfo{Size=Marshal.SizeOf(typeof(PromptInfo)),Parent=IntPtr.Zero,
                Message=canonicalDisplay,Caption="DACN Control — xác nhận đúng hành động",Banner=IntPtr.Zero};
            uint package=0,size; bool save=false; IntPtr blob;
            uint code=CredUIPromptForWindowsCredentials(ref info,0,ref package,IntPtr.Zero,0,out blob,out size,ref save,1);
            if(code!=0) throw new InvalidOperationException(code==1223?"NATIVE_APPROVAL_CANCELLED":"NATIVE_CREDENTIAL_UI_FAILED");
            try {
                if(size==0||size>16384) throw new InvalidOperationException("NATIVE_CREDENTIAL_BUFFER_DENIED");
                byte[] bytes=new byte[size]; Marshal.Copy(blob,bytes,0,(int)size); return bytes;
            } finally { Wipe(blob,(int)size); CoTaskMemFree(blob); }
        }
        static byte[] ReadSecret(Stream stream) {
            byte[] head=new byte[4]; int offset=0;
            while(offset<4) { int n=stream.Read(head,offset,4-offset); if(n==0) throw new EndOfStreamException(); offset+=n; }
            int length=BitConverter.ToInt32(head,0);
            if(length<1||length>16384) throw new InvalidOperationException("NATIVE_CREDENTIAL_BUFFER_DENIED");
            byte[] body=new byte[length]; offset=0;
            try {
                while(offset<length) { int n=stream.Read(body,offset,length-offset); if(n==0) throw new EndOfStreamException(); offset+=n; }
                return body; // Ownership transfers to ValidatePacked, which clears it.
            } catch { Array.Clear(body,0,body.Length); throw; }
        }
        internal static byte[] ReadSecretBounded(Stream stream) {
            var task=Task.Factory.StartNew(delegate { return ReadSecret(stream); });
            if(!task.Wait(5000)) { Framing.Cancel(stream); throw new System.TimeoutException("CREDENTIAL_CHANNEL_TIMEOUT"); }
            return task.Result;
        }
        internal static void WriteSecretBounded(Stream stream,byte[] secret) {
            try {
                var task=Task.Factory.StartNew(delegate {
                    byte[] count=BitConverter.GetBytes(secret.Length); stream.Write(count,0,4);
                    stream.Write(secret,0,secret.Length); stream.Flush();
                });
                if(!task.Wait(5000)) { Framing.Cancel(stream); throw new System.TimeoutException("CREDENTIAL_CHANNEL_TIMEOUT"); }
            } finally { Array.Clear(secret,0,secret.Length); }
        }
    }
}
