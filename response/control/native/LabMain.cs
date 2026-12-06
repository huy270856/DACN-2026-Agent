// Academic same-user lab only. No service, credentials, LLM, launch or key custody.
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Dacn.Control {
    static class LabMain {
        const int Budget=262144;
        static readonly JavaScriptSerializer Json=new JavaScriptSerializer{MaxJsonLength=Budget,RecursionLimit=40};
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int MessageBox(IntPtr owner,string text,string title,uint flags);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool DuplicateToken(IntPtr token,int level,out IntPtr duplicate);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        internal static string Canonical(object value) {
            var map=value as IDictionary<string,object>;
            if(map!=null) { var keys=new List<string>(map.Keys);keys.Sort(StringComparer.Ordinal);var parts=new List<string>();
                foreach(var key in keys)parts.Add(Canonical(key)+":"+Canonical(map[key]));return "{"+String.Join(",",parts)+"}"; }
            var list=value as IList;
            if(list!=null) { var parts=new List<string>();foreach(var item in list)parts.Add(Canonical(item));return "["+String.Join(",",parts)+"]"; }
            var text=value as string;
            if(text!=null) {
                var escaped=new StringBuilder("\"");
                foreach(char c in text) {
                    switch(c) {
                        case '\"':escaped.Append("\\\"");break;case '\\':escaped.Append("\\\\");break;
                        case '\b':escaped.Append("\\b");break;case '\f':escaped.Append("\\f");break;
                        case '\n':escaped.Append("\\n");break;case '\r':escaped.Append("\\r");break;case '\t':escaped.Append("\\t");break;
                        default:if(c<32)escaped.Append("\\u"+((int)c).ToString("x4"));else escaped.Append(c);break;
                    }
                }
                return escaped.Append('"').ToString();
            }
            return Json.Serialize(value);
        }
        internal static string Digest(object value) { using(var hash=SHA256.Create())return BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(Canonical(value)))).Replace("-","").ToLowerInvariant(); }
        static Dictionary<string,object> Map(object value) { var map=value as Dictionary<string,object>;if(map==null)throw new InvalidOperationException("LAB_OBJECT_REQUIRED");return map; }
        static Dictionary<string,object> AsMap(object value) { return Json.Deserialize<Dictionary<string,object>>(Json.Serialize(value)); }
        internal static void Fields(Dictionary<string,object> value,params string[] names) {
            if(value.Count!=names.Length)throw new InvalidOperationException("LAB_UNEXPECTED_FIELDS");
            foreach(string name in names)if(!value.ContainsKey(name))throw new InvalidOperationException("LAB_FIELD_MISSING");
        }
        static byte[] Exact(Stream stream,int size) {
            var body=new byte[size];int offset=0,n;
            while(offset<size) { n=stream.Read(body,offset,size-offset);if(n==0)throw new EndOfStreamException("LAB_CHANNEL_EOF");offset+=n; }return body;
        }
        static Dictionary<string,object> Read(int seconds) {
            var stream=Console.OpenStandardInput();
            var task=Task.Factory.StartNew(delegate {
                int size=BitConverter.ToInt32(Exact(stream,4),0);
                if(size<2||size>Budget)throw new InvalidOperationException("LAB_FRAME_BUDGET");
                return Json.Deserialize<Dictionary<string,object>>(new UTF8Encoding(false,true).GetString(Exact(stream,size)));
            });
            if(!task.Wait(seconds*1000))throw new TimeoutException("LAB_CHANNEL_TIMEOUT");return task.Result;
        }
        static void Write(object value) {
            byte[] body=Encoding.UTF8.GetBytes(Json.Serialize(value));if(body.Length>Budget)throw new InvalidOperationException("LAB_FRAME_BUDGET");
            var output=Console.OpenStandardOutput();byte[] prefix=BitConverter.GetBytes(body.Length);output.Write(prefix,0,4);output.Write(body,0,body.Length);output.Flush();
        }
        internal static bool IsVm() {
            using(var key=Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS")) {
                string text=key==null?"":Convert.ToString(key.GetValue("SystemManufacturer"))+" "+Convert.ToString(key.GetValue("SystemProductName"));
                text=text.ToLowerInvariant();return text.Contains("virtualbox")||text.Contains("vmware")||text.Contains("qemu")||text.Contains("virtual machine")||text.Contains("kvm");
            }
        }
        static string Sid() { using(var identity=WindowsIdentity.GetCurrent())return identity.User.Value; }
        static string Owner(string path,bool directory) {
            FileSystemSecurity security=directory?(FileSystemSecurity)Directory.GetAccessControl(path):File.GetAccessControl(path);
            return security.GetOwner(typeof(SecurityIdentifier)).Value;
        }
        static Dictionary<string,object> Root(Dictionary<string,object> registration) {
            Fields(registration,"schema_version","mode","machine_name","root","operator_sid","benign_files","source_manifest_sha256");
            if((string)registration["schema_version"]!="control-lab-registration-v1"||(string)registration["mode"]!="VM_BENIGN_ONLY"||
                (string)registration["machine_name"]!=Environment.MachineName||(string)registration["operator_sid"]!=Sid()||!IsVm())
                throw new InvalidOperationException("REGISTERED_SAME_USER_VM_REQUIRED");
            using(var current=WindowsIdentity.GetCurrent())if(new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))throw new InvalidOperationException("ORDINARY_LAB_OPERATOR_REQUIRED_NO_ELEVATION");
            var root=Map(registration["root"]);Fields(root,"root_id","path","volume_id","file_id","volume_serial_64");
            string path=Path.GetFullPath((string)root["path"]).TrimEnd('\\');
            foreach(string denied in new[]{Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),Environment.GetFolderPath(Environment.SpecialFolder.Windows),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)}) {
                if(!String.IsNullOrEmpty(denied)&&(path.Equals(denied,StringComparison.OrdinalIgnoreCase)||denied.StartsWith(path+"\\",StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("BROAD_LAB_ROOT_DENIED");
            }
            string image=Process.GetCurrentProcess().MainModule.FileName;
            if(image.StartsWith(path+"\\",StringComparison.OrdinalIgnoreCase)||Owner(path,true)!=Sid())throw new InvalidOperationException("OWNED_LAB_ROOT_AND_OUTSIDE_HELPER_REQUIRED");
            var actual=Map(AsMap(Preflight.RootInfo(path))["identity"]);
            if(Convert.ToUInt64(actual["volume_id"])!=Convert.ToUInt64(root["volume_id"])||Convert.ToUInt64(actual["volume_serial_64"])!=Convert.ToUInt64(root["volume_serial_64"])||Convert.ToUInt64(actual["file_id"])!=Convert.ToUInt64(root["file_id"]))throw new InvalidOperationException("LAB_ROOT_ID_CHANGED");
            return root;
        }
        static Dictionary<string,object> Inspect(Dictionary<string,object> registration,string path) {
            var root=Root(registration);if(Owner(path,false)!=Sid())throw new InvalidOperationException("LAB_TARGET_OWNER_REQUIRED");
            var observed=AsMap(Preflight.Inspect((string)root["path"],path,Sid()));
            var identity=Map(observed["identity"]);bool found=false;
            var files=registration["benign_files"] as object[];
            if(files==null||files.Length<1||files.Length>32)throw new InvalidOperationException("LAB_BENIGN_MANIFEST_REQUIRED");
            foreach(object value in files) {
                var entry=Map(value);Fields(entry,"relative_path","sha256","volume_id","file_id");
                string relative=(string)entry["relative_path"];
                if(Path.IsPathRooted(relative)||relative.IndexOf(':')>=0||relative.Contains(".."))throw new InvalidOperationException("LAB_MANIFEST_PATH_DENIED");
                if(Path.GetFullPath(Path.Combine((string)root["path"],relative)).Equals(path,StringComparison.OrdinalIgnoreCase)&&
                    (string)entry["sha256"]==(string)observed["sha256"]&&Convert.ToUInt64(entry["volume_id"])==Convert.ToUInt64(identity["volume_serial_64"])&&
                    Convert.ToUInt64(entry["file_id"])==Convert.ToUInt64(identity["file_id"]))found=true;
            }
            if(!found)throw new InvalidOperationException("TARGET_NOT_IN_REGISTERED_BENIGN_MANIFEST");return observed;
        }
        static object Registration(Dictionary<string,object> request) {
            Fields(request,"root_path","benign_manifest","source_manifest_sha256");
            if(!IsVm())throw new InvalidOperationException("REGISTERED_SAME_USER_VM_REQUIRED");
            string path=Path.GetFullPath((string)request["root_path"]);
            var info=Map(AsMap(Preflight.RootInfo(path))["identity"]);
            var root=new Dictionary<string,object>{{"root_id","ROOT-"+Guid.NewGuid().ToString("N")},{"path",path},
                {"volume_id",info["volume_id"]},{"volume_serial_64",info["volume_serial_64"]},{"file_id",info["file_id"]}};
            var manifest=Map(request["benign_manifest"]);Fields(manifest,"schema_version","files");
            if((string)manifest["schema_version"]!="dacn-benign-lab-manifest-v1")throw new InvalidOperationException("BENIGN_BUILD_MANIFEST_REQUIRED");
            var entries=manifest["files"] as object[];
            if(entries==null||entries.Length<1||entries.Length>32)throw new InvalidOperationException("LAB_MANIFEST_BUDGET");
            var registration=new Dictionary<string,object>{{"schema_version","control-lab-registration-v1"},{"mode","VM_BENIGN_ONLY"},
                {"machine_name",Environment.MachineName},{"operator_sid",Sid()},{"root",root},{"benign_files",new object[0]},
                {"source_manifest_sha256",request["source_manifest_sha256"]}};
            Root(registration);var files=new List<object>();
            foreach(object value in entries) {
                var entry=Map(value);Fields(entry,"relative_path","sha256");string relative=(string)entry["relative_path"];
                if(Path.IsPathRooted(relative)||relative.Contains("..")||relative.Contains(":"))throw new InvalidOperationException("LAB_MANIFEST_PATH_DENIED");
                string target=Path.GetFullPath(Path.Combine(path,relative));
                if(Owner(target,false)!=Sid())throw new InvalidOperationException("LAB_TARGET_OWNER_REQUIRED");
                var observed=AsMap(Preflight.Inspect(path,target,Sid()));var identity=Map(observed["identity"]);
                if((string)entry["sha256"]!=(string)observed["sha256"])throw new InvalidOperationException("LAB_BENIGN_SHA_MISMATCH");
                files.Add(new Dictionary<string,object>{{"relative_path",relative},{"sha256",observed["sha256"]},{"volume_id",identity["volume_serial_64"]},{"file_id",identity["file_id"]}});
            }
            registration["benign_files"]=files.ToArray();return registration;
        }
        internal static void Fresh(Dictionary<string,object> operation) {
            Fields(operation,"schema_version","action_id","case_id","expected_revision","action","target_ref","identity","target_sid",
                "native_plan","restores_receipt_id","expires_at","nonce","policy_version");
            if((string)operation["schema_version"]!="control-lab-operation-v1"||(string)operation["policy_version"]!="manual-benign-lab-actions-v1")
                throw new InvalidOperationException("LAB_POLICY_CONTRACT_REQUIRED");
            DateTime expires=DateTime.Parse((string)operation["expires_at"],null,System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime();
            if(expires<=DateTime.UtcNow)throw new InvalidOperationException("LAB_APPROVAL_EXPIRED");
            if((string)operation["action"]!="BLOCK_FILE_EXECUTION"&&(string)operation["action"]!="ROLLBACK_BLOCK_EXECUTION")throw new InvalidOperationException("LAB_D4_ACTION_DENIED");
        }
        internal static void AssertIdentity(Dictionary<string,object> op,Dictionary<string,object> registration,Dictionary<string,object> observed,string currentSid) {
            var approved=Map(op["identity"]);var actual=Map(observed["identity"]);var root=Map(registration["root"]);
            if((string)op["target_sid"]!=currentSid||(string)approved["target_sid"]!=currentSid||
                (string)approved["root_id"]!=(string)root["root_id"]||
                Convert.ToUInt64(actual["volume_serial_64"])!=Convert.ToUInt64(approved["volume_id"])||
                Convert.ToUInt64(actual["file_id"])!=Convert.ToUInt64(approved["file_id"])||
                (string)observed["sha256"]!=(string)approved["sha256"]||
                !String.Equals((string)observed["target_path"],(string)approved["path"],StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("LAB_APPROVED_IDENTITY_CHANGED");
        }
        static object Session(Dictionary<string,object> first) {
            Fields(first,"schema_version","registration","operation","operation_digest");
            if((string)first["schema_version"]!="control-lab-session-v1")throw new InvalidOperationException("LAB_CONTRACT_REQUIRED");
            var registration=Map(first["registration"]);var op=Map(first["operation"]);string digest=Digest(op);
            if(digest!=(string)first["operation_digest"])throw new InvalidOperationException("LAB_DIGEST_MISMATCH");
            Fresh(op);string path=(string)Map(op["identity"])["path"];
            var observed=Inspect(registration,path);var plan=Map(op["native_plan"]);
            AssertIdentity(op,registration,observed,Sid());
            if((string)observed["security_descriptor_sddl"]!=(string)plan["before_sddl"])throw new InvalidOperationException("LAB_TARGET_OR_ACL_CHANGED");
            string before=NativeAclPolicy.Normalize((string)plan["before_sddl"]),after;
            if((string)op["action"]=="BLOCK_FILE_EXECUTION")after=NativeAclPolicy.Block(before,Sid());
            else after=NativeAclPolicy.Restore(before,(string)plan["restore_before_sddl"],(string)plan["restore_blocked_sddl"],Sid());
            if(after!=(string)plan["after_sddl"])throw new InvalidOperationException("LAB_PLAN_MISMATCH");
            string message="LAB_REAL — cùng tài khoản, chỉ VM lành tính. Không xác thực lại đăng nhập.\n\n"+
                "Action: "+op["action"]+"\nCase: "+op["case_id"]+"\nPath: "+path+"\nSHA-256: "+Map(op["identity"])["sha256"]+
                "\nTarget SID: "+Sid()+"\nRevision: "+op["expected_revision"]+"\nOperation digest: "+digest+
                "\n\nChặn thêm đúng ACE deny execute; khôi phục chỉ ACE của lần chặn. Chủ file vẫn có thể tự sửa quyền. Tiếp tục?";
            if(MessageBox(IntPtr.Zero,message,"DACN — xác nhận thao tác LAB_REAL",0x124)!=6)return new {schema_version="control-lab-result-v1",status="CANCELLED",operation_digest=digest};
            Fresh(op);Write(new {schema_version="control-lab-ready-v1",status="CONFIRMED_READY",operation_digest=digest,operator_sid=Sid(),method="NATIVE_SAME_USER_CONFIRMATION"});
            var apply=Read(30);Fields(apply,"schema_version","operation_digest","intent_id");
            if((string)apply["schema_version"]!="control-lab-apply-v1"||(string)apply["operation_digest"]!=digest||
                !System.Text.RegularExpressions.Regex.IsMatch(Convert.ToString(apply["intent_id"]),@"\ALINT-[a-f0-9]{32}\z"))throw new InvalidOperationException("LAB_DURABLE_APPLY_BINDING_REQUIRED");
            Fresh(op);var root=Root(registration);
            AssertIdentity(op,registration,observed,Sid());
            // Re-open/pin the exact target after confirmation; no handles or authority
            // arrive from browser/Python. Identity, hash, ACL are checked again.
            using(var target=new PinnedNativeTarget(root,observed))using(var current=WindowsIdentity.GetCurrent()) {
                IntPtr token;if(!DuplicateToken(current.Token,2,out token))throw new Win32Exception();
                try {
                    if(target.VolumeSerial64!=Convert.ToUInt64(Map(op["identity"])["volume_id"])||target.FileId!=Convert.ToUInt64(Map(op["identity"])["file_id"])||target.Sha256!=(string)Map(op["identity"])["sha256"]||NativeAclPolicy.Normalize(target.Sddl())!=before)throw new InvalidOperationException("LAB_TARGET_CHANGED_BEFORE_EFFECT");
                    if((string)op["action"]=="BLOCK_FILE_EXECUTION"&&!target.CanTargetExecute(token))throw new InvalidOperationException("TARGET_EXECUTION_ALREADY_DENIED");
                    Fresh(op);target.SetDacl(after);
                    string readback=NativeAclPolicy.Normalize(target.Sddl());bool allowed=target.CanTargetExecute(token);
                    if(readback!=after||target.Hash()!=target.Sha256||allowed!=((string)op["action"]=="ROLLBACK_BLOCK_EXECUTION"))throw new InvalidOperationException("LAB_READBACK_RECOVERY_REQUIRED");
                    return new {schema_version="control-lab-result-v1",status="VERIFIED",operation_digest=digest,operator_sid=Sid(),
                        before_sddl=before,after_sddl=readback,before_acl_digest=NativeAclPolicy.Digest(before),after_acl_digest=NativeAclPolicy.Digest(readback),
                        target_execute_allowed=allowed,verification_method="WIN32_ACCESSCHECK_CURRENT_USER_TOKEN"};
                } finally { CloseHandle(token); }
            }
        }
        public static int Main(string[] args) {
            try {
                if(args.Length==1&&args[0]=="--inspect") {
                    var request=Read(5);Fields(request,"registration","target_path","action","restore_before_sddl","restore_blocked_sddl");
                    var observed=Inspect(Map(request["registration"]),(string)request["target_path"]);
                    string before=NativeAclPolicy.Normalize((string)observed["security_descriptor_sddl"]),after;
                    if((string)request["action"]=="BLOCK_FILE_EXECUTION")after=NativeAclPolicy.Block(before,Sid());
                    else if((string)request["action"]=="ROLLBACK_BLOCK_EXECUTION")after=NativeAclPolicy.Restore(before,(string)request["restore_before_sddl"],(string)request["restore_blocked_sddl"],Sid());
                    else if((string)request["action"]=="RECOVERY_READ_ONLY")after=before;
                    else throw new InvalidOperationException("LAB_D4_ACTION_DENIED");
                    observed["planned_after_sddl"]=after;Write(observed);return 0;
                }
                if(args.Length==1&&args[0]=="--session") { Write(Session(Read(5)));return 0; }
                if(args.Length==1&&args[0]=="--register") { Write(Registration(Read(5)));return 0; }
                throw new InvalidOperationException("LAB_OPERATION_DENIED");
            }catch(Exception error){Write(new {schema_version="control-lab-result-v1",status="DENIED_OR_RECOVERY_REQUIRED",reason=error.GetBaseException().Message});return 4;}
        }
    }
}
