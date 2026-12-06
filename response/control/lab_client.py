"""Pinned same-user helper, bounded binary stdio. No credentials or signing keys.

The hash check is development identity checking, not protection from a hostile
process running as the operator. LAB_REAL explicitly excludes that threat model.
"""
import hashlib
import json
import os
from pathlib import Path
import queue
import struct
import subprocess
import threading
from .contract import canonical

MAX_FRAME=262144


def build_lab_helper(directory):
    if os.name!="nt":raise RuntimeError("WINDOWS_REQUIRED")
    compiler=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file():raise RuntimeError("FRAMEWORK_COMPILER_UNAVAILABLE")
    output=Path(directory).resolve();output.mkdir(parents=True,exist_ok=True)
    exe=output/"dacn-lab-helper.exe";native=Path(__file__).parent/"native"
    done=subprocess.run([str(compiler),"/nologo","/optimize+","/main:Dacn.Control.LabMain","/r:System.Web.Extensions.dll","/out:"+str(exe),
                         *[str(native/name) for name in ("Preflight.cs","NativeNtfs.cs","LabMain.cs")]],capture_output=True,text=True,timeout=30,
                        creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if done.returncode:raise RuntimeError("LAB_BUILD_FAILED: "+(done.stdout+done.stderr)[-2000:])
    return LabClient(exe,hashlib.sha256(exe.read_bytes()).hexdigest())


class _Session:
    def __init__(self,exe,mode):
        self.process=subprocess.Popen([str(exe),mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))

    def write(self,body):
        value=canonical(body).encode()
        if len(value)>MAX_FRAME:raise ValueError("LAB_FRAME_BUDGET")
        self.process.stdin.write(struct.pack("<I",len(value))+value);self.process.stdin.flush()

    def read(self,timeout):
        result=queue.Queue(maxsize=1)
        def work():
            try:
                def exact(size):
                    data=bytearray()
                    while len(data)<size:
                        block=self.process.stdout.read(size-len(data))
                        if not block:raise ValueError("LAB_CHANNEL_EOF")
                        data.extend(block)
                    return bytes(data)
                size=struct.unpack("<I",exact(4))[0]
                if not 2<=size<=MAX_FRAME:raise ValueError("LAB_FRAME_BUDGET")
                def unique(pairs):
                    out={}
                    for key,value in pairs:
                        if key in out:raise ValueError("LAB_DUPLICATE_FIELD")
                        out[key]=value
                    return out
                result.put(json.loads(exact(size).decode("utf-8"),object_pairs_hook=unique))
            except Exception as error:result.put(error)
        threading.Thread(target=work,daemon=True,name="lab-helper-read").start()
        try:body=result.get(timeout=timeout)
        except queue.Empty as error:raise TimeoutError("LAB_HELPER_TIMEOUT") from error
        if isinstance(body,Exception):raise body
        if not isinstance(body,dict):raise ValueError("LAB_OBJECT_REQUIRED")
        return body

    def close(self):
        try:self.process.stdin.close()
        except OSError:pass
        try:self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=3)
        self.process.stdout.close()


class LabClient:
    def __init__(self,executable,sha256):self.executable,self.sha256=Path(executable).resolve(),sha256
    def _start(self,mode):
        if hashlib.sha256(self.executable.read_bytes()).hexdigest()!=self.sha256:raise ValueError("LAB_HELPER_IDENTITY_CHANGED")
        return _Session(self.executable,mode)
    def inspect(self,registration,path,action,restore=None):
        session=self._start("--inspect")
        try:
            session.write({"registration":registration,"target_path":path,"action":action,
                "restore_before_sddl":restore["before_sddl"] if restore else None,"restore_blocked_sddl":restore["after_sddl"] if restore else None})
            body=session.read(8)
            if body.get("schema_version")!="native-control-preflight-v1":raise ValueError("LAB_PREFLIGHT_DENIED: "+str(body.get("reason")))
            return body
        finally:session.close()
    def confirm(self,registration,operation,digest):
        session=self._start("--session")
        try:
            session.write({"schema_version":"control-lab-session-v1","registration":registration,"operation":operation,"operation_digest":digest})
            ready=session.read(130)
            if ready.get("schema_version")!="control-lab-ready-v1" or ready.get("status")!="CONFIRMED_READY":raise ValueError("LAB_CONFIRMATION_CANCELLED_OR_DENIED")
            return session,ready
        except BaseException:session.close();raise
    def register(self,path,manifest,manifest_sha256):
        session=self._start("--register")
        try:
            session.write({'root_path':str(path),'benign_manifest':manifest,'source_manifest_sha256':manifest_sha256})
            result=session.read(10)
            if result.get('schema_version')!='control-lab-registration-v1':raise ValueError('LAB_REGISTER_DENIED: '+str(result.get('reason')))
            return result
        finally:session.close()
