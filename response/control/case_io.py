"""Typed private native canonical-case storage adapter. No handles/credentials.

Node C's validators, proof checks, CAS and deduplication run unchanged. The native
host performs only scoped IO using the original verified operator token.
"""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import uuid

MAXIMUM = 8 * 1024 * 1024


class NativeCaseIOAdapter:
    def __init__(self, cases_root, call_id, send, receive, read_binary, write_binary):
        self.root, self.call_id = Path(cases_root), call_id
        self.send,self.receive,self.read_binary,self.write_binary = send,receive,read_binary,write_binary
        self.snapshots = {}

    def _case(self,path):
        path = Path(path)
        if path.name != "case_state.json" or path.parent.parent != self.root or not re.fullmatch(r"CASE-[a-f0-9]{32}",path.parent.name):
            raise ValueError("CANONICAL_CASE_PATH_REQUIRED")
        return path.parent.name

    def _call(self, operation, cid, *, body=None, **fields):
        if body is not None and len(body) > MAXIMUM: raise ValueError("CASE_BINARY_BUDGET")
        callback_id = "CBIO-"+uuid.uuid4().hex
        self.send({"schema_version":"native-case-io-v1","status":"NATIVE_CASE_IO","call_id":self.call_id,
                   "callback_id":callback_id,"operation":operation,"case_id":cid,**fields})
        if body is not None: self.write_binary(body)
        reply = self.receive()
        if (reply.get("schema_version") != "native-case-io-v1" or reply.get("call_id") != self.call_id
            or reply.get("callback_id") != callback_id or reply.get("status") != "CASE_IO_OK"):
            raise ValueError("NATIVE_CASE_IO_FAILED_OR_CORRELATION_MISMATCH")
        size = reply.get("byte_length")
        if type(size) is not int or not 0 <= size <= MAXIMUM: raise ValueError("CASE_BINARY_BUDGET")
        raw = self.read_binary(size) if size else b""
        if len(raw) != size: raise ValueError("CASE_BINARY_TRUNCATED")
        return reply["result"],raw

    def read(self,path):
        cid = self._case(path)
        snapshot,raw = self._call("CASE_READ",cid)
        value = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(value,dict) or value.get("case_id") != cid or snapshot.get("case_id") != cid:
            raise ValueError("NATIVE_CASE_ID_MISMATCH")
        self.snapshots[cid] = snapshot
        return value

    def lock(self,path):
        cid = self._case(path)
        result,_ = self._call("CASE_LOCK",cid)
        lock_id = result.get("lock_id")
        if not re.fullmatch(r"NLOCK-[a-f0-9]{32}",str(lock_id)): raise ValueError("NATIVE_NODE_C_LOCK_ID_REQUIRED")
        return lock_id

    def unlock(self,path,lock_id):
        self._call("CASE_UNLOCK",self._case(path),lock_id=lock_id)

    def write(self,path,obj):
        cid = self._case(path)
        if cid not in self.snapshots: raise ValueError("NATIVE_CASE_WRITE_REQUIRES_READ_SNAPSHOT")
        raw = json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False).encode()+b"\n"
        self._call("CASE_WRITE_ATOMIC",cid,body=raw,byte_length=len(raw),expected_snapshot=self.snapshots[cid])
