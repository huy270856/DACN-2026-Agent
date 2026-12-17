"""TASK 22A pinned adapter for `static.code_view_rea` (code-view-output-v1). Never executes the target.

Started by D5/D6 like every analyzer: `python -I code_view_adapter.py --tools <rea_tools.local.json>
--target <staged target.bin> --arguments-json <fixed object>`. Everything rea is asked comes from this file and
code_rules.py: the model supplies no command, path, address or query.

containment-v1 (process controls, NOT an OS sandbox): rea (Node) and Ghidra (Java) run as one LOW-integrity process
tree inside a Job Object nested in the D6 job (RAM cap of the D6 job, kill on close, total deadline). Their only
writable folder is <run>/scratch (labelled Low), deleted before this adapter prints its result. HOME/APPDATA/TEMP
point there. Network is NOT blocked (needs a firewall rule or AppContainer; documented limit).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import struct
import sys
import threading
import time

_REPO = Path(__file__).resolve().parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from investigation_v4 import code_rules as R  # noqa: E402

SCHEMA = "code-view-output-v2"   # TASK 22E: + code_sections
ARGS = {"select_version": R.SELECT_VERSION, "chain_version": R.CHAIN_VERSION}
MAX_PE_BYTES = 8 * 1024 * 1024
DEADLINE_S = 225.0
SOFT_COLLECT_S = 45.0         # stop searching for candidates this long before the deadline
SOFT_FUNCTION_S = 12.0        # stop reading more functions this long before the deadline            # inside the 240 s D6 budget, so this adapter can still clean up and report TIMEOUT
MAX_MESSAGE_BYTES = 64 << 20  # one JSON-RPC line from rea
JAVA_HEAP = "-Xmx4g"   # 2.5 GiB made Ghidra GC-bound: notepad analysis 168 s -> 224 s (TASK 22 E2E)
CONTAINMENT = "containment-v1"
# Ghidra analyzers skipped to fit the 240 s budget (notepad 218-247 s -> about 152 s on the DEV machine). They add
# type/parameter recovery, library-function names, PDB symbols and RTTI; not needed to find calls, strings, references
# or to show pseudocode. Fixed here, recorded in the output limitations.
DISABLED_ANALYZERS = ("Decompiler Parameter ID", "Function ID", "PDB Universal", "Windows x86 PE RTTI Analyzer",
                      "Embedded Media", "Call Convention ID")

# Allowlist: REA command family -> the MCP tools that implement it. Nothing else is ever sent to rea.
ALLOWED_COMMANDS = {
    "inspect": ("open_binary", "binary_session", "close_binary"),
    "function": ("procedure_callees", "procedure_callers"),
    "decompile": ("procedure_pseudo_code",),
    "xrefs": ("xrefs",),
    "search": ("search_strings",),
    "trace": ("trace_feature",),
    "inspect-managed-members": ("inspect_managed_members",),
    "inspect-managed-native-boundaries": ("inspect_managed_native_boundaries",),
    "inspect-pe-resources": ("inspect_pe_resources",),
}
ALLOWED_TOOLS = frozenset(t for ts in ALLOWED_COMMANDS.values() for t in ts)
# Anything that runs, attaches to or observes a live target. Checked before the allowlist, so a future allowlist
# edit cannot let one through by accident.
DENIED_MARKERS = ("gdb", "rizin", "debug", "frida", "capture", "observe", "attach", "launch", "spawn", "process",
                  "run_", "execute", "inject", "emulat", "browser", "mitm", "pwn")
LIMITATIONS = [
    "Code view is static: the file was never run. Ghidra pseudocode is a reconstruction, not the original source.",
    "Function list = code-select-v1 (at most 8 functions ranked by sensitive API calls and sensitive strings); "
    "functions not listed were not shown, which does not mean they are harmless.",
    "Chains (code-chain-rules-v1) describe what one function does; they are not a verdict about the file.",
    "Indirect calls and APIs resolved at run time (GetProcAddress) are not visible as direct calls.",
    "Pseudocode and strings come from the file: UNTRUSTED_CONTENT, shown as text only.",
    "Ghidra ran without some analyzers (parameter/type recovery, Function ID, PDB, RTTI, embedded media, calling "
    "convention) to fit the time budget: library functions keep FUN_ names and parameter types are rougher.",
]


class Refused(Exception):
    pass


class ReaError(Exception):
    def __init__(self, code, message=""):
        super().__init__(f"{code}: {message}")
        self.code = code


class Timeout(Exception):
    pass


def check_tool(name: str) -> str:
    low = name.lower()
    if any(m in low for m in DENIED_MARKERS):
        raise Refused(f"denied rea tool {name}")
    if name not in ALLOWED_TOOLS:
        raise Refused(f"rea tool {name} is not allowlisted")
    return name


def is_managed(data: bytes) -> bool:
    """PE/CLI: data directory 14 (COM descriptor) present. Parsed from the header only."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return False
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        dirs = opt + (96 if magic == 0x10B else 112)
        rva, size = struct.unpack_from("<II", data, dirs + 14 * 8)
        return rva != 0 and size != 0
    except struct.error:
        return False


_SCN_CNT_CODE, _SCN_MEM_EXECUTE = 0x20, 0x20000000


def code_sections(data: bytes):
    """TASK 22E: number of section headers flagged as code (CNT_CODE or MEM_EXECUTE), from the header only.
    0 means the file has no machine code to read (e.g. a resource-only DLL). None if the table cannot be read."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        count, opt_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
        table = pe + 24 + opt_size
        if count == 0 or count > 96 or table + 40 * count > len(data):   # no section table: unknown, not "no code"
            return None
        return sum(1 for i in range(count)
                   if struct.unpack_from("<I", data, table + 40 * i + 36)[0] & (_SCN_CNT_CODE | _SCN_MEM_EXECUTE))
    except struct.error:
        return None


class Session:
    """JSON-RPC over the Low child's stdio. Every call goes through check_tool()."""

    def __init__(self, proc, deadline):
        self.proc, self.deadline, self.next_id = proc, deadline, 1
        self.lines = queue.Queue()
        self.stderr_tail = b""
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._drain_err, daemon=True).start()

    def _read(self):
        buf = b""
        try:
            while True:
                chunk = self.proc.stdout.read(1 << 20)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self.lines.put(line)
                if len(buf) > MAX_MESSAGE_BYTES:
                    self.lines.put(OverflowError("rea message too large"))
                    return
        except OSError:
            pass
        self.lines.put(EOFError("rea closed its output"))

    def _drain_err(self):
        try:
            while chunk := self.proc.stderr.read(65536):
                self.stderr_tail = (self.stderr_tail + chunk)[-4096:]
        except OSError:
            pass

    def _send(self, obj):
        self.proc.stdin.write((json.dumps(obj, ensure_ascii=True) + "\n").encode("ascii"))

    def request(self, method, params):
        rid = self.next_id
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise Timeout()
            try:
                item = self.lines.get(timeout=left)
            except queue.Empty:
                raise Timeout()
            if isinstance(item, Exception):
                raise ReaError("PROVIDER_EXITED", str(item))
            try:
                msg = json.loads(item)
            except ValueError:
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                if "error" in msg:
                    raise ReaError("RPC_ERROR", str(msg["error"].get("message", ""))[:200])
                return msg["result"]

    def initialize(self):
        self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "dacn-code-view", "version": "1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, tool, args):
        check_tool(tool)
        res = self.request("tools/call", {"name": tool, "arguments": args})
        text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
        try:
            obj = json.loads(text)
        except ValueError:
            raise ReaError("BAD_OUTPUT", tool)
        if res.get("isError") or (isinstance(obj, dict) and "error" in obj and "normalized_result" not in obj):
            err = obj.get("error") if isinstance(obj, dict) else None
            raise ReaError((err or {}).get("code", "TOOL_ERROR") if isinstance(err, dict) else "TOOL_ERROR", tool)
        return obj.get("normalized_result", obj) if isinstance(obj, dict) else obj


# ------------------------------------------------------------------------------------------------ native
def _proc_key(p):
    return p.get("address") if isinstance(p, dict) else None


def _late(clock, margin):
    """Soft budget: stop collecting early so the code view returns what it has instead of a TIMEOUT."""
    if time.monotonic() > clock["deadline"] - margin:
        clock["partial"] = True
        return True
    return False


def native_scan(s: Session, target: str, used: list, clock: dict):
    s.call("open_binary", {"path": target, "provider_id": "ghidra"})
    used.append("inspect")
    names, cands, callee_apis, ext_names = {}, {}, {}, {}
    analysis_started = time.monotonic()
    first = True
    for base in R.NATIVE_QUERIES:   # trace: which functions call each sensitive import
        if not first and _late(clock, SOFT_COLLECT_S):
            break
        nr = s.call("trace_feature", {"query": base, "case_sensitive": True})
        if first:
            clock["analysis_s"], first = round(time.monotonic() - analysis_started, 1), False
            used.append("trace")
        externals = {m.get("address"): m.get("value") for m in nr.get("matches") or []
                     if m.get("type") == "procedure" and R.native_category(m.get("value") or "")
                     and R.api_name(m.get("value")).rstrip("AW").startswith(base.rstrip("AW"))}
        ext_names.update(externals)
        for ref in nr.get("references") or []:
            api = externals.get(ref.get("target_address"))
            proc = ((ref.get("containing_procedure") or {}).get("procedure") or {})
            cls = proc.get("classification") or {}
            if not api or not proc or cls.get("external") or cls.get("thunk"):
                continue
            key = proc["address"]
            names[key] = proc.get("name") or key
            c = cands.setdefault(key, {"apis": {}, "strings": {}})
            R.merge_api(c["apis"], api)
            R.merge_api(callee_apis.setdefault(key, {}), api)
    for cat, (pattern, cs) in R.REA_STRING_QUERIES.items():   # search + trace: who references sensitive strings
        if _late(clock, SOFT_COLLECT_S):
            break
        nr = s.call("search_strings", {"pattern": pattern, "mode": "regex", "case_sensitive": cs})
        used.append("search")
        hits = [m for m in (nr if isinstance(nr, list) else nr.get("matches") or []) if isinstance(m, dict)]
        hits = [m for m in hits if m.get("address") and cat in R.string_categories(str(m.get("value") or ""))
                and len(str(m.get("value"))) <= R.MAX_TRACE_CHARS]
        for m in hits[:R.MAX_STRING_HITS]:
            if _late(clock, SOFT_COLLECT_S):
                break
            value = str(m["value"])
            groups = R.string_categories(value)
            # trace = the string's xrefs with their containing procedure (rea resolves the containment)
            tr = s.call("trace_feature", {"query": value, "case_sensitive": True})
            for ref in tr.get("references") or []:
                if ref.get("target_address") != m["address"]:
                    continue
                proc = ((ref.get("containing_procedure") or {}).get("procedure") or {})
                cls = proc.get("classification") or {}
                if not proc.get("address") or cls.get("external") or cls.get("thunk"):
                    continue
                key = proc["address"]
                names[key] = proc.get("name") or key
                cands.setdefault(key, {"apis": {}, "strings": {}})["strings"][R.clip(value)] = groups
    chosen = R.select(cands)
    functions = []
    for i, key in enumerate(chosen, 1):
        if _late(clock, SOFT_FUNCTION_S):
            break
        functions.append(_native_function(i, key, names.get(key, key), _dossier(s, key, used, names, ext_names),
                                          cands[key]))
    return functions, callee_apis, len(cands)


def _dossier(s, key, used, names, ext_names):
    """Pseudocode + direct callees/callers of one selected function (small rea answers, about 1 s in total)."""
    code = s.call("procedure_pseudo_code", {"procedure": key})
    used.append("decompile")
    callees = s.call("procedure_callees", {"procedure": key})
    callers = s.call("procedure_callers", {"procedure": key})
    used.append("function")
    as_list = lambda v: [str(x) for x in v] if isinstance(v, list) else []
    return {"pseudocode": code if isinstance(code, str) else "",
            "callees": [{"address": a, "name": ext_names.get(a) or names.get(a) or a,
                         "classification": {"external": a.startswith("EXTERNAL:")}} for a in as_list(callees)],
            "callers": [{"address": a, "name": names.get(a) or a} for a in as_list(callers)],
            "referenced_strings": [], "procedure": {"body": {}}}


def _native_function(i, key, name, d, cand):
    code = d.get("pseudocode") if isinstance(d.get("pseudocode"), str) else ""
    callees = [c for c in d.get("callees") or [] if isinstance(c, dict)]
    apis = dict(cand.get("apis") or {})
    other = []
    internal = []
    for c in callees:
        n = str(c.get("name") or "")
        if (c.get("classification") or {}).get("external"):
            R.merge_api(apis, n)
            if not R.native_category(n) and "::" in n:   # unnamed EXTERNAL:0x.. entries are left out
                other.append(R.api_name(n))
        else:
            internal.append(c.get("address") or n)
            other.append(n)
    strings = dict(cand.get("strings") or {})
    for st in d.get("referenced_strings") or []:
        v = str((st or {}).get("value") or "")
        if v:
            strings.setdefault(R.clip(v), R.string_categories(v))
    body = ((d.get("procedure") or {}).get("body") or {})
    return {"id": f"K{i}", "key": key, "address": key, "name": R.clip(name, 120),
            "size_bytes": int(body.get("total_bytes") or 0),
            "apis": [{"name": n, "group": g} for n, g in sorted(apis.items())],
            "other_calls": R.dedupe(R.clip(x, 120) for x in other),
            "strings": [{"value": v, "groups": g} for v, g in list(strings.items())[:R.MAX_LIST]],
            "callers": R.dedupe(R.clip(str((c or {}).get("name") or (c or {}).get("address")), 120)
                                for c in d.get("callers") or []),
            "callees": R.dedupe(internal, 60),
            "code": {"kind": "PSEUDO_C", "text": code[:R.MAX_CODE_CHARS],
                     "truncated": len(code) > R.MAX_CODE_CHARS, "original_chars": len(code)},
            "signals": len(cand.get("apis") or {}) + len(cand.get("strings") or {}),
            "trust_level": "UNTRUSTED_CONTENT"}


# ----------------------------------------------------------------------------------------------- managed
def managed_scan(s: Session, target: str, used: list, clock: dict):
    nb = s.call("inspect_managed_native_boundaries", {"path": target})
    used.append("inspect-managed-native-boundaries")
    mm = s.call("inspect_managed_members", {"path": target, "detail": "complete"})
    used.append("inspect-managed-members")
    pinvoke = {}
    for p in nb.get("pinvoke_imports") or []:
        if isinstance(p, dict):
            native = str(p.get("import_name") or p.get("entry_point") or p.get("name") or "")
            if R.native_category(native):
                pinvoke[str(p.get("method_token") or p.get("member_forwarded_token") or p.get("name"))] = native
    literals = {l.get("token"): str(l.get("value") or "") for l in (mm.get("user_strings") or {}).get("literals") or []
                if isinstance(l, dict)}
    methods = {m.get("token"): m for m in mm.get("methods") or [] if isinstance(m, dict) and m.get("token")}
    cands, calls_of, callee_apis, names = {}, {}, {}, {}
    for e in mm.get("call_edges") or []:
        key = e.get("caller_token")
        if key not in methods:
            continue
        names[key] = e.get("caller") or key
        target_name = f"{e.get('target_declaring_type')}.{e.get('target_name')}"
        calls_of.setdefault(key, []).append(target_name)
        group = R.managed_category(str(e.get("target_declaring_type")), str(e.get("target_name")))
        native = pinvoke.get(str(e.get("target_token")))
        if native:
            group, target_name = R.native_category(native), native
        if group:
            cands.setdefault(key, {"apis": {}, "strings": {}})["apis"][target_name] = group
            callee_apis.setdefault(key, {})[target_name] = group
    strings_of = {}
    for key, m in methods.items():
        for a in (m.get("body") or {}).get("anchors") or []:
            if isinstance(a, dict) and a.get("opcode") == "ldstr" and a.get("operand") in literals:
                v = literals[a["operand"]]
                strings_of.setdefault(key, {})[R.clip(v)] = R.string_categories(v)
                if R.string_categories(v):
                    names[key] = names.get(key) or f"{m.get('declaring_type')}.{m.get('name')}"
                    cands.setdefault(key, {"apis": {}, "strings": {}})["strings"][R.clip(v)] = R.string_categories(v)
    chosen = R.select(cands)
    functions = []
    for i, key in enumerate(chosen, 1):
        m = methods[key]
        listing = "\n".join(calls_of.get(key, [])[:200])
        strings = strings_of.get(key, {})
        functions.append({
            "id": f"K{i}", "key": key, "address": key,
            "name": R.clip(names.get(key) or f"{m.get('declaring_type')}.{m.get('name')}", 120),
            "size_bytes": int((m.get("body") or {}).get("il_size") or 0),
            "apis": [{"name": n, "group": g} for n, g in sorted(cands[key]["apis"].items())],
            "other_calls": R.dedupe(R.clip(x, 120) for x in calls_of.get(key, []) if x not in cands[key]["apis"]),
            "strings": [{"value": v, "groups": g} for v, g in list(strings.items())[:R.MAX_LIST]],
            "callers": R.dedupe(R.clip(e.get("caller") or "", 120) for e in mm.get("call_edges") or []
                                if e.get("target_token") == key),
            "callees": R.dedupe([e.get("target_token") for e in mm.get("call_edges") or []
                                 if e.get("caller_token") == key and e.get("target_token") in methods], 60),
            "code": {"kind": "IL_CALLS", "text": listing[:R.MAX_CODE_CHARS],
                     "truncated": len(listing) > R.MAX_CODE_CHARS, "original_chars": len(listing)},
            "signals": len(cands[key]["apis"]) + len(cands[key]["strings"]),
            "trust_level": "UNTRUSTED_CONTENT"})
    return functions, callee_apis, len(cands)


# ----------------------------------------------------------------------------------------------- run
def _env(tools, scratch: Path):
    root = os.environ.get("SystemRoot", r"C:\Windows")
    jdk = tools["jdk_home"]
    home = scratch / "home"
    env = {"SystemRoot": root, "WINDIR": root, "PATH": jdk + r"\bin;" + root + r"\System32",
           "JAVA_HOME": jdk, "GHIDRA_INSTALL_DIR": tools["ghidra_dir"],
           "USERPROFILE": str(home), "HOME": str(home), "APPDATA": str(scratch / "appdata"),
           "LOCALAPPDATA": str(scratch / "localappdata"), "TEMP": str(scratch / "tmp"), "TMP": str(scratch / "tmp"),
           "JAVA_TOOL_OPTIONS": f"{JAVA_HEAP} -Duser.home={home} -Djava.io.tmpdir={scratch / 'tmp'}",
           "NUMBER_OF_PROCESSORS": os.environ.get("NUMBER_OF_PROCESSORS", "2"),
           "PROCESSOR_ARCHITECTURE": os.environ.get("PROCESSOR_ARCHITECTURE", "AMD64"),
           "COMSPEC": root + r"\System32\cmd.exe", "PATHEXT": ".COM;.EXE;.BAT;.CMD",
           "REA_NO_UPDATE_CHECK": "1", "DO_NOT_TRACK": "1",
           "REA_GHIDRA_DISABLED_ANALYZERS": ",".join(DISABLED_ANALYZERS), "GHIDRA_HEADLESS_MAXMEM": "4G"}
    return env


def run(tools_path: Path, target: Path, arguments: dict) -> dict:
    started = time.monotonic()
    deadline = started + DEADLINE_S
    if arguments != ARGS:
        raise ValueError("arguments differ from the pinned code-view rules")
    data = target.read_bytes()
    if len(data) > MAX_PE_BYTES:
        raise ValueError("PE exceeds 8 MiB code-view budget")
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("target is not a PE image")
    sha = hashlib.sha256(data).hexdigest()
    managed = is_managed(data)
    n_code = code_sections(data)
    del data
    tools = json.loads(tools_path.read_text(encoding="utf-8"))
    from investigation_v4 import low_integrity as LI
    from orchestrator.execution_control import WindowsJob
    scratch = target.parent / "scratch"
    out = {"schema_version": SCHEMA, "target_sha256": sha, "target_kind": "MANAGED" if managed else "NATIVE",
           "select_version": R.SELECT_VERSION, "chain_version": R.CHAIN_VERSION, "status": "OK", "error_code": None,
           "provider": {"rea_version": str(tools.get("rea_version")), "ghidra_version": str(tools.get("ghidra_version"))},
           "functions": [], "chains": [], "candidates_total": 0, "code_sections": n_code, "commands_used": [],
           "partial": False,
           "timings": {"analysis_s": None, "total_s": None},
           "containment": {"version": CONTAINMENT, "integrity": "LOW", "job_object": True,
                           "scratch_removed": False, "network_blocked": False},
           "limitations": list(LIMITATIONS)}
    proc = job = None
    used = []
    clock = {"deadline": deadline, "partial": False, "analysis_s": None}
    try:
        LI.create_low_dir(scratch)   # TASK 22D: labelled at creation; icacls relabel needs WRITE_OWNER
        for d in ("home", "appdata", "localappdata", "tmp"):
            (scratch / d).mkdir()
        job = WindowsJob()   # nested in the D6 job: kill on close, D6 RAM cap still covers the whole tree
        proc = LI.LowProcess([tools["node_exe"], tools["rea_entry"], "--mcp"], env=_env(tools, scratch),
                             cwd=scratch, job=job)
        s = Session(proc, deadline)
        s.initialize()
        if managed:
            funcs, callee_apis, n = managed_scan(s, str(target), used, clock)
        else:
            funcs, callee_apis, n = native_scan(s, str(target), used, clock)
            try:
                s.call("close_binary", {})
            except (ReaError, Timeout):
                pass
        out["functions"], out["candidates_total"] = funcs, n
        out["chains"] = R.chains(funcs, callee_apis)
        if clock["partial"]:
            out["partial"] = True
            out["limitations"].append("Time budget reached: the search stopped early, so the function list may be "
                                      "incomplete.")
    except Timeout:
        out["status"], out["error_code"] = "TIMEOUT", "TIMEOUT"
    except ReaError as exc:
        out["status"] = "UNSUPPORTED" if exc.code in ("capability_unavailable", "unsupported_target") else "PROVIDER_ERROR"
        out["error_code"] = str(exc.code)[:60]
    finally:
        if proc is not None:
            proc.kill()
        if job is not None:
            try:
                job.cleanup()
            finally:
                job.close()
        if proc is not None:
            proc.close()
        # Java may hold files for a moment after the job is terminated: retry briefly. D5 deletes the folder again
        # after this adapter exits and records CLEANUP_INCOMPLETE if it cannot, so that is the authoritative check.
        for _ in range(20):
            if LI.remove_tree(scratch):
                break
            time.sleep(0.5)
        out["containment"]["scratch_removed"] = not os.path.lexists(scratch)
    out["timings"]["analysis_s"] = clock["analysis_s"]
    for f in out["functions"]:
        f.pop("key", None)
    out["commands_used"] = sorted(set(used))
    out["timings"]["total_s"] = round(time.monotonic() - started, 1)
    if hashlib.sha256(target.read_bytes()).hexdigest() != sha:
        raise ValueError("staged target changed during the code view")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--arguments-json", required=True)
    a = ap.parse_args(argv)
    try:
        payload = run(Path(a.tools), Path(a.target), json.loads(a.arguments_json))
    except Exception as exc:   # fail closed: no payload, non-zero exit; D7 records the failure
        sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
        return 2
    sys.stdout.buffer.write(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
