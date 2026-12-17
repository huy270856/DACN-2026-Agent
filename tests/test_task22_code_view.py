"""TASK 22A/22B: static code view (REA/Ghidra) - allowlist, selection, chains, D4 scratch effect, containment,
TIMEOUT / NOT_AVAILABLE, output cap and the dashboard API. No real REA run here (see evaluation/task22 E2E)."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from d0.validate import validate
from d5_support import ExecutorSetup
from investigation_v4 import code_rules as R
from investigation_v4 import code_view_adapter as A
from investigation_v4 import code_view_tool as CV
from investigation_v4 import rea_tools as RT
from orchestrator.execution_control import SCRATCH_JOB_MEMORY_LIMIT_BYTES, remove_generated_tree
from orchestrator.executor import ExecutionRejected
from orchestrator.policy_engine import PolicyConfig, PolicyEngine
from orchestrator.result_validator import ResultValidationError

ROOT = Path(__file__).resolve().parents[1]


def fixture(name):
    return json.loads((ROOT / f"d0/fixtures/{name}.json").read_text(encoding="utf-8"))


def payload(sha="a" * 64, **over):
    p = {"schema_version": "code-view-output-v2", "target_sha256": sha, "target_kind": "NATIVE",
         "select_version": R.SELECT_VERSION, "chain_version": R.CHAIN_VERSION, "status": "OK", "error_code": None,
         "provider": {"rea_version": "6.7.0", "ghidra_version": "12.1.4"},
         "functions": [{"id": "K1", "address": "0x140001000", "name": "FUN_140001000", "size_bytes": 10,
                        "apis": [{"name": "InternetOpenW", "group": "NETWORK"}], "other_calls": [], "callers": [],
                        "callees": [], "strings": [{"value": "http://x.invalid/a", "groups": ["URL"]}],
                        "code": {"kind": "PSEUDO_C", "text": "<img src=x onerror=alert(1)>", "truncated": False,
                                 "original_chars": 28}, "signals": 2, "trust_level": "UNTRUSTED_CONTENT"}],
         "chains": [{"rule_id": "C_URL_NETWORK", "function_id": "K1", "scope": "FUNCTION",
                     "evidence": ["InternetOpenW", "http://x.invalid/a"], "via_callees": [],
                     "text_vi": R.CHAIN_TEXT_VI["C_URL_NETWORK"]}],
         "candidates_total": 1, "code_sections": 1, "commands_used": ["inspect", "trace", "function"],
         "partial": False,
         "timings": {"analysis_s": 1.0, "total_s": 2.0},
         "containment": {"version": "containment-v1", "integrity": "LOW", "job_object": True,
                         "scratch_removed": True, "network_blocked": False},
         "limitations": list(A.LIMITATIONS)}
    p.update(over)
    return p


class AllowlistTests(unittest.TestCase):
    def test_allowlisted_tools_pass(self):
        for t in ("open_binary", "procedure_pseudo_code", "procedure_callees", "trace_feature", "search_strings", "xrefs",
                  "inspect_managed_members", "inspect_managed_native_boundaries", "inspect_pe_resources"):
            self.assertEqual(A.check_tool(t), t)

    def test_runtime_commands_are_denied_even_if_allowlisted(self):
        for t in ("capture_process", "frida_attach", "gdb_run", "rizin_debug", "observe_network", "launch_target",
                  "spawn_process", "capture_screenshot"):
            with self.assertRaises(A.Refused):
                A.check_tool(t)
        with patch.object(A, "ALLOWED_TOOLS", A.ALLOWED_TOOLS | {"capture_process"}):
            with self.assertRaises(A.Refused):
                A.check_tool("capture_process")

    def test_unlisted_tools_refused(self):
        for t in ("set_comment", "list_procedures", "close_binary_and_delete", "rename_procedure", ""):
            if t == "close_binary_and_delete" or t not in A.ALLOWED_TOOLS:
                with self.assertRaises(A.Refused):
                    A.check_tool(t)

    def test_allowlist_matches_the_task_command_list(self):
        self.assertEqual(set(A.ALLOWED_COMMANDS), {"inspect", "function", "decompile", "xrefs", "search", "trace",
                                                   "inspect-managed-members", "inspect-managed-native-boundaries",
                                                   "inspect-pe-resources"})
        for tool in A.ALLOWED_TOOLS:
            self.assertFalse(any(m in tool for m in A.DENIED_MARKERS), tool)

    def test_session_call_checks_before_sending(self):
        class Proc:
            def __init__(self):
                self.stdin, self.stdout, self.stderr = io.BytesIO(), io.BytesIO(b""), io.BytesIO(b"")
        p = Proc()
        s = A.Session(p, time.monotonic() + 1)
        with self.assertRaises(A.Refused):
            s.call("capture_process", {})
        self.assertEqual(p.stdin.getvalue(), b"")


class ModelCannotInjectTests(unittest.TestCase):
    def test_input_schema_is_constant(self):
        validate("code-view-input-v1", CV.ARGUMENTS)
        for bad in ({**CV.ARGUMENTS, "address": "0x401000"}, {**CV.ARGUMENTS, "command": "gdb"},
                    {"select_version": "code-select-v2", "chain_version": R.CHAIN_VERSION}, {}):
            with self.assertRaises(Exception):
                validate("code-view-input-v1", bad)

    def test_adapter_refuses_other_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            t = Path(d) / "target.bin"
            t.write_bytes(b"MZ" + b"\0" * 100)
            with self.assertRaises(ValueError):
                A.run(Path(d) / "tools.json", t, {**A.ARGS, "address": "0x1"})

    def test_tool_call_arguments_are_trusted(self):
        state = {"case_id": "CASE-" + "0" * 32, "revision": 3, "target_ref": fixture("tool_call")["target_ref"]}
        call = CV.tool_call(state)
        self.assertEqual(call["arguments"], CV.ARGUMENTS)
        self.assertEqual(call["expected_revision"], 3)
        self.assertEqual(call["tool_id"], CV.TOOL_ID)

    def test_normalizer_rejects_changed_arguments(self):
        call, spec, receipt = fixture("tool_call"), fixture("tool_spec"), fixture("execution_receipt")
        spec.update(tool_id=CV.TOOL_ID, input_schema_id=CV.INPUT_SCHEMA, output_schema_id=CV.OUTPUT_SCHEMA)
        spec["provider"]["id"] = CV.PROVIDER_ID
        call["arguments"] = {**CV.ARGUMENTS, "select_version": "code-select-v1", "chain_version": "code-chain-rules-v1"}
        call["arguments"]["select_version"] = "code-select-v1"
        bad = dict(call, arguments={"select_version": "code-select-v1", "chain_version": "x"})
        with self.assertRaises(ResultValidationError):
            CV.normalize(None, receipt, bad, spec)


class SelectionAndChainTests(unittest.TestCase):
    def test_selection_is_deterministic_and_capped(self):
        cands = {f"0x{i:04x}": {"apis": {f"A{j}": "FILE_WRITE" for j in range(i % 5)}, "strings": {}} for i in range(20)}
        first = R.select(cands)
        self.assertEqual(len(first), R.MAX_FUNCTIONS)
        shuffled = dict(reversed(list(cands.items())))
        self.assertEqual(R.select(shuffled), first)
        self.assertEqual(first[0], "0x0004")            # 4 signals, lowest address wins the tie
        self.assertNotIn("0x0000", R.select(cands))     # 0 signals is never chosen

    def test_more_groups_wins_a_signal_tie(self):
        cands = {"0x2": {"apis": {"a": "NETWORK", "b": "FILE_WRITE"}, "strings": {}},
                 "0x1": {"apis": {"a": "NETWORK", "b": "NETWORK"}, "strings": {}}}
        self.assertEqual(R.select(cands), ["0x2", "0x1"])

    def test_string_categories(self):
        self.assertEqual(R.string_categories("http://evil.invalid/x"), ["URL"])
        self.assertEqual(R.string_categories("connect 10.1.2.3 now"), ["IP"])
        self.assertEqual(R.string_categories('version="6.0.0.0"'), [])
        self.assertIn("RUN_KEY", R.string_categories(r"Software\Microsoft\Windows\CurrentVersion\Run"))
        self.assertIn("SYSTEM_PATH", R.string_categories(r"C:\Windows\System32\drivers"))
        self.assertEqual(R.string_categories("hello"), [])

    def test_native_categories_with_suffixes(self):
        self.assertEqual(R.native_category("KERNEL32.DLL::WriteProcessMemory"), "PROCESS_MEMORY_WRITE")
        self.assertEqual(R.native_category("ADVAPI32.DLL::RegSetValueExW"), "REGISTRY_WRITE")
        self.assertIsNone(R.native_category("USER32.DLL::MessageBoxW"))

    def test_injection_chain_in_one_function(self):
        f = {"id": "K1", "key": "0x1", "apis": {"OpenProcess": "PROCESS_OPEN", "WriteProcessMemory": "PROCESS_MEMORY_WRITE",
                                                 "CreateRemoteThread": "REMOTE_THREAD"}, "strings": {}, "callees": []}
        out = R.chains([f], {})
        self.assertEqual([(c["rule_id"], c["scope"]) for c in out], [("C_PROCESS_INJECTION", "FUNCTION")])

    def test_caller_callee_chain(self):
        f = {"id": "K1", "key": "0x1", "apis": {}, "strings": {"http://x.invalid": ["URL"]}, "callees": ["0x2"]}
        out = R.chains([f], {"0x2": {"InternetOpenUrlW": "NETWORK"}})
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["rule_id"], out[0]["scope"], out[0]["via_callees"]),
                         ("C_URL_NETWORK", "CALLER_CALLEE", ["0x2"]))

    def test_no_chain_without_every_part(self):
        f = {"id": "K1", "key": "0x1", "apis": {"OpenProcess": "PROCESS_OPEN"}, "strings": {"https://a.b": ["URL"]},
             "callees": []}
        self.assertEqual(R.chains([f], {}), [])
        g = {"id": "K1", "key": "0x1", "apis": {"LoadLibraryExW": "DYNAMIC_RESOLVE", "GetProcAddress": "DYNAMIC_RESOLVE"},
             "strings": {}, "callees": []}
        self.assertEqual([c["rule_id"] for c in R.chains([g], {})], ["C_DYNAMIC_RESOLVE"])

    def test_payload_contract_and_checks(self):
        p = payload()
        validate("code-view-output-v2", p)
        old = {k: v for k, v in p.items() if k != "code_sections"}   # TASK 22E: v1 records stay valid under v1
        validate("code-view-output-v1", dict(old, schema_version="code-view-output-v1"))
        CV.check_payload(p)
        for bad in (payload(chains=[dict(p["chains"][0], function_id="K2")]),
                    payload(status="TIMEOUT"),
                    payload(chains=[dict(p["chains"][0], text_vi="File độc hại!")])):
            with self.assertRaises(ValueError):
                CV.check_payload(bad)
        with self.assertRaises(Exception):
            validate("code-view-output-v2", payload(functions=[dict(p["functions"][0], trust_level="TRUSTED")]))

    def test_managed_detection(self):
        self.assertFalse(A.is_managed(b"MZ" + b"\0" * 200))
        dotnet = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET/Framework64/v4.0.30319/InstallUtil.exe"
        if dotnet.is_file():
            self.assertTrue(A.is_managed(dotnet.read_bytes()))
        native = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/whoami.exe"
        if native.is_file():
            self.assertFalse(A.is_managed(native.read_bytes()))


class AdapterScanToChainTests(unittest.TestCase):
    """Review H1: the real native_scan output shape must reach the chain rules (not only hand-built dicts)."""
    class FakeSession:
        def __init__(self):
            self.calls = []

        def call(self, tool, args):
            A.check_tool(tool)
            self.calls.append((tool, args))
            if tool == "trace_feature" and args["query"] in ("InternetOpen", "URLDownloadToFile", "WinExec"):
                api = {"InternetOpen": "WININET.DLL::InternetOpenA", "URLDownloadToFile": "URLMON.DLL::URLDownloadToFileA",
                       "WinExec": "KERNEL32.DLL::WinExec"}[args["query"]]
                ext = "EXTERNAL:0x" + str(len(args["query"]))
                return {"matches": [{"type": "procedure", "value": api, "address": ext}],
                        "references": [{"target_address": ext, "containing_procedure": {"procedure": {
                            "address": "0x401000", "name": "FUN_00401000",
                            "classification": {"external": False, "thunk": False}}}}]}
            if tool == "trace_feature" and args["query"] == "http://example.invalid/a.bin":
                return {"matches": [], "references": [{"target_address": "0x500000", "containing_procedure": {
                    "procedure": {"address": "0x401000", "name": "FUN_00401000",
                                  "classification": {"external": False, "thunk": False}}}}]}
            if tool == "search_strings":
                if "http" in args["pattern"]:
                    return [{"address": "0x500000", "value": "http://example.invalid/a.bin"}]
                return []
            if tool == "procedure_pseudo_code":
                return "void FUN_00401000(void) { /* <script>alert(1)</script> */ }"
            if tool in ("procedure_callees", "procedure_callers"):
                return []
            return {"matches": [], "references": []}

    def test_native_scan_output_feeds_chain_rules(self):
        s = self.FakeSession()
        clock = {"deadline": time.monotonic() + 600, "partial": False, "analysis_s": None}
        funcs, callee_apis, n = A.native_scan(s, "C:\\x\\target.bin", [], clock)
        self.assertEqual(n, 1)
        self.assertEqual([f["name"] for f in funcs], ["FUN_00401000"])
        rules = {c["rule_id"] for c in R.chains(funcs, callee_apis)}
        self.assertIn("C_URL_NETWORK", rules)          # needs the function's own string + API
        for c in R.chains(funcs, callee_apis):
            if c["rule_id"] == "C_URL_NETWORK":
                self.assertEqual(c["scope"], "FUNCTION")
        # every tool the scan used is on the allowlist and no argument came from outside trusted code
        self.assertTrue(all(tool in A.ALLOWED_TOOLS for tool, _ in s.calls))


class D4ScratchEffectTests(unittest.TestCase):
    def setUp(self):
        self.call, self.spec = fixture("tool_call"), fixture("tool_spec")
        self.ident = (self.call["tool_id"], self.call["tool_version"], self.call["provider_id"])
        self.spec["effects"].update(writes_isolated_scratch=True, cleanup_required=True)

    def decide(self, **cfg):
        return PolicyEngine(PolicyConfig(tool_allowlist=frozenset({self.ident}), **cfg)).evaluate(
            self.call, self.spec, {"case_id": self.call["case_id"], "revision": 1})

    def test_default_deny_without_scratch_opt_in(self):
        d = self.decide()
        self.assertEqual((d["outcome"], d["reason_code"]), ("DENY", "scratch_write_not_allowlisted"))

    def test_allow_with_explicit_opt_in(self):
        self.assertEqual(self.decide(scratch_write_tools=frozenset({self.ident}))["outcome"], "ALLOW")

    def test_cleanup_must_be_declared(self):
        self.spec["effects"]["cleanup_required"] = False
        d = self.decide(scratch_write_tools=frozenset({self.ident}))
        self.assertEqual(d["reason_code"], "scratch_cleanup_undeclared")

    def test_general_filesystem_write_stays_forbidden(self):
        self.spec["effects"]["writes_filesystem"] = True
        d = self.decide(scratch_write_tools=frozenset({self.ident}))
        self.assertEqual((d["outcome"], d["reason_code"]), ("DENY", "vm_required_unavailable"))

    def test_registered_spec_declares_the_class(self):
        self.assertTrue(CV.EFFECTS["writes_isolated_scratch"] and CV.EFFECTS["cleanup_required"])
        self.assertFalse(CV.EFFECTS["writes_filesystem"] or CV.EFFECTS["executes_foreign_code"])
        validate("effects", CV.EFFECTS)


@unittest.skipUnless(os.name == "nt", "Windows Job Object / integrity levels")
class ExecutorScratchTests(ExecutorSetup):
    def setUp(self):
        super().setUp()
        self.spec["effects"].update(writes_isolated_scratch=True, cleanup_required=True)
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "keep.txt").write_text("keep", encoding="utf-8")
        real, self.seen = self.executor.control.run, {}

        def run(argv, workdir, **kw):
            self.seen.update(kw)
            s = Path(workdir) / "scratch"
            (s / "a" / "b").mkdir(parents=True)
            (s / "a" / "b" / "f.bin").write_bytes(b"x")
            subprocess.run(["cmd", "/c", "mklink", "/J", str(s / "link"), str(self.outside)], capture_output=True)
            return real(argv, workdir, **kw)
        self.executor.control.run = run

    def test_scratch_deleted_links_not_followed_and_ram_cap_applied(self):
        result = self.execute()
        self.assertEqual(result.receipt["outcome"], "SUCCESS")
        self.assertEqual(result.receipt["cleanup"]["status"], "COMPLETE")
        self.assertFalse((result.run_directory / "scratch").exists())
        self.assertEqual((self.outside / "keep.txt").read_text(encoding="utf-8"), "keep")
        self.assertEqual(self.seen.get("memory_limit_bytes"), SCRATCH_JOB_MEMORY_LIMIT_BYTES)

    def test_scratch_tool_without_cleanup_never_dispatches(self):
        self.spec["effects"]["cleanup_required"] = False
        with self.assertRaises(ExecutionRejected):
            self.execute()

    def test_read_only_tools_keep_the_default_ram_cap(self):
        self.spec["effects"]["writes_isolated_scratch"] = False
        self.execute()
        self.assertNotIn("memory_limit_bytes", self.seen)


@unittest.skipUnless(os.name == "nt", "Windows integrity levels")
class LowIntegrityContainmentTests(unittest.TestCase):
    """The real launcher: a Low child can write in the Low-labelled scratch only."""
    def test_low_child_cannot_write_outside_scratch(self):
        from investigation_v4 import low_integrity as LI
        from orchestrator.execution_control import WindowsJob
        with tempfile.TemporaryDirectory(prefix="t22-") as d:
            d = Path(d)
            scratch, medium = d / "scratch", d / "medium"
            scratch.mkdir()
            medium.mkdir()
            LI.label_low(scratch)
            py = str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())
            code = ("import sys\nfrom pathlib import Path\n"
                    "try:\n    Path(sys.argv[1], 'escaped.txt').write_text('x')\n    sys.exit(5)\n"
                    "except PermissionError:\n    pass\n"
                    "Path(sys.argv[2], 'ok.txt').write_text('y')\n")
            job = WindowsJob()
            p = LI.LowProcess([py, "-I", "-c", code, str(medium), str(scratch)],
                              env={"SystemRoot": os.environ.get("SystemRoot", "C:\\Windows")}, cwd=scratch, job=job)
            try:
                p.stdin.close()
                self.assertEqual(p.wait(30), 0)
            finally:
                p.kill(); job.cleanup(); job.close(); p.close()
            self.assertTrue((scratch / "ok.txt").exists())
            self.assertFalse((medium / "escaped.txt").exists())
            self.assertTrue(remove_generated_tree(scratch))


class LowIntegrityHandleTests(unittest.TestCase):
    def test_low_child_inherits_only_its_pipes(self):
        """Review M1: an unrelated inheritable handle of the parent must not reach the Low child."""
        from investigation_v4 import low_integrity as LI
        from orchestrator.execution_control import WindowsJob
        import msvcrt
        r, wfd = os.pipe()
        os.set_inheritable(wfd, True)
        leaked = msvcrt.get_osfhandle(wfd)
        with tempfile.TemporaryDirectory(prefix="t22-") as d:
            scratch = Path(d) / "scratch"
            scratch.mkdir()
            LI.label_low(scratch)
            py = str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())
            code = ("import sys, msvcrt, os\n"
                    "try:\n    fd = msvcrt.open_osfhandle(int(sys.argv[1]), 0)\n    os.write(fd, b'LEAK')\n"
                    "    sys.exit(7)\nexcept OSError:\n    sys.exit(0)\n")
            job = WindowsJob()
            p = LI.LowProcess([py, "-I", "-c", code, str(leaked)],
                              env={"SystemRoot": os.environ.get("SystemRoot", "C:\\Windows")}, cwd=scratch, job=job)
            try:
                p.stdin.close()
                rc = p.wait(30)
            finally:
                p.kill(); job.cleanup(); job.close(); p.close()
                os.close(wfd)
            os.set_blocking(r, False)
            try:
                got = os.read(r, 16)
            except (BlockingIOError, OSError):
                got = b""
            os.close(r)
            self.assertEqual(rc, 0)
            self.assertEqual(got, b"")


class TimeoutAndCapTests(unittest.TestCase):
    class Proc:
        def __init__(self, out=b""):
            self.stdin = io.BytesIO()
            r, w = os.pipe()
            if out:
                os.write(w, out)
            self._w = w
            self.stdout, self.stderr = os.fdopen(r, "rb", buffering=0), io.BytesIO(b"")

        def close(self):
            os.close(self._w)

    def test_silent_provider_times_out(self):
        p = self.Proc()
        try:
            s = A.Session(p, time.monotonic() + 0.3)
            t = time.monotonic()
            with self.assertRaises(A.Timeout):
                s.request("tools/call", {"name": "trace_feature"})
            self.assertLess(time.monotonic() - t, 5)
        finally:
            p.close()

    def test_oversized_message_is_refused(self):
        with patch.object(A, "MAX_MESSAGE_BYTES", 1000):
            p = self.Proc(b"x" * 3000)   # below the 4 KiB pipe buffer, so os.write cannot block
            try:
                s = A.Session(p, time.monotonic() + 5)
                with self.assertRaises(A.ReaError):
                    s.request("tools/call", {})
            finally:
                p.close()

    def test_payload_over_output_budget_rejected(self):
        call, spec, receipt = fixture("tool_call"), fixture("tool_spec"), fixture("execution_receipt")
        spec.update(tool_id=CV.TOOL_ID, input_schema_id=CV.INPUT_SCHEMA, output_schema_id=CV.OUTPUT_SCHEMA,
                    limits=dict(CV.LIMITS))
        spec["provider"]["id"] = CV.PROVIDER_ID
        call["tool_id"] = receipt["tool_id"] = CV.TOOL_ID
        call["arguments"] = dict(CV.ARGUMENTS)
        call["budget"]["max_output_bytes"] = 100
        sha = call["target_ref"]["verified_digest"]["value"]
        with self.assertRaises(ResultValidationError) as cm:
            CV.normalize(payload(sha), receipt, call, spec)
        self.assertIn(cm.exception.code, ("BUDGET_EXCEEDED", "RESULT_INVALID"))


class RunnerTests(unittest.TestCase):
    def setUp(self):
        import case_manager as cm
        from dacn.config import AppConfig
        self.tmp = tempfile.TemporaryDirectory(prefix="t22-home-")
        self.addCleanup(self.tmp.cleanup)
        self.config = AppConfig.from_home(Path(self.tmp.name))
        self.config.ensure_dirs()
        self.cid = "CASE-" + "1" * 32
        ref = fixture("tool_call")["target_ref"]
        self.state = {"case_id": self.cid, "revision": 1, "target_ref": ref}
        self.cm = cm

    def patched(self, size):
        st = copy.deepcopy(self.state)
        st["target_ref"]["snapshot"]["size_bytes"] = size
        return patch.object(self.cm, "validate_case", lambda s: st), patch.object(self.cm, "read_json", lambda p: st)

    def test_not_available_never_runs(self):
        a, b = self.patched(1000)
        factory = unittest.mock.Mock()
        with a, b:
            row = CV.run(self.config, self.cid, tools_loader=lambda: (_ for _ in ()).throw(RT.NotAvailable("missing")),
                         orchestrator_factory=factory)
        self.assertEqual(row["state"], "NOT_AVAILABLE")
        factory.assert_not_called()
        self.assertEqual(CV.read_status(self.config, self.cid)["state"], "NOT_AVAILABLE")

    def test_too_large_never_runs(self):
        a, b = self.patched(9 * 1024 * 1024)
        loader = unittest.mock.Mock()
        with a, b:
            row = CV.run(self.config, self.cid, tools_loader=loader)
        self.assertEqual(row["state"], "TOO_LARGE")
        loader.assert_not_called()

    def test_tools_missing_or_changed_is_not_available(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RT.NotAvailable):
                RT.load(local=Path(d) / "none.json")
            local = Path(d) / "local.json"
            local.write_text(json.dumps({"local_version": RT.LOCAL_VERSION, "manifest_sha256": "0" * 64}), encoding="utf-8")
            with self.assertRaises(RT.NotAvailable):
                RT.load(local=local)

    def test_status_path_rejects_bad_ids(self):
        for bad in ("../x", "CASE-1", "CASE-" + "g" * 32):
            with self.assertRaises(ValueError):
                CV.status_path(self.config, bad)


class WebCodeViewTests(unittest.TestCase):
    def test_dto_keeps_code_as_text_and_escapes_hidden_chars(self):
        from dacn.web.api import _code_view_dto
        p = payload()
        p["functions"][0]["code"]["text"] = "line1\n\u202eevil\tx"
        dto = _code_view_dto(p)
        code = dto["functions"][0]["code"]
        self.assertEqual(code.split("\n")[0], "line1")
        self.assertNotIn("\u202e", code)
        self.assertEqual(dto["chains"][0]["text"], R.CHAIN_TEXT_VI["C_URL_NETWORK"])
        self.assertEqual(dto["functions"][0]["apis"][0]["group"], "Mạng")
        self.assertFalse(dto["partial"])
        p2 = payload(partial=True)
        p2["functions"][0]["size_bytes"] = 0
        dto2 = _code_view_dto(p2)
        self.assertTrue(dto2["partial"])                      # early stop is shown to the reader
        self.assertIsNone(dto2["functions"][0]["size_bytes"])  # 0 = unknown size (light rea tools), not "0 byte"

    def test_viewer_never_uses_innerhtml(self):
        js = (ROOT / "webui/js/pages/code.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("insertAdjacentHTML", js)
        self.assertIn("pre.textContent", js)
