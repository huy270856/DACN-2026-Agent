"""The case of one scanned file, and the tools that the research AI may ask for (`case-tools-v3`).

The interface that the agent uses is small, so a test can replace it:
    info()  alerted  tools()  use(tool, value, readable=, timeout_s=) -> dict  restore(tool, value, evidence_id, readable=) -> dict

ScanCase opens a case that a scan already made. It never creates one, never decides about the file and never accepts a path
from the model. Every analyzer runs through Controller -> D4 -> ... -> D9; what a run commits to Node C is what the agent
reads. Evidence that the case already holds is read again instead of running the same call twice, when the D9 ledger proves it.
With `stored_only` set nothing runs any more: only what the case already holds can be read. A request that waits for the user, or the
limit of this chat, sets it also in the middle of a question.
"""
import re
import time
from pathlib import Path

import case_manager as cm
from agent.config import AgentConfig
from agent.controller import ControllerReject
from dacn import investigation as inv
from investigation_v4 import code_view_tool as CV, evidence_tools as ET, imports_table_tool as IT, query as Q, structure_tool as ST
from investigation_v4.controller import ToolBinding, V4Controller

from . import evidence as E
from .evidence import address
from .ledger import CodeFailures, Ledger, file_sha, waiting
from .tools import install as PT

VERSION = "case-tools-v3"                                    # v3: a look for waiting requests before every run, a limit on the chat's share of the case, failures of the machine
#                                                              v2: proof by the D9 ledger, stored evidence only, remembered failures, one backend
LIGHT = {"imports": (IT.TOOL_ID, IT.ARGUMENTS), "structure": (ST.TOOL_ID, ST.ARGUMENTS_RAW), "signature": ("static.signature", ET.arguments("static.signature")),
         "version": ("static.version_info", ET.arguments("static.version_info"))}
TOOLS = ("imports", "strings", "structure", "signature", "version", "deep_code", "read_function")
NO_VALUE = ("structure", "signature", "version", "deep_code")
PAGE_AT = re.compile(r"[\s,;]*(?:trang|page|#)\s*(\d{1,4})\s*$", re.I)
MIN_CODE_SECONDS = 60                                        # a shorter first run of deep_code is not worth starting
# The chat shares the case with the product, and Node C keeps every pair of different results of one tool, so the case grows with the square
# of the searches. Measured on one program (searches: bytes added): 11: 0.1 MB, 31: 0.5 MB, 61: 1.5 MB, 100: 3.7 MB; one reading of the
# code adds 0.2 MB. The limit of the case is 8 MiB. 60 runs are 15 to 30 questions and leave more than 3/4 of the case to the product.
MAX_RUNS, MAX_CASE_BYTES = 60, cm.MAX_JSON_BYTES // 4
OWN = tuple(t.replace(".", "_") for t in (PT.STRINGS, PT.CODE))   # as Node C writes the names of tools
_ONLY = "Câu trả lời chỉ dựa vào những gì đã đọc từ trước."
STORED = {"QUARANTINED": "File này đang bị cách ly nên ứng dụng không đọc thêm file. " + _ONLY,
          "BLOCK_REQUEST_PENDING": "File này đang có yêu cầu chờ duyệt nên ứng dụng không đọc thêm file, để yêu cầu đó không mất hiệu lực. " + _ONLY,
          "REQUESTS_UNREADABLE": "Có yêu cầu chặn không đọc được, nên không chắc file này có đang chờ duyệt không. " + _ONLY,
          "CASE_CHANGED": "Hồ sơ của file không còn khớp với lần quét này. " + _ONLY + " Hãy quét lại file.",
          "CHAT_LIMIT": "Trợ lý AI đã đọc thêm đủ số lần cho phép với lần quét này, để hồ sơ của file không quá lớn. " + _ONLY + " Muốn đọc tiếp, hãy quét lại file rồi hỏi ở kết quả mới.",
          "CASE_CLOSED": "Hồ sơ của file này đã đóng. " + _ONLY,
          "FILE_MISSING": "Không còn đọc được file ở chỗ cũ (đã xóa, đổi chỗ hoặc bị khóa). " + _ONLY,
          "FILE_CHANGED": "File đã thay đổi sau lần quét. " + _ONLY + " Hãy quét lại file."}


class CaseProblem(Exception):
    """The case cannot be used for research."""

    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


class ToolProblem(Exception):
    """A tool call that gave nothing. code: fixed word for the log   text: written by code, never text of the analyzer
    broken: the same run would end the same way   failed: the run failed, which may be a passing trouble. After both the agent leaves the
    tool alone for this question only; the slow code analysis is remembered longer, see ledger.CodeFailures   ran: the analyzer itself ran
    and gave nothing."""

    def __init__(self, code, text, broken=False, failed=False, ran=False):
        super().__init__(text)
        self.code, self.broken, self.failed, self.ran = re.sub(r"[^A-Z0-9_]", "_", str(code).upper())[:60], broken, failed, ran


# Trouble of this machine at this moment, no property of the file: never remembered
MACHINE = re.compile(r"RESOURCE_CONSTRAINT|OUT_OF_MEMORY|(?<!CAPABILITY_)UNAVAILABLE|CASE_REVISION_STALE|CASE_BUSY|INTERNAL_ERROR|CLEANUP_INCOMPLETE|CANCELLED|NOT_INSTALLED")


def split_page(value):
    m = PAGE_AT.search(value)
    return (value[:m.start()], max(1, min(int(m.group(1)), PT.MAX_PAGE))) if m else (value, None)


# "DOMAIN:name": the group is no part of the text that the file holds. Without it the search finds the same lines and more, so "not
# found" stays true. A group that stands alone still asks for all of that kind.
GROUP = re.compile(rf"\b(?:{'|'.join(PT.CATEGORIES)})\s*[:=]\s*(?=[^\s,;|])", re.I)


def terms(value):
    """Up to 4 literal search terms and a page. Commas or OR separate terms; without them the words are separate terms."""
    text, page = split_page(value)
    given, text = text.strip(), GROUP.sub("", re.sub(r"[^\x20-\x7e]", " ", text))
    parts = re.split(r"\s*[,;|]\s*|\s+OR\s+", text) if re.search(r"[,;|]|\sOR\s", text) else text.split()
    out = [x for x in dict.fromkeys(re.sub(rf"^({'|'.join(PT.CATEGORIES)}):$", r"\1", p.strip(" *\"'"))[:40].strip() for p in parts) if len(x) >= 2]
    if given and not out:
        raise ToolProblem("BAD_VALUE", "Từ tìm phải là chữ không dấu, từ 2 ký tự.")
    return out[:4], page or 1


def normal(tool, value):
    """One spelling per call, so that a repeat is seen as one."""
    if tool in NO_VALUE:
        return ""
    if value.strip().lower() in ("rỗng", "trống", "none", "null", "all", "tất cả"):       # "empty" written as a word
        return ""
    if tool == "read_function":
        text = re.sub(r"\b(?:0x|FUN_)0*([0-9a-f]{4,16})\b", lambda m: address(m.group(1)), value, flags=re.I)
        text = re.sub(r"\bk([1-8])\b", r"K\1", text)
        return " ".join(text.split())
    text, page = split_page(value)
    text = ", ".join(sorted(terms(text)[0], key=str.lower)) if tool == "strings" and text.strip() else " ".join(text.split())
    return text + (f" trang {page}" if page and page > 1 else "")


class ScanCase:
    def __init__(self, config, case_id, stored_only="", cancel=None):
        """stored_only: a key of STORED when the caller knows a reason to run nothing   cancel: event that stops a running tool"""
        self.config, self.case_id, self.stored_only, self.cancel, self._read = config, case_id, stored_only, cancel, None
        try:
            self.path = Path(cm.case_path(config.cases_dir, case_id))
            state = self.state()
        except Exception as exc:                             # missing, damaged or badly named case: the same answer
            raise CaseProblem("NO_CASE", "Không mở được hồ sơ quét của file này.") from exc
        if inv.source_format_of(state) != "RAW_PE":
            raise CaseProblem("NOT_PE", "Chỉ hỗ trợ file chương trình Windows (PE).")
        pred = inv.read_prediction_evidence(state)
        if not pred:
            raise CaseProblem("NO_DETECTOR_RESULT", "File này chưa có kết quả của bộ phát hiện.")
        self.alerted = str(pred["value"]["predicted_label"]).lower() == "malicious"
        ref = state["target_ref"]
        self.sha, self.size = ref["verified_digest"]["value"], (ref.get("snapshot") or {}).get("size_bytes")
        if not isinstance(self.size, int) or self.size > inv.analysis_limit_bytes():
            raise CaseProblem("TOO_LARGE", "File vượt giới hạn dung lượng phân tích.")
        self.name = Path(ET.original_path_of(state)).name
        self.ledger, self.failures = Ledger(config, case_id, self.sha), CodeFailures(Path(config.home), self.sha, PT.VERSIONS[PT.CODE])
        self._backends = {}

    # ------------------------------------------------------------ the case
    def state(self):
        st = self.path.stat()
        if self._read is None or self._read[0] != (st.st_mtime_ns, st.st_size):
            self._read = (st.st_mtime_ns, st.st_size), cm.validate_case(cm.read_json(self.path))
        return self._read[1]

    def check_file(self):
        """Before a question: a closed case, or a file that is gone or changed since the scan, is only read from the case."""
        if not self.stored_only:
            state = self.state()
            now = None if state.get("lifecycle_status") == "CLOSED" else file_sha(ET.original_path_of(state))
            self.stored_only = "CASE_CLOSED" if state.get("lifecycle_status") == "CLOSED" else "FILE_MISSING" if now is None else "" if now == self.sha else "FILE_CHANGED"
        return self.stored_only

    def _evidence(self, facet, fits=lambda value, version: True):
        """The newest committed evidence of an analyzer that fits. Its run must be in the case as a success, and the D9 ledger must prove it."""
        state = self.state()
        ran = {r.get("tool_run_id") for r in state.get("tool_runs", []) if r.get("status") == "SUCCESS"}
        for e in reversed(state.get("evidence", [])):
            if e.get("facet") == facet and e.get("status") == "SUCCESS" and e.get("tool_run_id") in ran and fits(e["value"], (e.get("source") or {}).get("version")) and self.ledger.proves(e):
                return e
        return None

    def info(self):
        loc = self._evidence("context.file_location")
        loc = loc["value"] if loc else {}
        return {"name": self.name, "size": self.size, "place": loc.get("location_bucket"), "from_web": bool((loc.get("motw") or {}).get("zone")) if loc else None}

    def tools(self):
        """What can be asked for: with stored_only only what the case holds; the code analysis not above its size limit, nor after it failed for this file"""
        if self.stored_only:
            held = {t: self._evidence(LIGHT[t][0]) if t in LIGHT else self.code_ready() if t in ("deep_code", "read_function") else self._evidence(PT.STRINGS, self._fits(PT.STRINGS)) for t in TOOLS}
            return [t for t in TOOLS if held[t]]
        return [t for t in TOOLS if t not in ("deep_code", "read_function") or self.size <= CV.MAX_TARGET_BYTES and not self.lost()]

    def lost(self):
        """Tools that an earlier chat already found to give nothing for this file"""
        return ["deep_code"] if not self.stored_only and self.failures.read() and not self.code_ready() else []

    def code_ready(self):
        """Whether the slow first run of the code analysis is already in the case"""
        return self._evidence(PT.CODE, self._fits(PT.CODE, PT.code_args())) is not None

    def code_state(self):
        """Whether the code of the file can be read -> READ (the case has it) | POSSIBLE | TOO_LARGE | FAILED_BEFORE | NOT_INSTALLED"""
        if self.code_ready():
            return "READ"
        if self.size > CV.MAX_TARGET_BYTES:
            return "TOO_LARGE"
        if self.failures.read():
            return "FAILED_BEFORE"
        try:
            CV.RT.load()
        except CV.RT.NotAvailable:
            return "NOT_INSTALLED"
        return "POSSIBLE"

    def full(self):
        """Whether the chat has used up its share of the case"""
        runs = sum(str(r.get("tool")).replace(".", "_") in OWN for r in self.state().get("tool_runs", []))
        return runs >= MAX_RUNS or self.path.stat().st_size >= MAX_CASE_BYTES

    # ------------------------------------------------------------ running
    @staticmethod
    def _fits(tool, args=None):
        """The evidence of the present analyzer code; with args only the answer to that call"""
        def fits(value, version):
            if version != PT.VERSIONS[tool]:
                return False
            try:
                PT.D0.validate(PT.CONTRACT[tool][1], value)
                PT.check_payload(tool, value, args or {k: value[k] for k in ("terms", "page")})
            except (ValueError, KeyError, TypeError):
                return False
            return tool != PT.CODE or value["status"] == "OK"
        return fits

    def _backend(self, code):
        """The product backend with the analyzers of this chat behind D4. The Ghidra one stands apart, so that the others work without its
        toolchain and never get its limits. -> (registry, orchestrator)"""
        if code not in self._backends:
            extra = {"file_chat_tools": (PT.CODE,)} if code else {"file_chat_tools": (PT.STRINGS,), "include_imports_table": True, "include_structure": True,
                                                                  "evidence_tools": ("static.signature", "static.version_info"), "original_path": ET.original_path_of(self.state())}
            self._backends[code] = inv.build_detector_backend(self.config, **extra)
        return self._backends[code]

    def _refuse_run(self, what):
        """The last look before anything runs: stored evidence only, a request that waits for the user, the limit of the chat, or a stop"""
        self.stored_only = self.stored_only or waiting(self.config.home, self.case_id) or ("CHAT_LIMIT" if self.full() else "")
        if self.stored_only:
            raise ToolProblem("STORED_ONLY", "không chạy được nữa, chỉ đọc được kết quả đã lưu" + what)
        if self.cancel is not None and self.cancel.is_set():
            raise ToolProblem("CANCELLED", "Đã dừng theo yêu cầu.")

    def _run(self, ctrl, tool_id):
        state = self.state()
        try:
            prop = ctrl.validate(ctrl.tool_proposal(ctrl._spec(tool_id), state, "agent-selected analyzer"), state)
            rec = ctrl.run_tool(prop, state, self.path)
        except ControllerReject as exc:
            raise ToolProblem(f"REFUSED_{exc.code}", "Ứng dụng từ chối lần gọi công cụ này.", failed=True) from exc
        if rec.outcome != "SUCCESS" or rec.phase != "COMMITTED":
            code = rec.reason_code or (rec.error if rec.phase == "COMMITTED" else None) or rec.outcome or "FAILED"        # after a commit `error` is a code, before it a text
            if self.cancel is not None and self.cancel.is_set():
                raise ToolProblem("CANCELLED", "Đã dừng theo yêu cầu.")
            late = "TIMEOUT" in f"{rec.outcome} {code}".upper()
            raise ToolProblem(code, "Công cụ chưa kịp xong trong thời gian cho phép." if late else "Lần chạy công cụ này bị lỗi.", broken=late, failed=not late, ran=rec.phase in ("COMMITTED", "VALIDATE"))

    def _ensure(self, tool):
        """A light analyzer of the product. -> (evidence, "COMMITTED" or "RAN")"""
        facet, args = LIGHT[tool]
        e = self._evidence(facet)
        if e:
            return e, "COMMITTED"
        self._refuse_run("")
        registry, orch = self._backend(False)
        self._run(V4Controller(registry, orch, AgentConfig(), self.state(), orch._policy, [ToolBinding(facet, facet, args)]), facet)
        e = self._evidence(facet)
        if e is None:
            raise ToolProblem("NO_RESULT", "Công cụ không cho kết quả dùng được.", failed=True)
        return e, "RAN"

    def _call(self, tool, args, timeout_s=None):
        """The analyzer for text or for code, with checked arguments. -> (evidence, "COMMITTED" or "RAN")"""
        fits = self._fits(tool, args)
        e = self._evidence(tool, fits)
        if e:
            return e, "COMMITTED"
        if tool == PT.CODE and self.size > CV.MAX_TARGET_BYTES:
            raise ToolProblem("TOO_LARGE_FOR_CODE", "Phần đọc mã chỉ hỗ trợ file tối đa 8 MiB.", broken=True)
        self._refuse_run(self._held() if tool == PT.STRINGS else "")
        try:
            backend = self._backend(tool == PT.CODE)
        except CV.RT.NotAvailable as exc:
            raise ToolProblem("CODE_TOOLS_NOT_INSTALLED", "Máy này chưa cài bộ đọc mã.", broken=True) from exc
        try:
            self._run(PT.ArgController(*backend, self.state(), tool, args, timeout_ms=timeout_s and int(timeout_s * 1000), cancel=self.cancel), tool)
            e = self._evidence(tool, fits)
            if e is None:                                    # committed, but the analyzer says that it has no usable result
                status, why = self._said(tool, args)
                raise ToolProblem(why, "Bộ đọc mã không cho kết quả với file này.", broken=status in ("UNSUPPORTED", "TIMEOUT"), failed=status not in ("UNSUPPORTED", "TIMEOUT"), ran=True)
        except ToolProblem as exc:
            limit = PT.LIMITS[tool]["timeout_ms"] / 1000
            if "TIMEOUT" in exc.code and timeout_s and timeout_s < limit:
                exc.broken = False                           # it was stopped by the time left for this question, not by the file
            if tool == PT.CODE and not args["address"] and exc.ran and (exc.broken or exc.failed) and not MACHINE.search(exc.code):
                self.failures.add(exc.code, exc.broken)      # the first, slow run of the whole file
            raise
        if tool == PT.CODE:
            self.failures.clear()
        return e, "RAN"

    def _said(self, tool, args):
        """-> (status, code) that the analyzer itself gave in the newest answer to this call"""
        for e in reversed(self.state().get("evidence", [])):
            v = e.get("value")
            if e.get("facet") == tool and isinstance(v, dict) and all(v.get(k) == args[k] for k in ("mode", "address") if k in args):
                return v.get("status"), v.get("error_code") or "NO_RESULT"
        return None, "NO_RESULT"

    def _held(self):
        """The searches that the case holds, for a chat that may not search again"""
        fits, state = self._fits(PT.STRINGS), self.state()
        old = [e["value"]["terms"] for e in state.get("evidence", []) if e.get("facet") == PT.STRINGS and fits(e["value"], (e.get("source") or {}).get("version"))]
        return ": " + "; ".join(dict.fromkeys(", ".join(t) or "(tất cả)" for t in old[-8:])) if old else ""

    # ------------------------------------------------------------ what the agent calls
    def use(self, tool, value="", readable=(), timeout_s=None):
        """-> {items, scope, matched, terms, functions?, code?, evidence_id, how, version, seconds}. readable: ids and addresses of
        functions that an earlier result showed; nothing else can be read."""
        t0, page = time.monotonic(), None
        if tool not in self.tools():
            raise ToolProblem("UNKNOWN_TOOL", "Không có công cụ này.")
        if tool == "strings":
            words, page = terms(value)
            ev, how = self._call(PT.STRINGS, PT.strings_args(words, page), timeout_s)
            out = E.strings(ev["value"])
        elif tool == "deep_code":
            ev, how = self._call(PT.CODE, PT.code_args(), timeout_s)
            out = E.deep_code(ev["value"])
        elif tool == "read_function":
            f, word, page, ev, how = self._function(value, set(readable), timeout_s)
            out = E.read_function(f, word, page)
        else:
            if tool == "imports" and value and not any(len(w) >= 3 for w in E.words(value)):
                raise ToolProblem("BAD_VALUE", "Từ tìm trong danh sách chức năng phải từ 3 ký tự.")
            ev, how = self._ensure(tool)
            try:
                out = E.imports(ev["value"], value) if tool == "imports" else E.version(ev["value"], self.name) if tool == "version" else getattr(E, tool)(ev["value"])
            except Q.QueryError as exc:
                raise ToolProblem("BAD_VALUE", "Không tìm được với giá trị này.") from exc
        return {**out, "evidence_id": ev["evidence_id"], "how": how, "version": (ev.get("source") or {}).get("version"), "seconds": round(time.monotonic() - t0, 2)}

    def restore(self, tool, value, evidence_id, readable=()):
        """What `use` gave in an earlier process, made again from the case. Nothing runs, and it must be the very same evidence."""
        mode, self.stored_only = self.stored_only, self.stored_only or "RESTORE"
        try:
            got = self.use(tool, value, readable)
        finally:
            self.stored_only = mode
        if got["evidence_id"] != evidence_id:
            raise ToolProblem("NOT_STORED", "Bằng chứng này không còn trong hồ sơ.")
        return got

    def _function(self, value, readable, timeout_s):
        """Only functions that an earlier result showed can be read."""
        text, page = split_page(value)
        m, a = re.search(r"\bK[1-8]\b", text, re.I), re.search(r"\b(?:0x|FUN_)0*([0-9a-f]{4,16})\b", text, re.I)
        want = m.group(0).upper() if m else address(a.group(1)) if a else None
        if want is None or want not in readable:
            raise ToolProblem("UNKNOWN_FUNCTION", "Hàm này chưa xuất hiện trong kết quả nào.")
        word = re.sub(r"\bK[1-8]\b|\b(?:0x|FUN_)[0-9a-f]+", " ", text, flags=re.I).strip(" ,;:()\"'")
        ev, how = self._call(PT.CODE, PT.code_args(), timeout_s)
        v = ev["value"]
        f = next((x for x in v["functions"] if want in (x["id"], x["address"])), None)
        if f is None:
            near = next((x for x in v["neighbours"] if x["address"] == want), None)
            if near and near["original_chars"] <= len(near["text"]):
                links = [near["of"]] if near["link"] == "CALLEE" else []
                return {"id": want, "code": near["text"], "total": near["original_chars"], "apis": [], "callers": links, "callees": [], "strings": []}, word, page, ev, how
            ev, how = self._call(PT.CODE, PT.code_args(want), timeout_s)
            if not ev["value"]["functions"]:
                raise ToolProblem("NO_RESULT", "Không đọc được hàm này.")
            f = {**ev["value"]["functions"][0], "id": want}
        return {"id": f["id"], "code": f["code"]["text"], "total": f["code"]["original_chars"], "apis": [x["name"] for x in f["apis"]] + [x for x in f["other_calls"] if not x.startswith("0x")],
                "callers": f["callers"], "callees": f["callees"], "strings": [s["value"] for s in f["strings"]]}, word, page, ev, how
