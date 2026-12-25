"""The research AI for one scanned file (`file-chat-agent-v6`): say what is missing, pick a tool, read the result, say again,
then write; code checks every sentence.

The SLM chooses the tool and the value. Code owns the rest: which tools are offered, the budget, repeats, what counts as
evidence, what the user may read. The SLM cannot change the detector result, act on the file, or give a path.
"""
import difflib
import re
import time
import uuid
from datetime import datetime, timezone

from . import cards as K, case_tools as CT, model as M, prompts as P, render as R, text as X
from .cards import nearest, words
from .session import VERSION as S_VERSION, Session, number

VERSION = "file-chat-agent-v6"
MAX_STEPS, PAST_STEPS = 6, 2                                 # tool steps for one question; for a question about what already happened
MAX_SECONDS, WRITE_SECONDS = 300, 45                         # for one question; kept back for writing the answer
STEP_TOKENS, WRITE_TOKENS = 400, 1100
STALE = 2                                                    # results in a row without a new card after which the AI is no longer asked to look on
SAME_ANSWER, SAME_GAP = 0.87, 0.6
OTHER_NAME = "Tên người ký trong chữ ký số, vì tên công ty đang có chỉ là lời file tự khai."
MOSTLY = 0.6                                                 # this part of an answer in sentences already given makes it a repeat


# "Who really published this file" cannot be answered by reading it: the self-declared name and the signer are all there is. The 9B
# named this gap at every step and ran every tool for it, also after the prompt said so (replays r1 to r3). The rule holds only for a
# question that itself asks who made, owns or published THIS file; a server, a domain or a driver also belongs to somebody.
_TRUE, _MAKER = r"(?:thực sự|thật sự|thực tế|chính thức|đích thực|\bthật\b)", r"(?:phát hành|sở hữu|thuộc về|tác giả|công ty|\bhãng\b|nguồn gốc)"
_PUBLISHER, _MORE = re.compile(rf"{_TRUE}.{{0,40}}{_MAKER}|{_MAKER}.{{0,40}}{_TRUE}", re.I), re.compile(r"hành vi|chức năng|\bgửi\b|kết nối|registry|dịch vụ|mã độc|làm gì|mục đích|công dụng", re.I)
_OTHER = re.compile(r"máy chủ|server|tên miền|địa chỉ|trang web|website|driver|trình điều khiển|thiết bị|thư viện|tài khoản|dữ liệu|bên nhận|\bđích\b", re.I)
_WHO = r"(?:ai|(?:công ty|hãng|tổ chức|nhà phát hành|nhà sản xuất|nhà|đơn vị|bên|nước|người|nơi)(?: \w+)? nào)"
_MAKE = r"(?:làm|tạo|viết|phát hành|phát triển|sản xuất|sở hữu|cung cấp|lập trình|xây dựng)(?: ra)?"
_THIS = r"(?:(?:file|tệp|tập tin|phần mềm|chương trình|ứng dụng|công cụ|cái)(?: [\w.\-]+\.\w{2,4})?(?: này| đó)?|nó|[\w.\-]+\.(?:exe|dll|sys|ocx|scr)(?: này| đó)?)"
_END = r"(?=\W*$|\s*[,.;:?!]| (?:vậy|thế|ạ|hả|nhỉ|và|hay)\b)"
_START = r"(?:^|[,;:.?!]\s*|\b(?:vậy|thế|rằng|biết|hỏi|xem|thì|và)\s+)"
ASKS_PUBLISHER = re.compile(rf"{_START}{_THIS}(?: (?:là|thật ra|thực ra|thực sự|thật sự|có))* (?:(?:của|do|từ|thuộc(?: về)?) {_WHO}\b|{_WHO} {_MAKE}\b|(?:nguồn gốc |xuất xứ )?từ đâu)|"
                            rf"\b{_WHO} (?:là người |đã )?{_MAKE} {_THIS}{_END}|"
                            rf"\b(?:tác giả|nhà (?:phát hành|sản xuất|phát triển)|chủ sở hữu|nguồn gốc|xuất xứ|(?:công ty|hãng|người|bên|đơn vị) {_MAKE})(?: (?:thật|thật sự|thực sự))?(?: của)? {_THIS}(?:\W*$| (?:thật sự |thực sự )?(?:là |ở )?(?:ai|gì|đâu|từ đâu|{_WHO})\b)|"
                            rf"^\W*(?:(?:vậy|thế|thì|là) )*(?:(?:của|do|thuộc(?: về)?) {_WHO}\b|{_WHO} {_MAKE}{_END})", re.I)


def publisher_gap(question, gap):
    """The question asks who is behind this file, and only the true publisher is missing. A gap that also names what the file does, or
    something else that belongs to somebody, can still be filled by a tool."""
    return bool(ASKS_PUBLISHER.search(question) and _PUBLISHER.search(gap)) and not _MORE.search(gap) and not _OTHER.search(gap)


def fit(cards, now, room, where, near=()):
    """The cards that fit into `room` characters: the file, the detector and the cards near to the question first, then the first
    lines of every result, results of this question and newer results before older ones. A card is shown whole or not at all. -> (cards in their order, left out)"""
    number = lambda c: int(c["obs"][1:]) if c.get("obs") else 0  # noqa: E731
    at, rank = {}, {}
    for i, c in cards.items():
        at[c.get("obs")] = at.get(c.get("obs"), -1) + 1
        rank[i] = (0,) if not c.get("obs") or i in near else (1, at[c["obs"]] // 6, c["kind"] == "UNEXPLAINED", c["obs"] not in now, -number(c), at[c["obs"]])
    keep, means = set(), set()
    for i in sorted(cards, key=lambda i: rank[i]):
        extra = [] if where else [m for m in cards[i]["means"] if m not in means]
        size = len(P.row(i, cards[i], where)) + 1 + sum(len(m) + 3 for m in extra)
        if size <= room:
            room -= size
            keep.add(i)
            means |= set(extra)
    return {i: c for i, c in cards.items() if i in keep}, len(cards) - len(keep)


def alike(a, b):
    a, b = words(a), words(b)
    return bool(a) and difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() >= SAME_ANSWER


class Agent:
    def __init__(self, case, model, session=None, *, log=None, clock=time.monotonic):
        self.case, self.model, self.log, self.clock = case, model, log, clock
        self.session = session or Session(getattr(case, "case_id", ""))
        self.info = case.info()

    # ------------------------------------------------------------ state
    def cards(self):
        return K.build(self.info, self.case.alerted, self.session.observations)

    def left(self):
        return MAX_SECONDS - (self.clock() - self.t0)

    def offered(self, blocked):
        """Tools that can still add something: did not fail for this question, not used up, enough time left"""
        used, usable = {o["tool"] for o in self.session.observations}, self.case.tools()
        out = [t for t in P.TOOLS if t in usable and t not in blocked and not (t in CT.NO_VALUE and t in used)]
        if "read_function" in out and not self._unread():
            out.remove("read_function")
        if "deep_code" in out and not self.case.code_ready() and self.left() - WRITE_SECONDS < CT.MIN_CODE_SECONDS:
            out.remove("deep_code")
        if "deep_code" in out and not used and len(out) > 1:       # the slow tool is no first look: with nothing seen yet, the SLM picks it even for a question about the name
            out.remove("deep_code")
        return out

    # ------------------------------------------------------------ model
    def _ask(self, kind, system, user, schema, tokens, keep=0):
        """One answer in the asked form; one more try when it is no JSON. keep: seconds of this question that the call may not use"""
        for n in range(2):
            t0, left = self.clock(), self.left() - keep
            try:
                if left < 1:
                    raise M.ModelProblem("MODEL_TIMEOUT", "Model không trả lời kịp.")
                out, meta = self.model.ask(system, user, schema, tokens * (n + 1), left)
            except M.ModelProblem as exc:
                self.calls.append({"for": kind, "error": exc.code, "seconds": round(self.clock() - t0, 2)})
                raise
            self.calls.append({"for": kind, **meta})
            if out is not None:
                return out
        raise M.ModelProblem("BAD_OUTPUT", "Model trả lời sai định dạng hai lần.")

    def _step(self, question, now, done, menu, readable, left, push=None, declared=False, deeper=False):
        cards, previous = self.cards(), self._previous()
        code = self.code if self.code and self.code["obs"] in now else None
        near = nearest(cards, question, self.gap)
        tried = {t: [o["value"] for o in self.session.observations if o["tool"] == t] for t in menu}
        make = lambda shown, out: P.step_prompt(question, shown, now, done=done, menu=menu, readable=readable, left=left, left_out=out, code=code, previous=previous, push=push,
                                                tried=tried, same_gap=self.same_gap, declared=declared, last=self.last, past=X.happened(question), near=near, deeper=deeper)  # noqa: E731
        room = self.model.room(P.STEP, STEP_TOKENS) - len(make({}, 99))
        shown, out = fit(cards, now, room, True, near)
        self.full |= out > 0
        ends = [e for e in P.END if not (push is not None and e == "answer" or deeper and e != "no_useful_tool")]
        got = self._ask("step", P.STEP, make(shown, out), P.step_schema(menu, ends, readable, tried, shown), STEP_TOKENS, keep=WRITE_SECONDS)
        gap, cut = X.whole(got.get("missing"), P.GAP_CHARS)
        action, have = got.get("action"), got.get("have")
        return {"have": [i for i in have if i in shown][:P.MAX_HAVE] if isinstance(have, list) else [], "missing": X.first_sentence(X.clean(gap)), "missing_cut": cut, "enough": got.get("enough") if got.get("enough") in ("YES", "PARTLY", "NO") else "NO",
                "action": action if action in [*menu, *ends] else "INVALID", "value": X.clean(got.get("value") or "")[:P.VALUE_CHARS]}

    def _unread(self):
        """What can still be read: functions not read yet, and the next page of those shown only in part"""
        full, part = set(), set()
        for o in self.session.observations:
            if o["tool"] == "read_function":
                at = re.search(r"trang (\d+)/(\d+)", o["scope"])
                whole = any(isinstance(i, dict) and i.get("kind") == "untranslated" and i.get("complete") for i in o["items"].values()) or bool(at) and at.group(1) == at.group(2)
                (full if whole else part).add(o["value"].split()[0])
        out = []
        for i in self.session.readable:
            if i in full:
                continue
            if i in part:
                seen = [int(n) for o in self.session.observations if o["tool"] == "read_function" for n in re.findall(rf"^{i} trang (\d+)$", o["value"])]
                out += [f"{i} trang {max(seen, default=0) + 1}"]
            else:
                out.append(i)
        return sorted(out, key=lambda i: not i.startswith("K"))[:16]      # the chosen functions first; a long list of bare addresses helps nobody

    def _own_word(self, have):
        """Whether the SLM points only at what the file says about itself, or at the name and folder of the chosen file when that is not asked"""
        cards, word = self.cards(), ("SELF_DECLARED",) if X.about_chosen(self.question) else ("SELF_DECLARED", "FILE")
        return bool(have) and all(cards[i]["kind"] in word for i in have)

    def _previous(self):
        t = next((t for t in reversed(self.session.turns) if t["message"] != "NOTHING_MORE"), None)
        return (t["question"], t["answer"] or "(chưa trả lời được)") if t else None

    # ------------------------------------------------------------ tools
    def _use(self, tool, value, blocked):
        """Runs one tool. -> the log row of this step, with its observation in the session when it worked"""
        s, row = self.session, {"tool": tool, "value": value, "result": "", "evidence_id": None, "cards": [], "added": 0, "seconds": 0.0}
        t0 = self.clock()
        try:
            value = row["value"] = CT.normal(tool, value)
            same = next((o for o in s.observations if o["tool"] == tool and o["value"].lower() == value.lower()), None)
            if same:
                raise CT.ToolProblem("REPEATED", f"đã xem rồi ở {same['id']}, không chạy lại; muốn dùng tiếp công cụ này phải đưa value khác")
            before = {c["text"] for c in self.cards().values()}
            got = self.case.use(tool, value, readable=list(s.readable), timeout_s=max(1.0, self.left() - WRITE_SECONDS))
        except CT.ToolProblem as exc:
            again = exc.code in ("REPEATED", "STORED_ONLY") and any(r["tool"] == tool and r.get("result") == exc.code for r in self.steps)
            if again or exc.failed or exc.broken or "TIMEOUT" in exc.code:       # the first repeat may still lead to another value
                blocked.add(tool)                            # for this question only: the next one finds the tool again
            row.update(result=exc.code, message=str(exc), failed=exc.failed or exc.broken, seconds=round(self.clock() - t0, 2))
            return row
        o = s.add(tool, value, got)
        if got.get("code"):
            self.code = {**got["code"], "obs": o["id"]}
        mine = {i: c for i, c in self.cards().items() if c.get("obs") == o["id"]}
        new = [i for i, c in mine.items() if c["text"] not in before and c["kind"] != "UNEXPLAINED"]
        if not new and [r.get("result") for r in self.steps if r["tool"] == tool][-2:] == ["NOTHING_NEW"] * 2:
            blocked.add(tool)                                # three times in a row nothing new: another tool, or the end (a run read six bare addresses for one gap)
        row.update(result="FOUND" if new else "NOTHING_NEW", observation=o["id"], scope=o["scope"], evidence_id=o["evidence_id"], how=o["how"], version=o["version"], cards=list(mine), added=len(new), seconds=round(self.clock() - t0, 2))
        return row

    @staticmethod
    def _done(row):
        head = f"- {row['tool']}" + (f" \"{row['value']}\"" if row["value"] else "") + ": "
        if row["result"] == "FOUND":
            return head + f"thêm {row['added']} thẻ ({row['observation']}). {row['scope']}"
        return head + (f"không thêm gì mới. {row['scope']}" if row["result"] == "NOTHING_NEW" else row.get("message", "không được"))

    # ------------------------------------------------------------ the loop
    def _investigate(self, question, on_step, cancel):
        """-> (stop code, gap statement)"""
        past, blocked, done, stale, gap = X.happened(question), set(), [], 0, ""
        limit = PAST_STEPS if past else MAX_STEPS
        looked = lambda: any(o["id"] in self.now for o in self.session.observations) or bool(self.session.observations)  # noqa: E731
        for n in range(limit + 1):                           # the last round may only decide how to end
            if cancel():
                return "CANCELLED", gap
            if self.left() <= WRITE_SECONDS:
                return "BUDGET_TIME", "" if self.steps else gap        # the last result may have filled the gap; an old gap is not shown
            menu = self.offered(blocked) if n < limit else []
            if not menu:                                     # one look at the last result, only to say what is still missing
                last = self._step(question, self.now, done, [], [], 0) if self.steps else {"enough": "NO", "missing": gap}
                return "ENOUGH" if last["enough"] == "YES" else "BUDGET_STEPS" if n == limit else "NO_TOOL_LEFT", last["missing"] if last["enough"] != "YES" else ""
            look = self.deeper and not any(r["tool"] for r in self.steps)            # the user asked to look further, so an answer from the known cards is no choice
            step = self._step(question, self.now, done, menu, self._unread(), limit - n, deeper=look)
            last, gap = gap, step["missing"] if step["enough"] != "YES" else ""
            self.same_gap = 0 if not gap else self.same_gap + 1 if difflib.SequenceMatcher(None, last, gap, autojunk=False).ratio() >= SAME_GAP else 1
            untried = [t for t in menu if t not in {r["tool"] for r in self.steps} and (t not in {o["tool"] for o in self.session.observations} or t not in CT.NO_VALUE)]
            # The SLM sees the gap but goes on to answer (E4), or answers before anything in the file was looked at.
            # It answers from the file's own word only: asked once more, because a name or description does not say what the program does,
            # For the question who made it, the signature is the second source of a name, and code reads it: a small model that has a name in front
            # of it never asks for it. The log and the step say that code chose it.
            ready = (step["action"] == "answer" or step["enough"] == "YES") and self._own_word(step["have"]) and not past and not look
            other = ready and "signature" in menu and bool(ASKS_PUBLISHER.search(question))
            declared = ready and not other and {o["tool"] for o in self.session.observations} <= {"version", "signature"}
            if other:
                step, gap = {**step, "enough": "PARTLY", "action": "signature", "value": "", "missing": OTHER_NAME}, OTHER_NAME
            elif declared:
                step = self._step(question, self.now, done, menu, self._unread(), limit - n, declared=True)
                gap = step["missing"] if step["enough"] != "YES" else ""
            pushed = other or step["action"] == "answer" and (step["enough"] != "YES" or not looked()) and untried and stale < STALE and not past
            if pushed and not other:
                first = step
                step = self._step(question, self.now, done, menu, self._unread(), limit - n, push=first["missing"])
                gap = step["missing"] or gap
            self.gap = gap
            row = {"n": n + 1, "have": step["have"], "missing": step["missing"], "missing_cut": step["missing_cut"], "enough": step["enough"], "pushed": bool(pushed and not other), "declared": declared, "by_code": other, "action": step["action"]}
            if step["action"] == "ask_user" and not looked():
                self.steps.append({**row, "tool": None})
                return "ASK_USER", gap
            if step["action"] == "no_useful_tool":
                m = re.search("|".join(P.STOP), step["value"].upper())
                self.steps.append({**row, "tool": None})
                return m.group(0) if m else "OTHER", gap
            if step["action"] in menu and publisher_gap(question, gap) and {"version", "signature"} <= {o["tool"] for o in self.session.observations}:
                self.steps.append({**row, "tool": None})
                return "PUBLISHER_UNVERIFIED", gap
            if step["action"] in ("answer", "ask_user") or step["enough"] == "YES" and self.session.observations and not pushed and not look:
                self.steps.append({**row, "action": "answer", "tool": None})
                return "ENOUGH" if step["enough"] == "YES" else "ANSWERED_WITH_GAP", gap
            if cancel():
                return "CANCELLED", gap
            if self.left() <= WRITE_SECONDS:                 # the step itself used up the time
                return "BUDGET_TIME", "" if self.steps else gap
            if step["action"] not in menu:
                self.steps.append({**row, "tool": None, "result": "UNKNOWN_TOOL"})
                done.append("- (chọn một công cụ không có trong danh sách)")
                continue
            row_ui = {"n": n + 1, "tool": step["action"], "label": R.TOOL_VI[step["action"]], "looked_for": R.looked_for(step["action"], step["value"]), "by_code": other}
            on_step({**row_ui, "state": "RUNNING"})
            used = self._use(step["action"], step["value"], blocked)
            if used.get("observation"):
                self.now.add(used["observation"])
                self.last = used["observation"]
            stale = stale + 1 if used["result"] == "NOTHING_NEW" else 0 if used["result"] == "FOUND" else stale
            self.steps.append({**row, **used})
            done.append(self._done(used))
            on_step({**row_ui, "looked_for": R.looked_for(step["action"], used["value"]), "state": "DONE", "message": "" if used.get("observation") else R.step_text(used["result"]), "result": used["result"], "added": used["added"], "seconds": used["seconds"]})
        return "BUDGET_STEPS", gap

    # ------------------------------------------------------------ writing
    def _draft(self, question, gap, again=()):
        """-> ([{"kind", "text", "evidence"}], unknown codes, shown cards)"""
        cards, previous = {i: c for i, c in self.cards().items() if c["kind"] != "DETECTOR"}, self._previous()       # code alone speaks for the detector
        near = nearest(cards, question)
        make = lambda shown, out: P.writer_prompt(question, shown, self.now, gap=gap, left_out=out, previous=previous, again=again, near=near, deeper=self.deeper)  # noqa: E731
        room = self.model.room(P.WRITER, WRITE_TOKENS) - len(make({}, 99)) - 80
        shown, out = fit(cards, self.now, room, False, near)
        self.full |= out > 0
        got = self._ask("write", P.WRITER, make(shown, out), P.writer_schema(shown), WRITE_TOKENS)
        rows = []
        for s in got.get("sentences") or []:
            if isinstance(s, dict) and isinstance(s.get("evidence"), list):
                text, _ = X.whole(s.get("text"), P.SENTENCE_CHARS)
                rows += [{"kind": s.get("kind"), "text": text, "evidence": [i for i in s["evidence"] if i in shown]}] if text else []      # only cards that were shown can be cited (E9)
        return rows, [u for u in got.get("unknown") or [] if u in P.CHOICES], shown

    def _repeats(self, question, checks):
        """-> (whether this is an earlier answer again although another question was asked (E5) or more was asked for, whether it still says something new)"""
        mine = [c["text"] for c in checks if c["status"] != "DROP"]
        earlier = [s for t in self.session.turns if self.deeper or words(t["question"]) != words(question) for s in t["sentences"]]
        said = [x for x in mine if any(alike(x, s) for s in earlier)]
        return sum(map(len, said)) >= MOSTLY * sum(map(len, mine)), any(x not in said and not R.C.OPEN.search(x) for x in mine)

    def _write(self, question, gap, cancel):
        """-> (status, the sentences of the SLM, unknown codes, shown cards, message, every version for the log). At most one rewrite."""
        again, versions = (), []
        for n in range(2):
            try:
                rows, unknown, shown = self._draft(question, gap, again)
            except M.ModelProblem:
                if n:                                        # the first version stands as not usable
                    break
                raise
            checks = R.judge(rows, shown, question)
            versions.append([{**c, "kind": s["kind"], "said": s["text"]} for s, c in zip(rows, checks)])
            kept = any(c["status"] != "DROP" for c in checks)
            same, new = self._repeats(question, checks) if kept else (False, False)
            same = same and not (n and new)                  # the second version may name known facts again to answer from them
            if kept and not same:
                return "ANSWERED", rows, unknown, shown, "", versions
            why = list(dict.fromkeys(P.WHY.get(x, x) for c in checks for x in c["reasons"] if c["status"] == "DROP"))
            again = ["Nó phần lớn lặp lại điều người dùng đã đọc. Hãy viết điều mới."] if same and self.deeper else ["Nó phần lớn lặp lại câu trả lời của một câu hỏi khác. Câu hỏi này hỏi điều khác; hãy trả lời đúng điều được hỏi, hoặc nói điều gần nhất mà thẻ cho thấy."] if same else [f"Câu bị loại vì {x}." for x in why] or ["Không có câu nào."]
            if n == 1 or cancel() or self.left() < 15:
                break
        return "CANNOT_ANSWER", [], unknown, shown, ("NOTHING_MORE" if self.deeper else "SAME") if same else "CANNOT", versions

    # ------------------------------------------------------------ one question
    def ask(self, question, *, deeper=False, on_step=lambda step: None, cancel=lambda: False):
        """-> the result for the UI, see render.build   deeper: the user has read an answer to this question and wants the AI to look further"""
        question = self.question = X.clean(question)[:1000]
        self.deeper = deeper
        self.t0, self.now, self.steps, self.calls, self.code, self.full, self.same_gap, self.last, self.gap = self.clock(), set(), [], [], None, False, 0, None, ""
        rows, unknown, versions, error, message, notice = [], [], [], None, "", None        # message: key of session.MESSAGES   notice: text for an end that is not stored
        status, stop, gap, shown = "ERROR", "MODEL_ERROR", "", {}
        try:
            try:
                stop, gap = ("BY_CODE", "") if X.asks_reason(question) else self._investigate(question, on_step, cancel)
            except M.ModelProblem as exc:                    # a step that took too long goes on to the answer, for which time was kept
                if exc.code != "MODEL_TIMEOUT" or not self.session.observations:
                    raise
                stop, error = "BUDGET_TIME", exc.code
            if stop == "CANCELLED" or cancel():
                status, stop = "CANCELLED", "CANCELLED"
            elif stop == "BY_CODE":
                status, message = "ANSWERED", "REASON"
            elif stop == "ASK_USER":
                status, notice = "ASK_USER", R.ASK_BACK
            elif deeper and not any(r.get("added") for r in self.steps):
                status, message = "CANNOT_ANSWER", "NOTHING_MORE"            # nothing new was read, so nothing new can be written
            else:
                on_step({"n": len(self.steps) + 1, "tool": None, "label": "Viết câu trả lời", "state": "RUNNING"})
                status, rows, unknown, shown, message, versions = self._write(question, gap, cancel)
                if cancel():
                    status, stop, rows = "CANCELLED", "CANCELLED", []
        except M.ModelProblem as exc:
            error = exc.code
            if cancel():
                status, stop = "CANCELLED", "CANCELLED"
            elif self.session.observations:                  # what the tools read is not lost with the model
                status, message = "CANNOT_ANSWER", "NO_MEMORY" if exc.code == "MODEL_NO_MEMORY" else "NOT_WRITTEN"
            else:
                status, stop, notice = "ERROR", exc.code if exc.code in R.STOPPED else "MODEL_ERROR", str(exc)
        except Exception as exc:                             # a defect must end this question with an honest message and a log row, not a lost job
            status, stop, error, notice, rows = "ERROR", "INTERNAL_ERROR", f"INTERNAL_{type(exc).__name__}", R.DEFECT, []
        notice = "Đã dừng theo yêu cầu." if status == "CANCELLED" else notice
        lost = [] if stop == "BY_CODE" else self.case.lost()
        turn = {"id": "TURN-" + uuid.uuid4().hex[:16], "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "question": question, "deeper": deeper, "status": status, "stop": stop, "message": message, "gap": gap, "unknown": unknown,
                "rows": rows, "shown": list(shown), "last": max((number(o["id"]) for o in self.session.observations), default=0), "now": sorted(self.now, key=number),
                "broken": list(dict.fromkeys([*lost, *(r["tool"] for r in self.steps if r["tool"] and r.get("failed"))])),
                "steps": [{"n": r["n"], "tool": r["tool"], "value": r.get("value", ""), "result": r.get("result", ""), "added": r.get("added", 0), "seconds": r.get("seconds", 0.0), "by_code": bool(r.get("by_code")),
                           "enough": r["action"] == "answer" and r["enough"] == "YES", "observation": r.get("observation")} for r in self.steps],
                "context_full": self.full, "stored_only": self.case.stored_only, "model": {"name": self.model.name, "digest": self.model.digest[:12]}, "seconds": round(self.clock() - self.t0, 1)}
        cards = {}
        try:
            cards = self.cards()
            result = self.session.keep(turn, self.info, self.case.alerted) if status in ("ANSWERED", "CANNOT_ANSWER") else self.session.view(turn, self.info, self.case.alerted, notice)
        except Exception as exc:
            status, stop, error = "ERROR", "INTERNAL_ERROR", f"INTERNAL_{type(exc).__name__}"
            turn.update(status=status, stop=stop, rows=[], gap="", unknown=[], shown=[], last=0, now=[], broken=[], steps=[])
            result = self.session.view(turn, self.info, self.case.alerted, R.DEFECT)
        if self.log:
            self.log.write("turn", {
                "case_id": self.session.case_id, "turn_id": turn["id"], "question": question, "deeper": deeper, "status": status, "stop": stop, "error": error, "steps": self.steps, "gap": gap, "cards_shown": list(shown),
                "bad_items": [i for c in cards.values() if c.get("bad") for i in c["items"]], "context_full": self.full, "stored_only": turn["stored_only"], "versions_checked": versions, "unknown": unknown,
                "answer": [s["text"] for s in result["answer"]], "message": result["message"], "model_calls": self.calls, "seconds": result["seconds"], "model": self.model.name, "model_digest": self.model.digest,
                "versions": {"agent": VERSION, "step": P.STEP_VERSION, "writer": P.WRITER_VERSION, "cards": K.VERSION, "check": R.C.VERSION, "result": R.VERSION, "case_tools": CT.VERSION, "session": S_VERSION}})
        return result
