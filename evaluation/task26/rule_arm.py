"""Control arm of TASK 26 v2: fixed keyword rules pick the tools and the evidence, no SLM (`rule-arm-v1`).

Same analyzers (Controller, D1-D9), same facts.py and policy as the Agent. Written before the test questions were seen.
A question gets the topics whose words it contains; a follow-up without any topic keeps the topics of the last question.
"""
import re

import api_table as T
import chat as C
import facts as F

VERSION = "rule-arm-v1"
W = lambda x: re.compile(x, re.I)  # noqa: E731
DANGER = W(r"độc hại|mã độc|virus|vi rút|trojan|an toàn|nguy hiểm|tin (?:được|tưởng)|đáng (?:ngờ|tin)|giả mạo|lừa đảo|hại máy")
# What the question asks to do with a thing -> functions whose names say so come first.
VERBS = [(W(r"xóa|xoá"), W("delete|remove")), (W(r"ghi|lưu|sửa|tạo"), W("write|set|create|copy|save")), (W(r"đọc|xem|lấy"), W("read|get|query|enum|find")),
         (W(r"tải"), W("download|readdata|readfile|recv")), (W(r"gửi"), W("send|write")), (W(r"chạy|mở"), W("execute|createprocess|start|open"))]
# topic -> (question words, [(tool, value)], function topics, words that make a string relevant)
TOPICS = {
    "WHO": (W(r"công ty|hãng|tác giả|nhà phát hành|ai (?:làm|viết|tạo|phát hành|ký)|của ai|chữ ký|\bký\b|chính hãng|nguồn gốc"), [("signature", ""), ("version", "")], (), None),
    "WHAT": (W(r"dùng để làm gì|là (?:file |phần mềm |chương trình )?gì|để làm gì|công dụng|chức năng|phần mềm nào|phiên bản|tên gốc|đổi tên"), [("version", ""), ("strings", "usage")], (), W(r"\busage\b")),
    "NET": (W(r"mạng|internet|\bweb\b|máy chủ|server|tải (?:về|xuống|lên)|gửi (?:dữ liệu|thông tin|đi)|kết nối|online|url|địa chỉ|trang web"),
            [("imports", "Http, Internet, socket, connect, WSA, Url"), ("strings", "URL")], ("NET",), W("https?://|www")),
    "FILE": (W(r"\bfile (?:nào|khác)|xóa file|ghi (?:file|đè)|đọc file|thư mục|tập tin|tài liệu|ổ đĩa"), [("imports", "File, Directory, Folder"), ("strings", "WINDOWS_PATH")], ("FILE",), W(r"[A-Z]:\\|\\\w+\\|%\w+%")),
    "REG": (W(r"registry|khởi động cùng|tự chạy|tự khởi động|cài đặt hệ thống"), [("imports", "Reg"), ("strings", "REGISTRY")], ("REG", "SERVICE"), W(r"software\\|hkey|currentversion")),
    "PROC": (W(r"chạy (?:chương trình|lệnh|phần mềm) khác|tiến trình|mở chương trình|dòng lệnh|cmd|powershell"), [("imports", "Process, ShellExecute"), ("strings", "COMMAND")], ("PROC", "INJECT"), W(r"\.exe|cmd|powershell")),
    "INPUT": (W(r"bàn phím|gõ phím|phím|chuột|theo dõi tôi"), [("imports", "Key, Hook, Input")], ("INPUT",), None),
    "CLIP": (W(r"clipboard|bộ nhớ tạm|copy|sao chép nội dung"), [("imports", "Clipboard")], ("CLIP",), None),
    "SCREEN": (W(r"màn hình|chụp"), [("imports", "BitBlt, PrintWindow, GetDC")], ("SCREEN",), None),
    "AUDIO": (W(r"micro|ghi âm|thu âm|âm thanh|camera|webcam"), [("imports", "waveIn, waveOut, Sound, Capture")], ("AUDIO",), None),
    "CRED": (W(r"mật khẩu|đăng nhập|tài khoản|password"), [("imports", "Cred, Logon, Crypt"), ("strings", "password, login, credential")], ("CRED", "CRYPTO"), W("password|login|credential")),
    "CRYPTO": (W(r"mã hóa|giải mã|chứng thư|băm"), [("imports", "Crypt, Cert, Hash")], ("CRYPTO",), None),
    "SERVICE": (W(r"dịch vụ|chạy ngầm|chạy nền|\bservice\b"), [("imports", "Service"), ("strings", "service")], ("SERVICE",), W("service")),
    "PACK": (W(r"nén|đóng gói|che giấu|bất thường|cấu trúc|lạ không"), [("structure", "")], (), None),
    "CODE": (W(r"trong mã|đoạn mã|hàm nào|bên trong|cách (?:nó )?hoạt động|cụ thể|chi tiết|khi (?:chạy|bấm|mở)|như thế nào|điều kiện"), [("deep_code", ""), ("read_function", "K1")], (), None),
    "STR": (W(r"thông báo|dòng chữ|nội dung chữ|tiếng|tùy chọn|tham số|lệnh nào"), [("strings", "usage, option, error")], (), W("usage|option|error|--|/")),
}
ORDER = list(TOPICS)


class RuleChat(C.Chat):
    """Same case, tools, log and wording as the Agent; every choice is made by the table above."""

    def __init__(self, case, trace_path, **kw):
        self.case, self.trace_path, self.say, self.tamper = case, C.Path(trace_path), kw.get("say", print), kw.get("tamper") or {}
        self.obs, self.lines, self.turns, self.messages, self.topics, self.model_s = [], {}, 0, [], [], 0.0
        self.model = self.digest = None
        self.opening()

    def ask(self, question):
        self.turns += 1
        t0, runs0, question = C.time.monotonic(), len(self.case.runs), C.clean(question, 600)
        asks = "ACTION" if F.ACTION.search(question) else "DANGER" if DANGER.search(question) else "HAPPENED" if F.happened(question) else "CONTENT"
        topics = [t for t, v in TOPICS.items() if v[0].search(question)]
        if not topics and asks in ("DANGER", "ACTION"):
            topics = ["WHO", "PACK"]
        topics = topics or self.topics or ["WHAT"]
        self.topics, steps, used = topics, [], []
        for tool, value in dict.fromkeys(x for t in topics[:3] for x in TOPICS[t][1]):
            o = self.observe(tool, value)
            if o.get("repeat"):
                o = next(x for x in self.obs if x["tool"] == tool and x["value"].lower() == value.lower())
            steps.append({"n": len(steps) + 1, "action": tool, "value": value, "observation": dict(o)})
            if "lines" in o:
                used.append(o)
        ev = self.pick(topics[:3], used, [v for q, v in VERBS if q.search(question)])
        found = [e for e in ev if "." in e["id"]]
        sel = {"thought": ",".join(topics), "asks": asks, "evidence": ev, "enough": "YES" if found else "NO", "missing": "NONE" if found else "NOT_FOUND",
               "suggestion": "MANUAL_REVIEW" if asks == "ACTION" and self.case.alerted else "WATCH" if asks == "ACTION" else "NONE"}
        return self.finish({"question": question, "steps": steps, "end": "ANSWERED", "answer": self.present(sel, question, self.failed(steps))}, t0, runs0)

    def pick(self, topics, used, verbs):
        groups = {g for t in topics for g in TOPICS[t][2]}
        words = [TOPICS[t][3] for t in topics if TOPICS[t][3]]
        out = []
        for o in used:
            best = []
            for k, x in o["lines"].items():
                names = [n for n in F.NAME.findall(x) if T.api(n) and (not groups or T.api(n)[0] in groups)]
                if o["tool"] == "imports" and names:
                    said = [n for n in names if any(v.search(n) for v in verbs)]
                    best.append((0 if said else 1, k, (said or names)[:4]))
                elif o["tool"] == "strings" and not x.startswith("[" + F.CERT) and any(w.search(x) for w in words):
                    best.append((0, k, []))
                elif o["tool"] == "signature" and x.startswith("Người ký") or o["tool"] == "version" and x.startswith(("FileDescription", "CompanyName", "ProductName")):
                    best.append((0, k, []))
                elif o["tool"] == "structure" or o["tool"] in ("deep_code", "read_function") and names:
                    best.append((1, k, names[:4]))
            out.append([{"id": k, "quotes": q} for _, k, q in sorted(best, key=lambda b: b[0])] or ([{"id": o["id"], "quotes": []}] if not o["lines"] else []))
        picked = [row[i] for i in range(5) for row in out if i < len(row)]        # one from each result in turn
        return picked[:5]
