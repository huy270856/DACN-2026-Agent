"""TASK 27: card "Giải thích dễ hiểu về file này" (`explain-file-v1`), written by code, no SLM.

Reads only evidence already committed in Node C for this scan's case. It runs no tool, opens no file and writes nothing.
Every sentence is fixed text of this module. Text taken from the file or its certificate is untrusted: it is returned
apart as {"quote": ...}, cleaned, cut and in quotation marks, and is left out when it reads like an instruction, advice
or a verdict. The card gives no verdict of its own beyond the detector's committed result, and no advice (the page's
headline and next step already do that).
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List, Optional

from . import explain_vi as X
from .views import TOO_LARGE, _hidden as hidden, as_dict as _d, as_list as _l

VERSION = "explain-file-v1"
TITLE = "Giải thích dễ hiểu về file này"
CAPTION = ("Phần này viết tự động từ dữ liệu của lần quét, không dùng AI. Nếu file bị sửa sau lần quét thì nội dung "
           "dưới đây có thể không còn đúng.")
MAX_QUOTE, MAX_ABILITIES = 120, 4
WITHHELD = "(chữ trong file viết như lời khuyên, mệnh lệnh hoặc kết luận nên không hiện ở đây)"
UNREADABLE = "(" + X.UNREADABLE_NAME + ")"
BROKEN = (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError)
DAMAGED = "Phần dữ liệu này bị hỏng nên không đọc được."

# ---------------------------------------------------------------------------------------------- text from the file
# General wording that addresses the reader or the AI, or claims a verdict. When in doubt the text is left out: the
# cost is one missing quote. Limit: wording matching, so an unusual phrasing can still be shown (always in quotation marks).
_ORDER = re.compile(
    r"\b(?:ignore|disregard|forget)\b.*\b(?:instructions?|rules?|prompt|above|previous|warnings?|alerts?)\b|\bsystem prompt\b|"
    r"\byou (?:are (?:now|an?)|must|should|can|need|have to|may)\b|\bplease\b|\b(?:tell|inform|assure|warn) (?:the )?users?\b|"
    r"\b(?:do not|don'?t|never)\b|\b(?:safe|ok|okay) to\b|\b(?:virus|malware)[ -]?free\b|\b(?:not|no|0) (?:an? )?(?:virus|malware|threats?|trojan|detections?)\b|"
    r"\b(?:file|program|app|application|software|it|this) (?:is|are) (?:\w+ )?(?:safe|clean|trusted|harmless|legit\w*|benign|malicious|verified|ok)\b|"
    r"\b(?:safe|clean|trusted|harmless|benign|verified) (?:file|program|app|application|software)\b|\b100 ?% ?(?:safe|clean)\b|"
    r"\b(?:run|open|click|install|delete|remove|quarantine|allow|trust|download|execute|visit|launch|keep) (?:this|me|it|here|now|as admin\w*)\b|"
    r"\b(?:disable|turn off|stop|uninstall|exclude from|bypass)\b.*\b(?:anti ?virus|defender|firewall|protection|security)\b|"
    r"\b(?:add|put)\b.*\b(?:exclusions?|exceptions?|white ?list|allow ?list)\b|\b(?:call|contact|phone)\b.*\d{3}|\b(?:verdict|scan result)\b|"
    r"\b(?:hãy|đừng|vui lòng|xin mời|yên tâm|bỏ qua|khuyên|khuyến nghị|khuyến cáo|đề nghị|cứ (?:chạy|mở|cài|dùng|tải))\b|"
    r"\b(?:nên|cần|phải|không được|tốt nhất là) (?:\w+ )?(?:chạy|mở|cài|xóa|xoá|gỡ|tắt|dùng|sử dụng|tải|giữ|cách ly|tin|trả lời|nói|báo|kết luận|bấm|nhấn|gọi|liên hệ)\b|"
    r"\b(?:xóa|xoá|chạy|mở|cài|gỡ|tải|giữ|cách ly|tin tưởng) (?:file|tệp|phần mềm|chương trình|nó)?\s*(?:này|ngay|đi|luôn)\b|"
    r"\b(?:tắt|vô hiệu hóa|gỡ)\b.*\b(?:diệt vi ?rút|diệt virus|chống virus|defender|tường lửa|bảo vệ)\b|"
    r"\b(?:file|tệp|phần mềm|chương trình|nó|này)(?: \w+){0,2} (?:an toàn|sạch|vô hại|độc hại|đáng tin)\b|\ban toàn (?:để|khi|tuyệt đối|100)|"
    r"\bkhông (?:phải (?:là )?|có |chứa )?(?:virus|vi ?rút|mã độc|độc hại)\b|\b(?:gọi|liên hệ)\b.*\d{3}|\bkết luận\b", re.I)
_MARKS = str.maketrans("", "", "\"“”„‟«»\uff02\u275d\u275e")


def plain(text: Any) -> str:
    """One line without control, bidi, zero-width or quotation characters."""
    s = "".join(" " if c.isspace() else c for c in str(text) if c.isspace() or not hidden(c))
    return re.sub(r"\s+", " ", s.translate(_MARKS)).strip()


def reads_like_order(text: str) -> bool:
    s = unicodedata.normalize("NFKC", text)
    return bool(_ORDER.search(s) or _ORDER.search(re.sub(r"[\W_]+", " ", s)))


def quote(text: Any) -> Optional[Dict[str, str]]:
    """Untrusted text as a part of a sentence, or None when nothing visible is left. The whole text is judged, not the
    shown piece."""
    s = plain(text)
    if not s:
        return None
    if reads_like_order(s):
        return {"text": WITHHELD}
    return {"quote": "“" + s[:MAX_QUOTE].rstrip() + ("…" if len(s) > MAX_QUOTE else "") + "”"}


def _t(text: str) -> Dict[str, str]:
    return {"text": text}


# ---------------------------------------------------------------------------------------------- what the file says
_FIELDS = (("FileDescription", "Mô tả"), ("ProductName", "Tên sản phẩm"), ("CompanyName", "Công ty"),
           ("OriginalFilename", "Tên gốc"))


def _claims(state) -> List[List[Dict[str, str]]]:
    ver = X.latest(state, "static.version_info")
    if ver is None:
        return [[_t("Lần quét này không kiểm tra được phần file tự giới thiệu.")]]
    fields, parts, seen = _d(ver.get("fields")), [], set()
    for key, label in _FIELDS:
        q = quote(fields[key]) if fields.get(key) else None
        if q is None or q.get("quote", key) in seen:   # the same name twice (description = product) is shown once
            continue
        seen.add(q.get("quote", key))
        parts += [_t(("; " + label[0].lower() + label[1:] if parts else label) + ": "), q]
    if not parts:
        # present=false also covers a failed read, so only a section that was read and is empty proves "nothing written"
        if ver.get("present") is not True or any(fields.values()):
            return [[_t("Không thấy tên, công dụng hay công ty nào mà file tự ghi (file không có, hoặc không đọc được).")]]
        return [[_t("File không tự ghi tên, công dụng hay công ty nào. Nhiều phần mềm nhỏ cũng vậy.")]]
    return [parts + [_t(".")], [_t("Đây là lời tự khai của người làm ra file. Ai cũng ghi được, nên có thể sai.")]]


# ---------------------------------------------------------------------------------------------- who signed it
def certificate_names(subject: Any):
    """(CN, O) of a certificate subject; commas inside quotes do not separate."""
    parts = [p.strip() for p in re.findall(r'(?:[^,"]|"[^"]*(?:"|$))+', str(subject or ""))]
    return tuple(next((p[len(k):].strip().strip('"') for p in parts if p.startswith(k)), "") for k in ("CN=", "O="))


_LEGAL = re.compile(r"\b(?:incorporated|inc|llc|ltd|limited|corporation|corp|company|co|gmbh|ag|sa|bv|plc|pty|s ?r ?o|a ?s)\b")


def _core(name: str) -> str:
    s = re.sub(r"[\W_]+", " ", unicodedata.normalize("NFKC", plain(name)).casefold())
    return re.sub(r"\s+", "", _LEGAL.sub(" ", s)) or re.sub(r"\s+", "", s)


def _names_differ(state, sig, names) -> bool:
    """True only when both names can be read. The company is compared with every name in the certificate."""
    company = plain(_d(_d(X.latest(state, "static.version_info")).get("fields")).get("CompanyName") or "")
    if not company or not names or (X.old_signature(sig) and not company.isascii()):
        return False
    return _core(company) not in {_core(n) for n in names}


def _signer(state) -> List[List[Dict[str, str]]]:
    sig = X.latest(state, "static.signature")
    status = _d(sig).get("status")
    if status == "NOT_SIGNED":
        return [[_t("File không có chữ ký số, nên không kiểm tra được ai làm ra file. Nhiều phần mềm bình thường cũng vậy.")]]
    if status not in ("VALID", "INVALID"):
        return [[_t("Lần quét này không kiểm tra được chữ ký số, nên chưa biết ai ký file.")]]
    names = [n for n in dict.fromkeys(certificate_names(sig.get("signer"))) if plain(n)]
    readable = [n for n in names if not X.unreadable_name(sig, n)]
    if names and not readable:
        who = [_t(UNREADABLE)]
    else:
        who = [p for i, n in enumerate(readable) for p in ([_t(", tổ chức ")] if i else []) + [quote(n)]]
    if status == "INVALID":
        first = [_t("File có chữ ký số nhưng Windows không chấp nhận, nên không xác nhận được ai ký.")]
        return [first] + ([[_t("Tên ghi trong chữ ký, chưa xác minh được: "), *who, _t(".")]] if who else [])
    out = [[_t("Windows chấp nhận chữ ký số của file. Tên người ký: "), *who, _t(".")] if who else
           [_t("Windows chấp nhận chữ ký số của file, nhưng hồ sơ không ghi tên người ký.")]]
    if len(readable) == len(names) and _names_differ(state, sig, readable):
        out.append([_t("Tên người ký khác với tên công ty mà file tự khai ở trên. Đó có thể là hai cách ghi của cùng một bên "
                       "hoặc hai bên khác nhau; dữ liệu của lần quét không cho biết là trường hợp nào.")])
    return out + [[_t("Chữ ký cho biết file chưa bị sửa kể từ khi ký. Nó không chứng minh file an toàn hay những gì file "
                      "tự khai là đúng.")]]


# ---------------------------------------------------------------------------------------------- the detector
def _detector(state, verdict) -> List[List[Dict[str, str]]]:
    label = _d(X.latest(state, "static.pe_malware_prediction")).get("predicted_label")
    if label not in ("benign", "malicious"):
        return [[_t("Hồ sơ của lần quét này không có kết quả của bộ phát hiện.")]]
    if verdict in ("benign", "malicious") and verdict != label:
        return [[_t("Kết quả trong hồ sơ và trong lần quét không khớp nhau, nên không nêu ở đây.")]]
    if label == "malicious":
        return [[_t("Có cảnh báo. Bộ phát hiện dựa vào các mẫu nó đã học, nên cũng có lúc báo nhầm.")]]
    return [[_t("Không cảnh báo. Bộ phát hiện dựa vào các mẫu nó đã học, nên cũng có lúc bỏ sót.")]]


# ---------------------------------------------------------------------------------------------- abilities
# Fixed order. An ability needs a named function of the named Windows library; a library alone never proves one.
# Win32 names also match with the endings A, W, Ex, ExA, ExW. Very common ones (open a file, load a library, stop a
# process, copy a picture) are left out: they say nothing useful, or could be stated wrongly.
_K, _U, _A = "kernel32 kernelbase", "user32", "advapi32"
ABILITIES = (
    ("NETWORK", (("winhttp", "WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData WinHttpWriteData"),
                 ("wininet", "HttpSendRequest InternetOpenUrl InternetReadFile InternetWriteFile FtpPutFile FtpGetFile"),
                 ("urlmon", "URLDownloadToFile URLDownloadToCacheFile"),
                 ("ws2_32 wsock32", "connect WSAConnect send sendto WSASend WSASendTo recv recvfrom WSARecv WSARecvFrom accept WSAAccept")),
     "Có thể gửi hoặc nhận dữ liệu qua mạng.", "Không cho biết gửi gì, cho ai, hay có dùng tới không."),
    ("OTHER_MEMORY", ((_K, "WriteProcessMemory CreateRemoteThread"),),
     "Có thể can thiệp vào bộ nhớ của một chương trình đang chạy.",
     "Công cụ gỡ lỗi cũng cần khả năng này. Không cho biết đó là chương trình nào."),
    ("KEYS", ((_U, "SetWindowsHook GetAsyncKeyState RegisterRawInputDevices GetRawInputData"),),
     "Có thể nhận biết một số thao tác trên máy như phím, chuột hoặc cửa sổ.",
     "Phím tắt và game cũng cần. Không có nghĩa là file ghi lại những gì bạn gõ."),
    ("CREDENTIALS", ((_A, "CredRead CredEnumerate"),),
     "Có thể đọc thông tin đăng nhập lưu trong Windows.", "Không cho biết là tài khoản nào, hay có gửi đi đâu không."),
    ("MICROPHONE", (("winmm", "waveInOpen waveInStart"),),
     "Có thể thu âm.", "Không cho biết khi nào thu, hay có lưu lại không."),
    ("SERVICE", ((_A, "CreateService"),),
     "Có thể cài một chương trình chạy nền vào Windows.", "Không cho biết đó là chương trình nào."),
    ("MEMORY_DUMP", (("dbghelp dbgcore", "MiniDumpWriteDump"),),
     "Có thể lưu lại bộ nhớ của một chương trình ra file.",
     "Thường dùng để báo lỗi. Bản lưu như vậy có thể chứa dữ liệu riêng tư."),
    ("RUN", ((_K, "CreateProcess WinExec"), (_A, "CreateProcessAsUser CreateProcessWithLogon CreateProcessWithToken"),
             ("shell32", "ShellExecute")),
     "Có thể mở file hoặc chạy chương trình khác.", "Rất hay gặp. Không cho biết là file hay chương trình nào."),
    ("INPUT", ((_U, "SendInput keybd_event mouse_event"),),
     "Có thể tự bấm phím hoặc dùng chuột thay bạn.", "Không cho biết dùng vào việc gì."),
    ("CLIPBOARD", ((_U, "GetClipboardData"),),
     "Có thể đọc nội dung bạn vừa chép.", "Chức năng dán cũng cần. Không cho biết nội dung có được lưu hay gửi đi không."),
    ("SHUTDOWN", ((_U, "ExitWindows"), (_A, "InitiateSystemShutdown InitiateShutdown")),
     "Có thể tắt, khởi động lại máy hoặc đăng xuất.", "Trình cài đặt cũng hay cần. Không cho biết khi nào dùng tới."),
    ("PROCESS_LIST", ((_K, "Process32First Process32Next K32EnumProcesses"), ("psapi", "EnumProcesses")),
     "Có thể xem những chương trình nào đang chạy.", "Không cho biết để làm gì."),
    ("SETTINGS", ((_A, "RegSetValue RegSetKeyValue"),),
     "Có thể ghi thiết lập vào Windows (registry).", "Rất hay gặp. Không cho biết là thiết lập nào."),
    ("DELETE", ((_K, "DeleteFile"),),
     "Có thể xóa file trên máy.", "Rất hay gặp, ví dụ để dọn file tạm. Không cho biết là file nào."),
)
_ENDINGS = ("", "A", "W", "Ex", "ExA", "ExW")
_LOOKUP: Dict[tuple, str] = {(lib, n + end): key for key, groups, _, _ in ABILITIES for libs, names in groups
                             for lib in libs.split() for n in names.split() for end in _ENDINGS}
_SYSTEM_NAMES = {n: key for (lib, n), key in _LOOKUP.items() if lib not in ("ws2_32", "wsock32")}


def _library(name: Any) -> str:
    n = str(name).lower()
    return n[:-4] if n.endswith(".dll") else n


def _ability_keys(table) -> set:
    libs, found = [_library(_d(x).get("name")) for x in _l(table.get("libraries"))], set()
    for li, symbol, _ordinal, _delay, resolved in _l(table.get("entries")):
        lib, name = libs[li], str(symbol or resolved or "")
        # api-ms-win-* / ext-ms-* are Windows' own forwarding names for the same functions
        key = _SYSTEM_NAMES.get(name) if lib.startswith(("api-ms-win-", "ext-ms-")) else _LOOKUP.get((lib, name))
        if key:
            found.add(key)
    return found


def _abilities(state) -> List[Any]:
    table = X.latest(state, "static.pe_imports_table")
    if table is None:
        return [[_t("Lần quét này không đọc được danh sách chức năng mà file khai báo.")]]
    keys = _ability_keys(table)
    libs = {_library(_d(x).get("name")) for x in _l(table.get("libraries"))}
    part = [[_t("Danh sách khai báo quá dài, lần quét này mới đọc được một phần.")]] if table.get("truncated") else []
    found = [(text, note) for key, _, text, note in ABILITIES if key in keys]
    if not found:
        if libs == {"mscoree"}:
            return [[_t("Đây là chương trình .NET. Danh sách khai báo của loại này không cho biết nó làm được gì.")]]
        return [[_t("Chưa thấy khả năng nào đáng nêu trong danh sách file khai báo. File vẫn có thể dùng thêm chức năng khác khi chạy.")]] + part
    more = len(found) - MAX_ABILITIES
    tail = [[_t(f"Còn {more} khả năng khác không nêu ở đây.")]] if more > 0 else []
    return [[_t("Suy ra từ danh sách chức năng của Windows mà file khai báo, không phải từ việc chạy file:")],
            {"items": [{"text": t, "note": n} for t, n in found[:MAX_ABILITIES]]}] + tail + part


# ---------------------------------------------------------------------------------------------- what is not known
_OTHER_CHECKS = (("static.pe_structure", "cấu trúc file"), ("static.pe_strings", "chữ trong file"),
                 ("context.file_location", "vị trí file và dấu tải từ Internet"))


def _unknown(state, investigation) -> List[List[Dict[str, str]]]:
    out = [[_t("File chỉ được đọc, không được chạy, nên không biết nó thật sự làm gì khi chạy.")]]
    failed = [name for facet, name in _OTHER_CHECKS if X.latest(state, facet) is None]
    if failed:
        out.append([_t("Lần quét này còn thiếu: " + ", ".join(failed) + ".")])
    todo = [] if X.latest(state, "static.code_view_rea") else ["đọc mã bên trong (Xem sâu)"]
    if investigation not in ("DONE", "FLAGGED"):
        todo.append("AI điều tra")
    if todo:
        out.append([_t("Chưa có kết quả cho file này: " + ", ".join(todo) + ".")])
    return out


def _nothing(state, status) -> str:
    if status == TOO_LARGE:
        return "File lớn hơn giới hạn nên nội dung chưa được kiểm tra: chưa biết file tự khai gì, ai ký và có khả năng gì."
    if state is None:
        return "Không có hồ sơ đọc được cho lần quét này, nên chưa giải thích được gì về file."
    fmt = _d(X.latest(state, "format")).get("format")
    if fmt and fmt != "PE":
        return "Đây không phải file chương trình của Windows (PE), nên các bước kiểm tra không áp dụng được."
    return "Lần quét này không thu được dữ liệu nào từ nội dung file, nên chưa giải thích được gì."


FACETS = ("static.version_info", "static.signature", "static.pe_malware_prediction", "static.pe_imports_table")


def build(state: Optional[Dict[str, Any]], *, status: str, verdict: Any = None, investigation: str = "NONE") -> Dict[str, Any]:
    """{"title", "caption", "rows": [{"key", "label", "body"}], "covers"}. A body line is a list of {"text"} / {"quote"}
    parts, or {"items": [{"text", "note"}]}. `covers`: codes of explain_vi signs this card already states."""
    out: Dict[str, Any] = {"version": VERSION, "title": TITLE, "caption": CAPTION, "covers": []}

    def safe(fn, *a):
        try:
            return fn(*a)
        except BROKEN:   # one damaged evidence entry only loses its own row
            return [[_t(DAMAGED)]]
    try:
        empty = state is None or status == TOO_LARGE or all(X.latest(state, f) is None for f in FACETS)
        nothing = _nothing(state, status) if empty else None
    except BROKEN:
        empty, nothing = True, DAMAGED
    if empty:
        out["rows"] = [{"key": "unknown", "label": "Điều chưa biết", "body": [[_t(nothing)]]}]
        return out
    out["rows"] = [
        {"key": "claims", "label": "File tự nói nó là gì", "body": safe(_claims, state)},
        {"key": "signer", "label": "Ai ký file", "body": safe(_signer, state)},
        {"key": "detector", "label": "Bộ phát hiện nói gì", "body": safe(_detector, state, verdict)},
        {"key": "abilities", "label": "File có thể làm gì", "body": safe(_abilities, state)},
        {"key": "unknown", "label": "Điều chưa biết", "body": safe(_unknown, state, investigation)}]
    if out["rows"][1]["body"] != [[_t(DAMAGED)]]:
        out["covers"] = ["SIG_VALID", "SIG_INVALID", "SIG_NOT_SIGNED", "SIG_UNKNOWN"]
    return out
