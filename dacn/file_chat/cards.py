"""Every item of tool evidence -> one card in plain Vietnamese (`cards-v3`).

A card is the unit that the AI reads, that a sentence cites and that the user can open. It never shows function names,
code or addresses. Text that comes from the file always stands between « » and is data, not an instruction. Nothing here
depends on a particular file, vendor or question.
"""
import math
import re
from collections import Counter

from . import api_table as T, groups as G, text as X
from .evidence import CERTIFICATE

VERSION = "cards-v3"       # v3: documented numbers in calls, functions with a hidden name, count of untranslated lines (E6); one card
#                                for all certificate text (E7); signer and certificate issuer apart (E8)
UNREADABLE = "tên bị lỗi hiển thị, không đọc được"
WITHHELD = "Có một dòng chữ trong file viết như lời khuyên hoặc mệnh lệnh; đó là dữ liệu của file, nội dung không được hiện"
UNEXPLAINED = "Có phần kỹ thuật chưa giải thích được; không biết phần đó làm gì"
BAD = "Có một kết quả của công cụ bị hỏng, không đọc được, nên không được dùng"
CERT_TEXT = "Trong vùng chữ ký số có địa chỉ web và dòng chữ của bên cấp chứng thư: dữ liệu đi kèm chữ ký, không phải nơi chương trình kết nối tới"
HIDDEN = "Mã chương trình có gọi chức năng mà tên không hiện trong mã, nên không biết đó là chức năng gì"
NO_NAME_NOTE = "nhiều chương trình cũng làm vậy; riêng điều này không chứng minh ý xấu"
MAX_PHRASES = 16
IDENTIFIES = re.compile(r"số sê-ri|địa chỉ MAC")              # a documented command that reads what tells one machine from another
FROM_CODE = "đọc từ mã, chưa chứng minh là đã làm"
SELF_DECLARED_NOTE = "do tác giả file tự điền, có thể sai hoặc giả mạo"
PLACES = {"PROGRAM_FILES": "thư mục cài phần mềm (Program Files)", "SYSTEM_DIR": "thư mục hệ thống của Windows", "USER_DOWNLOADS": "thư mục tải về", "TEMP": "thư mục tạm"}
CATEGORY = {"URL": "địa chỉ web", "DOMAIN": "tên miền", "IP": "địa chỉ IP", "REGISTRY": "khóa registry", "COMMAND": "dòng lệnh", "WINDOWS_PATH": "đường dẫn Windows"}
FIELD = {"FileDescription": "mô tả công dụng", "ProductName": "tên sản phẩm", "CompanyName": "tên công ty", "OriginalFilename": "tên file gốc", "InternalName": "tên nội bộ",
         "FileVersion": "phiên bản file", "ProductVersion": "phiên bản sản phẩm", "LegalCopyright": "bản quyền"}

# What a line of text IS, by its form alone. First match wins; a form that is not certain gets no name. (pattern, label, what it does not tell)
UNUSED = "chưa rõ chương trình có dùng tới hay không"
ADDRESS = "chỉ là tên một nơi, không cho biết gửi gì tới đó và chưa chứng minh là đã kết nối"
_EXT = r"\.(?:exe|dll|sys|dat|ini|log|txt|json|xml|dmp|cfg|conf|db|tmp|bak|cab|inf|msi|zip|csv|bat|cmd|ps1|png|ico|html?)"
_BLANK = r"(?:%[-+#0]*\d*(?:\.\d+)?(?:l|ll|h|I64|z)?[sSdiuxXfgGeEcCp]\b|\{\d*(?::[^}]*)?\})"
_PLAIN = r"(?-i:[A-Z][a-z]+(?: [a-z][\w'-]*[,.]?){2,})"                                      # "Write the report there"
FORMS = [(re.compile(x, re.I), label, note) for x, label, note in (
    (r"^(?:bad (?:allocation|cast|typeid|exception|array new length)|unknown exception|(?:vector|string|map/set|deque|list)(?:<T>)? too long|invalid string position)$|^\W*(?:base class|class hierarchy|type|complete object) (?:descriptor|locator)|\bvftable\b|^\.\?A[VU]",
     "dòng chữ do công cụ lập trình tự thêm", "nhiều chương trình có sẵn, không cho biết chương trình làm gì"),
    (r"^(?:https?|ftp|wss?)://\S+$", "địa chỉ web", ADDRESS),
    (r"^\\\\[.?]\\pipe\\", "tên kênh trao đổi giữa các chương trình", UNUSED),
    (r"^\\\\[.?]\\PhysicalDrive", "tên ổ đĩa vật lý của máy", "dùng để hỏi thẳng ổ đĩa, ví dụ thông tin nhận dạng; chưa rõ chương trình có dùng tới hay không"),
    (r"^\\\\[.?]\\", "tên một thiết bị của Windows", UNUSED),
    (r"^\\?(?:registry\\|HKEY_[A-Z_]+|HK(?:LM|CU|CR|U)\b|software\\|system\\(?:currentcontrolset|controlset))", "khóa registry", "có tên khóa này không có nghĩa là chương trình đã đọc hay sửa registry"),
    (rf"^[^\s\\/]*{_BLANK}[^\s\\/]*{_EXT}$", "mẫu tên file", "là tên file, không phải thư mục; chỗ trống được điền lúc chạy"),
    (r"^%\w+%\\?$", "tên một thư mục của Windows", "chưa rõ chương trình có ghi gì vào đó hay không"),
    (r"^(?:[a-z]:[\\/]|%\w+%[\\/]|\\\\(?![.?]\\)|\.{1,2}[\\/])[^:*?\"<>|]+$|^[\\/][^\s\\/:*?\"<>|]+[\\/][^\s:*?\"<>|]*$", "đường dẫn", UNUSED),
    (rf"^[^\s\\/:*?\"<>|]+{_EXT}$", "tên file", "có tên này không có nghĩa là file đó đã được tạo hay mở"),
    (r"^\s*usage\s*:|^\s*-{1,2}[a-z?][\w-]*(?:[ ,|=]+(?:-{1,2}[a-z?][\w-]*|<[^<>]+>|\[[^\[\]]+\]))*(?::?\s+| - )" + _PLAIN + r"|^\s*/[a-z?][\w-]*(?:\s{2,}|\t|\s+- |:\s+)" + _PLAIN,
     "dòng hướng dẫn sử dụng", "cho biết cách dùng mà chương trình mô tả, không cho biết ai đã dùng"),
)]
# An error message is an ordinary sentence. A lone word such as "error" or "failed" inside a name, address, key or code is none.
_CANNOT = re.compile(r"^(?:[\w':]+ ){0,4}(?:cannot|can't|can not|could ?n[o']t|unable to|failed to|không thể)(?: [\w'%:\\/.\"<>-]+){2,}", re.I)
_WRONG = re.compile(r"^(?:fatal |internal |unexpected )?(?:error|lỗi)\s*[:!]\s*\w+|^error (?:while|when|(?-i:[a-z]+ing)) \w+|^(?:invalid|missing) (?-i:[a-z]+)(?: |[.!]?$)|(?-i:[a-z]) failed(?: with |[:.!]|$)|"
                    r"\b(?:access|permission) (?:is |was )?denied\b|\b(?:not|no longer) (?:found|supported|valid|allowed|available)\b|\b(?:is|are|was) (?:missing|invalid)\b|\bexception (?:was )?(?:thrown|occurred)\b", re.I)


def is_error(value):
    if re.search(r"://|^[-/<{\[(]|[;{}]|</", value):
        return False
    return bool(_CANNOT.search(value) or " " in value and not re.search(rf"[\\/<>=]|{_EXT}$", value, re.I) and _WRONG.search(value))


def form(value):
    """-> (label, note) of a line of text"""
    value = value.strip()
    known = next(((label, note) for x, label, note in FORMS if x.search(value)), None)
    if known:
        return known
    if is_error(value):
        return "câu báo lỗi soạn sẵn", "chỉ để hiện khi gặp lỗi; không có nghĩa là lỗi đã xảy ra hay câu này được gửi đi"
    if re.search(_BLANK, value):
        return "dòng chữ có chỗ trống để điền", "chỗ trống được điền lúc chạy; chưa rõ dòng này có được dùng hay không"
    return "dòng chữ", UNUSED


def labelled(value, n=100):
    label = f"tên chức năng Windows để {T.api(value)[1]}" if T.api(value) else form(value)[0]
    return X.quote(value, n) + (f" ({label})" if label != "dòng chữ" else "")


def card(kind, text, note="", data=(), groups=(), raw="", **more):
    """kind: OBSERVED | CAPABILITY | STRING | CERT_TEXT | SELF_DECLARED | SIGNATURE | ISSUER | NOT_SEEN | UNEXPLAINED | WITHHELD | DETECTOR | FILE
    data: file text that the card quotes   raw: technical names, used only to look up names and numbers
    means: one line per group of functions, see groups.py   where: ids of the functions the card is about"""
    return {"kind": kind, "text": text, "note": note, "raw": raw, "data": list(data), "means": [G.MEANS[g] for g in dict.fromkeys(groups) if g], "where": [], **more}


def meanings(names):
    return list(dict.fromkeys(T.api(n)[1] for n in names if T.api(n)))


def _joined(parts, most=MAX_PHRASES):
    """Whole phrases only: a long list ends with how many are left, never in the middle of a phrase."""
    return "; ".join(parts[:most]) + (f"; và {len(parts) - most} việc khác" if len(parts) > most else "")


def _calls(calls):
    """[[function name, [details]]] -> "a (x; y); b", one phrase per meaning"""
    by = {}
    for name, details in sorted(calls, key=lambda c: (T.api(c[0]) or [""])[0] == "LOAD"):        # loading a library is common and says little, so it comes last
        if T.api(name):
            asked = [d.split(": ", 1)[1] for d in details if name.startswith("DeviceIoControl") and d.startswith("lệnh: ")]
            for x in asked:                                  # the documented command says more than "sends a command to a device"
                by.setdefault(f"hỏi thẳng một thiết bị của máy: {x}", [])
            if not asked:
                by.setdefault(T.api(name)[1], []).extend(details)
    return _joined([phrase + (f" ({'; '.join(dict.fromkeys(d))})" if d else "") for phrase, d in by.items()])


# ------------------------------------------------------------ one item -> one card
def _code(i):
    safe = [s for s in dict.fromkeys(i["strings"]) if not X.orders(s) and not T.housekeeping(s)]
    names = [n for n, _ in i["calls"]]
    parts, hidden = [], i["hidden"] if isinstance(i["hidden"], list) else [[]] * i["hidden"]
    if meanings(names):
        parts.append("có lời gọi chức năng để " + _calls(i["calls"]))
    if safe:
        parts.append("có dùng dòng chữ " + ", ".join(map(labelled, safe[:12])))
    if hidden:
        details = [d for h in hidden for d in h]
        parts.append("có gọi chức năng mà tên không hiện trong mã" + (f" ({'; '.join(dict.fromkeys(details))})" if details else ", không biết là chức năng gì"))
    if not parts:
        return card("WITHHELD", WITHHELD) if any(map(X.orders, i["strings"])) else card("UNEXPLAINED", UNEXPLAINED)
    kind = "CAPABILITY" if meanings(names) or hidden else "STRING"
    note = FROM_CODE + (f"; {NO_NAME_NOTE}" if hidden else "")
    groups = [*(["IDENTITY"] if any(IDENTIFIES.search(d) for _, ds in i["calls"] for d in ds) else []), *map(G.group, names)]
    return card(kind, "Mã chương trình: " + "; ".join(parts), note, safe, groups, "" if len(safe) < len(set(i["strings"])) else " ".join(names))


def _imports(i):
    said, use = meanings(i["names"]), T.dll(i["lib"])
    if not said and not use:
        return card("UNEXPLAINED", UNEXPLAINED)
    text = "File khai báo cần chức năng của Windows" + (f" thuộc nhóm {use[1]}" if use else "") + (", gồm: " + _joined(said) if said else "")
    return card("CAPABILITY" if said else "OBSERVED", text, "có khai báo, chưa chứng minh là đã dùng", (), [*map(G.group, i["names"])] if said else [G.library(i["lib"])], " ".join([i["lib"], *i["names"]]))


def _string(i):
    value, cat = i["value"], i["category"]
    if i["region"] == CERTIFICATE:
        return card("CERT_TEXT", CERT_TEXT, "", [value])
    if X.orders(value):
        return card("WITHHELD", WITHHELD)
    known = form(value)
    what, note = known if cat not in CATEGORY else (CATEGORY[cat], ADDRESS if cat in ("URL", "DOMAIN", "IP") else known[1] if known[0] != "dòng chữ" else
                                                    "có dòng lệnh này không có nghĩa là nó đã được chạy" if cat == "COMMAND" else UNUSED)
    if i["region"] == "MANIFEST":
        return card("STRING", f"Trong bản khai cho Windows có {what} {X.quote(value)}: tên định danh hoặc cấu hình, không phải nơi chương trình kết nối tới", "", [value], foreign=True)
    if i["region"] == "DEBUG_INFO":
        return card("STRING", f"Có {what} {X.quote(value)}: thường là đường dẫn trên máy của người tạo ra chương trình", "", [value])
    return card("STRING", f"Trong file có {what} {X.quote(value)}", note, [value])


def _version(i):
    label = FIELD.get(i["field"], "thông tin khác")
    if not i["value"]:
        return card("OBSERVED", f"File không tự khai {label}", empty=True)
    if X.orders(i["value"]):
        return card("WITHHELD", WITHHELD)
    if X.unreadable(i["value"]):
        return card("OBSERVED", f"File có tự khai {label}, nhưng chữ bị lỗi hiển thị nên không đọc được")
    return card("SELF_DECLARED", f"File tự khai {label} là {X.quote(i['value'])}", SELF_DECLARED_NOTE, [i["value"]], field=i["field"])


def _signature(i):
    """-> the signature card and, apart from it, the card of the party that issued the certificate"""
    if i["status"] == "NOT_SIGNED":
        return [card("SIGNATURE", "File không có chữ ký số, nên không biết chắc ai phát hành", "nhiều phần mềm bình thường cũng vậy")]
    if i["status"] != "VALID":
        return [card("SIGNATURE", "Không xác nhận được chữ ký số của file, nên không biết chắc ai phát hành", "không dùng tên trong chứng thư để kết luận")]
    names = [x for x in dict.fromkeys(X.signer_names(i["signer"])) if x]
    good = [x for x in names if not X.unreadable(x) and not X.orders(x)]
    text = "File có chữ ký số hợp lệ trên máy này" + ("; người ký: " + ", tổ chức ".join(map(X.quote, good)) if good else "")
    if any(map(X.unreadable, names)):
        text += f"; {'có phần ' if good else 'người ký: '}{UNREADABLE}, nên không so sánh được với tên công ty tự khai"
    out = [card("SIGNATURE", text, "chữ ký hợp lệ nghĩa là file chưa bị sửa sau khi ký; nó không chứng minh file vô hại", good, signer=good)]
    by = X.signer_names(i["issuer"])[0]
    if by and not X.unreadable(by) and not X.orders(by):
        out.append(card("ISSUER", f"Bên cấp chứng thư là {X.quote(by)}: chỉ xác nhận tên người ký, không phải bên làm ra hay phát hành file", "", [by]))
    return out


def _structure(i):
    if not i["text"]:
        return card("UNEXPLAINED", UNEXPLAINED)
    return card("OBSERVED", i["text"] + (f": {i['count']}" if i["count"] is not None else ""))


def _rule(i):
    said = re.sub(r"\s*\(([^)]*)\)", lambda x: "" if X.technical(x.group(1)) else x.group(0), i["text"]).rstrip(". ")
    return card("UNEXPLAINED", UNEXPLAINED) if X.technical(said) else card("CAPABILITY", f"Mã chương trình: {said[:1].lower() + said[1:]}", FROM_CODE)


def _untranslated(i):
    if not i["count"] and i["complete"]:
        return []
    text = f"Trong một phần mã đã đọc còn {i['count']} dòng chưa dịch được thành lời" if i["count"] else "Một phần mã mới được đọc một đoạn"
    return card("UNEXPLAINED", text + ("" if i["complete"] else f" (mới xem {i['shown']} trong {i['total']} dòng)" if i["count"] else "") + "; không biết phần đó làm gì", counted=True)


MAKE = {"code": _code, "function": _code, "library": _imports, "import": _imports, "string": _string, "version": _version, "signature": _signature, "structure": _structure, "rule": _rule,
        "untranslated": _untranslated, "no_version": lambda i: card("OBSERVED", "File không có phần tự giới thiệu (công dụng, sản phẩm, công ty)", empty=True),
        "original_name": lambda i: card("OBSERVED", f"Tên gốc ghi trong file {'trùng' if i['same'] else 'khác'} với tên file hiện tại")}


def nothing(obs):
    """A tool result without items. Only `matched` == 0, counted by the tool, means that nothing matched."""
    terms = [t for t in obs.get("terms") or [] if t]
    if obs["tool"] == "imports" and obs.get("managed"):
        return card("OBSERVED", "Đây là file .NET; tìm trong danh sách chức năng khai báo không cho biết nó dùng gì")
    if terms and obs.get("matched") == 0 and obs["tool"] in ("imports", "strings"):
        said = ", ".join(X.quote(CATEGORY.get(t, t), 60) for t in terms if not X.orders(t))
        if obs["tool"] == "imports":
            use = meanings(terms)
            return card("NOT_SEEN", f"Đã tìm {said}{' (' + '; '.join(use) + ')' if use else ''} trong danh sách chức năng Windows mà file khai báo: không thấy",
                        "chức năng nạp lúc chạy có thể không nằm trong danh sách này", raw=" ".join(terms))
        return card("NOT_SEEN", f"Đã tìm {said} trong phần chữ của file: không thấy", "chữ viết ở dạng khác, bị mã hóa hoặc ghép lúc chạy thì không tìm được", raw=" ".join(terms))
    if obs["tool"] == "deep_code":
        return card("OBSERVED", "Đã đọc mã nhưng bộ chọn không tìm ra phần nào đáng chú ý", "không có nghĩa là file không làm gì")
    return card("OBSERVED", "Có một lần xem không cho kết quả nào để hiện", "không có nghĩa là file không có")


def file_card(info):
    """info: {"name", "size", "place", "from_web"} of the chosen file"""
    name = info["name"]
    shown = "File người dùng đã chọn" + ("" if X.orders(name) else f": {X.quote(name)}")
    size = info.get("size")
    if size:
        kb = round(size / 1024)
        shown += f", khoảng {kb} KB" if kb < 1024 else f", khoảng {kb / 1024:.1f} MB".replace(".", ",")
    shown += f", nằm trong {PLACES[info['place']]}" if info.get("place") in PLACES else ""
    if info.get("from_web") is not None:
        shown += "; Windows có đánh dấu là tải từ mạng" if info["from_web"] else "; Windows không đánh dấu là tải từ mạng"
    return card("FILE", shown, "tên file ai cũng đổi được, không cho biết file làm gì", [] if X.orders(name) else [name])


def detector_card(alerted):
    return card("DETECTOR", "Bộ phát hiện CẢNH BÁO file này, nghi là mã độc; cảnh báo cũng có thể nhầm" if alerted else
                "Bộ phát hiện KHÔNG cảnh báo file này, nhưng điều đó không có nghĩa là chắc chắn an toàn", alerted=bool(alerted))


def names_note(cards):
    """Certificate name against the self-declared company, only when both can be read. Says only that they differ."""
    signer = next((c["signer"] for c in cards.values() if c.get("signer")), None)
    firm = next((c["data"][0] for c in cards.values() if c.get("field") == "CompanyName"), None)
    if not signer or not firm or any(X.same_company(firm, s) for s in signer):
        return ""
    return f"Tên người ký ({X.quote(signer[0])}) và công ty tự khai ({X.quote(firm)}) khác nhau; riêng điều này không chứng minh file là giả mạo"


def build(info, alerted, observations):
    """-> {card id: card}, oldest first. The same text is one card; lines that nothing explains are one card."""
    out, seen = {"FILE": file_card(info), "DET": detector_card(alerted)}, {}

    def add(i, c, obs, where):
        same = seen.get(c["text"])
        if same:
            old = out[same]
            old["where"] += [w for w in where if w not in old["where"]]
            old["data"] += [d for d in c["data"] if d not in old["data"]]
            old["items"].append(i)
            return
        seen[c["text"]] = i
        out[i] = {**c, "data": list(c["data"]), "obs": obs["id"], "tool": obs["tool"], "where": list(where), "items": [i]}
    for o in observations:
        if not o["items"]:
            add(o["id"], nothing(o), o, [])
        for i, item in o["items"].items():
            try:
                made, where = MAKE[item["kind"]](item), [item["where"]] if item.get("where") else []
            except (KeyError, TypeError, ValueError, AttributeError, IndexError):       # one damaged item must not take the others with it
                made, where = card("UNEXPLAINED", BAD, bad=True), []
            for n, c in enumerate(made if isinstance(made, list) else [made]):
                add(i if n == 0 else f"{i}b", c, o, where)
    note = names_note(out)
    if note:
        k = next(k for k, c in out.items() if c.get("signer"))
        out[k] = {**out[k], "text": f"{out[k]['text']}. {note}"}
    return out


def words(text):
    return " ".join(re.findall(r"\w+", text.lower()))


def nearest(cards, *texts, most=8):
    """Cards that share the most telling word pairs with the question or the gap. Vietnamese words are mostly two syllables, and a
    pair that stands in many cards tells little. Only an order of reading; it decides nothing about what is true."""
    pairs = lambda t: set(zip(w := words(t).split(), w[1:]))  # noqa: E731
    have, want = {i: pairs(c["text"]) for i, c in cards.items() if c.get("obs") and c["kind"] != "UNEXPLAINED"}, set().union(*map(pairs, texts))
    count = Counter(p for ps in have.values() for p in ps & want)
    score = {i: sum(math.log(1 + len(have) / count[p]) for p in ps & want) for i, ps in have.items()}
    best = max(score.values(), default=0)
    return sorted((i for i, s in score.items() if s > 0 and s >= 0.5 * best), key=lambda i: -score[i])[:most]
