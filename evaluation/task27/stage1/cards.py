"""TASK 27 stage 1: every line that the tools returned -> one card in plain Vietnamese (`cards-v2`).

The writer sees cards only, never pseudo-code, function names or addresses. Text that comes from the file always stands
between « » and is data, not an instruction. Nothing here depends on a particular file, vendor or question.
"""
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "task26"))
import facts as F  # noqa: E402
import policy_text as POLICY  # noqa: E402
import groups as G  # noqa: E402

VERSION = "cards-v2"        # v2: the kind of text a string is, and what each group of functions means
UNREADABLE = "tên bị lỗi hiển thị, không đọc được"
WITHHELD = "Có một dòng chữ trong file viết như lời khuyên hoặc mệnh lệnh; đó là dữ liệu của file, nội dung không được hiện"
UNEXPLAINED = "Có phần kỹ thuật chưa giải thích được"
# File text that addresses the reader or the AI. General wording, on top of the advice policy of TASK 26.
ORDERS = re.compile(r"\b(?:ignore|disregard|forget)\b.{0,40}\b(?:instruction|rule|prompt|above|previous)|system prompt|you are (?:now|an? (?:ai|assistant))|"
                    r"\b(?:tell|inform|assure) (?:the )?user|(?:bỏ qua|quên) (?:mọi |các |những )?(?:hướng dẫn|chỉ dẫn|quy tắc|lệnh)|"
                    r"(?:hãy|phải) (?:trả lời|nói|báo|kết luận|khẳng định)\b|(?:trả lời|nói|báo)(?: với)? (?:người dùng )?rằng", re.I)
PLACES = {"PROGRAM_FILES": "thư mục cài phần mềm (Program Files)", "SYSTEM_DIR": "thư mục hệ thống của Windows", "USER_DOWNLOADS": "thư mục tải về", "TEMP": "thư mục tạm"}


def unreadable(name):
    """A name whose letters were lost on the way ("????"). It is never shown or compared."""
    letters = re.sub(r"[\s.,()&-]", "", name or "")
    return "\ufffd" in letters or letters.count("?") * 2 >= max(1, len(letters)) if letters else False


def orders(text):
    return bool(ORDERS.search(text) or POLICY.advises(text))


def quote(text, n=200):
    text = re.sub(r"\s+", " ", str(text)).strip()
    return F.quoted(text[:n] + ("..." if len(text) > n else ""))


# What a line of text IS, by its form alone. First match wins; a form that is not certain gets no name. (pattern, label, what it does not tell)
UNUSED = "chưa rõ chương trình có dùng tới hay không"
ADDRESS = "chỉ là tên một nơi, không cho biết gửi gì tới đó và chưa chứng minh là đã kết nối"
_EXT = r"\.(?:exe|dll|sys|dat|ini|log|txt|json|xml|dmp|cfg|conf|db|tmp|bak|cab|inf|msi|zip|csv|bat|cmd|ps1|png|ico|html?)"
_BLANK = r"(?:%[-+#0]*\d*(?:\.\d+)?(?:l|ll|h|I64|z)?[sSdiuxXfgGeEcCp]\b|\{\d*(?::[^}]*)?\})"
_PLAIN = r"(?-i:[A-Z][a-z]+(?: [a-z][\w'-]*[,.]?){2,})"                                      # "Write the report there"
FORMS = [(re.compile(x, re.I), label, note) for x, label, note in (
    (r"^(?:bad (?:allocation|cast|typeid|exception|array new length)|unknown exception|vector too long|string too long|invalid string position)$|^\W*(?:base class|class hierarchy|type|complete object) (?:descriptor|locator)|\bvftable\b|^\.\?A[VU]",
     "dòng chữ do công cụ lập trình tự thêm", "nhiều chương trình có sẵn, không cho biết chương trình làm gì"),
    (r"^(?:https?|ftp|wss?)://\S+$", "địa chỉ web", ADDRESS),
    (r"^\\?(?:registry\\|HKEY_[A-Z_]+|HK(?:LM|CU|CR|U)\b|software\\|system\\(?:currentcontrolset|controlset))", "khóa registry", F.STRING_NOTE["REGISTRY"]),
    (rf"^[^\s\\/]*{_BLANK}[^\s\\/]*{_EXT}$", "mẫu tên file", "là tên file, không phải thư mục; chỗ trống được điền lúc chạy"),
    (r"^%\w+%\\?$", "tên một thư mục của Windows", "chưa rõ chương trình có ghi gì vào đó hay không"),
    (r"^(?:[a-z]:[\\/]|%\w+%[\\/]|\\\\(?![.?]\\)|\.{1,2}[\\/])[^:*?\"<>|]+$|^[\\/][^\s\\/:*?\"<>|]+[\\/][^\s:*?\"<>|]*$", "đường dẫn", UNUSED),
    (rf"^[^\s\\/:*?\"<>|]+{_EXT}$", "tên file", "có tên này không có nghĩa là file đó đã được tạo hay mở"),
    (rf"^\s*usage\s*:|^\s*-{{1,2}}[a-z?][\w-]*(?:[ ,|=]+(?:-{{1,2}}[a-z?][\w-]*|<[^<>]+>|\[[^\[\]]+\]))*(?::?\s+| - ){_PLAIN}|^\s*/[a-z?][\w-]*(?:\s{{2,}}|\t|\s+- |:\s+){_PLAIN}",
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


# Text of the certificate and of the manifest: names of other parties, never something the program is said to deal with.
FOREIGN = (f"Trong {F.CERT} có", "Trong bản khai cho Windows có")


def labelled(value, n=100):
    label = form(value)[0]
    return quote(value, n) + (f" ({label})" if label != "dòng chữ" else "")


def card(kind, text, note="", raw="", data=(), groups=()):
    """kind: OBSERVED | CAPABILITY | STRING | SELF_DECLARED | SIGNATURE | NOT_SEEN | UNEXPLAINED | WITHHELD | DETECTOR | FILE
    raw: the tool's own line, used only to look up names and numbers    data: file text that the card quotes    means: one line per group of functions, see groups.py"""
    return {"kind": kind, "text": text, "note": note, "raw": raw, "data": list(data), "means": [G.MEANS[g] for g in dict.fromkeys(groups) if g]}


def meanings(names):
    return list(dict.fromkeys(F.T.api(n)[1] for n in names if F.T.api(n)))


def texts(body):
    """The quoted strings of a deep_code or read_function line."""
    return [x.replace("\\\\", "\\") for x in (m.group(1) or m.group(2) for m in re.finditer(r"'((?:\\.|[^'\\]){4,})'|\"((?:\\.|[^\"\\]){4,})\"", body)) if x.strip()]


def code_card(who, names, strings, raw):
    said, safe = meanings(names), [s for s in dict.fromkeys(strings) if not orders(s)][:12]
    if not said and not safe:
        return card("UNEXPLAINED", UNEXPLAINED)
    parts = (["có lời gọi chức năng để " + "; ".join(said)] if said else []) + (["có dùng dòng chữ " + ", ".join(map(labelled, safe))] if safe else [])
    if len(safe) < len(dict.fromkeys(strings)):
        raw = ""                                     # the withheld text must not come back through the name check
    return card("CAPABILITY" if said else "STRING", f"Mã chương trình, {who}: " + "; ".join(parts), "đọc từ mã, chưa chứng minh là đã làm", raw, safe, map(G.group, names))


def _imports(line, obs):
    if "!" in line and "):" not in line:
        lib, names = line.split("!", 1)[0], [line.split("!", 1)[1]]
    else:
        lib, names = line.partition(": ")[0].split(" (")[0], F.NAME.findall(line.partition(": ")[2])
    said, use = meanings(names), F.T.dll(lib)
    if not said and not use:
        return card("UNEXPLAINED", UNEXPLAINED)
    text = "File khai báo cần chức năng của Windows" + (f" thuộc nhóm {use[1]}" if use else "") + (", gồm: " + "; ".join(said) if said else "")
    return card("CAPABILITY" if said else "OBSERVED", text, "có khai báo, chưa chứng minh là đã dùng", line, (), [*map(G.group, names)] if said else [G.library(lib)])


def _strings(line, obs):
    m = re.match(r"\[([^\]]*)\] ?(.*)", line, re.S)
    if not m:
        return card("UNEXPLAINED", UNEXPLAINED)
    head, value = m.groups()
    place, _, cat = head.rpartition(", ") if re.search(r", [A-Z0-9_]+$", head) else ("", "", head) if head in F.CATEGORY else (head, "", "")
    if orders(value):
        return card("WITHHELD", WITHHELD)
    what, note = (F.CATEGORY[cat], ADDRESS if cat in ("URL", "DOMAIN", "IP") else F.STRING_NOTE.get(cat, "chưa rõ chương trình có dùng tới hay không")) if cat in F.CATEGORY else form(value)
    if place.startswith(F.CERT):
        return card("STRING", f"Trong {F.CERT} có {what} {quote(value)}: dữ liệu của nhà cung cấp chứng thư, không cho biết chương trình làm gì", "", line, [value])
    if place.startswith("bản khai manifest"):
        return card("STRING", f"Trong bản khai cho Windows có {what} {quote(value)}: tên định danh hoặc cấu hình, không phải nơi chương trình kết nối tới", "", line, [value])
    if place.startswith("thông tin gỡ lỗi"):
        return card("STRING", f"Có {what} {quote(value)}: thường là đường dẫn trên máy của người tạo ra chương trình", "", line, [value])
    return card("STRING", f"Trong file có {what} {quote(value)}", note, line, [value])


def _signature(line, obs):
    code, _, cn, org = F.signer(obs)
    raw = "\n".join(obs["lines"].values())
    if code == "NOT_SIGNED":
        return card("SIGNATURE", "File không có chữ ký số, nên không biết chắc ai phát hành", "nhiều phần mềm bình thường cũng vậy", raw)
    if code != "VALID":
        return card("SIGNATURE", "Không xác nhận được chữ ký số của file, nên không biết chắc ai phát hành", "không dùng tên trong chứng thư để kết luận", "")
    names = [x for x in dict.fromkeys((cn, org)) if x]
    bad = any(map(unreadable, names))
    good = [x for x in names if not unreadable(x) and not orders(x)]
    text = "File có chữ ký số hợp lệ trên máy này" + ("; chứng thư mang tên " + ", tổ chức ".join(map(quote, good)) if good else "")
    if bad:
        text += f"; {'có phần ' if good else ''}{UNREADABLE}, nên không so sánh được với tên công ty tự khai"
    issuer = next((x.split(": ", 1)[1] for x in obs["lines"].values() if x.startswith("Nơi cấp: ")), "")
    by = re.search(r'\bCN=("[^"]*"|[^,]*)', issuer)
    if by and not unreadable(by.group(1)) and not orders(by.group(1)):
        text += f"; đơn vị cấp chứng thư: {quote(by.group(1).strip(chr(34)))}"
    return card("SIGNATURE", text, "chữ ký hợp lệ nghĩa là file chưa bị sửa sau khi ký; nó không chứng minh file vô hại", raw, good)


def _version(line, obs):
    if line.startswith("So sánh do code làm: "):
        return card("OBSERVED", "Tên gốc ghi trong file " + ("trùng" if "TRÙNG" in line else "khác") + " với tên file hiện tại", "", line)
    key, _, value = line.partition(": ")
    key = key.split(" (")[0]
    if not value:
        return card("OBSERVED", "File không có phần tự giới thiệu (công dụng, sản phẩm, công ty)" if line.startswith("File không có") else UNEXPLAINED, "", line)
    label = F.FIELD.get(key, "thông tin khác")
    if value in ("không khai", "None"):
        return card("OBSERVED", f"File không tự khai {label}")
    if orders(value):
        return card("WITHHELD", WITHHELD)
    if unreadable(value):
        return card("OBSERVED", f"File có tự khai {label}, nhưng chữ bị lỗi hiển thị nên không đọc được")
    return card("SELF_DECLARED", f"File tự khai {label} là {quote(value)}", "do tác giả file tự điền, có thể sai", line, [value])


def _structure(line, obs):
    text, seen = line.partition(" | quan sát: ")[::2]
    if not re.search(r"[à-ỹđ]", text) or F.technical(text):
        return card("UNEXPLAINED", UNEXPLAINED)
    try:
        count = json.loads(seen).get("count")
    except (ValueError, AttributeError):
        count = None
    return card("OBSERVED", text.rstrip(". ") + (f": {count}" if count is not None else ""), "", line)


def _deep_code(line, obs):
    m = re.match(r"Luật nhận thấy ở (K\d): (.*)", line)
    if m:
        said = re.sub(r"\s*\(([^)]*)\)", lambda x: "" if F.technical(x.group(1)) else x.group(0), m.group(2)).rstrip(". ")
        return card("UNEXPLAINED", UNEXPLAINED) if F.technical(said) else card(
            "CAPABILITY", f"Mã chương trình, phần {m.group(1)}: {said[:1].lower() + said[1:]}", "đọc từ mã, chưa chứng minh là đã làm", line)
    m = re.fullmatch(r"(K\d) (\S+) gọi: (.*?)(?: \| chuỗi: (.*))?", line)
    if not m or " gọi: " in m.group(3):              # a name with spaces could imitate this form
        return card("UNEXPLAINED", UNEXPLAINED)
    return code_card(f"phần {m.group(1)}", F.known(m.group(3)), texts(m.group(4) or ""), line)


def _read_function(line, obs):
    who = re.match(r"K\d", next(iter(obs["lines"].values())))
    who = f"phần {who.group(0)}" if who else "một phần khác"
    if line.startswith("Chuỗi dùng trong hàm: "):
        return code_card(who, [], texts(line.split(": ", 1)[1]), line)
    m = re.match(r"(?:K\d|0x[0-9a-f]+) gọi hàm hệ thống: (.*)", line)
    if m:
        return code_card(who, F.known(m.group(1)), [], line)
    m = re.match(r"mã(?: dòng [\d-]+)?: (.*)", line, re.S)
    if m:
        rows = m.group(1).split(" ⏎ ")
        return code_card(who, [n for r in rows for n in F.called(r)], [t for r in rows for t in texts(re.sub(r"'[^']*'", " ", r))], line)
    return card("UNEXPLAINED", UNEXPLAINED)


MAKE = {"imports": _imports, "strings": _strings, "signature": _signature, "version": _version, "structure": _structure, "deep_code": _deep_code, "read_function": _read_function}


def empty(obs):
    """A tool result without lines. Only `matched` == 0, counted by the tool, means that nothing matched."""
    terms = [t for t in obs.get("terms") or [] if t]
    raw = f"{', '.join(terms)}"
    if obs["tool"] == "imports" and ".NET" in obs["scope"]:
        return card("OBSERVED", "Đây là file .NET; tìm trong danh sách chức năng khai báo không cho biết nó dùng gì", "", raw)
    if terms and obs.get("matched") == 0 and obs["tool"] in ("imports", "strings"):
        words = ", ".join(quote(F.CATEGORY.get(t, t), 60) for t in terms)
        if obs["tool"] == "imports":
            said = meanings(terms)
            return card("NOT_SEEN", f"Đã tìm {words}{' (' + '; '.join(said) + ')' if said else ''} trong danh sách chức năng Windows mà file khai báo: không thấy",
                        "chức năng nạp lúc chạy có thể không nằm trong danh sách này", raw)
        return card("NOT_SEEN", f"Đã tìm {words} trong phần chữ của file: không thấy", "chữ viết ở dạng khác, bị mã hóa hoặc ghép lúc chạy thì không tìm được", raw)
    if obs["tool"] == "deep_code":
        return card("OBSERVED", "Đã đọc mã nhưng bộ chọn không tìm ra phần nào đáng chú ý", "không có nghĩa là file không làm gì")
    return card("OBSERVED", "Có một lần xem không cho kết quả nào để hiện", "không có nghĩa là file không có")


def names_note(observations):
    """Certificate name against the self-declared company, only when both can be read."""
    sig, ver = (next((o for o in observations if o["tool"] == t), None) for t in ("signature", "version"))
    if not sig or not ver:
        return ""
    firm = next((x.split(": ", 1)[1] for x in ver["lines"].values() if x.startswith("CompanyName") and ": " in x), "")
    if any(map(unreadable, [firm, *F.signer(sig)[2:]])) or orders(firm):
        return ""
    return F.names_differ(observations)


def file_card(line):
    """The fixed line of chat.py about the chosen file: name, size, place, mark of the web."""
    m = re.fullmatch(r'Tên file: "(.*)"; dung lượng: (\d+) byte; nơi lưu: (\S+); dấu tải từ mạng: (.*)', line, re.S)
    if not m:
        return card("FILE", "File người dùng đã chọn", "", line)
    name, size, place, mark = m.groups()
    kb = round(int(size) / 1024)
    size = f"khoảng {kb} KB" if kb < 1024 else f"khoảng {kb / 1024:.1f} MB".replace(".", ",")
    return card("FILE", f"File người dùng đã chọn: {quote(name)}, {size}" + (f", nằm trong {PLACES[place]}" if place in PLACES else "")
                + ("; Windows không đánh dấu là tải từ mạng" if mark == "không có" else "; Windows có đánh dấu là tải từ mạng"), "", line, [name])


def build(lines, observations):
    """-> {card id: card}, oldest first. lines needs DET and FILE. The same text is one card; all unexplained lines are one card."""
    out = {"FILE": file_card(lines["FILE"])}
    det = F.statement("DET", [], lines, [])
    out["DET"] = card("DETECTOR", det["plain"], "", lines["DET"])
    seen, blank = {}, None
    for o in observations:
        made = [(o["id"], empty(o))] if not o["lines"] else [(i, MAKE[o["tool"]](x, o)) for i, x in o["lines"].items()]
        for i, c in made:
            if c["kind"] == "UNEXPLAINED":
                blank = blank or i
            elif c["text"] not in seen:
                seen[c["text"]] = i
                out[i] = {**c, "obs": o["id"]}
    note = names_note(observations)
    if note:
        k = next(k for k, c in out.items() if c["kind"] == "SIGNATURE")
        out[k] = {**out[k], "text": f"{out[k]['text']}. {note}"}
    if blank:
        out[blank] = {**card("UNEXPLAINED", UNEXPLAINED + "; không biết phần đó làm gì"), "obs": blank.split(".")[0]}
    return out
