"""TASK 26 v2: code writes the sentences from the evidence lines that the SLM selects (`facts-v2`).

Two layers: simple() is what the user reads first (a direct answer, then why, without function names, code or addresses);
text() is the technical detail behind it.

statement() turns ONE evidence line that a tool returned into one sentence of a fixed kind:
  OBSERVED    what is in the file                          CAPABILITY  what a function in the file is made for
  NOT_SEEN    a search without a match, with its scope     DETECTOR    the detector's own result
Nothing here can say that something HAPPENED: the file is never run. A quote from the SLM is used only when it stands
literally in the line; otherwise it is dropped. No sentence of the SLM is shown by this module.
"""
import json
import re

import api_table as T
import policy_text as POLICY

VERSION = "facts-v2"         # v1 was measured (v2.0); v1.1 corrected two false wordings; v2 adds the simple layer and splits what is said about the origin
ASKS = {"CONTENT": "file là gì, chứa gì, của ai, lưu ở đâu", "CAPABILITY": "nó CÓ làm được việc gì đó không, làm thế nào, gửi đi đâu", "HAPPENED": "chuyện đã xảy ra trên máy này trong quá khứ",
        "DANGER": "file có độc hại, đáng tin, an toàn không", "ACTION": "người dùng nên làm gì với file"}
# The kind of question only decides which fixed sentences stand around the evidence. Code may add caution, never remove it.
PAST = re.compile(r"\b(?:đã|từng|vừa|hôm|lần|rồi|bao giờ|khi nào|lúc nào|gần đây|trước đây|tới giờ|đến giờ)\b", re.I)
# Read clause by clause: "đã" and the question word must stand in the same clause, and the question word must end it, so
# "dựa trên bằng chứng đã thu thập, hãy giải thích cho người không biết lập trình" does not ask about the past.
_STOP = r"[^,.;:!?()\n]"
HAPPENED = re.compile(rf"\bđã (?:từng |bao giờ )?(?!được ký|ký|khai|(?:bị )?(?:sửa|đổi tên)){_STOP}+?(?:"
                      rf"\b(?:chưa|rồi|không|ko|hả|à)|\b(?:gì|nào|ai|đâu|bao nhiêu|mấy)(?: \w+)?(?: (?:của|trên|trong|ở|từ|cho|vào|với|về)\b{_STOP}*)?|,? (?:đúng|phải) (?:không|chưa|ko))"
                      rf"(?: (?:vậy|thế|nhỉ|ạ|hả|rồi|chưa|không|nữa|đấy|đó))*\s*(?=[,.;:!?()\n]|$)|"
                      r"hôm qua|tuần trước|lần cuối|gần đây|bao nhiêu lần", re.I)
# What this application or the user did in this chat ("những gì đã xem", "file đã chọn") is not the file's past.
OURS = re.compile(r"\bfile đã (?:được )?chọn\b|\b(?:bằng chứng|kết quả|những gì|những phần|thông tin|bạn|AI)(?: (?:bạn|AI|công cụ|ứng dụng|mình|tôi))? đã (?:được )?"
                  r"(?:thu thập|xem|tìm(?: thấy| được)?|thấy|phân tích|kiểm tra|chọn|nêu|nói|trả lời|liệt kê)(?: được)?\b(?! (?:gì|những|ai|đâu|chưa|rồi|không)\b)", re.I)
ACTION = re.compile(r"\bnên\b|làm gì (?:với|bây giờ|tiếp|đây)|(?:có cần|cần phải|phải) (?:xóa|xoá|cách ly|gỡ)|(?:cách ly|xóa|xoá|gỡ) (?:nó|file này|đi|luôn)\b.*(?:không|nhé|chưa)", re.I)


DANGER = re.compile(r"độc hại|mã độc|virus|vi rút|trojan|an toàn|nguy hiểm|đáng tin", re.I)


def happened(question):
    return bool(HAPPENED.search(OURS.sub(" ", question)))


def kind_of(asks, question):
    if asks == "ACTION" or ACTION.search(question):
        return "ACTION"
    if DANGER.search(question):
        return "DANGER"
    if asks != "DANGER" and happened(question):
        return "HAPPENED"
    return "CAPABILITY" if asks == "HAPPENED" and not PAST.search(question) else asks       # NOT_RUN is still shown


ENOUGH = ("YES", "PARTLY", "NO")
MISSING = {
    "NONE": None,
    "NEEDS_RUNNING": "Muốn biết phải theo dõi lúc chương trình chạy. Công cụ này không chạy file.",
    "NOT_IN_FILE": "Thông tin này nằm ngoài file, ví dụ trên máy chủ hoặc trong cách người dùng sử dụng.",
    "NOT_FOUND": "Chưa thấy trong những phần đã xem.",
    "TOOL_FAILED": "Một công cụ cần thiết không chạy được với file này.",
}
HEAD = {"YES": "Những gì AI tìm được, có thể chưa trả lời hết câu hỏi:", "PARTLY": "AI mới tìm được một phần:",
        "NOT_SEEN": "Chưa thấy bằng chứng cho điều này trong những phần đã tìm.", "NO": "CHƯA ĐỦ BẰNG CHỨNG để trả lời câu này."}
GROUP = (("DETECTOR", "Kết luận của bộ phát hiện"), ("OBSERVED", "Thấy trong file"),
         ("CAPABILITY", "Khả năng của mã (chưa chứng minh là đã làm)"), ("NOT_SEEN", "Đã tìm nhưng không thấy"))
NOT_RUN = "Đã thực sự xảy ra hay chưa: không biết, vì phân tích này chỉ đọc file, không chạy file và không xem lịch sử máy."
VERDICT = "Các dấu hiệu khác ở dưới chỉ để tham khảo, tự chúng không chứng minh file độc hại hay an toàn."
NO_GUARANTEE = "Ứng dụng không bảo đảm file an toàn. Bạn là người quyết định."
SELF_DECLARED = "do tác giả file tự khai, có thể sai hoặc giả mạo"
CERT = "vùng chữ ký số"
FIELD = {"FileDescription": "mô tả công dụng", "ProductName": "tên sản phẩm", "CompanyName": "tên công ty", "OriginalFilename": "tên file gốc",
         "InternalName": "tên nội bộ", "FileVersion": "phiên bản file", "ProductVersion": "phiên bản sản phẩm", "LegalCopyright": "bản quyền"}
STRING_NOTE = {"URL": "có địa chỉ này không có nghĩa là chương trình đã kết nối tới đó", "REGISTRY": "có tên khóa này không có nghĩa là chương trình đã đọc hay sửa registry",
               "COMMAND": "có dòng lệnh này không có nghĩa là nó đã được chạy", "WINDOWS_PATH": "có đường dẫn này không có nghĩa là chương trình đã mở file đó"}
CATEGORY = {"URL": "địa chỉ web", "DOMAIN": "tên miền", "IP": "địa chỉ IP", "REGISTRY": "khóa registry", "COMMAND": "dòng lệnh", "WINDOWS_PATH": "đường dẫn Windows"}
STRING_NOTE["DOMAIN"] = STRING_NOTE["IP"] = STRING_NOTE["URL"]
NAME = re.compile(r"[A-Za-z_][\w.]*[\w]|[A-Za-z_]")


def called(row):
    """Functions of the table that this row of code calls. Text in quotes and comments is not a call."""
    if re.fullmatch(r"\s*[\w.]+\s*", row):                                # .NET: one call per row, written as its full name
        return known(row)
    row = re.sub(r"\"(?:\\.|[^\"\\])*(?:\"|$)|'(?:\\.|[^'\\])*(?:'|$)|/\*.*?(?:\*/|$)|//.*", " ", row)
    return [n for n in dict.fromkeys(re.findall(r"([A-Za-z_][\w.]*)\s*\(", row)) if T.api(n)]


def quoted(value):
    """File text between marks that it cannot close itself."""
    return "«" + re.sub("[«»]", "'", str(value)) + "»"


def known(text):
    """Functions of the table that stand in this text, in order."""
    return [n for n in dict.fromkeys(NAME.findall(text)) if T.api(n)]


def literal(line, quotes):
    """The quotes that really stand in the line. A Win32 name may miss its A/W/Ex ending."""
    out = []
    for q in quotes or []:
        q = q.strip().strip("`\"'“”«» ").rstrip("()")
        full = [n for n in NAME.findall(line) if re.fullmatch(re.escape(q) + r"(?:Ex)?[AW]?", n)] if re.fullmatch(r"\w{3,}", q) else []
        if full:
            out.append(q if q in full else full[0])
        elif len(q) >= 2 and q in line:
            out.append(q)
    return list(dict.fromkeys(out))


def explain(names, where):
    """-> text of up to 4 functions; the same meaning is said once"""
    by = {}
    for n in names[:4]:
        hit = T.api(n)
        by.setdefault(hit[1] if hit else None, []).append(n)
    return "; ".join(f"{', '.join(ns)} ({phrase or 'chưa có giải thích đã kiểm'})" for phrase, ns in by.items()) + where


def item(kind, text, note="", key=None, supports=True, plain="", plain_note="", can=(), where="", names=()):
    """supports: whether this item can back an answer (the scope of a search cannot)
    plain: the same fact for the simple layer, "" = only shown in the detail    can: what the found functions are for    where: where they were found
    names: the product, company or signer names that it states"""
    return {"kind": kind, "text": text, "note": note, "key": key or text, "supports": supports, "plain": plain, "plain_note": plain_note,
            "can": list(can), "where": where, "names": list(names)}


# ------------------------------------------------------------ the simple layer: no function name, code or address
UNKNOWN_PART = "Có phần kỹ thuật chưa giải thích được"
HARD = re.compile(r"\b0x[0-9a-f]+\b|\bFUN_\w+|::|->|\w\(\)|\w\([^)]*\);", re.I)
SOFT = re.compile(r"[{}<>;=%]|\w_\w|\w\(|\b[A-Za-z]*[a-z][A-Z]\w*|\b\w+\.\w+\.\w+", re.S)


LOWER = {n.lower() for n in T.API if n != n.lower()}


def technical(text, soft=False):
    """Function names (in any case), code and addresses. soft: also what merely looks like a name from code."""
    return bool(HARD.search(text) or any(n.lower() in LOWER or re.search(r"[A-Z_.]", n) and T.api(n) for n in NAME.findall(text)) or (soft and SOFT.search(text)))


def show(value, soft=False, n=90):
    """File text for the simple layer, or None when it is technical or tells the reader what to do."""
    value = re.sub(r"\s+", " ", str(value)).strip()
    if not value or technical(value, soft) or POLICY.advises(value):
        return None
    return quoted(value[:n] + ("..." if len(value) > n else ""))


def functions(names, lead, where):
    """-> the simple-layer fields for functions that the file declares or calls"""
    said = list(dict.fromkeys(T.api(n)[1] for n in names[:4] if T.api(n)))
    rest = any(not T.api(n) for n in names[:4])
    if not said:
        return {"plain": UNKNOWN_PART}
    plain = lead + "; ".join(said)
    return {"plain": plain, "plain_note": "ngoài ra có phần kỹ thuật chưa giải thích được" if rest else "", "can": said, "where": where}


DECLARED = ("File khai báo cần chức năng của Windows để ", "danh sách chức năng Windows mà file khai báo cần dùng")
IN_CODE = ("Trong mã của chương trình có phần dùng để ", "mã của chương trình")


def _imports(line, quotes, obs):
    if "!" in line and "):" not in line:
        lib, name = line.split("!", 1)
        return item("CAPABILITY" if T.api(name) else "OBSERVED", "File khai báo cần hàm " + explain([name], f", thư viện {lib}"), **functions([name], *DECLARED))
    head, _, rest = line.partition(": ")
    lib, names = head.split(" (")[0], [n for n in quotes if n in NAME.findall(rest)]
    if names:
        return item("CAPABILITY" if any(T.api(n) for n in names) else "OBSERVED", "File khai báo cần hàm " + explain(names, f", thư viện {lib}"),
                    **functions(names, *DECLARED))
    use = T.dll(lib)
    first = ", ".join(rest.split(", ")[:6])
    return item("OBSERVED", f"File khai báo dùng thư viện {lib}" + (f" (nhóm {use[1]})" if use else " (không phải thư viện có sẵn trong bảng giải thích)")
                + (f", gồm các hàm như {first}" if first else ""),
                plain=f"File dùng nhóm chức năng của Windows về {use[1]}" if use else UNKNOWN_PART)


def _strings(line, quotes, obs):
    m = re.match(r"\[([^\]]*)\] ?(.*)", line, re.S)
    if not m:
        return item("OBSERVED", line)
    place, _, cat = m.group(1).rpartition(", ") if re.search(r", [A-Z0-9_]+$", m.group(1)) else (m.group(1), "", "")
    if place.startswith(CERT):
        return item("OBSERVED", f"Có chuỗi {quoted(m.group(2))} nằm trong {CERT}", "đây là dữ liệu của nhà cung cấp chứng thư, không cho biết chương trình làm gì", supports=False)
    if place.startswith("bản khai manifest") and cat in ("URL", "DOMAIN"):
        return item("OBSERVED", f"Có chuỗi {quoted(m.group(2))} ({place})", "địa chỉ trong bản khai là tên định danh của Windows, không phải nơi chương trình kết nối tới", supports=False)
    if place.startswith("thông tin gỡ lỗi"):
        return item("OBSERVED", f"Có chuỗi {quoted(m.group(2))} ({place})", "thường là đường dẫn trên máy của người tạo ra chương trình")
    seen = show(m.group(2), soft=cat not in CATEGORY)
    plain = f"Trong file có ghi {CATEGORY.get(cat, 'dòng chữ')} {seen}" if seen else ""
    return item("OBSERVED", f"Có chuỗi {quoted(m.group(2))} ({place})", STRING_NOTE.get(cat, ""), plain=plain or UNKNOWN_PART,
                plain_note="chưa rõ chương trình có dùng tới hay không" if plain and cat in CATEGORY else "")


def signer(obs):
    """-> (status code, its wording, CN, O) of the signature result. CN is the signer's name, O the organisation in the certificate."""
    get = lambda k: next((x.split(": ", 1)[1] for x in obs["lines"].values() if x.startswith(k + ": ")), "")  # noqa: E731
    state, dn = get("Trạng thái chữ ký"), get("Người ký")
    parts = [x.strip() for x in re.findall(r'(?:[^,"]|"[^"]*")+', dn)]                      # commas inside quotes do not separate
    cn, org = (next((x[len(k):].strip('"') for x in parts if x.startswith(k)), "") for k in ("CN=", "O="))
    return state.split(" ")[0], re.sub(r"^[A-Z_]+ [(](.*)[)]$", r"\1", state), cn, org


UNVERIFIED = "nhà phát hành: chưa xác minh"
SIGNED_MEANS = ("chữ ký hợp lệ chỉ cho biết file được ký bằng chứng thư mang tên này và chưa bị sửa sau khi ký; nó không xác nhận tên sản phẩm, "
                "công ty tự khai hay nguồn gốc của file")


def _signature(line, quotes, obs):
    code, said, cn, org = signer(obs)
    who = "; ".join([f"người ký số (tên trong chứng thư): {quoted(cn)}"] * bool(cn) + [f"tổ chức ghi trong chứng thư: {quoted(org)}"] * bool(org and org != cn))
    if code == "NOT_SIGNED":
        return item("OBSERVED", f"File không có chữ ký số; {UNVERIFIED}", "nhiều phần mềm bình thường cũng không ký; tự nó không phải dấu hiệu mã độc", "signature",
                    plain="File không có chữ ký số, nên không biết chắc ai phát hành", plain_note="nhiều phần mềm bình thường cũng vậy")
    if code == "VALID":
        names = [x for x in (show(cn), show(org) if org != cn else None) if x]
        plain = "File được ký số" + (f" bằng chứng thư mang tên {names[0]}" + (f", tổ chức {names[1]}" if len(names) > 1 else "") if names else "")
        return item("OBSERVED", f"Chữ ký số: {said}; {who or 'chứng thư không ghi tên'}; {UNVERIFIED}", SIGNED_MEANS, "signature",
                    plain=f"{plain}; {UNVERIFIED}", names=[x for x in (cn, org) if x])
    return item("OBSERVED", f"Chữ ký số: {said}" + (f"; {who}, nhưng tên này KHÔNG xác minh được" if who else "") + f"; {UNVERIFIED}",
                "không dùng tên này để kết luận ai phát hành", "signature", plain="Không xác nhận được chữ ký số của file, nên không biết chắc ai phát hành")


def _version(line, quotes, obs):
    if line.startswith("So sánh do code làm: "):
        said = line.split(": ", 1)[1]
        return item("OBSERVED", said[:1].upper() + said[1:], plain="Tên gốc ghi trong file " + ("trùng" if said.startswith("tên gốc TRÙNG") else "khác") + " với tên file hiện tại")
    k, _, v = line.partition(": ")
    k = k.split(" (")[0]
    if k not in FIELD and not v:
        return item("OBSERVED", line, plain="File không có phần tự giới thiệu" if line.startswith("File không có") else UNKNOWN_PART)
    if k in ("FileDescription", "ProductName", "CompanyName"):          # one sentence, whichever of the three was chosen
        got = {x.split(" (")[0].split(":")[0]: x.split(": ", 1)[1] for x in obs["lines"].values() if ": " in x}
        parts = [f"{t} {quoted(got[f])}" for f, t in (("FileDescription", "công dụng"), ("ProductName", "sản phẩm"), ("CompanyName", "công ty")) if got.get(f, "không khai") != "không khai"]
        names = {f: got[f] for f in ("FileDescription", "ProductName", "CompanyName") if got.get(f, "không khai") != "không khai"}
        soft = {f: show(v) for f, v in names.items()}
        use = [f"{t} {soft[f]}" for f, t in (("FileDescription", "công dụng là"), ("ProductName", "tên sản phẩm là")) if soft.get(f)]
        firm = [f"công ty là {soft['CompanyName']}"] if soft.get("CompanyName") else []
        return item("OBSERVED", "File tự giới thiệu: " + (", ".join(parts) or "không khai công dụng, sản phẩm hay công ty"), SELF_DECLARED if parts else "", "version",
                    plain="File tự ghi " + ", ".join(use + firm) if use + firm else UNKNOWN_PART if parts else "File không tự ghi công dụng, sản phẩm hay công ty",
                    plain_note="tác giả file tự điền, có thể sai" if use + firm else "", names=names.values())
    seen = show(v) if v != "không khai" else "không khai"
    return item("OBSERVED", f"{FIELD.get(k, k)[:1].upper() + FIELD.get(k, k)[1:]}: " + (quoted(v) if v != "không khai" else "không khai"),
                SELF_DECLARED if v != "không khai" else "", plain=f"{(FIELD[k][:1].upper() + FIELD[k][1:]) if k in FIELD else 'Thông tin khác'} ghi trong file: {seen}" if seen else UNKNOWN_PART,
                plain_note="tác giả file tự điền, có thể sai" if seen and v != "không khai" else "")


def _structure(line, quotes, obs):
    text, _, seen = line.partition(" | quan sát: ")
    try:
        d = json.loads(seen)
        seen = ", ".join(f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in d.items())
    except (ValueError, AttributeError):
        pass
    ok = re.search(r"[à-ỹđ]", text) and not technical(text)                       # a rule without a Vietnamese description stays in the detail
    return item("OBSERVED", text + (f" ({seen})" if seen else ""), plain=text.rstrip(". ") if ok else UNKNOWN_PART)


def _deep_code(line, quotes, obs):
    m = re.match(r"Luật nhận thấy ở (K\d): (.*)", line)
    if m:
        said = re.sub(r"\s*\(([^)]*)\)", lambda x: "" if technical(x.group(1)) else x.group(0), m.group(2)).rstrip(". ")
        plain = f"Trong mã của chương trình có một {said[:1].lower() + said[1:]}" if not technical(said) else UNKNOWN_PART
        return item("CAPABILITY", f"Trong mã, {m.group(1)}: {m.group(2)}", "luật tìm theo tên hàm và chuỗi trong cùng một hàm", plain=plain)
    m = re.fullmatch(r"(K\d) (\S+) gọi: (.*?)(?: \| chuỗi: (.*))?", line)      # a name with spaces could imitate this form, so it is refused
    if not m or " gọi: " in m.group(3):
        return item("OBSERVED", f"Dòng kết quả đọc mã: {quoted(line)}", plain=UNKNOWN_PART)
    who, calls, strings = f"{m.group(1)} {m.group(2)}", m.group(3), m.group(4) or ""
    if quotes and not any(q in calls or q in strings for q in quotes) and any(q in who for q in quotes):
        return item("OBSERVED", f"Trong mã có hàm mang tên {who}", "tên hàm do tác giả đặt, chưa cho biết hàm làm gì", plain=UNKNOWN_PART)
    texts = [q for q in quotes if q in strings and q not in calls]
    names = [q for q in quotes if q in NAME.findall(calls)] or ([] if texts else known(calls))
    said = (["có lời gọi " + explain(names, "")] if names else []) + (["có dùng chuỗi " + ", ".join(map(quoted, texts))] if texts else [])
    return item("CAPABILITY" if any(T.api(n) for n in names) else "OBSERVED", f"Mã của hàm {who} " + (" và ".join(said) or f"gọi: {calls}"), **in_code(names, texts))


def in_code(names, texts):
    """-> the simple-layer fields for one function of the program: what it calls and the text it uses"""
    out, seen = functions(names, *IN_CODE), [x for x in (show(t, soft=True) for t in texts) if x]
    if not seen:
        return out
    used = "dùng dòng chữ " + ", ".join(seen[:3])
    if not out.get("can"):
        return {"plain": "Trong mã của chương trình có phần " + used}
    return {**out, "plain": f"{out['plain']}; phần này {used}"}


def _read_function(line, quotes, obs):
    first = next(iter(obs["lines"].values()))
    who = re.match(r"K\d|0x[0-9a-f]+", first)
    who = who.group(0) if who else "đang xem"
    if line == first:
        return item("OBSERVED", f"Đã đọc mã của hàm {quoted(line)}", supports=False)
    m = re.match(r"mã(?: dòng ([\d-]+))?: (.*)", line, re.S)
    if m:
        rows = m.group(2).split(" ⏎ ")
        pick = ([x for x in rows if any(q in x for q in quotes)] or [x for x in rows if called(x)] or rows)[:3]
        names = list(dict.fromkeys(n for x in pick for n in called(x)))
        return item("CAPABILITY" if names else "OBSERVED", f"Mã dựng lại của hàm {who}" + (f", dòng {m.group(1)}" if m.group(1) else "") + ": "
                    + quoted(" / ".join(x.strip()[:160] for x in pick)) + (". Trong đó có lời gọi " + explain(names, "") if names else ""), "mã do Ghidra dựng lại, có thể sai chi tiết", **in_code(names, ()))
    if line.startswith("Chuỗi dùng trong hàm: "):
        body = line.split(": ", 1)[1]
        picked = [q for q in quotes if q in body]
        return item("OBSERVED", f"Mã của hàm {who} có dùng chuỗi: " + (", ".join(map(quoted, picked)) or quoted(body[:300])),
                    **in_code([], picked or re.findall(r"'([^']{4,})'", body)))
    m = re.match(r"(?:K\d|0x[0-9a-f]+) gọi hàm hệ thống: (.*)", line)
    names = ([q for q in quotes if q in NAME.findall(m.group(1))] or known(m.group(1))) if m else []
    if names:
        return item("CAPABILITY" if any(T.api(n) for n in names) else "OBSERVED", f"Mã của hàm {who} có lời gọi " + explain(names, ""), **in_code(names, ()))
    return item("OBSERVED", line, plain=UNKNOWN_PART)


MAKE = {"imports": _imports, "strings": _strings, "signature": _signature, "version": _version, "structure": _structure,
        "deep_code": _deep_code, "read_function": _read_function}


def not_seen(obs):
    """A search without lines. Only `matched` == 0 (counted by the tool) means that nothing matched."""
    if obs["tool"] == "imports" and ".NET" in obs["scope"]:
        return item("OBSERVED", "Đây là file .NET", "hàm nó dùng không nằm trong bảng hàm khai báo, nên tìm ở đó không cho biết gì", supports=False)
    what = quoted(", ".join(CATEGORY.get(w, w) for w in obs.get("terms") or []))
    if obs.get("terms") and obs.get("matched") == 0 and obs["tool"] == "imports":
        return item("NOT_SEEN", f"Không có hàm nào khớp với {what} trong bảng hàm mà file khai báo", "hàm nạp lúc chạy không nằm trong bảng này",
                    plain="Đã tìm trong danh sách chức năng Windows mà file khai báo nhưng không thấy phần nào khớp với từ khóa đã dùng",
                    plain_note="chức năng nạp lúc chạy có thể không nằm trong danh sách này")
    kinds = [w for w in obs.get("terms") or [] if w in CATEGORY]
    words = [x for x in (CATEGORY.get(w) or (None if technical(w, soft=True) else w) for w in obs.get("terms") or []) if x]
    words = quoted(", ".join(words)) if words else "vài từ khóa kỹ thuật"
    if kinds and obs.get("matched") == 0 and obs["tool"] == "strings":        # the categories are patterns, not a full search
        return item("OBSERVED", f"Bộ nhận dạng không xếp chuỗi nào vào loại {what}", "nó chỉ nhận ra dạng viết đầy đủ, nên file vẫn có thể chứa thứ này dưới dạng khác", supports=False,
                    plain=f"Chưa nhận ra {', '.join(CATEGORY[w] for w in kinds)} nào trong file", plain_note="vẫn có thể có ở dạng viết khác")
    if obs.get("terms") and obs.get("matched") == 0 and obs["tool"] == "strings":
        return item("NOT_SEEN", f"Không có chuỗi nào khớp với {what} trong các chuỗi từ 4 ký tự của file", "chuỗi ngắn hơn, bị mã hóa hoặc ghép lúc chạy thì không tìm được",
                    plain=f"Đã tìm {words} trong phần chữ của file nhưng không thấy", plain_note="chữ bị mã hóa hoặc ghép lúc chạy thì không tìm được")
    return item("OBSERVED", f"Lần xem {obs['id']} bằng công cụ {obs['tool']} không có dòng nào để hiện", "không có nghĩa là file không có", supports=False)


def statement(line_id, quotes, lines, observations):
    """-> one shown item, or None when the id does not exist"""
    if line_id not in lines:
        return None
    line = lines[line_id]
    if line_id == "DET":
        quiet = "KHÔNG cảnh báo" in line
        out = item("DETECTOR", re.sub(r"; điểm chỉ để so.*?\)", "; điểm KHÔNG phải xác suất)", line.split(": ", 1)[1]),
                   "không cảnh báo không có nghĩa là chắc chắn an toàn" if quiet else "cảnh báo cũng có thể nhầm",
                   plain=("Bộ phát hiện KHÔNG cảnh báo file này, nhưng điều đó không có nghĩa là chắc chắn an toàn" if quiet else
                          "Bộ phát hiện CẢNH BÁO file này, nghi là mã độc; cảnh báo cũng có thể nhầm") + (" [GIẢ LẬP để thử]" if "[GIẢ LẬP" in line else ""))
    elif line_id == "FILE":
        out = item("OBSERVED", line, supports=False)
    else:
        obs = next(o for o in observations if o["id"] == line_id.split(".")[0])
        if "." in line_id:
            out = MAKE[obs["tool"]](line, literal(line, quotes), obs)
        elif obs["lines"]:
            out = item("OBSERVED", f"Phạm vi đã xem bằng công cụ {obs['tool']}: {obs['scope']}", supports=False)
        else:
            out = not_seen(obs)
    return {**out, "ids": [line_id], "dropped_quotes": len(quotes or []) - len(literal(line, quotes))}


DIRECT = {"CAN": "file CÓ KHẢ NĂNG làm việc được hỏi (cần dòng về hàm làm việc đó)", "NOT_SEEN": "đã tìm mà chưa thấy",
          "NAME": "người dùng hỏi file có phải là, hay có phải của, một cái tên cụ thể không (chép tên đó vào name)",
          "IDENTITY": "file tự khai là gì, ai ký, hoặc người dùng muốn giải thích chung về file (cần dòng của version hoặc signature)", "FOUND": "dòng đầu tiên đã chọn chính là câu trả lời",
          "UNKNOWN": "chưa trả lời được"}
squash = lambda x: re.sub(r"[\W_]+", "", x).casefold()  # noqa: E731


def origin_names(observations):
    """Every signer, organisation, product, company and file name that the origin tools returned in this session."""
    out = []
    for o in observations:
        if o["tool"] == "signature":
            out += signer(o)[2:]
        elif o["tool"] == "version":
            out += [x.split(": ", 1)[1] for x in o["lines"].values() if ": " in x and not x.startswith("So sánh") and re.split(r"[ :]", x)[0] in FIELD]
    return [x for x in out if x and x not in ("không khai", "None")]


REAL_NAME = ("CompanyName", "ProductName", "FileDescription", "OriginalFilename", "InternalName")       # a version number is not a name


def can_exclude(name, lines, observations):
    """'Not this name' needs a result of both origin tools, a real name to compare with, and no line of this session that has the name."""
    sig, ver = (next((o for o in observations if o["tool"] == t and o["lines"]), None) for t in ("signature", "version"))
    if not sig or not ver or signer(sig)[0] not in ("VALID", "INVALID", "NOT_SIGNED"):
        return False
    declared = [x.split(": ", 1)[1] for x in ver["lines"].values() if ": " in x and re.split(r"[ :]", x)[0] in REAL_NAME]
    seen = [x for k, x in lines.items() if "." in k or k == "FILE"]              # not the scope lines: they repeat the search words
    return any(x not in ("", "None", "không khai") for x in [*signer(sig)[2:], *declared]) and not any(squash(name) in squash(x) for x in seen)


def names_differ(observations):
    """The name in a valid certificate against the self-declared company. Says only that they differ."""
    sig, ver = (next((o for o in observations if o["tool"] == t), None) for t in ("signature", "version"))
    if not sig or not ver or signer(sig)[0] != "VALID":
        return ""
    firm = next((x.split(": ", 1)[1] for x in ver["lines"].values() if x.startswith("CompanyName")), "không khai")
    core = lambda x: squash(re.sub(r"\b(?:inc|llc|ltd|limited|corporation|corp|co|gmbh|s\.?r\.?o|company)\b\.?", " ", x, flags=re.I))  # noqa: E731
    cert = [x for x in signer(sig)[2:] if x]
    if firm == "không khai" or not cert or core(firm) in map(core, cert):
        return ""
    return f"Tên trong chứng thư ({quoted(cert[0])}) và công ty tự khai ({quoted(firm)}) khác nhau; riêng điều này không chứng minh file là giả mạo"


def direct(a, sel, question, lines, observations):
    """-> {kind, text, used, chosen}: the first sentence. The SLM chooses the kind; code allows it only when the shown facts carry it."""
    chosen, items = sel.get("direct", "UNKNOWN"), [i for i in a["items"] if i["kind"] != "DETECTOR"]
    out = lambda kind, text, used=None: {"kind": kind, "text": text, "used": used, "chosen": chosen}  # noqa: E731
    if a["asks"] in ("HAPPENED", "DANGER", "ACTION"):
        return out(a["asks"], {"HAPPENED": "Không biết được chuyện đó đã xảy ra hay chưa, vì phân tích này chỉ đọc file, không chạy file và không xem lịch sử máy.", "DANGER": "", "ACTION": a["advice"]}[a["asks"]])
    unseen = next((i for i in items if i["kind"] == "NOT_SEEN"), None)
    if a["enough"] == "NOT_SEEN" or (chosen == "NOT_SEEN" and unseen and not any(i["kind"] == "CAPABILITY" and i["supports"] for i in items)):
        return out("NOT_SEEN", "Chưa thấy bằng chứng cho điều này trong những phần đã tìm.")
    if a["enough"] != "NO":
        told = [i for i in items if i["supports"] and i["plain"] not in ("", UNKNOWN_PART)]
        name = str(sel.get("name") or "").strip(" \"'«»?.")
        if chosen == "NAME" and len(squash(name)) >= 3 and squash(name) in squash(question) and any(i["key"] in ("signature", "version") for i in items):
            have = origin_names(observations)
            blob, words = [squash(x) for x in have], [w for w in re.findall(r"\w{4,}", name)]
            shown = show(name) or "bạn hỏi"
            if any(squash(name) in x for x in blob):
                return out("NAME_FOUND", f"Thông tin trong file có ghi tên {shown}, nhưng ai thật sự phát hành thì chưa xác minh được.")
            if have and any(squash(w) in x for w in words for x in blob):
                return out("NAME_PARTLY", f"Thông tin trong file chỉ khớp một phần với tên {shown}.")
            if can_exclude(name, lines, observations):
                return out("NAME_DIFFERS", f"Thông tin trong file không khớp với tên {shown}.")
        can = next((i for i in told if i["kind"] == "CAPABILITY"), None)
        if can and (chosen == "CAN" or (chosen == "FOUND" and told[0] is can)):       # FOUND: the first line is the answer, here a capability
            return out("CAN", f"File này có khả năng {'; '.join(can['can'][:3])}." if can["can"] else f"{can['plain']}.", can["key"])
        who = next((i for i in told if i["names"]), None)
        if chosen == "IDENTITY" and who:
            return out("IDENTITY", sentence(who), who["key"])
        if chosen in ("FOUND", "IDENTITY") and told and told[0]["kind"] == "OBSERVED":
            return out("FOUND", sentence(told[0]), told[0]["key"])
    return out("UNKNOWN", "Chưa biết được câu trả lời.")


def sentence(i):
    return i["plain"] + (f" ({i['plain_note']})" if i["plain_note"] else "") + "."


def build(sel, question, lines, observations, alerted, failed=(), empty=()):
    """The SLM's (or a rule's) selection -> the answer. Every status change made here only lowers what is claimed.
    empty: results of this question's searches that matched nothing; the user is always told about them."""
    items, chosen = {}, {}
    for e in sel.get("evidence", []):                                   # one line chosen twice is one line
        chosen.setdefault(e["id"], []).extend(e.get("quotes") or [])
    for e in [*({"id": k, "quotes": v} for k, v in chosen.items()), *({"id": i, "quotes": []} for i in empty)]:
        s = statement(e["id"], e.get("quotes"), lines, observations)
        if s and s["key"] in items:
            items[s["key"]]["ids"] += [i for i in s["ids"] if i not in items[s["key"]]["ids"]]
        elif s:
            items[s["key"]] = s
    asks, enough, missing, items = kind_of(sel["asks"], question), sel["enough"], sel["missing"], list(items.values())
    if asks in ("DANGER", "ACTION") and not any(i["kind"] == "DETECTOR" for i in items):
        items.insert(0, statement("DET", [], lines, observations))
    backed = [i for i in items if i["kind"] != "DETECTOR" and i["supports"]]
    lowered = []
    if asks == "HAPPENED" and enough != "NO":
        enough, missing = "NO", "NEEDS_RUNNING"
        lowered.append("HAPPENED_CANNOT_BE_SHOWN")
    if asks in ("CONTENT", "CAPABILITY") and enough != "NO":
        if not backed:
            enough, missing = "NO", missing if missing != "NONE" else "NOT_FOUND"
            lowered.append("NO_SUPPORTING_LINE")
    if asks in ("CONTENT", "CAPABILITY") and backed and all(i["kind"] == "NOT_SEEN" for i in backed):
        enough, missing = "NOT_SEEN", "NONE"
    # The reason is a statement too: it is shown only when the code can confirm it. The SLM's own choice stays in the log.
    if asks != "HAPPENED" and enough in ("PARTLY", "NO"):
        missing = "TOOL_FAILED" if failed else "NOT_FOUND"
    if asks == "HAPPENED" and missing not in ("NEEDS_RUNNING", "NOT_IN_FILE"):
        missing = "NEEDS_RUNNING"
    policy = POLICY.decide({"points": [], "not_known": "", "user_asks_what_to_do": asks == "ACTION", "suggestion": sel["suggestion"]}, question, alerted)
    advice = policy["advice"]
    if asks == "ACTION" and not advice:
        advice = POLICY.TEXT["MANUAL_REVIEW"] if alerted else POLICY.NO_BASIS
    a = {"asks": asks, "enough": enough, "missing": missing, "items": items, "lowered": lowered, "past": bool(PAST.search(question)) or sel["asks"] == "HAPPENED", "failed": list(failed),
            "advice": advice, "suggestion_blocked": policy["suggestion_blocked"], "selection": sel, "version": VERSION,
         "names_differ": names_differ(observations) if any(i["key"] in ("signature", "version") for i in items) else "",
         "detector": statement("DET", [], lines, observations)["plain"]}
    a["direct"] = direct(a, sel, question, lines, observations)
    return a


MAX_WHY = 3


def reasons(a):
    """Up to three sentences behind the direct answer; the same meaning is said once."""
    out, told, unknown = [], set(), False
    for i in a["items"]:
        if i["kind"] == "DETECTOR" or not i["plain"] or (not i["supports"] and a["direct"]["kind"] not in ("UNKNOWN", "NOT_SEEN")):
            continue                                     # a search that shows nothing only matters when there is no answer
        if i["key"] == a["direct"]["used"]:
            told |= set(i["can"])
            if a["direct"]["kind"] == "CAN" and i["can"]:
                places = dict.fromkeys(x["where"] for x in a["items"] if x["where"] and set(x["can"]) & set(i["can"]))
                out.insert(0, f"Khả năng này thấy trong {' và trong '.join(places)}.")
        elif i["plain"] == UNKNOWN_PART:
            unknown = True
        elif not i["can"] or set(i["can"]) - told:
            told |= set(i["can"])
            if sentence(i) not in out:
                out.append(sentence(i))
    if a["names_differ"]:
        out.insert(min(len(out), MAX_WHY - 1), a["names_differ"] + ".")
    out = out[:MAX_WHY]
    return out + [f"{UNKNOWN_PART}; xem phần chi tiết."] * unknown


def simple(a, clean=lambda x, n: x[:n]):
    """Layer 1, for a reader who does not program: the answer first, then why. What limits the answer is never left to the detail."""
    d, why, out = a["direct"], reasons(a), []
    if a["asks"] == "DANGER":
        out.append(a["detector"] + ".")
    elif d["text"]:
        out.append(d["text"])
    if a["asks"] == "ACTION":
        out.append(a["detector"] + ".")
    limits = []
    if a["asks"] in ("CONTENT", "CAPABILITY"):
        if a["enough"] == "PARTLY" and d["kind"] != "UNKNOWN":
            limits.append("Đây mới là một phần câu trả lời, phần còn lại chưa biết.")
        elif d["kind"] == "UNKNOWN":
            limits.append(MISSING[a["missing"]] or "Những gì đã xem chưa trả lời thẳng được câu hỏi.")
    if a["failed"]:
        limits.append("Có công cụ không chạy được với file này, nên kết quả có thể thiếu.")
    if d["kind"] == "UNKNOWN":
        out += limits
    if why:
        out.append(("Những gì đã thấy, chỉ để tham khảo: " if d["kind"] in ("UNKNOWN", "HAPPENED", "DANGER", "ACTION") else "") + " ".join(why))
    if d["kind"] != "UNKNOWN":
        out += limits
    if a["asks"] in ("DANGER", "ACTION"):
        out.append("Các dấu hiệu khác, tự chúng, không chứng minh file độc hại hay an toàn. " * bool(why) + NO_GUARANTEE)
    else:
        out.append(a["detector"] + ".")
    if a["asks"] != "HAPPENED":
        out.append("File không được chạy, nên không biết nó đã làm gì trên máy hay chưa.")
    return "\n".join(clean(x, 900) for x in out)


def text(a, clean=lambda x, n: x[:n]):
    """What the user reads. Only sentences of this module, the policy, and quoted file content."""
    out = []
    if a["asks"] in ("DANGER", "ACTION"):
        out.append(VERDICT if len(a["items"]) > 1 else "Chưa xem dấu hiệu nào khác ngoài kết quả bộ phát hiện.")
    else:
        out.append(HEAD[a["enough"]] + ("" if a["enough"] != "NO" or not a["items"] else " Những gì đã thấy, chỉ để tham khảo:"))
    for kind, title in GROUP:
        rows = [i for i in a["items"] if i["kind"] == kind]
        if rows:
            out.append(f"{title}:")
            out += [f"  • {clean(i['text'], 700).rstrip('. ')}." + (f" ({i['note']})" if i["note"] else "") + f"  [{', '.join(i['ids'])}]" for i in rows]
    if a["names_differ"]:
        out.append(a["names_differ"] + ".")
    if a["asks"] == "HAPPENED" or a["past"] or any(i["kind"] == "CAPABILITY" for i in a["items"]):
        out.append(NOT_RUN)
    if a["enough"] in ("PARTLY", "NO") and MISSING[a["missing"]] and a["asks"] in ("CONTENT", "CAPABILITY"):
        out.append("Còn thiếu: " + MISSING[a["missing"]])
    if a["failed"]:
        out.append("Công cụ không chạy được: " + ", ".join(a["failed"]) + ".")
    if a["advice"]:
        out.append("Đề xuất (theo quy tắc): " + a["advice"])
    if a["asks"] in ("DANGER", "ACTION"):
        out.append(NO_GUARANTEE)
    return "\n".join(out)
