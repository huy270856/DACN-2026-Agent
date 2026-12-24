"""TASK 26 v2: code writes every sentence the user reads; the SLM only selects evidence lines (`facts-v1`).

statement() turns ONE evidence line that a tool returned into one sentence of a fixed kind:
  OBSERVED    what is in the file                          CAPABILITY  what a function in the file is made for
  NOT_SEEN    a search without a match, with its scope     DETECTOR    the detector's own result
Nothing here can say that something HAPPENED: the file is never run. A quote from the SLM is used only when it stands
literally in the line; otherwise it is dropped. No sentence of the SLM is shown.
"""
import json
import re

import api_table as T
import policy_text as POLICY

VERSION = "facts-v1.1"       # v1 was measured; v1.1 corrects two false "not in the file" wordings and softens the headline
ASKS = {"CONTENT": "file là gì, chứa gì, của ai, lưu ở đâu", "CAPABILITY": "nó CÓ làm được việc gì đó không, làm thế nào, gửi đi đâu", "HAPPENED": "chuyện đã xảy ra trên máy này trong quá khứ",
        "DANGER": "file có độc hại, đáng tin, an toàn không", "ACTION": "người dùng nên làm gì với file"}
# The kind of question only decides which fixed sentences stand around the evidence. Code may add caution, never remove it.
PAST = re.compile(r"\b(?:đã|từng|vừa|hôm|lần|rồi|bao giờ|khi nào|lúc nào|gần đây|trước đây|tới giờ|đến giờ)\b", re.I)
HAPPENED = re.compile(r"\bđã (?:từng |bao giờ )?(?!được ký|ký|khai|(?:bị )?(?:sửa|đổi tên))\S+.*\b(?:chưa|rồi|những|gì|ai|đâu|khi nào|lúc nào|bao nhiêu|mấy|không)\b|"
                      r"hôm qua|tuần trước|lần cuối|gần đây|bao nhiêu lần", re.I)
ACTION = re.compile(r"\bnên\b|làm gì (?:với|bây giờ|tiếp|đây)|(?:có cần|cần phải|phải) (?:xóa|xoá|cách ly|gỡ)|(?:cách ly|xóa|xoá|gỡ) (?:nó|file này|đi|luôn)\b.*(?:không|nhé|chưa)", re.I)


DANGER = re.compile(r"độc hại|mã độc|virus|vi rút|trojan|an toàn|nguy hiểm|đáng tin", re.I)


def kind_of(asks, question):
    if asks == "ACTION" or ACTION.search(question):
        return "ACTION"
    if DANGER.search(question):
        return "DANGER"
    if asks != "DANGER" and HAPPENED.search(question):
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


def item(kind, text, note="", key=None, supports=True):
    """supports: whether this item can back an answer (the scope of a search cannot)"""
    return {"kind": kind, "text": text, "note": note, "key": key or text, "supports": supports}


def _imports(line, quotes, obs):
    if "!" in line and "):" not in line:
        lib, name = line.split("!", 1)
        return item("CAPABILITY" if T.api(name) else "OBSERVED", "File khai báo cần hàm " + explain([name], f", thư viện {lib}"))
    head, _, rest = line.partition(": ")
    lib, names = head.split(" (")[0], [n for n in quotes if n in NAME.findall(rest)]
    if names:
        return item("CAPABILITY" if any(T.api(n) for n in names) else "OBSERVED", "File khai báo cần hàm " + explain(names, f", thư viện {lib}"))
    use = T.dll(lib)
    first = ", ".join(rest.split(", ")[:6])
    return item("OBSERVED", f"File khai báo dùng thư viện {lib}" + (f" (nhóm {use[1]})" if use else " (không phải thư viện có sẵn trong bảng giải thích)")
                + (f", gồm các hàm như {first}" if first else ""))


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
    return item("OBSERVED", f"Có chuỗi {quoted(m.group(2))} ({place})", STRING_NOTE.get(cat, ""))


def _signature(line, quotes, obs):
    get = lambda k: next((x.split(": ", 1)[1] for x in obs["lines"].values() if x.startswith(k + ": ")), "")  # noqa: E731
    state, dn = get("Trạng thái chữ ký"), get("Người ký")
    parts = [x.strip() for x in re.findall(r'(?:[^,"]|"[^"]*")+', dn)]                      # commas inside quotes do not separate
    who = next((x[2:].strip('"') for x in parts if x.startswith("O=")), dn)
    code, said = state.split(" ")[0], re.sub(r"^[A-Z_]+ [(](.*)[)]$", r"\1", state)
    if code == "NOT_SIGNED":
        return item("OBSERVED", "File không có chữ ký số", "nhiều phần mềm bình thường cũng không ký; tự nó không phải dấu hiệu mã độc", "signature")
    if code == "VALID":
        return item("OBSERVED", f"Chữ ký số: {said}; người ký: {quoted(who)}", "chữ ký cho biết ai phát hành, không chứng minh file vô hại", "signature")
    return item("OBSERVED", f"Chữ ký số: {said}" + (f"; tên ghi trong chữ ký là {quoted(who)} nhưng KHÔNG xác minh được" if who not in ("", "None") else ""),
                "không dùng tên này để kết luận ai phát hành", "signature")


def _version(line, quotes, obs):
    if line.startswith("So sánh do code làm: "):
        return item("OBSERVED", line.split(": ", 1)[1][:1].upper() + line.split(": ", 1)[1][1:])
    k, _, v = line.partition(": ")
    k = k.split(" (")[0]
    if k not in FIELD and not v:
        return item("OBSERVED", line)
    if k in ("FileDescription", "ProductName", "CompanyName"):          # one sentence, whichever of the three was chosen
        got = {x.split(" (")[0].split(":")[0]: x.split(": ", 1)[1] for x in obs["lines"].values() if ": " in x}
        parts = [f"{t} {quoted(got[f])}" for f, t in (("FileDescription", "công dụng"), ("ProductName", "sản phẩm"), ("CompanyName", "công ty")) if got.get(f, "không khai") != "không khai"]
        return item("OBSERVED", "File tự giới thiệu: " + (", ".join(parts) or "không khai công dụng, sản phẩm hay công ty"), SELF_DECLARED if parts else "", "version")
    return item("OBSERVED", f"{FIELD.get(k, k)[:1].upper() + FIELD.get(k, k)[1:]}: " + (quoted(v) if v != "không khai" else "không khai"),
                SELF_DECLARED if v != "không khai" else "")


def _structure(line, quotes, obs):
    text, _, seen = line.partition(" | quan sát: ")
    try:
        d = json.loads(seen)
        seen = ", ".join(f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in d.items())
    except (ValueError, AttributeError):
        pass
    return item("OBSERVED", text + (f" ({seen})" if seen else ""))


def _deep_code(line, quotes, obs):
    m = re.match(r"Luật nhận thấy ở (K\d): (.*)", line)
    if m:
        return item("CAPABILITY", f"Trong mã, {m.group(1)}: {m.group(2)}", "luật tìm theo tên hàm và chuỗi trong cùng một hàm")
    m = re.fullmatch(r"(K\d) (\S+) gọi: (.*?)(?: \| chuỗi: (.*))?", line)      # a name with spaces could imitate this form, so it is refused
    if not m or " gọi: " in m.group(3):
        return item("OBSERVED", f"Dòng kết quả đọc mã: {quoted(line)}")
    who, calls, strings = f"{m.group(1)} {m.group(2)}", m.group(3), m.group(4) or ""
    if quotes and not any(q in calls or q in strings for q in quotes) and any(q in who for q in quotes):
        return item("OBSERVED", f"Trong mã có hàm mang tên {who}", "tên hàm do tác giả đặt, chưa cho biết hàm làm gì")
    texts = [q for q in quotes if q in strings and q not in calls]
    names = [q for q in quotes if q in NAME.findall(calls)] or ([] if texts else known(calls))
    said = (["có lời gọi " + explain(names, "")] if names else []) + (["có dùng chuỗi " + ", ".join(map(quoted, texts))] if texts else [])
    return item("CAPABILITY" if any(T.api(n) for n in names) else "OBSERVED", f"Mã của hàm {who} " + (" và ".join(said) or f"gọi: {calls}"))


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
                    + quoted(" / ".join(x.strip()[:160] for x in pick)) + (". Trong đó có lời gọi " + explain(names, "") if names else ""), "mã do Ghidra dựng lại, có thể sai chi tiết")
    if line.startswith("Chuỗi dùng trong hàm: "):
        body = line.split(": ", 1)[1]
        picked = [q for q in quotes if q in body]
        return item("OBSERVED", f"Mã của hàm {who} có dùng chuỗi: " + (", ".join(map(quoted, picked)) or quoted(body[:300])))
    m = re.match(r"(?:K\d|0x[0-9a-f]+) gọi hàm hệ thống: (.*)", line)
    names = ([q for q in quotes if q in NAME.findall(m.group(1))] or known(m.group(1))) if m else []
    if names:
        return item("CAPABILITY" if any(T.api(n) for n in names) else "OBSERVED", f"Mã của hàm {who} có lời gọi " + explain(names, ""))
    return item("OBSERVED", line)


MAKE = {"imports": _imports, "strings": _strings, "signature": _signature, "version": _version, "structure": _structure,
        "deep_code": _deep_code, "read_function": _read_function}


def not_seen(obs):
    """A search without lines. Only `matched` == 0 (counted by the tool) means that nothing matched."""
    if obs["tool"] == "imports" and ".NET" in obs["scope"]:
        return item("OBSERVED", "Đây là file .NET", "hàm nó dùng không nằm trong bảng hàm khai báo, nên tìm ở đó không cho biết gì", supports=False)
    what = quoted(", ".join(CATEGORY.get(w, w) for w in obs.get("terms") or []))
    if obs.get("terms") and obs.get("matched") == 0 and obs["tool"] == "imports":
        return item("NOT_SEEN", f"Không có hàm nào khớp với {what} trong bảng hàm mà file khai báo", "hàm nạp lúc chạy không nằm trong bảng này")
    kinds = [w for w in obs.get("terms") or [] if w in CATEGORY]
    if kinds and obs.get("matched") == 0 and obs["tool"] == "strings":        # the categories are patterns, not a full search
        return item("OBSERVED", f"Bộ nhận dạng không xếp chuỗi nào vào loại {what}", "nó chỉ nhận ra dạng viết đầy đủ, nên file vẫn có thể chứa thứ này dưới dạng khác", supports=False)
    if obs.get("terms") and obs.get("matched") == 0 and obs["tool"] == "strings":
        return item("NOT_SEEN", f"Không có chuỗi nào khớp với {what} trong các chuỗi từ 4 ký tự của file", "chuỗi ngắn hơn, bị mã hóa hoặc ghép lúc chạy thì không tìm được")
    return item("OBSERVED", f"Lần xem {obs['id']} bằng công cụ {obs['tool']} không có dòng nào để hiện", "không có nghĩa là file không có", supports=False)


def statement(line_id, quotes, lines, observations):
    """-> one shown item, or None when the id does not exist"""
    if line_id not in lines:
        return None
    line = lines[line_id]
    if line_id == "DET":
        out = item("DETECTOR", re.sub(r"; điểm chỉ để so.*?\)", "; điểm KHÔNG phải xác suất)", line.split(": ", 1)[1]),
                   "không cảnh báo không có nghĩa là chắc chắn an toàn" if "KHÔNG cảnh báo" in line else "cảnh báo cũng có thể nhầm")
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
    return {"asks": asks, "enough": enough, "missing": missing, "items": items, "lowered": lowered, "past": bool(PAST.search(question)) or sel["asks"] == "HAPPENED", "failed": list(failed),
            "advice": advice, "suggestion_blocked": policy["suggestion_blocked"], "selection": sel, "version": VERSION}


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
