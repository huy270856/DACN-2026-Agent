"""Committed evidence of one tool -> items, one per fact (`evidence-items-v1`). Pure functions: no tool runs here.

An item is a plain dict: "kind" says which card it becomes (cards.py), "raw" is the technical line for the evidence view,
the other keys are fields. Fields keep file text and the words of this application apart, so text of the file cannot
imitate a line of ours.
"""
import re

from investigation_v4 import query as Q

from . import code_text as X
from .api_table import api

VERSION = "evidence-items-v1"
MAX_LIBRARIES, MAX_MATCHES, MAX_NEAR, MAX_CODE_ITEMS = 40, 40, 12, 40
SHOW_CODE = 4500                                             # characters of code that the AI reads at once
CERTIFICATE = "CERTIFICATE_TABLE"
REGION = {"DATA": "dữ liệu chương trình", "CODE_SECTION": "vùng mã", "OTHER_SECTION": "phần khác của chương trình", "RESOURCE": "tài nguyên", "VERSION_INFO": "thông tin phiên bản",
          "MANIFEST": "bản khai manifest", "DOTNET_METADATA": "dữ liệu mô tả .NET", "DEBUG_INFO": "thông tin gỡ lỗi", "EXPORT_TABLE": "bảng hàm xuất", "OVERLAY": "dữ liệu nối sau file",
          "IMPORT_TABLE": "bảng hàm cần dùng", "HEADER": "đầu file", CERTIFICATE: "vùng chữ ký số", "UNKNOWN": "chưa xác định được vùng"}
STRUCTURE = {"GEN_TLS": "Có vùng nhớ riêng cho từng luồng khi chạy. Không liên quan tới bảo mật mạng TLS",
             "GEN_NO_SIGNATURE": "Không thấy chữ ký nhúng trong file; file hệ thống thường được ký bằng danh mục, phải dùng công cụ chữ ký mới biết",
             "STR_URLS": "Số chuỗi giống địa chỉ web trong toàn file, KỂ CẢ trong vùng chữ ký số; không cho biết file có kết nối mạng",
             "STR_REGISTRY": "Số chuỗi giống khóa registry", "STR_PATHS": "Số chuỗi giống đường dẫn",
             "SEC_WX": "Có phần vừa ghi được vừa chạy được; hay gặp ở file nén, phần mềm thường ít có",
             "SEC_HIGH_ENTROPY": "Có phần dữ liệu rất ngẫu nhiên, có thể do nén hoặc mã hóa",
             "SEC_NAME_UNUSUAL": "Có phần mang tên ngoài danh sách chuẩn; nhiều trình biên dịch cũng tạo tên riêng",
             "SEC_VSIZE_RATIO": "Có phần chiếm bộ nhớ lớn hơn nhiều so với trong file; thường là vùng dữ liệu trống hoặc file nén",
             "IMP_DYNAMIC_RESOLVE": "Có khai báo hàm nạp thư viện lúc chạy, nên danh sách chức năng khai báo có thể chưa đủ; rất phổ biến",
             "EXP_PRESENT": "File có xuất hàm cho chương trình khác dùng", "IMP_NONE": "File không khai báo hàm nào; hay gặp ở file nén hoặc file chỉ chứa dữ liệu",
             "IMP_FEW": "File khai báo rất ít hàm; bình thường với file .NET, cũng hay gặp ở file nén",
             "ENTRY_NOT_CODE": "Điểm bắt đầu chạy không nằm trong phần mã; phần mềm thường ít có",
             "HDR_RELOCS_STRIPPED": "File phải được nạp ở một địa chỉ cố định; hay gặp ở chương trình cũ",
             "HDR_TIMESTAMP_UNUSUAL": "Ngày tạo ghi trong file bất thường; dấu hiệu yếu, nhiều công cụ hiện nay cố ý ghi mã băm vào chỗ này",
             "STR_EMBEDDED_MZ": "Có nhiều hơn một chỗ chứa chữ MZ (dấu mở đầu của file chương trình); có thể chỉ là trùng ngẫu nhiên"}
RULE = {"C_DYNAMIC_RESOLVE": ("LoadLibraryW", "GetProcAddress")}       # a chain that only repeats what the function's own calls already say


def address(digits):
    """One spelling: Ghidra writes FUN_00401234 and 0x401234 for the same function of a 32-bit file."""
    return f"0x{int(digits, 16):04x}"


def _label(row):
    return row["symbol"] or row["resolved_symbol"] or f"#{row['ordinal']}"


def is_managed(dlls):
    return [d["dll"].lower() for d in dlls] == ["mscoree.dll"]


def words(value):
    return [w for w in re.split(r"[\s,;|/]+", value.lower().strip("*\"' ")) if len(w) >= 2]


def imports(v, value=""):
    """-> {"items", "scope", "matched", "terms"}. A search never says more than the declared table shows."""
    dlls, rows = Q.dll_summary(v), [Q.entry_view(v, i) for i in range(len(v["entries"]))]
    cut = " Bảng đã bị cắt bớt vì quá dài." if v["truncated"] else ""
    managed = is_managed(dlls)
    note = " Đây là file .NET: hàm nó dùng không nằm trong bảng này." if managed else ""
    if not value:
        items = []
        for d in dlls[:MAX_LIBRARIES]:
            names = [_label(r) for r in rows if r["library"].lower() == d["dll"].lower()]
            items.append({"kind": "library", "lib": d["dll"], "names": names, "raw": f"{d['dll']} ({d['declared_count']} hàm): {', '.join(names)}"})
        return {"items": items, "scope": f"{len(items)}/{len(dlls)} thư viện, tổng {v['total_entries']} hàm khai báo.{note}{cut}", "matched": None, "terms": [], "managed": managed}
    ws = words(value)
    hit = [r for r in rows if r["library"].lower() in ws or r["library"].lower().rsplit(".", 1)[0] in ws] or [r for r in rows if any(len(w) >= 3 and w in _label(r).lower() for w in ws)]
    return {"items": [{"kind": "import", "lib": r["library"], "names": [_label(r)], "raw": f"{r['library']}!{_label(r)}"} for r in hit[:MAX_MATCHES]],
            "scope": f"Tìm trong {len(rows)} hàm khai báo của file: khớp {len(hit)}, hiện {min(MAX_MATCHES, len(hit))}. Hàm được nạp lúc chạy không nằm trong bảng này.{note}{cut}",
            "matched": None if v["truncated"] and not hit else len(hit), "terms": [w for w in ws if len(w) >= 3 and w.isascii()][:8], "managed": managed}


def strings(v):
    items = [{"kind": "string", "region": i["region"], "category": i["category"] or "", "value": i["value"], "cut": i["truncated"],
              "raw": f"[{REGION[i['region']]}{', ' + i['category'] if i['category'] else ''}] {i['value']}"} for i in v["items"]]
    more = f"trang {v['page']}/{v['pages']}" + (f"; xem tiếp bằng 'trang {v['page'] + 1}'" if v["page"] < v["pages"] else "")
    whole = f"Đã quét toàn bộ {v['total_strings']} chuỗi từ {v['min_len']} ký tự"
    scope = f"{whole}: khớp {v['matched']}, {more}. Chuỗi bị mã hóa hoặc ghép lúc chạy thì không tìm được." if v["terms"] else \
        f"{whole}. Đây là {v['matched']} chuỗi giống chữ viết trong phần chương trình, {more}."
    return {"items": items, "scope": scope, "matched": v["matched"], "terms": list(v["terms"])}


def signature(v):
    return {"items": [{"kind": "signature", "status": v["status"], "type": v["signature_type"], "signer": v["signer"] or "", "issuer": v["issuer"] or "",
                       "raw": f"{v['status']}, {v['signature_type']}; người ký: {v['signer']}; bên cấp chứng thư: {v['issuer']}"}],
            "scope": "Kiểm tra chữ ký bằng Windows trên máy này.", "matched": None, "terms": []}


def version(v, file_name=""):
    if not v["present"]:
        return {"items": [{"kind": "no_version", "raw": "File không có thông tin phiên bản."}], "scope": "Đã đọc tài nguyên phiên bản của file.", "matched": None, "terms": []}
    items = [{"kind": "version", "field": k, "value": x or "", "raw": f"{k}: {x if x else '(để trống)'}"} for k, x in v["fields"].items()]
    original = v["fields"].get("OriginalFilename")
    if original and file_name:                               # compared by code, so the AI does not have to
        same = re.sub(r"\.mui$", "", original.strip().lower()) == file_name.lower()
        items.append({"kind": "original_name", "same": same, "raw": f"Tên gốc {'trùng' if same else 'khác'} với tên file hiện tại"})
    return {"items": items, "scope": "Thông tin do tác giả tự khai, có thể giả mạo.", "matched": None, "terms": []}


def structure(v):
    return {"items": [{"kind": "structure", "text": STRUCTURE.get(f["rule_id"], ""), "count": f["observed"].get("count") if isinstance(f["observed"], dict) else None,
                       "raw": f"{f['rule_id']}: {f['observed']}"} for f in v["facts"]],
            "scope": f"Các luật kiểm tra cấu trúc {v['rules_version']}; chỉ liệt kê điều luật quan sát được.", "matched": None, "terms": []}


# ---------------------------------------------------------------- code
def _rows(code):
    return [(n, x.rstrip()) for n, x in enumerate(code.splitlines(), 1) if x.strip() and not X.DECLARATION.match(x)]


def _gist(where, names, code, raw, extra=()):
    """One function in short: what it calls, with the numbers that Windows documents, and the text it uses."""
    parts = X.statements(_rows(code))
    known, said, texts, hidden = X.pointers(parts), {}, list(extra), 0
    for _, _, text in parts:
        r = X.read(text, known)
        for name, _, details in r["said"]:
            said.setdefault(name, []).extend(details)
        texts += r["strings"]
        hidden += len(r["hidden"])
    calls = list(dict.fromkeys([*said, *(n for n in names if api(n))]))
    return {"kind": "function", "where": where, "calls": [[n, list(dict.fromkeys(said.get(n, [])))[:4]] for n in calls], "strings": list(dict.fromkeys(texts))[:8], "hidden": hidden, "raw": raw}


def deep_code(v):
    """The functions that the code selector chose, then the functions next to them that call something the table explains."""
    items = []
    for f in v["functions"]:
        names = [a["name"] for a in f["apis"]] + f["other_calls"]
        items.append(_gist(f["id"], names, f["code"]["text"], f"{f['id']} {f['address']} gọi: {', '.join(a['name'] for a in f['apis'][:8]) or 'không có'}", [s["value"] for s in f["strings"]]))
    chosen = {f["address"] for f in v["functions"]}
    near = [_gist(n["address"], [], n["text"], f"{n['address']} ({'gọi tới' if n['link'] == 'CALLER' else 'được gọi bởi'} {n['of']})") for n in v["neighbours"] if n["address"] not in chosen]
    items += [i for i in near if i["calls"]][:MAX_NEAR]
    items += [{"kind": "rule", "where": c["function_id"], "text": c["text_vi"], "raw": f"{c['rule_id']} ở {c['function_id']}"} for c in v["chains"][:8] if c["rule_id"] not in RULE]
    left = v["candidates_total"] - len(v["functions"])
    return {"items": items, "scope": f"Đã đọc kỹ {len(v['functions'])} hàm có dấu hiệu đáng xem" + (f", còn {left} hàm có dấu hiệu chưa đọc" if left > 0 else "") + "; không phải toàn bộ file.",
            "matched": None, "terms": [], "functions": [*(f["id"] for f in v["functions"]), *(i["where"] for i in near if i["calls"])][:MAX_NEAR + 8]}


def excerpt(parts, word, names, page=None):
    """A bounded part of a function: all of it, around a word, around its system calls, or page by page. -> (statements, all shown, page note)"""
    size = lambda x: len(x[2]) + 8  # noqa: E731
    if sum(map(size, parts)) <= SHOW_CODE:
        return parts, True, ""
    find = lambda ws: [i for i, x in enumerate(parts) if any(w.lower() in x[2].lower() for w in ws)]  # noqa: E731
    hits = [] if page else (find([word]) if word else []) or find(names) or find(['"'])
    if hits:
        keep, used = set(), 0
        for near in range(40):                               # widen evenly around every hit until the budget is used
            for h in hits:
                for i in {h - near, h + near // 2}:
                    if 0 <= i < len(parts) and i not in keep and used + size(parts[i]) <= SHOW_CODE:
                        keep.add(i)
                        used += size(parts[i])
        return [parts[i] for i in sorted(keep)], False, "chỉ hiện các đoạn quanh chỗ gọi hàm hoặc chỗ có chữ; thêm một từ, hoặc 'trang 2', để xem phần khác"
    pages, cur, used = [], [], 0
    for x in parts:
        if cur and used + size(x) > SHOW_CODE:
            pages.append(cur)
            cur, used = [], 0
        cur.append(x)
        used += size(x)
    pages.append(cur)
    page = min(page or 1, len(pages))
    return pages[page - 1], False, f"trang {page}/{len(pages)}"


def read_function(f, word="", page=None):
    """f: {"id", "code", "total", "apis", "callers", "callees", "strings"} -> items per statement that says something, the shown
    code itself for the AI, and the number of statements that nothing explains."""
    parts = X.statements(_rows(f["code"]))
    known, names = X.pointers(parts), [n for n in f["apis"]]
    shown, complete, note = excerpt(parts, word, names, page)
    items, left = [], 0
    for first, last, text in shown:
        r = X.read(text, known)
        if r["said"] or r["hidden"] or r["strings"]:
            items.append({"kind": "code", "where": f["id"], "calls": [[n, d] for n, _, d in r["said"]], "strings": r["strings"], "hidden": r["hidden"],
                          "raw": f"{f['id']}, dòng {first}{'-' + str(last) if last != first else ''}: {text}"})
        if X.over_long(text) or not (r["said"] or r["hidden"] or r["strings"] or r["plain"]) and (r["open"] or not X.calls(text)):
            left += 1                                        # not translated; housekeeping calls and braces are not counted
    items = items[:MAX_CODE_ITEMS]
    # .NET code is a list of calls: its text stands apart. A long function: its calls and text outside the shown part.
    seen_calls, seen_text = {c for i in items for c, _ in i["calls"]}, {s for i in items for s in i["strings"]}
    rest = {"kind": "function", "where": f["id"], "calls": [[n, []] for n in dict.fromkeys(names) if api(n) and n not in seen_calls],
            "strings": [s for s in dict.fromkeys(f["strings"]) if s not in seen_text][:12], "hidden": 0, "raw": f"{f['id']}: các lời gọi và dòng chữ khác trong hàm"}
    items += [rest] if rest["calls"] or rest["strings"] else []
    cut = f["total"] > len(f["code"])
    items.append({"kind": "untranslated", "where": f["id"], "count": left, "shown": len(shown), "total": len(parts), "complete": complete and not cut, "raw": f"{f['id']}: {left}/{len(shown)} dòng chưa dịch"})
    return {"items": items, "scope": f"Mã do Ghidra dựng lại cho {f['id']}, có thể sai chi tiết. Hiện {len(shown)}/{len(parts)} dòng" + (f" ({note})" if note else "") + (". Bằng chứng chỉ giữ phần đầu của hàm." if cut else "."),
            "matched": None, "terms": [], "functions": [x for x in dict.fromkeys([*f["callees"], *f["callers"]]) if re.fullmatch(r"0x[0-9a-f]{4,16}", x)][:20],
            "code": {"id": f["id"], "text": "\n".join(f"{a}: {t}" for a, _, t in shown)}}
