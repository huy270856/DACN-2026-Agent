"""Vietnamese explanations written by code (no SLM) for rule ids and T0 context evidence.

Audience: people who do not know the PE format. Every entry says what was seen, what it means, and whether normal
software often has it. Text taken from the file is never inserted into a sentence; it is returned in `values` so the
UI can show it apart as file content. These signs are NOT the reasons of the LightGBM detector.

Selection is deterministic: sort by `rank` (then code), keep the first MAX_SIGNS. The tier reason is returned with
each sign.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

MAX_SIGNS = 5
NOTABLE, WEAK, REASSURING = "NOTABLE", "WEAK", "REASSURING"
DISCLAIMER = ("Do bộ luật riêng tìm ra, không phải lý do của bộ phát hiện. Một dấu hiệu đơn lẻ không chứng minh "
              "file độc hại.")
TIERS = {
    1: "Xếp đầu vì cho biết file từ đâu tới và ai phát hành, là thứ người dùng tự kiểm tra được.",
    2: "Xếp sau nguồn gốc file vì là dấu hiệu cấu trúc ít gặp hơn ở phần mềm thông thường.",
    3: "Xếp sau cùng vì rất hay gặp ở phần mềm bình thường, chỉ để tham khảo.",
}
PACKED = "Trình cài đặt, game và phần mềm chống sao chép cũng hay có."

# code: (tier, order, tone, seen, meaning, common in normal software)
TEXT: Dict[str, tuple] = {
    "LOC_MASQUERADE": (1, 10, NOTABLE, "File mang tên một chương trình của Windows nhưng không nằm trong thư mục Windows.",
                       "Đây là cách mã độc hay dùng để trông giống file hệ thống.",
                       "Ít gặp. Cũng có thể chỉ là một bản sao của file Windows."),
    "SIG_INVALID": (1, 20, NOTABLE, "File có chữ ký số nhưng Windows không chấp nhận chữ ký đó.",
                    "File có thể đã bị sửa sau khi ký, hoặc người ký không được máy này tin cậy.",
                    "Ít gặp ở phần mềm phổ biến. Phần mềm nội bộ tự ký cũng có thể bị như vậy."),
    "SIG_VALID": (1, 21, REASSURING, "File có chữ ký số được Windows chấp nhận.",
                  "Nội dung file chưa bị sửa kể từ khi ký và biết được ai đã ký. Điều này không chứng minh file an toàn.",
                  "Phần lớn phần mềm của hãng lớn đều có."),
    "SIG_NOT_SIGNED": (1, 22, NOTABLE, "File không có chữ ký số.",
                       "Không kiểm tra được ai làm ra file và file có bị sửa hay không.",
                       "Hay gặp ở phần mềm nhỏ, phần mềm miễn phí hoặc tự viết."),
    "SIG_UNKNOWN": (1, 23, WEAK, "Lần quét này không kiểm tra được chữ ký số.",
                    "Chưa biết file có chữ ký hợp lệ hay không.", "Đây là giới hạn của lần kiểm tra, không phải đặc điểm của file."),
    "MOTW_INTERNET": (1, 30, NOTABLE, "Windows đánh dấu file này được tải từ Internet.",
                      "File đến từ bên ngoài máy, nên cần nhớ lại bạn đã tải nó ở đâu.",
                      "Rất hay gặp: file nào tải bằng trình duyệt cũng có dấu này."),
    "LOC_TEMP": (1, 31, NOTABLE, "File nằm trong thư mục tạm.",
                 "Mã độc hay chạy từ thư mục tạm vì không cần quyền quản trị.",
                 "Trình cài đặt và cập nhật cũng hay để file ở đây."),
    "LOC_USER_DOWNLOADS": (1, 32, WEAK, "File nằm trong thư mục Tải xuống.",
                           "File có thể do bạn hoặc trình duyệt tải về.", "Rất hay gặp."),
    "SEC_WX": (2, 40, NOTABLE, "Có phần của file vừa cho phép ghi vừa cho phép chạy.",
               "Chương trình có thể tự thay đổi mã của mình khi chạy, cách che giấu thường thấy ở file bị nén hoặc mã hóa.",
               "Ít gặp ở phần mềm thông thường. " + PACKED),
    "STR_EMBEDDED_MZ": (2, 41, NOTABLE, "Bên trong file có dấu hiệu chứa thêm chương trình khác.",
                        "File có thể mang theo một chương trình nữa để thả ra sau.",
                        "Trình cài đặt cũng hay như vậy. Dấu hiệu này đôi khi chỉ là trùng hợp chữ."),
    "SEC_HIGH_ENTROPY": (2, 42, NOTABLE, "Có phần của file trông như dữ liệu đã nén hoặc mã hóa.",
                         "Không đọc được nội dung bên trong phần đó khi chỉ quét tĩnh.",
                         PACKED + " Ảnh và tài nguyên nén cũng tạo ra dấu hiệu này."),
    "ENTRY_NOT_CODE": (2, 43, NOTABLE, "Điểm bắt đầu chạy không nằm ở phần chứa mã như thường lệ.",
                       "Chương trình có thể đã bị đóng gói lại hoặc bị chèn thêm mã.",
                       "Ít gặp. DLL chỉ chứa dữ liệu cũng có thể như vậy."),
    "SEC_VSIZE_RATIO": (2, 44, NOTABLE, "Có phần của file khi chạy sẽ phình to hơn nhiều so với lúc nằm trên đĩa.",
                        "Có thể là chỗ để giải nén mã ra khi chạy.",
                        "Khá hay gặp: chương trình thường cũng chừa sẵn bộ nhớ trống."),
    "IMP_NONE": (2, 45, NOTABLE, "File không khai báo dùng chức năng nào của Windows.",
                 "Nếu là chương trình chạy được, nó có thể đang giấu các chức năng thật sự dùng.",
                 "Bình thường với file chỉ chứa dữ liệu, ví dụ bố cục bàn phím hoặc ngôn ngữ."),
    "IMP_FEW": (2, 46, NOTABLE, "File khai báo rất ít chức năng của Windows.",
                "Danh sách chức năng thật có thể bị giấu đi và chỉ nạp khi chạy.",
                "Chương trình nhỏ và chương trình .NET cũng thường như vậy."),
    "IMP_DYNAMIC_RESOLVE": (2, 47, WEAK, "File có thể tự nạp thêm chức năng của Windows khi đang chạy.",
                            "Quét tĩnh không thấy hết những chức năng file sẽ dùng.",
                            "Rất hay gặp ở phần mềm bình thường."),
    "GEN_NO_SIGNATURE": (3, 60, WEAK, "Trong file không gắn sẵn chữ ký số.",
                         "Chữ ký có thể được Windows lưu ở nơi khác, nên dấu hiệu này chưa đủ để nói file không được ký.",
                         "Hay gặp, kể cả với file của Windows."),
    "SEC_NAME_UNUSUAL": (3, 61, WEAK, "Có phần của file mang tên khác tên thường dùng.",
                         "Công cụ đóng gói hay đặt tên riêng cho các phần của file.",
                         "Hay gặp: nhiều công cụ lập trình và cả Windows cũng đặt tên riêng."),
    "HDR_TIMESTAMP_UNUSUAL": (3, 62, WEAK, "Ngày tạo ghi trong file không hợp lý.",
                              "Ngày này dễ bị sửa, nên không dùng để biết file có từ khi nào.",
                              "Rất hay gặp: nhiều chương trình mới không còn ghi ngày thật ở đây."),
    "HDR_RELOCS_STRIPPED": (3, 63, WEAK, "File chỉ chạy được ở một vị trí bộ nhớ cố định.",
                            "File thiếu một lớp bảo vệ bộ nhớ mà phần mềm mới thường có.",
                            "Hay gặp ở phần mềm cũ."),
    "GEN_TLS": (3, 64, WEAK, "File có thể chạy một đoạn chuẩn bị trước phần chính.",
                "Đôi khi được dùng để né công cụ phân tích.", "Rất hay gặp ở phần mềm bình thường."),
    "STR_URLS": (3, 65, WEAK, "Trong file có chứa địa chỉ web.",
                 "File có nhắc tới địa chỉ web. Chưa biết nó có kết nối tới đó hay không.", "Rất hay gặp."),
    "STR_REGISTRY": (3, 66, WEAK, "Trong file có chứa tên mục cài đặt của Windows (registry).",
                     "File có nhắc tới cài đặt Windows. Chưa biết nó có thay đổi gì hay không.", "Rất hay gặp."),
    "STR_PATHS": (3, 67, WEAK, "Trong file có chứa đường dẫn thư mục trên Windows.",
                  "Thường là nơi chương trình đọc hoặc ghi dữ liệu. Quét tĩnh không biết có dùng thật hay không.", "Rất hay gặp."),
    "EXP_PRESENT": (3, 68, WEAK, "File cung cấp chức năng cho chương trình khác gọi.",
                    "Đây là cách thư viện (DLL) hoạt động.", "Rất hay gặp, nhất là với DLL."),
    "LOC_SYSTEM_DIR": (3, 70, REASSURING, "File nằm trong thư mục Windows.",
                       "Muốn ghi vào đây thường cần quyền quản trị. Điều này không chứng minh file an toàn.",
                       "File của Windows nằm ở đây."),
    "LOC_PROGRAM_FILES": (3, 71, REASSURING, "File nằm trong thư mục cài đặt phần mềm (Program Files).",
                          "Muốn ghi vào đây thường cần quyền quản trị. Điều này không chứng minh file an toàn.",
                          "Phần mềm đã cài thường nằm ở đây."),
}
_VALUE_KEYS = {"SEC_WX": "section", "SEC_HIGH_ENTROPY": "section", "SEC_NAME_UNUSUAL": "section",
               "SEC_VSIZE_RATIO": "section", "ENTRY_NOT_CODE": "entry_section"}
_SIG = {"VALID": "SIG_VALID", "INVALID": "SIG_INVALID", "NOT_SIGNED": "SIG_NOT_SIGNED"}


def latest(state: Dict[str, Any], facet: str) -> Optional[Dict[str, Any]]:
    """Value of the newest successful evidence of a facet committed in Node C."""
    for e in reversed(state.get("evidence", [])):
        if e.get("facet") == facet and e.get("status") == "SUCCESS" and isinstance(e.get("value"), dict):
            return e["value"]
    return None


UNREADABLE_NAME = "tên bị lỗi hiển thị, không đọc được"


def old_signature(sig: Dict[str, Any]) -> bool:
    """Evidence from before TASK 27 (signature-v0.1): letters outside ASCII were lost or changed on the way."""
    return sig.get("rules_version") in (None, "signature-v0.1")


def unreadable_name(sig: Dict[str, Any], name: Any) -> bool:
    """A signer name whose letters were lost ("????"). It is never shown as a name and never compared."""
    s = str(name)
    letters = [c for c in s if c.isalnum() or c == "?"]
    return ("\ufffd" in s or (bool(letters) and letters.count("?") * 2 >= len(letters))
            or (old_signature(sig) and ("?" in s or not s.isascii())))


def signer_text(sig: Dict[str, Any]) -> Optional[str]:
    name = sig.get("signer")
    return UNREADABLE_NAME if name and unreadable_name(sig, name) else name


def signs(state: Dict[str, Any]) -> Dict[str, Any]:
    """{"items": first MAX_SIGNS, "rest": remaining, "unexplained": rule ids without text}."""
    found: Dict[str, List[str]] = {}
    unexplained: List[str] = []
    sig = latest(state, "static.signature")
    if sig:
        found[_SIG.get(sig.get("status"), "SIG_UNKNOWN")] = [str(signer_text(sig))] if sig.get("signer") else []
    loc = latest(state, "context.file_location")
    if loc:
        flags = loc.get("flags") or []
        if "NAME_MASQUERADE" in flags:
            found["LOC_MASQUERADE"] = [str(loc.get("file_name"))]
        if "MOTW_INTERNET" in flags:
            host = (loc.get("motw") or {}).get("host_url")
            found["MOTW_INTERNET"] = [str(host)] if host else []
        code = "LOC_" + str(loc.get("location_bucket"))
        if code in TEXT:
            found[code] = []
    st = latest(state, "static.pe_structure")
    for f in (st or {}).get("facts") or []:
        rule = f.get("rule_id")
        if rule not in TEXT:
            unexplained.append(str(rule))
            continue
        if rule == "GEN_NO_SIGNATURE" and sig and sig.get("status") in _SIG:
            continue   # Windows' own signature check (embedded + catalog) already answers this
        vals = found.setdefault(rule, [])
        key = _VALUE_KEYS.get(rule)
        v = (f.get("observed") or {}).get(key) if key else None
        if v and str(v) not in vals:
            vals.append(str(v))
    out = []
    for code in sorted(found, key=lambda c: (TEXT[c][0], TEXT[c][1], c)):
        tier, _, tone, seen, meaning, common = TEXT[code]
        out.append({"code": code, "tone": tone, "seen": seen, "meaning": meaning, "common": common,
                    "order_reason": TIERS[tier], "values": found[code][:6]})
    return {"items": out[:MAX_SIGNS], "rest": out[MAX_SIGNS:], "unexplained": sorted(set(unexplained))}
