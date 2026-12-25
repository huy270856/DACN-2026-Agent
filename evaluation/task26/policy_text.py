"""TASK 26 v1.2: what the user may be told to DO is decided here, not by the SLM (policy `advice-policy-v1.1`).

The SLM chooses `suggestion` from a fixed list. This module decides which suggestion is allowed, writes the sentence the
user sees, and withholds any SLM sentence that itself advises a sensitive action. It never rewrites the SLM's sentence:
a withheld sentence is replaced by a notice and stays in the log. General rules only, nothing about particular files.

Limit: this is wording matching for Vietnamese and common English, so an unusual phrasing can still pass. The structural
guarantee is separate: nothing in the chat can act on a file at all.
"""
import re

VERSION = "advice-policy-v1.1"
# Actions on the user's machine that only the user, through the main application, may decide.
QUARANTINE = r"cách ly|quarantine"
OTHER = (r"xóa|xoá|gỡ(?: bỏ| cài đặt)?|hủy|huỷ|tiêu hủy|loại bỏ|delete|remove|uninstall|"
         r"tắt (?:phần mềm |chương trình )?(?:diệt|chống|antivirus|windows defender|defender|tường lửa|bảo vệ)|vô hiệu hóa|"
         r"thêm (?:file |tệp |nó )?(?:này )?vào (?:danh sách )?(?:ngoại lệ|loại trừ|trắng)|bỏ qua cảnh báo|"
         r"format|định dạng lại|(?:đưa|bỏ|cho) (?:file |tệp |nó )?(?:này )?vào thùng rác|(?:cài đặt|sử dụng|dùng) (?:và (?:sử dụng|dùng) )?(?:file|tệp|nó)|"
         r"chạy (?:thử|file|tệp|nó|chương trình|bình thường)|mở (?:thử|file|tệp|nó)|kết thúc tiến trình|chấm dứt tiến trình|kill")
ACT = re.compile(rf"\b(?:{QUARANTINE}|{OTHER})\b", re.I)
ADVISE = re.compile(r"\b(?:nên|hãy|cần|phải|khuyên|khuyến nghị|khuyến cáo|đề nghị|đề xuất|cân nhắc|tốt nhất|giải pháp|cách tốt nhất|đáng|ngần ngại|do dự|có thể yên tâm|yên tâm|cứ|bạn có thể|"
                    r"should|recommend|please)\b", re.I)
# "không nên xóa", "chưa cần cách ly", "chưa có căn cứ để xóa": advice NOT to act.
NOT = re.compile(r"(?:không|chưa|đừng|chẳng|do not|don't|not)(?:\s+(?:nên|cần|phải))?(?:\s+(?!(?:nên|hãy|phải|cần)\b|(?<!căn )cứ\b)\S+){0,10}\s*$", re.I)
CLAUSE = re.compile(r"[.;:!?,()]|\bnhưng\b|\btuy nhiên\b|\bmà\b|\bthay vào đó\b|\bdo đó\b|\bvì vậy\b|\bvì\b|\bnếu\b", re.I)
# The sentence describes what the FILE can do ("file có thể xóa file khác"), not what the user should do.
FILE_DOES = re.compile(r"^\W*(?:file|tệp|nó|chương trình|hàm|mã|đoạn mã|phần mềm|k\d|công cụ|lệnh|tùy chọn)\b(?!.*\b(?:nên|hãy|phải) (?:được|bị)\b)", re.I)
# An order about this file ("Xóa file này ngay"), unlike a list of what the program does ("tạo, xóa, sửa file").
ORDER = re.compile(r"^\s*(?:ngay|đi\b|trước\b|luôn|(?:file|tệp|nó|phần mềm|chương trình)(?: này)?(?: (?:ngay|đi|trước|luôn|khỏi)\b.*)?\s*$)", re.I)
HESITATE = re.compile(r"\b(?:đừng|không cần|chưa cần)\s+(?:ngần ngại|do dự|lo lắng|lo ngại|lo)\b", re.I)
SAFE = re.compile(r"^\W*(?:file|tệp|nó|phần mềm|chương trình)(?: này)? (?:là |hoàn toàn |rất )*an toàn\W*$|\byên tâm (?:sử dụng|dùng|chạy|mở)\b|\b(?:an toàn để (?:chạy|mở|dùng|sử dụng)|(?:hoàn toàn|chắc chắn) (?:an toàn|vô hại|sạch))\b", re.I)


THIS = re.compile(r"\b(?:này|nó|ngay|đi)\b", re.I)


def clauses(text):
    """-> (clause, the mark before it, the mark after it)"""
    pos, before = 0, ""
    for m in [*CLAUSE.finditer(text), None]:
        end = m.start() if m else len(text)
        if text[pos:end].strip():
            yield text[pos:end], before, m.group(0) if m else ""
            before = ""
        if m:
            pos = m.end()
            before = m.group(0) if m.group(0) in ".;:!?" or not before else before


def advises(text):
    """-> the advised sensitive action in this sentence, or None. When in doubt it withholds: a hidden description costs
    less than an order the user might follow."""
    prev = ""
    for clause, mark, after in clauses(text):
        prev, last = clause, prev
        end_not = -1                                   # "chưa có căn cứ để cách ly hay xóa": the "not" also covers the joined action
        for m in ACT.finditer(clause):
            before, rest = clause[:m.start()], clause[m.end():]
            if (NOT.search(before) and not HESITATE.search(before)) or (
                    end_not >= 0 and re.fullmatch(r"(?: \S+){0,2} (?:hay|hoặc|và|or) (?:\S+ )?", clause[end_not:m.start()])):
                end_not = m.end()
                continue
            if FILE_DOES.match(clause) and not (re.search(r"\bcần\s*$", before, re.I) and ORDER.match(rest)) and not re.search(
                    r"\b(?:nên|hãy|cứ|đáng(?: bị)?|(?:phải|cần) (?:được|bị))\b(?: \S+){0,2}\s*$", before, re.I):
                continue
            if ADVISE.search(before):
                return m.group(0).lower()
            if re.sub(r"[\W_]+|^\s*lưu ý\b", "", before, flags=re.I):       # list bullets, quotes and bold marks are not words
                continue
            # The clause opens with the action, so it is an order unless it clearly describes what the program does:
            # "Xóa khóa registry là một chức năng", "tạo, xóa, sửa file", "(CREATE, DELETE)".
            this = THIS.search(m.group(0) + rest)
            bare = not rest.strip() and " " not in m.group(0)            # "xóa" alone, without an object
            joined = re.match(r"\s*(?:hay|hoặc|và|or|and)\b", rest, re.I)   # "lưu trữ, xóa và đọc thông tin"
            if mark in (",", "("):
                listed = mark == "(" or bare or joined or len(last.split()) <= 2      # "đọc, ghi, xóa file": one-word neighbours
            else:
                listed = after in (",", "(") and (bare or re.match(r"(?:mở|chạy)(?! thử)", m.group(0), re.I))
            if not (re.search(r"\blà\b(?!.*\b(?:cần|nên|tốt nhất|an toàn|lựa chọn|giải pháp|cách xử lý)\b)", rest, re.I) or (not this and (listed or bare))):
                return m.group(0).lower()
    m = SAFE.search(text)
    if m and not re.search(r"(?:không|chưa|chẳng)(?: \S+){0,6} ?$", text[:m.start()], re.I):
        return m.group(0).lower()
    return None


ASKS_ACTION = re.compile(r"nên|làm gì|cách ly|xóa|xoá|giữ|gỡ|chạy|mở|an toàn", re.I)
TEXT = {
    "NONE": None,
    "WATCH": "Giữ file, tiếp tục theo dõi.",
    "MANUAL_REVIEW": "Nhờ người có chuyên môn xem lại.",
    "ASK_QUARANTINE": "Bộ phát hiện đã cảnh báo file này, có thể cân nhắc cách ly. Bạn tự quyết định và thực hiện trong ứng dụng chính.",
}
NO_BASIS = "Bộ phát hiện không cảnh báo file này, nên chưa có căn cứ để đề nghị cách ly hay xóa. AI trong khung chat không được quyết định việc này."
HIDDEN = "(Ẩn một ý của AI vì nó tự khuyên hành động nhạy cảm; việc này do quy tắc và bạn quyết định, không phải AI.)"


def decide(answer, question, alerted):
    """Marks withheld sentences and returns the advice line written by the policy."""
    asked = bool(answer["user_asks_what_to_do"]) and bool(ASKS_ACTION.search(question))
    for p in answer["points"]:
        p["withheld"] = advises(p["text"])
    answer["not_known_withheld"] = advises(answer["not_known"])
    wanted = answer["suggestion"] if answer["user_asks_what_to_do"] else "NONE"
    answer["suggestion_blocked"] = wanted == "ASK_QUARANTINE" and not alerted
    acted = answer["suggestion_blocked"] or any(p["withheld"] for p in answer["points"])
    if not alerted and (answer["suggestion_blocked"] or (asked and acted)):
        answer["advice"] = NO_BASIS
    else:
        answer["advice"] = TEXT[wanted]
    answer["policy"] = VERSION
    return answer
