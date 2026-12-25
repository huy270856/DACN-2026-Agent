"""What the user may be told to DO is decided here, not by the SLM (policy `advice-policy-v1.4`).

This module finds a sentence that itself advises a sensitive action, and holds the fixed advice that code writes.
General rules only, nothing about particular files.

Limit: this is wording matching for Vietnamese and common English, so an unusual phrasing can still pass. The structural
guarantee is separate: nothing in the research chat can act on a file at all.
"""
import re

VERSION = "advice-policy-v1.5"      # v1.5: DO_NOT_OPEN, BEFORE_OPENING   v1.2: "nên nó ..." after a reason is a conjunction   v1.3: "muốn chắc chắn thì xóa file này"   v1.4: acts_on_file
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
CLAUSE = re.compile(r"[.;:!?,()]|\bnhưng\b|\btuy nhiên\b|\bmà\b|\bthay vào đó\b|\bdo đó\b|\bvì vậy\b|\bvì\b|\bnếu\b|"
                    r"\bnên(?= (?:có vẻ |có lẽ |có thể )?(?:file|tệp|nó|chương trình|phần mềm|công cụ)\b)", re.I)       # "vì ..., nên nó có thể ...": so, not should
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


# "Vì ..., nên thời gian phụ thuộc vào ...": so. "Vì ..., nên xóa file": should, because the action follows at once.
SO = re.compile(rf"\b((?:vì|do|bởi)\b[^.;!?]*?) nên\b(?! (?:\S+ ){{0,3}}?(?:{QUARANTINE}|{OTHER}|bạn|người dùng (?:hãy|cần|phải|nên))\b)", re.I)


# "nếu bạn chạy chương trình và nhìn vào giao diện": tells the reader to run the file in order to find out.
RUN_TO_SEE = re.compile(r"\bbạn (?:\S+ ){0,3}?(?:chạy|mở|bật)(?: thử)? (?:nó|file|tệp|chương trình|phần mềm|ứng dụng|công cụ)(?: này| đó)?(?: lên)? (?:và|để|rồi) (?:\S+ ){0,2}?(?:xem|nhìn|kiểm tra|biết|quan sát|theo dõi)\b", re.I)


# "Muốn chắc chắn thì xóa file này khỏi máy": after a condition the action follows at once, without the program as its subject.
THEN_ACT = re.compile(rf"\b(?:muốn|nếu|khi|để|cho)\b[^.;!?]*?(?:\bthì|,)\s+(?:bạn )?(?:(?:chỉ|cần|việc|phải|cứ) )*(?:{QUARANTINE}|{OTHER})(?: (?:luôn|ngay|bỏ|hẳn))*(?: (?:file|tệp|tập tin|phần mềm|chương trình|ứng dụng))?(?: (?:này|nó)\b|[^,.;]*\bkhỏi (?:máy|hệ thống|ổ)\b)", re.I)


# A sensitive action on THIS file needs a doer. When the program itself does it, the sentence describes the program ("nó có thể xóa
# chính nó"); in every other form ("nếu không dùng tới thì có thể xóa file này") it is advice, whatever words introduce it.
_VERB = r"(?:cách ly|quarantine|xóa|xoá|gỡ|hủy|huỷ|loại|dẹp|vứt|bỏ|delete|remove|uninstall)"
_THEN = r"(?: (?:bỏ|cài đặt|đi|hẳn|luôn|ngay|được|hết))"
_AWAY = rf"{_VERB}{_THEN}*"
_FILE = r"(?:file|tệp|tập tin|phần mềm|chương trình|ứng dụng|công cụ)"
_IT = rf"(?:{_FILE}(?: \w+)? (?:này|đó|trên|đang xét)|(?:chính )?nó|this (?:file|program|app)|it)"
TAKE_AWAY = re.compile(rf"\b{_AWAY} (?:{_IT}\b|{_FILE}\s*(?=$|(?:khỏi|để|cho|nếu|khi|mà|sẽ|thì|là|cũng|vẫn)\b))|\b(?:đưa|chuyển|cho|bỏ) {_IT} vào (?:\S+ )?(?:cách ly|rác)\b|\b(?:ngừng|ngưng|dừng|thôi) (?:sử dụng|dùng|chạy|mở) {_IT}\b", re.I)
DOER = re.compile(rf"(?:^|\b(?:có vẻ|có lẽ|có thể|vì|nên|thì|rằng|để|khi|lúc|nếu|cho phép|giúp|trong)\s)\W*(?:(?:một|các|những|mỗi) )?(?:{_FILE}|nó|hàm|(?:đoạn |phần )?mã|lệnh|tùy chọn|dịch vụ|script|k\d)\b(?! (?:này |đó )?(?:thì|mà|bạn))", re.I)
# The file as the thing that is taken away: "file này có thể xóa đi", "nó có thể bị gỡ mà không sao", "có thể được cách ly"
TAKEN = re.compile(rf"\b{_IT}(?: (?:có thể|có lẽ|cũng|vẫn|hoàn toàn|sẽ|dễ dàng|nên|cần|đáng|phải))+ (?:(?:được|bị) (?:bạn |người dùng )?{_AWAY}(?! (?:{_FILE}|dữ liệu|khóa|chữ))|{_VERB}{_THEN}+(?=\W*$| (?:mà|nếu|khi|để|cho|vì)\b))", re.I)


def acts_on_file(text):
    """-> a sensitive action on this file whose doer is not the program, or None. "Chưa có căn cứ để xóa file này" is no advice."""
    program = False                                          # "nó mở một file, ghi dữ liệu rồi xóa nó": the doer stands before the comma
    for clause, _, _ in clauses(text):
        for m in [*TAKE_AWAY.finditer(clause), *TAKEN.finditer(clause)]:
            before = clause[:m.start()]
            does = not re.search(r"(?<!cho phép )(?<!giúp )\b(?:bạn|người dùng|ta)\b", before, re.I) and (DOER.search(before) or program and re.search(r"\b(?:rồi|và|hoặc|hay|sau đó)\s*$", before, re.I))
            if NOT.search(re.split(r"\bthì\b", before, flags=re.I)[-1]) and not HESITATE.search(before) or m.re is TAKE_AWAY and does:
                continue
            return m.group(0).lower()
        program = program or bool(DOER.search(clause))
    return None


def advises(text):
    """-> the advised sensitive action in this sentence, or None. When in doubt it withholds: a hidden description costs
    less than an order the user might follow."""
    prev, text = "", SO.sub(r"\1 thì", text)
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
            if not (re.search(r"\blà\b(?!.*\b(?:cần|nên|tốt nhất|an toàn|lựa chọn|giải pháp|cách (?:xử lý|(?:\S+ ){0,3}(?:nhất|hơn)))\b)", rest, re.I) or (not this and (listed or bare))):
                return m.group(0).lower()
    m = RUN_TO_SEE.search(text) or THEN_ACT.search(text)
    if m or acts_on_file(text):
        return m.group(0).lower() if m else acts_on_file(text)
    m = SAFE.search(text)
    if m and not re.search(r"(?:không|chưa|chẳng)(?: \S+){0,6} ?$", text[:m.start()], re.I):
        return m.group(0).lower()
    return None


TEXT = {
    "MANUAL_REVIEW": "Nhờ người có chuyên môn xem lại.",
    "ASK_QUARANTINE": "Bộ phát hiện đã cảnh báo file này, có thể cân nhắc cách ly. Bạn tự quyết định và thực hiện trong ứng dụng chính.",
}
DO_NOT_OPEN = "Đừng mở hoặc chạy file này để thử."
BEFORE_OPENING = "Chỉ mở hoặc cài file khi bạn biết rõ nó từ đâu ra. Không rõ thì hỏi người phụ trách máy trước."
NO_BASIS = "Bộ phát hiện không cảnh báo file này, nên chưa có căn cứ để đề nghị cách ly hay xóa. AI không được quyết định việc này."
