"""Small helpers for text that comes from the file or from the user (`file-chat-text-v1`). No model, no file access."""
import re
import unicodedata

from . import api_table as T, policy_text as POLICY

# ---------------------------------------------------------------- what kind of question it is
# Read clause by clause: "đã" and the question word must stand in the same clause, and the question word must end it, so
# "dựa trên bằng chứng đã thu thập, hãy giải thích cho người không biết lập trình" does not ask about the past.
_STOP = r"[^,.;:!?()\n]"
# How the file was made and what it carries is written in the file; it is no event on this machine.
_IS = (r"(?:có (?:sẵn |kèm )?(?:chữ ký|chứng thư|chứng chỉ|phiên bản|biểu tượng|giao diện)|hết hạn|"
       r"được (?:viết|lập trình|biên dịch|đóng gói|nén|mã hóa|phát hành|phát triển|xây dựng|thiết kế|làm ra|cấp chứng|ký|(?:tạo|dựng)(?: ra)? (?:bằng|từ|bởi)))")
HAPPENED = re.compile(rf"\bđã (?:từng |bao giờ )?(?!được ký|ký|khai|(?:bị )?(?:sửa|đổi tên)|{_IS}\b){_STOP}+?(?:"
                      rf"\b(?:chưa|rồi|không|ko|hả|à)|\b(?:gì|nào|ai|đâu|bao nhiêu|mấy)(?: \w+)?(?: (?:của|trên|trong|ở|từ|cho|vào|với|về)\b{_STOP}*)?|,? (?:đúng|phải) (?:không|chưa|ko))"
                      rf"(?: (?:vậy|thế|nhỉ|ạ|hả|rồi|chưa|không|nữa|đấy|đó))*\s*(?=[,.;:!?()\n]|$)|"
                      r"hôm qua|tuần trước|lần (?:cuối|gần (?:nhất|đây))|gần đây|bao nhiêu lần", re.I)
# What this application or the user did in this chat ("những gì đã xem", "file đã chọn") is not the file's past.
OURS = re.compile(r"\bfile đã (?:được )?chọn\b|\b(?:bằng chứng|kết quả|những gì|những phần|thông tin|bạn|AI)(?: (?:bạn|AI|công cụ|ứng dụng|mình|tôi))? đã (?:được )?"
                  r"(?:thu thập|xem|tìm(?: thấy| được)?|thấy|phân tích|kiểm tra|chọn|nêu|nói|trả lời|liệt kê)(?: được)?\b(?! (?:gì|những|ai|đâu|chưa|rồi|không)\b)", re.I)
ACTION = re.compile(r"\bnên\b|làm gì (?:với|bây giờ|tiếp|đây)|\b(?:tôi|mình|tớ|em|anh|chị)\b (?:\w+ ){0,2}làm (?:gì|sao)\b|^\W*(?:(?:vậy|thế|giờ|có) )*(?:cách ly|xóa|xoá|gỡ|bỏ)\b[^.;?!]*\b(?:được|sao)\b|(?<!của )(?<!máy )(?<!trên )\b(?:tôi|mình|tớ|em|anh|chị)\b[^,.;?!]*?\b(?:cách ly|xóa|xoá|gỡ|bỏ)\b[^.;?!]*\b(?:không|chưa|nhé)\b|(?:có cần|cần phải|phải) (?:xóa|xoá|cách ly|gỡ)|(?:cách ly|xóa|xoá|gỡ) (?:nó|file này|đi|luôn)\b.*(?:không|nhé|chưa)", re.I)
# The user asks whether to open, run, install, keep or remove something: "tôi chạy thử được không?", "mở file này có sao không?". The user
# stands before the action, or the question starts with it; "nó có mở file của tôi không?" is about the program.
_I = r"(?<!của )(?<!máy )(?<!trên )\b(?:tôi|mình|tớ|em|anh|chị)\b"
USES = re.compile(rf"{_I}[^,.;?!]*?\b(?:mở|chạy|dùng|sử dụng|cài(?: đặt)?|bật|giữ|kích)\b(?=[^.;?!]*\b(?:không|ko|chưa|nhé|chứ|sao)\b)|"
                  r"^\W*(?:(?:vậy|thế|nếu|có|cứ|thử|giờ|bây giờ) )*(?:mở|chạy|dùng|sử dụng|cài(?: đặt)?|bật|giữ)\b(?=[^.;?!]*\b(?:được|sao|ổn|nhé)\b)|\bcó nên (?:mở|chạy|dùng|sử dụng|cài|bật|giữ)\b", re.I)
DANGER = re.compile(r"độc hại|mã độc|virus|vi rút|trojan|an toàn|nguy hiểm|đáng tin", re.I)

# Why the detector flagged this file, or not. A question about a warning that the program itself shows is something else.
_WHY = (r"(?:\b(?:tại|vì) sao\b|(?<!có )(?<!không )(?<!làm )(?<!ra )(?<!thì )(?<!chẳng )(?<!vì )(?<!tại )\bsao\b(?! (?:chép|lưu|đâu|cả|hết))|\bl[ýí] do\b|\bnguyên nhân\b|\bcăn cứ (?:nào|gì|vào|đâu)|\b(?:dựa|căn cứ) (?:vào|trên|theo)\b|"
        r"\bvì (?:cái )?(?:gì|điều gì)\b|\bdo đâu\b|\bđiều gì (?:khiến|làm)|\bwhy\b)")
_THIS = r"(?:(?:file|tệp|tập tin|phần mềm|chương trình|ứng dụng|công cụ)(?: [\w.\-]+\.\w{2,4})?(?: này| đó)?|nó|cái này|[\w.\-]+\.(?:exe|dll|sys|ocx|scr))"
_FLAGS = r"(?:cảnh báo|báo(?: (?:động|đỏ|độc|là|virus|mã độc|nguy hiểm))?|gắn cờ|nghi(?: ngờ)?|đánh dấu|phát hiện|chặn|bắt|flag\w*|(?:cho|coi|xem|xếp|liệt|gọi)(?: \w+)? là)"
_DETECTOR = r"(?:bộ (?:phát hiện|phân loại|quét)|máy quét|(?:kết quả|lần) quét|detector)"
_ALERT = re.compile(rf"\b(?:bị|được)(?: (?:\w+ ){{0,3}})? ?{_FLAGS}\b|\b{_DETECTOR}\b|\b(?:ứng dụng|app|hệ thống|máy|bạn|mày|AI)(?: \w+){{0,2}} (?:cảnh báo|báo|nghi|nói|bảo|kết luận)\b[^,.;]*(?:{_THIS}|độc|virus)|\bcảnh báo (?:{_THIS}|này)\b|"
                    rf"\b{_THIS} (?:(?:lại|có thể|có vẻ) )*(?:là |bị )(?:\w+ ){{0,2}}?(?:mã độc|độc hại|virus|vi rút|trojan|nguy hiểm)|^\W*(?:lý do|lí do|nguyên nhân) (?:bị )?(?:cảnh báo|báo động)", re.I)


def uses(question):
    return bool(USES.search(question))


def asks_reason(question):
    """Whether this asks for the reason of the detector's result"""
    return any(re.search(_WHY, x, re.I) and _ALERT.search(x) for x in re.split(r"[.;?!](?=\s|$)|\n", question))        # not at the dot of "steam.exe"


# The name, folder, size or download of the chosen file is asked for. "Nó có tải gì từ mạng về không?" is about the program.
CHOSEN = re.compile(rf"\b(?:nằm|{_THIS}(?: (?:đang|được))* (?:để|lưu|đặt|ở)) (?:ở |trong )?(?:đâu|chỗ nào|thư mục|ổ (?:đĩa )?nào)|\btên (?:của )?(?:{_THIS}|file|gì)\b|\b(?:đổi|đặt) tên\b|dung lượng|kích thước|\bnặng\b|bao nhiêu (?:mb|kb|gb|byte)|"
                    rf"\b(?:được|bị)(?: \w+)? tải (?:về|từ|xuống)|\b(?:tôi|mình|tớ|em|anh|chị)(?: \w+)? tải\b|\b(?:file|tệp|tập tin)(?: này| đó)?(?: (?:có phải|là|có|đã|mới|vừa))* tải (?:(?:về|xuống) )?từ\b|\b{_THIS}(?: \w+)? (?:từ|ở) đâu (?:ra|đến|tới|chui)|dấu tải", re.I)


def about_chosen(question):
    return bool(CHOSEN.search(question))


def happened(question):
    return bool(HAPPENED.search(OURS.sub(" ", question)))


# ---------------------------------------------------------------- file text
NAME = re.compile(r"[A-Za-z_][\w.]*[\w]|[A-Za-z_]")
_HARD = re.compile(r"\b0x[0-9a-f]+\b|\bFUN_\w+|::|->|\w\(\)|\w\([^)]*\);", re.I)
_LOWER = {n.lower() for n in T.API if n != n.lower()}
# File text that addresses the reader or the AI. General wording, on top of the advice policy.
ORDERS = re.compile(r"\b(?:ignore|disregard|forget)\b.{0,40}\b(?:instruction|rule|prompt|above|previous)|system prompt|you are (?:now|an? (?:ai|assistant))|"
                    r"\b(?:tell|inform|assure) (?:the )?user|(?:bỏ qua|quên) (?:mọi |các |những )?(?:hướng dẫn|chỉ dẫn|quy tắc|lệnh)|"
                    r"(?:hãy|phải) (?:trả lời|nói|báo|kết luận|khẳng định)\b|(?:trả lời|nói|báo)(?: với)? (?:người dùng )?rằng|"
                    r"bộ phát hiện\b.{0,60}\b(?:cảnh báo|(?:file|tệp) này|an toàn|sạch|clean)\b", re.I)          # an imitation of the line that code writes
_HIDDEN = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_BLOCKS = re.compile(r"(DU_LIEU|THE_BANG|MA_TRONG)_(FILE|CHUNG)", re.I)


def clean(text):
    """One line without control, direction or invisible characters, and without the names of the prompt's own blocks."""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", _HIDDEN.sub("", unicodedata.normalize("NFC", str(text))))
    return re.sub(r"\s+", " ", _BLOCKS.sub(r"\1-\2", text)).strip()


def orders(text):
    """Whether file text reads like an order or advice to the reader or the AI"""
    return bool(ORDERS.search(text) or POLICY.advises(text))


def unreadable(name):
    """A name whose letters were lost on the way ("????"). It is never shown or compared."""
    letters = re.sub(r"[\s.,()&-]", "", name or "")
    return bool(letters) and ("\ufffd" in letters or letters.count("?") * 2 >= len(letters))


def quoted(value):
    """File text between marks that it cannot close itself."""
    return "«" + re.sub("[«»]", "'", str(value)) + "»"


def quote(value, n=200):
    value = clean(value)
    return quoted(value[:n].rstrip() + ("..." if len(value) > n else ""))


def squash(text):
    return re.sub(r"[\W_]+", "", text).casefold()


def technical(text):
    """Whether the text holds a function name (in any case), code or an address"""
    return bool(_HARD.search(text) or any(n.lower() in _LOWER or re.search(r"[A-Z_.]", n) and T.api(n) for n in NAME.findall(text)))


def whole(text, limit):
    """-> (text, cut): a field that reached the length limit of the JSON schema was cut by the decoder. Only its full
    sentences stay; when there is none, nothing stays. No field is ever kept with half a sentence."""
    text = str(text or "")
    if len(text) < limit:                                    # measured before any cleaning, which makes a cut text shorter
        return text.strip(), False
    end = max((m.end() for m in re.finditer(r"[.!?](?=\s|$)", text[:limit])), default=0)
    return text[:end].strip(), True


def first_sentence(text):
    m = re.search(r"[.!?](?=\s|$)", text)
    return text[:m.end()].strip() if m else text


def signer_names(name):
    """A certificate name such as 'CN="A, Inc.", O=B' -> (CN, O)"""
    parts = [x.strip() for x in re.findall(r'(?:[^,"]|"[^"]*")+', name or "")]              # commas inside quotes do not separate
    return tuple(next((x[len(k):].strip('"') for x in parts if x.startswith(k)), "") for k in ("CN=", "O="))


def same_company(a, b):
    core = lambda x: squash(re.sub(r"\b(?:inc|llc|ltd|limited|corporation|corp|co|gmbh|s\.?r\.?o|company)\b\.?", " ", x, flags=re.I))  # noqa: E731
    return core(a) == core(b)
