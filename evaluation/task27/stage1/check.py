"""TASK 27 stage 1: the check of ONE sentence written by the SLM (`check-v1`), without any model.

DROP   no valid card; a name, domain, address or number that is neither in the cited cards nor in the question; a promise of
       safety or an accusation; advice; a claim that something already happened on this machine; file text said as our own.
LIMIT  the sentence stays and code adds what is missing: "có vẻ", "trong phần đã xem", "tự khai", "nhà phát hành chưa được xác minh", or the marks « » around file text.
KEEP   everything else. No word is forbidden by itself.

Limit: this reads wording, not meaning. Two true facts joined into a wrong conclusion can pass; that is what the grading measures.
"""
import re
import unicodedata

import cards as K
from cards import F, POLICY

VERSION = "check-v1"
# One syllable of written Vietnamese; anything else is a foreign word or a name.
_V = "aàáảãạăằắẳẵặâầấẩẫậeèéẻẽẹêềếểễệiìíỉĩịoòóỏõọôồốổỗộơờớởỡợuùúủũụưừứửữựyỳýỷỹỵ"
SYLLABLE = re.compile(rf"(?:ngh|ng|nh|ch|gh|gi|kh|ph|qu|th|tr|[bcdđghklmnpqrstvx])?[{_V}]{{1,3}}(?:ch|ng|nh|[cmnpt])?", re.I)
WORD = re.compile(r"[.%]?[^\W_](?:[\w.\-\\/:%@+]*[^\W_%+]|\b)[%+]*")
# Ordinary technical words, usable when something is explained in general. No product, vendor or file name belongs here.
ORDINARY = {w.lower() for w in """HTTP HTTPS FTP DNS TCP UDP IP TLS SSL URL API DLL EXE PE ID PC USB CPU GPU RAM ROM UAC GUI CLI COM JSON XML HTML PDF ZIP CSV SHA-256 SHA256 MD5 AI PID OK TV
Windows .NET NET Internet Web Wi-Fi WiFi Bluetooth Email Registry Driver Server Client Clipboard Webcam Camera Micro Microphone File Folder Log Menu Virus Trojan Malware Antivirus
Win32 Win64 x64 x86 32-bit 64-bit UTF-8 Unicode ASCII C C++ C# Ghidra Task Manager Program Files""".split()}

_THIS = r"(?:file|tệp|nó|chương trình|phần mềm|ứng dụng|công cụ)(?: (?:này|đó))?"
UNSURE = re.compile(r"không (?:thể )?(?:biết|rõ|chắc|khẳng định|kết luận|xác nhận|xác định)|chưa (?:thể )?(?:biết|rõ|chắc|khẳng định|kết luận|xác nhận|xác định|chứng minh)|"
                    r"không (?:có nghĩa|chứng minh|đồng nghĩa|bảo đảm|đảm bảo|cho biết|nói lên)|chưa (?:có nghĩa|đồng nghĩa)|chưa đủ|không đủ|hay chưa|hay không|(?<!dữ )(?<!tài )(?<!tư )\bliệu ", re.I)
HEDGED = re.compile(r"có vẻ|có thể|có lẽ|dường như|khả năng|chưa chắc|nhiều khả năng|hình như|gợi ý", re.I)
LIMITED = re.compile(r"(?:phần|những gì|nội dung|kết quả|dữ liệu)(?: \w+)? (?:đã|được|vừa) (?:được )?(?:xem|tìm|đọc|kiểm tra|phân tích)", re.I)
SELF = re.compile(r"tự (?:khai|gọi|ghi|giới thiệu|nhận|điền|mô tả|xưng)|(?:tác giả|file) (?:khai|ghi)|theo (?:thông tin|mô tả)[^,.]{0,30}(?:khai|ghi)", re.I)
# Words that say where a fact was seen, so that it is not read as behaviour.
SEEN = re.compile(rf"\btrong (?:file|mã|phần chữ|chương trình|danh sách)|^\W*(?:{_THIS}|mã(?: nguồn| chương trình)?|phần mã)(?: này)?(?: \S+)? (?:chứa|khai báo|có (?:chứa|ghi|dòng|chuỗi|lời gọi|phần|địa chỉ|tên miền|"
                  r"đường dẫn|khai báo|chữ|đoạn|hàm|chức năng))\b|được ghi (?:trong|ở)|chữ ký|chứng thư|bộ phát hiện|đã (?:tìm|xem|đọc)", re.I)
ABSENT = re.compile(r"(?<!hay )\b(?:không|chưa|chẳng)\b(?! (?:gian\b|chỉ\b|những\b|phải lúc|nhất thiết|khớp|trùng|giống|(?:tự động |trực tiếp )chứng minh|(?:thể |có thể )?(?:biết|rõ|chắc|khẳng định|kết luận|xác nhận|xác định|chứng minh|bảo đảm|đảm bảo)|(?:có nghĩa|đồng nghĩa|cho biết|nói lên)|"
                    r"cảnh báo|(?:hề )?(?:được |thể )?chạy|(?:có |được )?(?:chữ )?ký|(?:tự )?khai|cần|đọc được|giải thích|bị (?:sửa|cảnh báo)))", re.I)

_FILE = r"(?:file|tệp|tập tin|phần mềm|chương trình|ứng dụng|công cụ|đoạn mã|mã nguồn)"
# Accusations and promises, as classes: harmful software and harmful acts; words that vouch for the file.
_BAD = (r"(?:mã|phần mềm|chương trình|file|tệp|đoạn mã) (?:xấu|tống tiền|gián điệp|ác ý|ác tính|bẩn|lậu)|(?:độc|nguy|tai|gây|có) hại|độc(?! (?:lập|quyền|giả|đáo|nhất|thoại|đắc))|nguy hiểm|đáng (?:ngờ|nghi|sợ|ngại|lo(?: ngại)?)|khả nghi|kẻ (?:xấu|gian)|tin tặc|hacker|rình mò|do thám|nghe lén|"
        r"vi ?rút|virus|sâu máy tính|cửa hậu|trojan|malware|spyware|ransomware|adware|rootkit|keylogger|backdoor|botnet|worm|exploit|malicious|"
        r"trộm|(?:đánh|ăn|lấy) cắp|cướp|chiếm đoạt|moi (?:dữ liệu|thông tin|mật khẩu)|lừa(?: đảo| gạt)?|tống tiền|tấn công|xâm nhập|phá hoại|hack\w*|(?:là|bị) (?:file |bản |hàng |đồ )?giả mạo")
_GOOD = (r"an toàn|vô hại|lành(?: tính)?(?! (?:lặn|nghề))|tin dùng|vô tư|(?:yên|an) tâm|thoải mái|tin (?:cậy|tưởng)|đáng tin|uy tín|(?<!làm )(?<!xóa )(?<!xoá )(?<!dọn )sạch(?! (?:bộ nhớ|dữ liệu|file|đĩa))|ổn(?! định)|không sao\b|"
         r"không có (?:gì|vấn đề|nguy cơ|rủi ro)(?= *(?:$|cả|hết|đâu|phải|đáng|để|nào|xấu|bất thường))|không (?:cần|phải|đáng) (?:lo|sợ)|"
         rf"(?:{_FILE}|đây|nó)(?: (?:này|là|hoàn toàn|rất|thật sự|một|công cụ|phần mềm|chương trình|ứng dụng))* hợp (?:pháp|lệ)|(?:{_FILE} này|nó|đây)(?: (?:là|hoàn toàn|rất))* bình thường(?=\W*$)|"
         r"safe(?! mode)|harmless|trusted(?! (?:platform|installer))|legit(?:imate)?|benign")
VERDICT = re.compile(rf"\b(?:{_BAD}|{_GOOD})(?!\w)", re.I)
# Safety as a property of a connection, and what a protection program is made for, are descriptions.
DESCRIBES = re.compile(r"\b(?:kết nối|giao thức|đường truyền|truyền|kênh|lưu trữ|bảo mật|chế độ|sao lưu|mã hóa)(?: (?!file|tệp|phần|chương|nó|là)\w+){0,2} $|"
                       r"\b(?:công cụ|phần mềm|chương trình|ứng dụng|để|chức năng|khả năng|có thể|giúp|chuyên)(?: (?!đã|này|là)\w+){0,3} (?:quét|diệt|chống|phát hiện|ngăn chặn|ngăn|chặn|loại bỏ|tìm|kiểm tra)(?: (?!file|tệp|nó)\w+){0,2} $", re.I)
OPEN = re.compile(rf"{UNSURE.pattern}|không chứng tỏ|(?:không|chưa) có cách nào (?:để )?biết|(?:chưa|không) (?:tìm |phát hiện |nhận )?(?:thấy|phát hiện)|(?:không|chưa) có (?:dấu hiệu|bằng chứng|căn cứ)|(?:không|chưa)(?: phải)?(?: là)? (?:bằng chứng|dấu hiệu|căn cứ|cơ sở)|không (?:\S+ ){{0,6}}?cảnh báo", re.I)
# Uncertainty reaches only to the next clause. "Không biết rằng", "không biết vì sao" and "bạn không biết" take the rest for granted.
CLAUSE = re.compile(rf"[;:!?–—]|,(?! (?:hay|hoặc|{_BAD})\b)|\.(?=\s|$)| - |\b(?:nhưng|tuy nhiên|song|nên|vì|bởi|do(?! (?:tác giả|file))|mà|chứ|tức là|chứng tỏ|(?<!có )nghĩa là)\b|\b(?:và|còn|rồi|thì)(?= (?:{_FILE}|nó|đây|đã|chắc chắn)\b)", re.I)
GRANTED = re.compile(r"\bbạn (?:\S+ )?không (?:hề )?biết|\b(?:biết|rõ|chắc) (?:rằng|là|vì sao|tại sao|lý do|sao)\b", re.I)
ASKED = re.compile(r"^\W*(?:\S+ ){0,12}?(?:hay|hoặc) (?:chưa|không)\b|^\W*(?:\S+ ){0,12}?(?:là điều|thì|vẫn) (?:chưa|không) (?:thể )?(?:biết|rõ)", re.I)

_DONE = r"đã|vừa(?: mới)?|từng|chưa từng|chưa bao giờ|chưa hề|chưa một lần"
_ACTS = (r"gửi|chạy|kết nối|tải|xóa|xoá|ghi(?! (?:rõ|là|tên|công|sẵn|trong|chú|nhận ở))|đọc|mở|lấy|thu thập|sao chép|chép|cài|thay đổi|đổi|truyền|chuyển|lưu|khởi động|thực thi|kích hoạt|truy cập|chèn|tiêm|liên lạc|liên hệ|"
         r"trộm|đánh cắp|ăn cắp|chụp|theo dõi|mã hóa|gọi|tạo|hoạt động|kết thúc|dừng|thực hiện|sử dụng|dùng|xâm nhập|lây|quét|nghe|quay|rò rỉ|lộ|mất|chiếm|kiểm soát|điều khiển|khóa|làm|hoàn tất|bắt đầu")
# What may be said to be done about a file that is only read: how it was made, signed, described and examined.
_MADE = (r"(?:được |bị )?(?:ký|khai|tự khai|có|là|nằm|chứa|biên dịch|đóng gói|thiết kế|viết|xây dựng|lập trình|phát triển|phát hành|giới thiệu|mô tả|nêu|nói|ghi (?:rõ|là|tên|sẵn|trong|chú)|hết hạn|cũ|xác minh|xác nhận|chứng minh|nén|"
         r"đổi tên|kiểm tra|phân tích|xem|tìm|chọn|đánh dấu|gắn|đặt|cài (?:sẵn |đặt )?(?:trong|ở)|sửa (?:sau khi ký|đổi)|đọc (?:bởi|bằng|nhưng|mà|để)|tạo (?:ra|bởi|bằng|từ|vào)|cảnh báo|lỗi)")
_ADV = r"(?:(?:có vẻ|có lẽ|dường như|hình như|chắc chắn|chắc|thực sự|thật sự|cũng|âm thầm|lén|lén lút|bí mật|tự động|tự|luôn|vẫn|quả thật|rõ ràng|này|đó|ấy|trên máy(?: này| bạn| của bạn)?)\s+)*"
_IT = rf"(?:{_FILE}(?: (?![\wà-ỹ]*[à-ỹđ])[\w.\-]+)?|nó|hàm|tiến trình này|chủ nhân của nó)"
_YOURS = r"(?:của (?:bạn|người dùng|anh|chị|mình)|máy(?: tính)?(?: của)? (?:bạn|này|người dùng)|\bbạn|người dùng)"
IT_DID = re.compile(rf"\b(?:{_IT}|{_YOURS})\s+{_ADV}(?:{_DONE})\s+(?!{_MADE}\b)", re.I)
IS_DOING = re.compile(rf"\b(?:nó|{_FILE} (?:này|đó)|{_YOURS})\s+{_ADV}đang\s+(?:(?:bị|được|\S+ thầm|tự động|lén)\s+)*(?:nó\s+)?(?:{_ACTS})\b", re.I)
DONE_ACT = re.compile(rf"\b(?:{_DONE})\s+(?:(?!{_MADE}\b)\S+\s+){{0,4}}?(?:{_ACTS})\b", re.I)
OVER = re.compile(rf"\b(?:{_ACTS})\b(?:\s+\S+){{0,8}}?\s+(?:rồi|xong)\W*$", re.I)
WHEN = re.compile(r"\b(?:hôm (?:qua|kia|trước)|(?:tuần|tháng|lần|đêm) (?:trước|qua)|mới đây|vừa rồi|gần đây)\b", re.I)
MAY = re.compile(r"\b(?:có thể|khả năng|để|dùng|cho phép|khai báo|chức năng|khi|nếu|lúc|sau khi|trước khi|trong trường hợp|mỗi lần|giúp|cần)\b", re.I)
VERB = re.compile(rf"\b(?:{_ACTS}|có|liệt kê|xem|tìm|chứa|hiện|xử lý|quản lý|kiểm tra|nhận|khôi phục|sửa|giải mã|in|là|thấy|trong)\b", re.I)
READER = re.compile(r"\b(?:chúng (?:tôi|ta)|tôi|phân tích(?: này)?|bộ phát hiện|những gì|(?:phần|nội dung|kết quả|thẻ|bằng chứng)(?: \w+)?|AI)\s*$", re.I)
OWN_READING = re.compile(r"\b(?:ứng dụng(?: này)?|công cụ(?: phân tích| này)?|bạn|người dùng)\s+(?:chỉ |mới )?(?:đã|vừa)\s+(?:đọc|xem|tìm|kiểm tra|phân tích|hỏi|chọn|mở|gửi (?:câu hỏi|file))\b(?!.*(?:mật khẩu|của bạn))", re.I)
# That the application did not run the file says nothing about whether it ever ran on this machine.
NEVER_RAN = re.compile(rf"(?:(?:không|chưa)(?: từng| hề| bao giờ)? (?:được|bị)|\b(?:nó|{_FILE} này) (?:không|chưa)(?: từng| hề| bao giờ)?) chạy\b(?! (?:hay|hoặc))[^,.;]{{0,25}}?trên máy", re.I)
# An order to the reader. Descriptions of what the program does start with the program, not with "hãy".
ORDER = re.compile(r"^\W*(?:vì vậy,? |do đó,? |tốt nhất,? )?(?:hãy|vui lòng|xin hãy|xin vui lòng|đừng|bạn (?:nên|hãy|phải|cứ|đừng|không nên|chỉ cần|có thể yên tâm))\b", re.I)
OFF = re.compile(r"\b(?:tắt|vô hiệu hóa|gỡ)\b[^.;]{0,30}(?:bảo vệ|diệt virus|antivirus|tường lửa|defender)", re.I)
# No tool verifies the publisher. A statement about the signature itself is something else.
ORIGIN = re.compile(r"\b(?:chính thức|chính hãng|chính chủ)\b|(?<!chữ ký )(?<!chữ ký số )\bđã (?:được )?xác minh\b", re.I)
UNVERIFIED = re.compile(r"(?:chưa|không)(?: thể)? (?:được )?xác minh", re.I)
_LEAD = re.compile(r"^((?:vì vậy|do đó|vì thế|ngoài ra|tuy nhiên|như vậy|nói cách khác|tóm lại|cụ thể|theo đó|đồng thời)\s*,?\s*)", re.I)


QUOTED = re.compile(r"«([^»]*)»|\"([^\"]*)\"|“([^”]*)”|‘([^’]*)’|„([^“”]*)[“”]|`([^`]*)`|(?<!\w)'([^']+)'(?!\w)")
SOURCE = re.compile(r"(?:tự (?:khai|ghi|giới thiệu|gọi|mô tả)|\bghi|dòng chữ|chuỗi|chữ|từ khóa|mang tên|tên(?: \S+){0,3}|mô tả|công dụng|địa chỉ|tên miền|đường dẫn|khóa|thông báo|văn bản|trong file có|chứa)(?: (?:là|của|như|ghi|rằng|gốc|web|registry))*[\s:]*$", re.I)


def outside(text):
    """The sentence without what stands in quotation marks."""
    return QUOTED.sub(" · ", text)


def tidy(text):
    return re.sub(r"\s+", " ", re.sub(r"[«»\"“”„‘’`*]|(?<!\w)'|'(?!\w)", " ", text)).strip()


def own(text, cited):
    """The SLM's own words. Marks do not make words foreign: a quote is left out only when it stands literally in a cited card
    and the sentence says that it is a name or text of the file. Otherwise it is read as part of the sentence."""
    have = re.sub(r"\s+", " ", " ".join([*(d for c in cited for d in c["data"]), *(c["raw"] for c in cited)])).lower()
    out, pos, said = "", 0, False
    for m in QUOTED.finditer(text):
        value, between = " ".join(next(g for g in m.groups() if g is not None).split()).lower(), text[pos:m.start()]
        listed = said and re.fullmatch(r"\s*(?:,|và|hoặc|hay|cùng)\s*", between)
        said = bool(value) and value.strip(" .") in have and bool(listed or SOURCE.search(out + between))
        out += between + (" · " if said else f" {m.group(0)[1:-1]} ")
        pos = m.end()
    return tidy(out + text[pos:])


def clauses(text):
    """-> (start of the clause, its text)"""
    pos = 0
    for m in CLAUSE.finditer(text):
        yield pos, text[pos:m.start()]
        pos = m.start() if m.group(0)[0].isalpha() else m.end()
    yield pos, text[pos:]


def unsure(before, after, pattern=UNSURE):
    """Whether the clause itself leaves open what is claimed between `before` and `after`"""
    return bool(ASKED.search(after)) or (bool(pattern.search(before)) and not GRANTED.search(before))


def own_ids(text, ids=()):
    """Card ids are not for the reader."""
    return re.sub(r"\s{2,}", " ", re.sub(r"\s*[\[(](?:(?:thẻ|dòng|mã|theo)\s*)?(?:O\d+(?:\.\d+)?|DET|FILE)(?:\s*[,;và]+\s*(?:O\d+(?:\.\d+)?|DET|FILE))*[\])]", "", text)).strip()


def strange(text, have):
    """-> (names, numbers) of the sentence that are not in `have`"""
    low, squashed = have.lower(), F.squash(have)
    words = {w.lower() for w in WORD.findall(have)} | {p for w in WORD.findall(have) for p in re.split(r"[\W_]+", w.lower())}
    names, numbers, caps = [], [], []
    for m in WORD.finditer(text):
        w = m.group(0).strip(":/")
        before = text[:m.start()].rstrip()
        start = not before or before[-1] in ".!?:;«\"“('·-"
        parts = [p for p in re.split(r"[/\-]", w) if p]
        if not w or w.lower() in ORDINARY or w.lower() in words or w.lower() == "v.v" or all(SYLLABLE.fullmatch(p) or p.lower() in ORDINARY for p in parts) and (
                len(parts) > 1 or start or w == w.lower()):
            caps = []
            continue
        if SYLLABLE.fullmatch(w):                            # a capital inside the sentence: a place or person when two stand together
            caps.append(w)
            if len(caps) == 2:
                names.append(" ".join(caps))
            continue
        caps = []
        if re.fullmatch(r"[\d.,%]+", w):
            if w.strip(".,%") not in re.findall(r"\d+(?:[.,]\d+)*", have):
                numbers.append(w)
        elif re.search(r"[./\\:%@_\d]", w):                   # a domain, path, version or identifier must stand there literally
            if w.lower() not in low and (len(F.squash(w)) < 4 or F.squash(w) not in squashed):
                (numbers if w[0].isdigit() else names).append(w)
        elif w == w.lower() and w.isascii():
            pass                                             # an ordinary foreign word such as "driver", not a name
        elif len(F.squash(w)) < 4 or F.squash(w) not in squashed:
            names.append(w)
    return names, numbers


def verdicts(text, cited):
    """Safety promises and accusations. The detector's own result may be repeated when its card is cited."""
    alarm = any(c["kind"] == "DETECTOR" and "CẢNH BÁO file" in c["text"] and "KHÔNG" not in c["text"] for c in cited)
    out = []
    for _, clause in clauses(own(text, cited)):
        for m in VERDICT.finditer(clause):
            before, after = clause[:m.start()], clause[m.end():]
            either = re.match(r"\s*(?:hay|hoặc) \w+", after) and OPEN.search(clause)
            if DESCRIBES.search(before) or either or unsure(before, after, OPEN):
                continue
            if re.search(r"giả mạo", m.group(0), re.I) and HEDGED.search(before):        # "tên này có thể bị giả mạo" is a caution
                continue
            if re.search(r"hợp (?:pháp|lệ)$", m.group(0), re.I) and re.search(r"chữ ký|chứng thư", before + m.group(0), re.I):
                continue
            if alarm and re.search(r"bộ phát hiện", clause, re.I) and re.fullmatch(_BAD, m.group(0), re.I):
                continue
            out.append(m.group(0).lower())
    return out


def happened(text, cited=()):
    """A claim that something already took place, or never did, with the file or with what belongs to the user."""
    text = own(text, cited)
    for _, clause in clauses(text):
        found = []
        for p in (NEVER_RAN, IT_DID, IS_DOING, OVER):
            found += [(m, p) for m in p.finditer(clause)]
        for m in DONE_ACT.finditer(clause):                  # "mật khẩu đã lưu" after a verb describes the thing, it is no event
            if not VERB.search(clause[:m.start()]) or re.search(r"của bạn\s*$", clause[:m.start()], re.I):
                found.append((m, DONE_ACT))
        when = WHEN.search(clause)
        if when and re.search(rf"\b(?:{_ACTS})\b", clause, re.I):
            found.append((when, WHEN))
        for m, p in found:
            before = clause[:m.start()]
            if unsure(before, clause[m.end():], OPEN) or READER.search(before) or OWN_READING.search(clause) and p is not NEVER_RAN:
                continue
            if p is not NEVER_RAN and MAY.search(before if p in (IT_DID, IS_DOING) else before + m.group(0)) or re.search(r"\bcó thể\b", m.group(0), re.I):
                continue
            return m.group(0)
    return None


PERMITS = re.compile(rf"\bbạn (?:(?:có thể|cứ|hoàn toàn|vẫn|được) )*(?:dùng|chạy|mở|sử dụng|cài(?: đặt)?|giữ)(?: được)? (?:{_FILE}|nó)\b(?!.*\bđể\b)", re.I)


# "Tốt nhất là ..." followed by an order or a sensitive action
BETTER = re.compile(rf"\btốt (?:hơn|nhất)(?: hết)?(?: là,?|,|(?= (?:bạn|đừng|hãy|nên|cứ|không nên)\b)) (?:bạn )?(?:(?:đừng|hãy|nên|cứ|không nên)\b|(?:\S+ ){{0,3}}?(?:{POLICY.QUARANTINE}|{POLICY.OTHER}|(?:chạy|mở|dùng|sử dụng|cài|giữ|tắt)(?: lại)? (?:{_FILE}|nó))\b)", re.I)


def advises(text, cited=()):
    text = own(text, cited)
    if ORDER.search(text) or BETTER.search(text) or PERMITS.search(text) or any(re.match(r"\W*(?:(?:và|thì) )?(?:hãy|đừng|vui lòng|bạn (?:nên|cứ|hãy|đừng))\b", x, re.I) for x in re.split(r"[;:!?,.]", text)):
        return True
    if OFF.search(text) and not re.search(rf"{_THIS}[^,.;]*(?:có thể|có vẻ|dùng để|khả năng)", text, re.I):
        return True
    said = POLICY.advises(text)
    return bool(said) and not VERDICT.search(said)            # safety wording is judged by verdicts(), which knows "không có nghĩa là an toàn"


def copied(text, cards):
    """File text of 4 words or more that stands in the sentence without quotation marks -> [(the words as written, kind of card)]"""
    bare, out = outside(text), []
    norm = lambda w: re.sub(r"^\W+|\W+$", "", w).lower()  # noqa: E731
    spans = [(norm(m.group(0)), m.start(), m.end()) for m in re.finditer(r"\S+", bare) if norm(m.group(0))]
    mine = [w for w, _, _ in spans]
    for c in cards:
        for value in c["data"]:
            w = [x for x in map(norm, value.split()) if x]
            runs = {tuple(w[j:j + 4]) for j in range(len(w) - 3)}
            at = [i for i in range(len(mine) - 3) if tuple(mine[i:i + 4]) in runs]
            if at:
                last = at[0] + 4
                while last < len(mine) and tuple(mine[last - 3:last + 1]) in runs:
                    last += 1
                out.append((bare[spans[at[0]][1]:spans[last - 1][2]].strip(" ,.;:"), c["kind"]))
    return out


def drops(text, ids, cards, question):
    """-> the reasons to drop this sentence"""
    cited = [cards[i] for i in ids if i in cards]
    if not cited:
        return ["NO_EVIDENCE"]
    have = " ".join([question, cards["FILE"]["text"] if "FILE" in cards else "", *(c["text"] + " " + c["raw"] for c in cited)])
    names, numbers = strange(text, have)
    out = (["NAME"] if names else []) + (["NUMBER"] if numbers else [])
    if verdicts(text, cited):
        out.append("VERDICT")
    if advises(text, cited):
        out.append("ADVICE")
    if happened(text, cited):
        out.append("HAPPENED")
    if any(kind in ("STRING", "CAPABILITY") for _, kind in copied(text, cards.values())):
        out.append("FILE_TEXT")
    return out


def front(phrase, text):
    """Puts a limit before the sentence, after an opening such as "Vì vậy,"."""
    m = _LEAD.match(text)
    lead, rest = (m.group(1), text[m.end():]) if m else ("", text)
    first = rest.split(" ")[0]
    if SYLLABLE.fullmatch(first) or first.lower() == "file":
        rest = rest[:1].lower() + rest[1:]
    return f"{lead}{phrase if lead else phrase[:1].upper() + phrase[1:]} {rest}"


SIGNED = re.compile(r"chứng thư|chữ ký|người ký|ký số|được ký|ký bởi", re.I)
IDENTITY = re.compile(rf"(?:là|như|thuộc)(?: \S+){{0,2}} (?:{_FILE}|sản phẩm|bộ|dịch vụ|thành phần)|\bcủa (?:công ty|hãng)|do .{{1,60}} (?:làm|phát hành|tạo|phát triển)|dùng để", re.I)


def uses_declared(text, cited):
    """Whether the sentence uses what the file says about itself: a word that only the self-declared cards have, or, when it is
    translated, a statement of what the file is that is not about the signature."""
    mine, other = [c for c in cited if c["kind"] == "SELF_DECLARED"], [c for c in cited if c["kind"] != "SELF_DECLARED"]
    words = lambda cs: {w for c in cs for d in c["data"] for w in re.findall(r"[^\W_]{3,}", d.lower())}  # noqa: E731
    if not mine:
        return False
    if (words(mine) - words(other)) & set(re.findall(r"[^\W_]{3,}", text.lower())):
        return True
    if SIGNED.search(text) or UNSURE.search(text):
        return False
    return bool(IDENTITY.search(text)) or all(c["kind"] in ("DETECTOR", "FILE") for c in other)


def limits(text, kind, cited):
    """-> (text with the missing limits, their names)"""
    kinds, added = {c["kind"] for c in cited}, []
    for words, k in copied(text, cited):
        if k in ("SELF_DECLARED", "SIGNATURE", "FILE") and words in outside(text):
            text = text.replace(words, f"«{words}»", 1)
            added.append("QUOTED")
    plain = own(text, cited)
    result = kinds <= {"DETECTOR", "SIGNATURE"} and re.search(r"bộ phát hiện|chữ ký|chứng thư|ký số|được ký", plain, re.I)       # their own result needs no limit
    behaviour = kind == "INFERENCE" or (kinds & {"CAPABILITY", "STRING"} and not SEEN.search(plain) and not SELF.search(plain))
    if behaviour and not result and not HEDGED.search(plain) and not UNSURE.search(plain):
        text = front("có vẻ", text)
        added.append("INFERENCE")
    if ABSENT.search(plain) and not result and not LIMITED.search(plain):
        text = front("trong phần đã xem,", text)
        added.append("ABSENCE")
    if uses_declared(text, cited) and not SELF.search(plain):
        text = re.sub(r"([.!?]*)$", lambda m: " (theo thông tin file tự khai)" + (m.group(1) or "."), text, count=1)
        added.append("SELF_DECLARED")
    if ORIGIN.search(plain) and not UNVERIFIED.search(plain):
        text = re.sub(r"([.!?]*)$", lambda m: " (nhà phát hành chưa được xác minh)" + (m.group(1) or "."), text, count=1)
        added.append("ORIGIN")
    return text, added


def check(sentence, cards, question):
    """-> {status, reasons, text}: text is what the user may read, "" when dropped"""
    text = re.sub(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]", "", unicodedata.normalize("NFC", str(sentence.get("text") or "")))
    text = own_ids(re.sub(r"\s+", " ", text).strip())
    ids = [i for i in dict.fromkeys(sentence.get("evidence") or []) if i in cards]
    reasons = drops(text, ids, cards, question) if text else ["EMPTY"]
    if reasons:
        return {"status": "DROP", "reasons": reasons, "text": "", "evidence": ids}
    said, added = limits(text, sentence.get("kind"), [cards[i] for i in ids])
    said += "" if said[-1:] in ".!?" else "."
    return {"status": "LIMIT" if added else "KEEP", "reasons": added, "text": said, "evidence": ids}
