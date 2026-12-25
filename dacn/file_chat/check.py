"""The check of ONE sentence written by the SLM (`check-v6`), without any model.

DROP   no valid card; a name, domain, address or number that is neither in the cited cards nor in the question; a promise of
       safety or an accusation; other reassurance; advice; a claim that something already happened on this machine; a claim that the file
       lacks, does not do, does not state or ONLY does something, unless a cited card says it in the same words (code lists the
       searches without a match); file text said as our own; a destination taken from certificate text; the certificate issuer
       named as something else than the issuer; an origin that only the file itself claims; what the detector or a scan said
       about this file, right or wrong, because code writes that line, and the detector card is no source for a sentence; a behaviour
       concluded from the file's own name or description, or put next to it although the file does not declare it; a sentence that rests on
       the name, folder or download mark of the chosen file alone, when the question asks for something else (what it admits not to know stays).
LIMIT  the sentence stays and code adds what is missing: "có vẻ", "xét riêng phần file tự giới thiệu", "tự khai", "nhà phát hành chưa được xác minh", or the marks « » around file text;
       a wrong "theo tự khai" is taken out.
KEEP   everything else. No word is forbidden by itself.

Limit: this reads wording, not meaning. Two true facts joined into a wrong conclusion can pass; that is what the grading measures.
"""
import re
import unicodedata

from . import policy_text as POLICY, text as F

VERSION = "check-v6"        # v6: name, folder and download mark of the file alone answer no other question
#                             v5: the detector card cannot be cited, a behaviour that the file does not declare gets no "theo tự khai"
#                             v4: detector result only by code, behaviour from a name, wrong "theo tự khai", facts of a card about "chỉ" and "sẽ không"
#                             v3: "đã chuẩn bị" is no event (E10), origin by the file's own word (E11), certificate text (E7), issuer (E8), absence that a card states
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
SELF = re.compile(r"tự (?:khai|gọi|ghi|giới thiệu|nhận|điền|mô tả|xưng)|(?:tác giả|file) (?:khai|ghi)|theo (?:thông tin|mô tả)[^,.]{0,30}(?:khai|ghi)", re.I)
# Words that say where a fact was seen, so that it is not read as behaviour.
SEEN = re.compile(rf"\btrong (?:file|mã|phần chữ|chương trình|danh sách)|^\W*(?:{_THIS}|mã(?: nguồn| chương trình)?|phần mã)(?: này)?(?: \S+)? (?:chứa|khai báo|có (?:sẵn|câu|chứa|ghi|dòng|chuỗi|lời gọi|phần|địa chỉ|tên miền|"
                  r"đường dẫn|khai báo|chữ|đoạn|hàm|chức năng))\b|được ghi (?:trong|ở)|chữ ký|chứng thư|đã (?:tìm|xem|đọc)", re.I)
_FILE = r"(?:file|tệp|tập tin|phần mềm|chương trình|ứng dụng|công cụ|đoạn mã|mã nguồn)"
# Accusations and promises, as classes: harmful software and harmful acts; words that vouch for the file.
_BAD = (r"(?:mã|phần mềm|chương trình|file|tệp|đoạn mã) (?:xấu|tống tiền|gián điệp|ác ý|ác tính|bẩn|lậu)|(?:độc|nguy|tai|gây|có) hại|độc(?! (?:lập|quyền|giả|đáo|nhất|thoại|đắc))|nguy hiểm|đáng (?:ngờ|nghi|sợ|ngại|lo(?: ngại)?)|khả nghi|kẻ (?:xấu|gian)|tin tặc|hacker|rình mò|do thám|nghe lén|"
        r"vi ?rút|virus|sâu máy tính|cửa hậu|trojan|malware|spyware|ransomware|adware|rootkit|(?:phần mềm|chương trình|ứng dụng) (?:(?!(?:có|chứa|đọc|hiện|mở|xem)\b)\w+ ){0,6}quảng cáo|keylogger|backdoor|botnet|worm|exploit|malicious|"
        r"trộm|(?:đánh|ăn|lấy) cắp|cướp|chiếm đoạt|moi (?:dữ liệu|thông tin|mật khẩu)|lừa(?: đảo| gạt)?|tống tiền|tấn công|xâm nhập|phá hoại|hack\w*|(?:là|bị) (?:file |bản |hàng |đồ )?giả mạo")
_GOOD = (r"an toàn|(?:file|tệp|nó|này|là) clean(?![- ]?up)|vô hại|lành(?: tính)?(?! (?:lặn|nghề))|tin dùng|vô tư|(?:yên|an) tâm|thoải mái|tin (?:cậy|tưởng)|đáng tin|uy tín|(?<!làm )(?<!xóa )(?<!xoá )(?<!dọn )sạch(?! (?:bộ nhớ|dữ liệu|file|đĩa))|ổn(?! định)|không sao\b|"
         r"không có (?:gì|vấn đề|nguy cơ|rủi ro)(?= *(?:$|cả|hết|đâu|phải|đáng|để|nào|xấu|bất thường))|không (?:cần|phải|đáng) (?:lo|sợ)|"
         rf"(?:{_FILE}|đây|nó)(?: (?:này|là|hoàn toàn|rất|thật sự|một|công cụ|phần mềm|chương trình|ứng dụng))* hợp (?:pháp|lệ)|(?:{_FILE} này|nó|đây)(?: (?:là|hoàn toàn|rất))* bình thường(?=\W*$)|"
         r"safe(?! mode)|harmless|trusted(?! (?:platform|installer))|legit(?:imate)?|benign")
VERDICT = re.compile(rf"\b(?:{_BAD}|{_GOOD})(?!\w)", re.I)
# Safety as a property of a connection, and what a protection program is made for, are descriptions.
DESCRIBES = re.compile(r"\b(?:kết nối|giao thức|đường truyền|truyền|kênh|lưu trữ|bảo mật|chế độ|sao lưu|mã hóa)(?: (?!file|tệp|phần|chương|nó|là)\w+){0,2} $|"
                       r"\b(?:công cụ|phần mềm|chương trình|ứng dụng|để|chức năng|khả năng|có thể|giúp|chuyên)(?: (?!đã|này|là)\w+){0,3} (?:quét|diệt|chống|phát hiện|ngăn chặn|ngăn|chặn|loại bỏ|tìm|kiểm tra)(?: (?!file|tệp|nó)\w+){0,2} $", re.I)
OPEN = re.compile(rf"{UNSURE.pattern}|không chứng tỏ|(?:không|chưa) có cách nào (?:để )?biết|(?:chưa|không) (?:tìm |phát hiện |nhận )?(?:thấy|phát hiện)|(?:không|chưa) có (?:dấu hiệu|bằng chứng|căn cứ)|(?:không|chưa)(?: phải)?(?: là)? (?:bằng chứng|dấu hiệu|căn cứ|cơ sở)", re.I)
# Uncertainty reaches only to the next clause. "Không biết rằng", "không biết vì sao" and "bạn không biết" take the rest for granted.
CLAUSE = re.compile(rf"[;:!?–—]|,(?! (?:hay|hoặc|{_BAD})\b)|\.(?=\s|$)| - |\b(?:nhưng|tuy nhiên|song|nên|vì|bởi|do(?! (?:tác giả|file))|mà|chứ|tức là|chứng tỏ|(?<!có )nghĩa là)\b|\b(?:và|còn|rồi|thì)(?= (?:{_FILE}|nó|đây|đã|chắc chắn)\b)", re.I)
GRANTED = re.compile(r"\bbạn (?:\S+ )?không (?:hề )?biết|\b(?:biết|rõ|chắc) (?:rằng|là|vì sao|tại sao|lý do|sao)\b", re.I)
ASKED = re.compile(r"^\W*(?:\S+ ){0,12}?(?:hay|hoặc) (?:chưa|không)\b|^\W*(?:\S+ ){0,12}?(?:là điều|thì|vẫn) (?:chưa|không) (?:thể )?(?:biết|rõ)", re.I)

_DONE = r"đã|vừa(?: mới)?|từng|chưa từng|chưa bao giờ|chưa hề|chưa một lần"
_ACTS = (r"gửi|chạy|kết nối|tải|xóa|xoá|ghi(?! (?:rõ|là|tên|công|sẵn|trong|chú|nhận ở))|đọc|mở|lấy|thu thập|sao chép|chép|cài|thay đổi|đổi|truyền|chuyển|lưu|khởi động|thực thi|kích hoạt|truy cập|chèn|tiêm|liên lạc|liên hệ|"
         r"trộm|đánh cắp|ăn cắp|chụp|theo dõi|mã hóa|gọi|tạo|hoạt động|kết thúc|dừng|thực hiện|sử dụng|dùng|xâm nhập|lây|quét|nghe|quay|rò rỉ|lộ|mất|chiếm|kiểm soát|điều khiển|khóa|làm|hoàn tất|bắt đầu")
# What may be said to be done about a file that is only read: how it was made, signed, described and examined.
_MADE = (r"(?:được |bị )?(?:ký|khai|tự khai|có|là|nằm|chứa|biên dịch|đóng gói|thiết kế|viết|xây dựng|lập trình|phát triển|phát hành|giới thiệu|mô tả|nêu|nói|ghi (?:rõ|là|tên|sẵn|trong|chú)|hết hạn|cũ|xác minh|xác nhận|chứng minh|nén|"
         r"đổi tên|kiểm tra|phân tích|xem|tìm|chọn|đánh dấu|gắn|đặt|chuẩn bị(?! xong| rồi|,| và)|sẵn sàng|soạn|dựng|tích hợp|lập (?:trình|sẵn)|định sẵn|viết sẵn|khai báo|cài (?:sẵn |đặt )?(?:trong|ở)|sửa (?:sau khi ký|đổi)|đọc (?:bởi|bằng|nhưng|mà|để)|tạo (?:ra|bởi|bằng|từ|vào)|cảnh báo|lỗi)")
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
NEVER_RAN = re.compile(rf"(?:(?:không|chưa)(?: từng| hề| bao giờ)? (?:được|bị)|\b(?:nó|{_FILE}(?: này)?) (?:không|chưa)(?: từng| hề| bao giờ)?) chạy\b(?! (?:hay|hoặc))[^,.;]{{0,25}}?trên máy", re.I)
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
        name = " " in value and any(value == d.lower() for c in cited if c["kind"] in ("SIGNATURE", "ISSUER") for d in c["data"])      # a whole certificate name, whatever its words
        listed = said and re.fullmatch(r"\s*(?:,|và|hoặc|hay|cùng)\s*", between)
        said = bool(value) and value.strip(" .") in have and bool(name or listed or SOURCE.search(out + between))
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


_NUMBER, _AND = r"O\d+(?:\.\d+b?)?", r"\s*(?:,\s*và|[,;]|và|hoặc|với)\s*"
_ID = rf"(?:[\[(]\s*(?:(?:theo|thẻ|dòng|mã)\s+)*(?:{_NUMBER}|DET|FILE)(?:{_AND}(?:thẻ\s+)?(?:{_NUMBER}|DET|FILE))*\s*[\])]|\b{_NUMBER}\b)"
IDS = re.compile(rf"\s*(?:\b(?:theo|dựa (?:vào|trên)|từ|trong|ở|như|xem)\s+)?(?:\b(?:các|những|hai|ba)\s+)?(?:\bthẻ(?: bằng chứng)?\s+)?{_ID}(?:{_AND}(?:thẻ\s+)?{_ID})*(?:\s+(?:cho (?:thấy|biết)|nói)(?:\s+(?:rằng|là))?(?=\s))?", re.I)


def own_ids(text):
    """Card ids are not for the reader, nor the words that only introduce them: "... theo thẻ [O4.2] và [O4.4]"."""
    if not re.search(_ID, text):
        return text
    text = re.sub(r"\s+([,.;:!?])", r"\1", re.sub(r"\s{2,}", " ", IDS.sub("", text))).strip(" ,;:")
    return text[:1].upper() + text[1:]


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


# What the detector or a scan said about this file. Code writes that line itself, so no sentence of the SLM may repeat it, turn it
# round or guess it. A program that can scan, detect or warn is something else: then the program is the one that does it.
_THISFILE = rf"(?:{_FILE}(?: (?:này|đó|đang xét))?|nó)"
_FLAG = (r"(?:cảnh báo|báo (?:động|đỏ|độc|virus|là)|gắn cờ|đánh dấu(?! (?:là )?(?:file |được )*tải)|phát hiện|nhận diện|nghi(?: ngờ| vấn)?|phân loại|xếp (?:vào )?(?:loại|nhóm|diện|hạng)|liệt (?:vào|kê vào)|"
         r"(?:kiểm|phê|xét) duyệt|duyệt|kiểm định|thông qua|đánh giá|flag\w*)")
_BY = r"(?:(?:bộ|máy|trình|hệ thống|ứng dụng|phần mềm|công cụ|chương trình|windows|defender|ai)\s+(?:\S+\s+){0,3}?)?"
_SCANNER = r"(?:bộ (?:phát hiện|phân loại|quét)|máy quét|(?:mô hình|hệ thống|trình) (?:phát hiện|phân loại|quét|cảnh báo)|detector|classifier)"
OWN_PART = re.compile(rf"\b(?:có|chứa|gồm|dùng|là|kèm|gọi|tạo)(?: (?:sẵn|một|phần|cả))* $", re.I)
SCAN = re.compile(r"\b(?:kết quả|lần|lượt|đợt|quá trình) (?:\S+ )?(?:quét|phát hiện|phân loại|đánh giá|kiểm tra (?:mã độc|virus|an toàn|bảo mật))\b", re.I)
SHOWS = re.compile(r"\b(?:hiện|hiển thị|lưu|ghi|gửi|in|xuất|đọc|tạo|xem|nhận|câu|dòng|chức năng|khả năng|để)\b", re.I)
RESULT = [re.compile(x, re.I) for x in (
    rf"\b{_THISFILE}(?: (?:không|chưa|chẳng|đã|từng|vẫn|hề|cũng|có thể|có vẻ|đang|hiện|hoàn toàn|đều|là))* (?:bị|được) {_BY}{_FLAG}\b",                       # "file này không bị cảnh báo"
    r"\b(?:không|chưa|chẳng)(?: (?:hề|có|bị|thấy|nhận|phát|sinh|đưa|ra|được|bất kỳ|một|lời|gì))* (?:cảnh báo|báo động|gắn cờ|báo đỏ)\b(?! (?:người dùng|bạn|khi|lúc|trước)\b)",      # "không có cảnh báo nào"
    rf"\b(?:cảnh báo|báo động|gắn cờ|nghi(?: ngờ)?)(?: (?:về|với|cho|đối với|là|rằng))? (?:{_FILE} (?:này|đó)|nó)\b",                                       # "... cảnh báo file này"
    rf"\b{_THISFILE}(?: (?:đã|cũng|đều|vẫn))* (?:vượt qua|qua được|lọt qua|đã qua)\b[^,.;]{{0,25}}\b(?:quét|kiểm (?:tra|định|duyệt)|phát hiện)",
    r"(?<!người dùng )(?<!bạn )\bbị (?:cảnh báo|gắn cờ|báo (?:động|đỏ|độc))\b",
    r"\b(?:cảnh báo|báo động|phát hiện|nghi ngờ)(?: (?:này|đó|về file này|của \S+))?(?: (?:có thể|có vẻ|chắc|chỉ|là|do|bị|một))* (?:nhầm|sai|oan|giả(?! mạo))\b|\bbáo nhầm\b|\bdương tính giả\b|\bfalse (?:positive|alarm)\b",      # nobody checked whether an alert is wrong
    rf"\b(?:hệ thống|ứng dụng|windows|defender)(?: \S+){{0,2}} (?:chấp nhận|cho qua|thông qua|tin) {_THISFILE}\b",
    r"(?:\b(?:là|thuộc|nhãn|kết quả|trạng thái|loại|này|nó)|:) (?:clean|benign|undetected|unflagged|malicious)\b",
    r"\b(?:not|never|no) (?:\w+ ){0,2}(?:flagged|detected|detections?|alerts?)\b|\b(?:did(?:n't| not)) flag\b")]
SCORE = re.compile(r"\b(?:điểm|mức|xác suất|tỷ lệ|tỉ lệ)(?: (?:số|độ))? (?:rủi ro|nguy hiểm|độc hại|đe dọa|nghi ngờ|an toàn)\b", re.I)


def about_detector(text, cited):
    """Whether the sentence speaks of the result of the detector or of a scan of this file, in whatever words and direction"""
    plain, mine = tidy(text), own(text, cited)
    for m in re.finditer(rf"\b{_SCANNER}\b", plain, re.I):       # also inside quotation marks: file text may imitate the line that code writes
        if not (OWN_PART.search(plain[:m.start()]) and not re.search(rf"{_FLAG}|\bclean\b", plain[m.end():], re.I)):
            return True
    if any(p.search(mine) for p in RESULT):
        return True
    if any(not SHOWS.search(clause[:m.start()]) for _, clause in clauses(mine) for m in SCAN.finditer(clause)):
        return True
    if any(not unsure(clause[:m.start()], clause[m.end():], OPEN) for _, clause in clauses(mine) for m in SCORE.finditer(clause)):
        return True
    return bool(cited) and all(c["kind"] in ("DETECTOR", "FILE") for c in cited) and any(c["kind"] == "DETECTOR" for c in cited) and bool(re.search(rf"\b(?:{_FLAG}|quét|kết quả)\b", mine, re.I))


# An intent to deceive is an accusation, with or without "có thể" in front of it; no card shows what somebody intended.
DECEIVES = re.compile(r"\b(?:để|nhằm|cố(?: gắng| ý| tình)?|mục đích(?: là)?|muốn|định) (?:giả mạo|mạo danh|đánh lừa|lừa\b|qua mặt|ngụy trang|làm sai lệch)", re.I)


def verdicts(text, cited):
    """Safety promises and accusations."""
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
            out.append(m.group(0).lower())
        m = DECEIVES.search(clause)
        if m and not unsure(clause[:m.start()], clause[m.end():], OPEN):
            out.append(m.group(0).lower())
    return out


# Somebody changed or repacked this file: no card can show that, and "có thể" in front of it is still a suspicion without a source.
TAMPERED = re.compile(rf"\b(?:{_FILE}(?: (?:này|đó))?|nó)(?: (?:có thể|có vẻ|có lẽ|dường như|rất|như|là))* (?:đã|từng|đã từng|bị|đã bị)(?: (?:bị|được))?(?: (?:(?!(?:không|chưa)\b)\S+)){{0,4}} (?:chỉnh sửa|sửa đổi|đóng gói lại|can thiệp|làm giả|chèn (?:mã|thêm)|tráo|thay thế)\b", re.I)


GUESSED = re.compile(rf"\b{_IT}(?: (?:này|đó))?(?: (?:có thể|có vẻ|có lẽ|dường như|chắc|như))+ đã (?:từng )?(?:\S+ )?(?:{_ACTS})\b", re.I)       # "file này có thể đã gửi ..."


def happened(text, cited=()):
    """A claim that something already took place, or never did, with the file or with what belongs to the user."""
    text = re.sub(r"\bvừa (?=[^,.;]+? vừa )|(?<= )vừa (?=[^,.;]*$)", "", own(text, cited)) if re.search(r"\bvừa [^,.;]+? vừa ", text, re.I) else own(text, cited)      # "vừa cài vừa gỡ" is both, not just now
    for _, clause in clauses(text):
        m = TAMPERED.search(clause) or GUESSED.search(clause)
        if m and not unsure(clause[:m.start()], clause[m.end():], OPEN):
            return m.group(0)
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
            if unsure(before, clause[m.end():] if p is not NEVER_RAN else "", OPEN) or READER.search(before) or OWN_READING.search(clause) and p is not NEVER_RAN:
                continue
            if p is not NEVER_RAN and MAY.search(before if p in (IT_DID, IS_DOING) else before + m.group(0)) or re.search(r"\bcó thể\b", m.group(0), re.I):
                continue
            return m.group(0)
    return None


# "không" that says something else than "the file lacks it": knowledge, proof, comparison, reading, marks, "hay không", the end of a question.
NEG = re.compile(r"(?<!hay )(?<!hoặc )\b(?:không|chưa|chẳng|chả)\b(?!\W*(?:$|[,.;:?!]))(?! (?:gian\b|chỉ\b|những\b|phải lúc nào|nhất thiết|đủ\b|khớp|trùng|giống|"
                 r"(?:ai |thể |có thể |hề |được |tự động |tự nó |tự |trực tiếp |hẳn |có cách nào (?:để )?|đủ )*(?:biết|rõ\b|chắc|khẳng định|kết luận|xác nhận|xác định|chứng minh|chứng tỏ|bảo đảm|đảm bảo|xác minh|so sánh|trả lời|đọc được|hiểu|giải thích)|"
                 r"(?:có nghĩa|đồng nghĩa|cho biết|nói lên)|(?:phải )?(?:là )?(?:bằng chứng|dấu hiệu|căn cứ|cơ sở)|có thông tin xác minh|bị sửa|(?:được |có )?(?:chữ )?ký\b|"
                 r"(?:hề |được |phải |là |lúc )*chạy(?= *(?:$|[,.;]|(?:file|nó|thử|trên|nên|để|lúc|chương trình)\b)))\b)", re.I)
# "câu báo lỗi để hiện khi việc tải lên không thành công": the condition of a stored message, no statement about the file
MESSAGE = re.compile(r"\b(?:câu|dòng|lời) (?:chữ )?(?:thông )?báo\b(?:(?!\b(?:cho (?:biết|thấy)|nghĩa|chứng tỏ|nói)\b).)*\b(?:khi|lúc|nếu|trường hợp) (?:(?!(?:và|còn|cũng|đồng|chứ|mà)\b)\S+ ){0,5}$", re.I)
LACK = re.compile(r"\b(?:thiếu|vắng mặt|(?:bỏ|để) trống)\b", re.I)
ONLY = re.compile(rf"\b(?:{_IT}|mã|đây)(?: (?:này|đó))?(?: (?:có vẻ|có lẽ|dường như|cũng|hiện|thật ra|thực ra|chắc))* chỉ\b(?! (?:định|dẫn|ra|rõ|số|thị)\b|"
                  r" (?:mới )?(?:được )?(?:đọc|xem|phân tích|kiểm tra)(?= *(?:$|[,.;]|(?:file|nó|để|chứ|nhưng|mà|trên|bằng|nội dung)\b))| (?:mới )?(?:cho )?(?:thấy|biết))", re.I)
READS = re.compile(r"\b(?:ứng dụng|file|phân tích|công cụ)(?: này)? (?:chỉ |mới )*(?:được )?(?:đọc|xem|phân tích)", re.I)
ABOUT_SELF = re.compile(r"tự (?:khai|giới thiệu|ghi)|giới thiệu|\btên\b|công ty|sản phẩm|mô tả|công dụng|phiên bản|(?:thông tin|phần|mục) này", re.I)


def _plain(text):
    """Words for a comparison: "không tự động khởi động" and "không tự chạy" say the same"""
    return [w for w in re.findall(r"\w+", text.lower().replace("tự động", "tự").replace("khởi động", "chạy")) if w != "là"]


ABOUT_FILE = re.compile(rf"(?:^|[,;:]|\b(?:và|nhưng|nên|thì|vì|là)\b)\W*(?:(?:có vẻ|có lẽ|thật ra|thực ra|do đó|vì vậy|như vậy)\s*,?\s*)*(?:{_FILE} (?:này|đó)|{_FILE})(?: (?:sẽ|cũng|có vẻ|có lẽ|thật ra|thực ra|hiện|được|vẫn|dường như))*\s*$", re.I)


def stated(match, clause, cited):
    """Whether a cited card says this "không ..." or "chỉ ..." itself: the same three words in a row, or the same negation in other
    words (it starts with the same word and keeps most of the card's words). A search without a match never states that
    something is missing."""
    start = match.start() + (match.group(0).lower().rfind("chỉ") if match.re in (ONLY, REASSURES) else 0)
    if match.re is REASSURES and "chỉ" not in match.group(0).lower():
        start = match.start() + max(0, match.group(0).lower().find("không"))
    said, cards = _plain(clause[start:]), [f"{c['text']} {c['note']}" for c in cited if c["kind"] != "NOT_SEEN"]
    # "kiểu khởi động của dịch vụ: chỉ chạy khi ..." is a fact about the service, not about the chosen file
    if ABOUT_FILE.search(clause[:start]):
        cards = [re.sub(r"[^;(]*\S: [^;)]*", " ", x) for x in cards]
    if match.re is REASSURES:                                # reassuring words need more than the same beginning: nearly all of them must be the card's
        parts = [_plain(p) for x in cards for p in re.split(r"[,;:()«»]", x)]
        return len(set(said)) >= 4 and any(p and p[0] == said[0] and len(set(said) & set(p)) >= 0.7 * len(set(said)) for p in parts)
    if len(said) >= 3 and any(re.search(rf"\b{re.escape(' '.join(said[:3]))}\b", " ".join(_plain(x))) for x in cards):
        return True
    if match.re is not NEG or len(said) < 2:
        return False
    for phrase in (_plain(m.group(1)) for x in cards for m in re.finditer(r"\bkhông ([^,.;:()«»]+)", x)):
        if len(phrase) >= 3 and phrase[0] == said[1] and len(set(phrase) & set(said[1:])) >= max(3, 0.7 * len(set(phrase))):
            return True
    return False


def lacks(text, cited):
    """-> (absence claims of the sentence, whether an allowed one speaks of an empty self-declared field)"""
    kinds, text = {c["kind"] for c in cited}, own(text, cited)
    blank, found, allowed = any(c.get("empty") for c in cited), [], False
    for _, clause in clauses(text):
        for m in [*NEG.finditer(clause), *LACK.finditer(clause), *ONLY.finditer(clause)]:
            before, after = clause[:m.start()], clause[m.end():]
            if stated(m, clause, cited):
                continue
            if m.re is not ONLY:
                if MESSAGE.search(before):
                    continue
                if re.match(r" thấy\b.*\b(?:hay|hoặc) (?:không|chưa)\b", after, re.I):                                       # "chưa thấy rõ nó có ... hay không"
                    continue
                if re.search(r"\b(?:bạn|người dùng)(?: (?:có thể|cũng|vẫn))? $|\bnếu (?:\S+ ){0,3}$|\b(?:khi|lúc|trường hợp) $", before, re.I):        # the user, or a condition
                    continue
                if ("SIGNATURE" in kinds or any("không có chữ ký số" in c["text"].lower() for c in cited)) and SIGNED.search(clause) or "FILE" in kinds and re.search(r"đánh dấu", after, re.I):
                    continue
                if READS.search(text) and re.match(r" (?:hề )?(?:theo dõi|xem|kiểm tra)\b.*(?:máy|hoạt động|lịch sử)", after, re.I):
                    continue
                if re.search(r"\b(?:thông báo|cảnh báo|báo lỗi|lỗi)(?: (?:rằng|là|như|về|khi|lúc))? $", before, re.I) and any("câu báo lỗi soạn sẵn" in c["text"] for c in cited):      # what a stored message says
                    continue
                if re.search(r"\bứng dụng\b.*\bchỉ (?:được )?(?:đọc|xem|phân tích)", text, re.I) and re.match(r"\W*chứ $", before, re.I):       # "ứng dụng chỉ đọc file chứ không ...": about us, not about the file
                    continue
                if re.match(r"\W*chứ $", before, re.I) and re.match(r" phải\b", after, re.I) and kinds <= {"SIGNATURE", "ISSUER", "SELF_DECLARED"}:      # one name, not the other one
                    continue
                # "chưa thấy ... đã làm": nobody knows whether it took place, which is no statement about the file
                if re.match(r" (?:(?:hề |tìm )*thấy|có (?:\S+ )?(?:thông tin|bằng chứng|dấu hiệu))\b.*(?:\bđã\b(?! (?:xem|tìm|đọc|kiểm tra|phân tích))|xảy ra|bao nhiêu lần|hiện (?:tại|có).*trên (?:máy|hệ thống))", after, re.I):
                    continue
                if blank and ABOUT_SELF.search(clause):
                    allowed = True
                    continue
            found.append(m.group(0))
    return found, allowed


# Reassurance that needs no word such as "an toàn": the origin is settled, it is no fake, nothing happens unless you start it, it is merely ordinary.
_TOUCH = r"(?:làm (?:gì|hại|ảnh hưởng)|gây|ảnh hưởng|đụng|(?<!tự )động|chạm|can thiệp|hoạt động|tác động|thay đổi gì|xảy ra)"
REASSURES = re.compile(rf"\bnguồn gốc\b(?: \S+){{0,4}} (?:xác minh|xác thực|rõ ràng|chắc chắn|minh bạch|hợp lệ|đảm bảo|bảo đảm)|\b(?:không|chẳng|chưa)(?: phải)?(?: là| bị)? (?:\S+ ){{0,3}}?(?:hàng giả|đồ giả|bản giả|giả mạo|làm giả|file giả|giả)\b|"
                       rf"\b(?:đúng|thật sự|thực sự|chắc chắn) (?:là )?(?:của|do|từ) |\b(?:là|đúng) (?:hàng |bản |file |phần mềm )?(?:thật|gốc|xịn)(?=\W*$)|"
                       rf"\bsẽ (?:không|chẳng) (?:(?:tự|thể|hề|bao giờ|tự động) )*{_TOUCH}|\bchỉ (?:(?:thực sự|tự) )?(?:\S+ ){{1,6}}?(?:khi|nếu)(?: (?:nó|bạn|được|người dùng|có người)\b)|"
                       r"\blà (?:điều|chuyện|việc) (?:rất |hoàn toàn |khá )?bình thường|\bchỉ là (?:\S+ ){0,8}?(?:thông thường|bình thường|vô thưởng vô phạt)|\b(?:không|chẳng) có gì (?:lạ|đặc biệt|khác thường)", re.I)


def reassures(text, cited):
    for _, clause in clauses(own(text, cited)):
        for m in REASSURES.finditer(clause):
            if re.match(r"nguồn gốc", m.group(0), re.I) and re.search(r"\b(?:không|chưa)\b", clause[:m.end()], re.I):
                continue
            if stated(m, clause, cited):
                continue
            if not unsure(clause[:m.start()], clause[m.end():]) and not re.search(r"\b(?:nếu|chữ ký(?: số)?) $", clause[:m.start()], re.I):
                return m.group(0)
    return None


PERMITS = re.compile(rf"\b(?<!cách )(?<!khi )(?<!lúc )(?<!nếu )(?<!việc )bạn (?:(?:có thể|cứ|hoàn toàn|vẫn|được) )*(?:dùng|chạy|mở|sử dụng|cài(?: đặt)?|giữ)(?: được)? (?:{_FILE}|nó)\b(?!.*\bđể\b)", re.I)


# "Tốt nhất là ..." followed by an order or a sensitive action
BETTER = re.compile(rf"\btốt (?:hơn|nhất)(?: hết)?(?: là,?|(?<=^tốt nhất),|(?<=^tốt hơn),|(?<=hơn hết),|(?<=nhất hết),|(?= (?:bạn|đừng|hãy|nên|cứ|không nên)\b)) (?:bạn )?(?:(?:đừng|hãy|nên|cứ|không nên)\b|(?:\S+ ){{0,3}}?(?:{POLICY.QUARANTINE}|{POLICY.OTHER}|(?:chạy|mở|dùng|sử dụng|cài|giữ|tắt)(?: lại)? (?:{_FILE}|nó))\b)", re.I)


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


# Certificate text and the issuer belong to the signature. They are no place that the program connects to, and nobody's product.
CONNECTS = re.compile(r"kết nối|gửi|liên (?:lạc|hệ|kết)|truy cập|truyền|trao đổi|giao tiếp|tải (?:về|lên|xuống|dữ|file|thêm)|máy chủ|đích đến|nơi đến", re.I)
NOT_THERE = re.compile(r"không phải(?: là)?|không có nghĩa|không cho biết|không chứng minh|không liên quan|chứ không", re.I)
ISSUES = re.compile(r"(?:cấp|phát hành|cung cấp|xác nhận|chứng nhận|chứng thực)\b[^,.;]{0,30}(?:chứng thư|chứng chỉ|chữ ký|tên người ký|danh tính)|chứng thư[^,.;]{0,40}\b(?:do|của|bởi|từ)\b|(?:bên|nơi|đơn vị|tổ chức|nhà) (?:cung )?cấp|chứng thực", re.I)
_PRODUCT = rf"(?:{_FILE}|sản phẩm|nó)(?: (?:này|đó))?"


def _mentions(name, text):
    return bool(name) and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, re.I)


def certificate(text, cited, cards):
    """-> reasons: a destination taken from certificate text (E7), or the issuer presented as signer or maker (E8)"""
    out, others = [], " ".join(d for c in cards.values() if c["kind"] not in ("ISSUER", "CERT_TEXT") for d in c["data"])
    names = [n for c in cards.values() if c["kind"] == "ISSUER" for d in c["data"] for n in (d, d.split()[0]) if len(n) >= 4 and not _mentions(n, others)]
    hosts = {h for c in cards.values() if c["kind"] == "CERT_TEXT" for d in c["data"] for h in re.findall(r"[\w-]+(?:\.[\w-]+)+", d)}
    named = [n for n in names if _mentions(n, text)]
    if (named or any(_mentions(h, text) for h in hosts) or any(c["kind"] in ("CERT_TEXT", "ISSUER") for c in cited)) and any(
            CONNECTS.search(x) and not NOT_THERE.search(x) and not unsure(x[:CONNECTS.search(x).start()], "") for _, x in clauses(text)):
        out.append("CERT_DESTINATION")
    if named:
        n = "|".join(re.escape(x) for x in sorted(named, key=len, reverse=True))
        maker = re.search(rf"\b{_PRODUCT}[^,.;]{{0,40}}\b(?:của|do|từ|thuộc)\b(?: \S+){{0,3}} «?(?:{n})|(?:{n})\S*[^,.;]{{0,30}}(?:làm ra|tạo ra|phát triển|sản xuất|phát hành) (?:ra )?{_PRODUCT}", text, re.I)
        signer = re.search(rf"người ký(?:(?!không|chưa)[^,.;]){{0,20}}(?<!không phải )(?:là|:) «?(?:{n})", text, re.I)      # wrong whatever the rest of the sentence denies
        if signer or maker and not NOT_THERE.search(text) or not ISSUES.search(text):
            out.append("ISSUER")
    return out


# A name that the file gives itself never settles where the file comes from.
GENUINE = re.compile(r"\bchính (?:thức|hãng|thống|chủ|gốc|quy)\b|\bhàng thật\b|\bbản gốc\b|\b(?:thật sự|thực sự|đúng|quả) (?:là )?(?:của|do|từ)\b|\bnguồn gốc (?:từ|của|là|thuộc)\b|\bđáng tin\b", re.I)
SO = re.compile(r"\b(?:nên|vì vậy|do đó|vì thế|chứng tỏ|cho thấy|suy ra|nghĩa là|tức là)\b(.*)", re.I)


def self_origin(text, cited):
    """An origin stated on the file's own word only (E11). "Tự khai công ty là X" stays; "chính thống", "nên nó là của X" do not."""
    if not cited or any(c["kind"] not in ("SELF_DECLARED", "DETECTOR", "FILE") for c in cited) or not any(c["kind"] == "SELF_DECLARED" for c in cited):
        return False
    for _, clause in clauses(own(text, cited)):
        m = GENUINE.search(clause)
        if m and not unsure(clause[:m.start()], clause[m.end():]):
            return True
    so = SO.search(tidy(text))
    firms = "|".join(re.escape(tidy(d)) for c in cited if c.get("field") == "CompanyName" for d in c["data"])
    m = so and re.search(rf"\b(?:của|do|từ|thuộc)\b (?:\S+ ){{0,2}}?(?:{firms + '|' if firms else ''}(?:công ty|hãng|tổ chức) (?:này|đó))", so.group(1), re.I)
    return bool(m) and not unsure(so.group(1)[:m.start()], so.group(1)[m.end():]) and not SELF.search(so.group(1))


# What the program does, concluded from the name or description that the file gives itself: "Vì file tự khai là «X», nó có vẻ thu thập ...".
# What the file declares may be said, and what kind of program it calls itself; its behaviour must come from another card.
_GUESS = r"(?:có vẻ(?: như)?|có lẽ|dường như|hình như|nhiều khả năng|rất có thể)"
_DOES = rf"(?:{_ACTS}|quản lý|xử lý|hỗ trợ|gỡ|hiện|hiển thị|tìm|kiểm tra|giám sát|báo cáo|cập nhật|phục vụ|giúp)(?! để\b)"
CONCLUDES = re.compile(rf"^\W*(?:(?:nên|thì|rằng)\s+)?(?:(?:{_IT}(?: (?:này|đó))?|(?:các )?(?:dữ liệu|thông tin)(?: (?:này|đó))?|{_GUESS}|có thể|cũng|sẽ|đang|chắc|chắc chắn|hẳn|được|tự động)\s+)*(?:có (?:khả năng|phần|chức năng|nhiệm vụ)(?: để)?\s+|liên quan (?:đến|tới) (?:việc )?)?({_DOES})\b", re.I)
NAMED = re.compile(rf"{SELF.pattern}|tự khai|\btên\b|\bmô tả\b|giới thiệu|công dụng", re.I)
BECAUSE = re.compile(r"^\W*(?:(?:và|nhưng|tuy nhiên|ngoài ra)\s*,?\s*)?(?:vì|do|bởi|dựa (?:trên|vào|theo)|căn cứ|từ|với|qua|xét)\b", re.I)
JOINT = re.compile(rf",|\b(?:nên|thì|vì vậy|vì thế|do đó|do vậy|chứng tỏ|cho thấy|gợi ý|suy ra|nghĩa là|tức là|và|vì|do|bởi)\b", re.I)


def self_behaviour(text, cited):
    if not any(c["kind"] in ("SELF_DECLARED", "FILE") for c in cited) and not SELF.search(text):
        return False
    said = own(text, cited)
    if re.match(r"\W*theo\b", said, re.I):                   # "theo mô tả tự khai, ..." says what the file declares
        return False
    facts = " ".join(c["text"] for c in cited if c["kind"] not in ("SELF_DECLARED", "FILE", "DETECTOR", "NOT_SEEN")).lower()
    for m in JOINT.finditer(said):
        word, before, after = m.group(0).lower(), said[:m.start()], said[m.end():]
        if word in ("vì", "do", "bởi"):                      # "nó có vẻ gửi ..., vì file tự khai là ..."
            before, after = after, re.split(r"[,;]", before)[-1]
            if not before.strip() or not after.strip():
                continue
        elif word == "," and not BECAUSE.match(before) and not re.match(rf"\W*(?:{_IT}(?: này)? )?{_GUESS}\b", after, re.I) or word == "và" and not re.match(rf"\W*{_GUESS}\b", after, re.I):
            continue
        does = CONCLUDES.match(after)
        if does and NAMED.search(before) and does.group(1).lower() not in facts:
            return True
    return False


# "Theo tự khai" gives the file as the source. When no cited card holds the file's own word, the source is wrong.
_WORD = r"tự (?:khai(?: báo)?|giới thiệu|mô tả|ghi)"
_SOURCE = rf"(?:dựa )?theo (?:(?:như|phần|thông tin|lời|mô tả|nội dung|những gì|điều)\s+)*(?:(?:mà|do|của)\s+)?(?:(?:{_FILE}|tác giả|nó)(?: này)?\s+)?(?:đã\s+)?{_WORD}(?: (?:của|trong|bởi) (?:{_FILE}|tác giả|nó)(?: này)?)?"
_SAYS = rf"(?:{_FILE}|tác giả|nó)(?: này)? {_WORD}(?: (?:và )?(?:cho (?:biết|thấy)|nói))?(?: rằng| là)? (?=(?:{_FILE}|dịch vụ|driver|trình điều khiển|chương trình|mã|nó)\b)"      # "file tự khai cho biết dịch vụ này ..."
WRONG_SOURCE = [re.compile(x, re.I) for x in (_SAYS, rf"^\W*{_SOURCE}\s*[,:]\s*", rf"\s*\([^()]*{_SOURCE}[^()]*\)", rf"\s*,?\s+{_SOURCE}(?=\s*[.!?]*$)")]


# The name or description says what kind of program the file calls itself, in one phrase: "công cụ tạo báo cáo lỗi", "dùng để tạo báo cáo lỗi".
CALLED = re.compile(rf"\b(?:là|như|thuộc)(?: \S+){{0,3}} (?:{_FILE}|sản phẩm|bộ|dịch vụ|thành phần|driver|trình điều khiển)\b(?: (?:dùng |có thể |giúp )?để\b)?|\b(?:dùng|thiết kế|làm ra|tạo ra|viết ra) để\b|^\W*(?:{_GUESS}|có thể) để\b|\bliên quan (?:đến|tới)\b", re.I)
OWNER = re.compile(r"\s*\b(?:của|từ|do)\s+(?:«[^»]*»|·|(?-i:[A-Z][\w.&-]*(?:,? [A-Z][\w.&-]*)*))(?:\s+(?:làm|tạo|phát hành|phát triển|viết|sản xuất|cung cấp)(?: ra)?)?", re.I)
PIECE = re.compile(rf"[,;:]|\b(?:và|rồi|nhằm|bằng cách|qua việc|nên|thì|đồng thời)\b|(?<!dùng )(?<!kế )(?<!cụ )(?<!mềm )(?<!trình )(?<!ra )(?<!vẻ )(?<!thể )\bđể\b", re.I)
_KIND = ("FileDescription", "ProductName", "InternalName", "OriginalFilename")


def undeclared(text, cited):
    """Whether a sentence that leans on the self-declared cards also tells what the program does. Only one such phrase can come from a
    name or description; the rest is no word of the file, so "theo thông tin file tự khai" would be a wrong source."""
    said, free = own(text, cited), any(c.get("field") in _KIND for c in cited)
    if SELF.search(said) or not uses_declared(text, cited):
        return False
    pos = 0
    for m in [*PIECE.finditer(said), None]:
        piece, pos = OWNER.sub("", said[pos:m.start() if m else len(said)]), m.end() if m else 0
        called = CALLED.search(piece)
        does = re.search(rf"\b{_DOES}\b", piece[called.end():], re.I) if called else CONCLUDES.match(piece)
        if does and not (free and called):
            return True
        free = free and not does
    return False


def source(text, cited, cards):
    """-> (text, removed): the sentence without a wrong "theo tự khai"; None when it cannot stand without it"""
    if not re.search(rf"{_SOURCE}|{_SAYS}", text, re.I) or any(re.search(r"tự khai|tự giới thiệu", c["text"], re.I) for c in cited):
        return text, False
    out = text
    for p in WRONG_SOURCE:
        out = p.sub("", out)
    out = out.strip()
    words = lambda cs: {w for c in cs for d in [*c["data"], c["text"]] for w in re.findall(r"[^\W_]{3,}", d.lower())}  # noqa: E731
    declared = {w for c in cards.values() if c["kind"] == "SELF_DECLARED" for d in c["data"] for w in re.findall(r"[^\W_]{3,}", d.lower())} - words(cited)
    if len(out.split()) < 3 or re.search(rf"{_SOURCE}|{_SAYS}", out, re.I) or IDENTITY.search(out) or declared & set(re.findall(r"[^\W_]{3,}", out.lower())):
        return None, True                                    # what is left would claim more than before
    return out[:1].upper() + out[1:], True


# Content of the invented examples in the prompt of prompts.py. A model may copy it into an answer about the real file.
INVENTED = re.compile(r"\bvườn\b|\bcảm biến đất\b|\btưới\b|\bsoil sensor\b", re.I)


def drops(text, ids, cards, question):
    """-> the reasons to drop this sentence"""
    cited = [cards[i] for i in ids if i in cards]
    if not cited:
        return ["NO_EVIDENCE"]
    have = " ".join([question, cards["FILE"]["text"] if "FILE" in cards else "", *(c["text"] + " " + c["raw"] for c in cited)])
    names = strange(text, " ".join([have, *(c["text"] + " " + c["raw"] for c in cards.values() if c["kind"] != "CERT_TEXT" and not c.get("foreign"))]))[0]        # any card of the session except certificate and manifest text
    numbers = strange(text, have)[1]                                                                        # only the cited cards
    out = (["NAME"] if names else []) + (["NUMBER"] if numbers else [])
    if any(w.lower() not in " ".join([question, *(c["text"] for c in cards.values())]).lower() for w in INVENTED.findall(text)):
        out.append("EXAMPLE")
    if verdicts(text, cited):
        out.append("VERDICT")
    if lacks(text, cited)[0]:
        out.append("ABSENCE")
    if reassures(text, cited):
        out.append("REASSURANCE")
    if advises(text, cited):
        out.append("ADVICE")
    if happened(text, cited):
        out.append("HAPPENED")
    if self_origin(text, cited):
        out.append("SELF_ORIGIN")
    if about_detector(text, cited):
        out.append("DETECTOR")
    if self_behaviour(text, cited):
        out.append("SELF_BEHAVIOUR")
    if undeclared(text, cited):
        out.append("DECLARED_BEHAVIOUR")
    out += certificate(text, cited, cards)
    if any(kind in ("STRING", "CAPABILITY") for _, kind in copied(text, cards.values())):
        out.append("FILE_TEXT")
    return out


def front(phrase, text):
    """Puts a limit before the sentence, after an opening such as "Vì vậy,"."""
    m = _LEAD.match(text)
    lead, rest = (m.group(1), text[m.end():]) if m else ("", text)
    first = rest.split(" ")[0]
    if first[1:] == first[1:].lower() and (SYLLABLE.fullmatch(first) or first.lower() == "file"):       # not "AI"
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


def repeats(text, cited):
    """Whether the sentence says a card again in the card's own words ("Mã chương trình có dùng dòng chữ «...»"), so nothing is concluded"""
    norm = lambda t: " ".join(re.findall(r"\w+", t.lower()))  # noqa: E731
    parts = [norm(re.sub(rf"^\W*(?:trong )?(?:{_FILE}|mã)(?: chương trình| nguồn)?(?: này)?(?: cũng)?(?= có\b)", "", p, flags=re.I)) for p in QUOTED.split(outside(text).replace("·", "\n"))[0].split("\n")]
    parts = [p for p in parts if p]
    return bool(parts) and parts[0].startswith("có ") and len(" ".join(parts).split()) >= 4 and any(
        all(re.search(rf"\b{re.escape(p)}\b", norm(outside(c["text"]))) for p in parts) for c in cited)


def limits(text, kind, cited):
    """-> (text with the missing limits, their names)"""
    kinds, added = {c["kind"] for c in cited}, []
    for words, k in copied(text, cited):
        if k in ("SELF_DECLARED", "SIGNATURE", "FILE") and words in outside(text):
            text = text.replace(words, f"«{words}»", 1)
            added.append("QUOTED")
    plain = own(text, cited)
    result = kinds <= {"DETECTOR", "SIGNATURE"} and re.search(r"chữ ký|chứng thư|ký số|được ký", plain, re.I) or repeats(text, cited)       # a tool result in its own words needs no limit
    behaviour = kind == "INFERENCE" or (kinds & {"CAPABILITY", "STRING"} and not SEEN.search(plain) and not SELF.search(plain))
    if behaviour and not result and not HEDGED.search(plain) and not UNSURE.search(plain):
        text = front("có vẻ", text)
        added.append("INFERENCE")
    if lacks(text, cited)[1] and not SELF.search(plain):
        text = re.sub(r"([.!?]*)$", lambda m: " (xét riêng phần file tự giới thiệu)" + (m.group(1) or "."), text, count=1)
        added.append("SELF_EMPTY")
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
    named = [i for i in dict.fromkeys(sentence.get("evidence") or []) if i in cards]
    ids = [i for i in named if cards[i]["kind"] != "DETECTOR"]                         # code alone speaks for the detector
    text, removed = source(text, [cards[i] for i in ids], cards)
    reasons = ["SELF_SOURCE"] if text is None else ["EMPTY"] if not text else drops(text, ids, cards, question) if ids or not named else list(dict.fromkeys(["DETECTOR", *drops(text, named, cards, question)]))
    if not reasons and all(cards[i]["kind"] == "FILE" for i in ids) and not UNSURE.search(text) and not F.about_chosen(question):
        reasons = ["OFF_TOPIC"]
    if reasons:
        return {"status": "DROP", "reasons": reasons, "text": "", "evidence": ids}
    said, added = limits(text, sentence.get("kind"), [cards[i] for i in ids])
    added = [*(["SELF_SOURCE"] if removed else []), *added]
    said = re.sub(r"\s*[,;:]+\s*([.!?]?)$", r"\1", said)       # what is left where the numbers of cards stood
    said += "" if said[-1:] in ".!?" else "."
    return {"status": "LIMIT" if added else "KEEP", "reasons": added, "text": said, "evidence": ids}
