"""TASK 26 v2.1: the sentence check for wording by the SLM (`plain-v1`). NOT USED by the chat: it failed the offline gate.

Kept with gate.py so that the result can be repeated. The rules are unchanged since the first and only version that was run.
Known fault, left as it was: MARKED ignores case, so it also matches plain i, k and s, and LANGUAGE hardly ever fires.
Repairing it could only drop more sentences.
"""
import re

import facts as F
import policy_text as POLICY

VERSION = "plain-v1"

# One syllable of written Vietnamese, with or without marks; anything else is a foreign word or a name.
_V = "aàáảãạăằắẳẵặâầấẩẫậeèéẻẽẹêềếểễệiìíỉĩịoòóỏõọôồốổỗộơờớởỡợuùúủũụưừứửữựyỳýỷỹỵ"
SYLLABLE = re.compile(rf"(?:ngh|ng|nh|ch|gh|gi|kh|ph|qu|th|tr|[bcdđghklmnpqrstvx])?[{_V}]{{1,3}}(?:ch|ng|nh|[cmnpt])?", re.I)
WORD = re.compile(r"[^\W_][\w.\-\\/:%]*[^\W_]|[^\W_]")
COMMON = {"file", "windows"}                       # words the application itself always uses
CJK = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
MARKED = re.compile(r"[à-ỹđ]", re.I)

NEGATION = re.compile(r"\b(?:không|chưa|chẳng|chả|đừng|thiếu|ngoại trừ)\b(?! gian\b)", re.I)
ONLY = re.compile(r"(?<!địa )\bchỉ\b(?! (?:mục|định|số|dẫn|báo)\b)|\b(?:duy nhất|toàn bộ|hoàn toàn|tất cả|luôn luôn)\b", re.I)
PAST = re.compile(r"\b(?:đã|từng|vừa mới|đang|hôm qua|lần cuối)\b", re.I)
INTENT = re.compile(r"\b(?:nhằm|mục đích|cố ý|cố tình|âm mưu|đánh cắp|ăn cắp|lấy cắp|theo dõi (?:bạn|người dùng)|che giấu|giấu|ẩn|lén|bí mật)\b", re.I)
ORIGIN = re.compile(r"\b(?:chính thức|chính hãng|xác minh|uy tín|đáng tin|hợp pháp|hợp lệ|chính chủ|phát hành)\b", re.I)
VERDICT = re.compile(r"\b(?:an toàn|độc hại|mã độc|vô hại|nguy hiểm|virus|vi rút|trojan|lừa đảo|đáng ngờ|đáng lo|sạch)\b", re.I)
ADVICE = re.compile(r"\b(?:nên|hãy|khuyên|bạn (?:có thể|cần|phải)|yên tâm|đề nghị)\b", re.I)
TOPICS = {
    "NET": r"mạng|\bweb\b|internet|máy chủ|trực tuyến|tên miền|kết nối|tải (?:về|xuống|lên)|gửi",
    "FILE": r"thư mục|ổ đĩa|(?:xóa|xoá|ghi|đọc|sao chép|di chuyển|tạo|lưu|mở)(?: \w+){0,3} (?:file|tệp|tập tin)",
    "REG": r"registry|khởi động cùng|tự (?:chạy|khởi động)",
    "PROC": r"tiến trình|(?:chương trình|phần mềm|ứng dụng) khác",
    "COMMAND": r"dòng lệnh|câu lệnh",
    "INPUT": r"bàn phím|\bphím\b|chuột",
    "CLIP": r"bộ nhớ tạm|clipboard",
    "SCREEN": r"màn hình|\bchụp",
    "AUDIO": r"thu âm|ghi âm|micro|âm thanh|camera|webcam",
    "CRED": r"mật khẩu|đăng nhập|tài khoản",
    "CRYPTO": r"mã hóa|mã hoá|giải mã|chứng thư|mã băm|chữ ký",
    "SERVICE": r"dịch vụ|chạy (?:nền|ngầm)",
    "PERSON": r"cá nhân|riêng tư|vị trí|danh bạ|của bạn",
    "UPDATE": r"cập nhật|cài đặt|gỡ bỏ",
    "MEMORY": r"bộ nhớ(?! tạm)",
    "DEVICE": r"thiết bị|máy in|trình điều khiển",
}
TOPICS = {k: re.compile(v, re.I) for k, v in TOPICS.items()}


def own(text):
    """The part of a card that the application wrote, without the quoted file text."""
    return re.sub(r"«[^»]*»", " ", text)


def foreign(text):
    """Words that are not written like Vietnamese, and Vietnamese-looking words with a capital inside a sentence."""
    out = []
    for m in WORD.finditer(text):
        w = m.group(0)
        start = not text[:m.start()].rstrip(" «\"'(").strip() or text[:m.start()].rstrip(" «\"'(")[-1:] in ".!?:"
        if not SYLLABLE.fullmatch(w) or (w[0].isupper() and not start):
            out.append(w)
    return out


def check(text, cited):
    """-> the reasons to drop this sentence; an empty list keeps it. cited: the texts of the cards it names."""
    if not cited:
        return ["NO_CARD"]
    have, mine, out = " ".join(cited), own(" ".join(cited)), []
    low = have.lower()
    if CJK.search(text) or not MARKED.search(text):
        out.append("LANGUAGE")
    if F.technical(text) or re.search(r"\w_\w|\w\(|[{};=]", text):
        out.append("TECHNICAL")
    words = {w.lower() for w in WORD.findall(have)}
    strange = [w for w in foreign(text) if w.lower() not in words and w.lower() not in COMMON]
    if any(re.search(r"\d", w) for w in strange) or any(n not in re.findall(r"\d+", have) for n in re.findall(r"\d+", text)):
        out.append("NUMBER")
    if any(not re.search(r"\d", w) for w in strange) or any(q.strip().lower() not in low for q in re.findall(r"[«\"“]([^»\"”]*)[»\"”]", text)):
        out.append("NAME")
    if any(p.search(text) and not p.search(have) for p in TOPICS.values()):
        out.append("TOPIC")
    for name, p in (("NEGATION", NEGATION), ("ONLY", ONLY), ("HAPPENED", PAST), ("INTENT", INTENT)):
        for m in p.finditer(text):                       # allowed only as the application's own words of the card, with the word after it
            phrase = re.match(r"\W*\w*", text[m.end():]).group(0)
            if (m.group(0) + phrase).lower().strip() not in mine.lower():
                out.append(name)
                break
    out += [name for name, p in (("ORIGIN", ORIGIN), ("VERDICT", VERDICT), ("ADVICE", ADVICE)) if p.search(text)]
    if "ADVICE" not in out and POLICY.advises(text):
        out.append("ADVICE")
    bare = " ".join(WORD.findall(own(text).lower()))
    for q in re.findall(r"«([^»]*)»", have):             # file text repeated as if the application said it
        w = [x.lower() for x in WORD.findall(q)]
        if any(" ".join(w[i:i + 4]) in bare for i in range(len(w) - 3)):
            out.append("UNQUOTED_FILE_TEXT")
            break
    return out
