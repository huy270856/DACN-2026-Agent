"""Arm B1: rules only. Written from the group descriptions and DEV-A, before any SLM prompt existed."""
from __future__ import annotations

import re

from sim import fold
from workflow import make_u

ABBR = {"t": "toi", "m": "ban", "mik": "minh", "mk": "minh", "mjh": "minh", "ko": "khong", "k": "khong", "hok": "khong",
        "kg": "khong", "khum": "khong", "hong": "khong", "hem": "khong", "dc": "duoc", "dk": "duoc", "vs": "voi",
        "j": "gi", "z": "vay", "v": "vay", "r": "roi", "bt": "biet", "hqua": "hom qua", "hnay": "hom nay",
        "hn": "hom nay", "trc": "truoc", "ms": "moi", "wa": "qua", "mtinh": "may tinh", "ph": "phut", "flie": "file",
        "fiel": "file", "fle": "file", "fie": "file", "fil": "file", "tep": "file", "dow": "tai", "down": "tai",
        "download": "tai", "dowload": "tai", "downlaod": "tai", "dl": "tai", "tele": "telegram", "telegam": "telegram",
        "zl": "zalo", "destop": "desktop", "dektop": "desktop", "desktp": "desktop", "chek": "check", "chech": "check",
        "ktra": "kiem tra", "kt": "kiem tra", "ktr": "kiem tra", "scan": "quet", "vius": "virus", "virut": "virus",
        "vr": "virus", "bh": "bay gio", "h": "gio", "p": "phut", "cx": "cung", "ng": "nguoi", "nhg": "nhung",
        "pm": "phan mem", "ctr": "chuong trinh", "setep": "setup", "stup": "setup", "setap": "setup",
        "intall": "install", "ap": "app", "nek": "nay", "ik": "di", "lun": "luon", "oy": "roi", "roy": "roi", "ua": "qua"}
NUM = {"mot": 1, "nhat": 1, "hai": 2, "ba": 3, "bon": 4, "tu": 4, "nam": 5, "sau": 6, "bay": 7, "tam": 8, "chin": 9,
       "muoi": 10, "muoi lam": 15, "vai": 3, "may": 5}
N = r"(\d+|mot|hai|ba|bon|nam|sau|bay|tam|chin|muoi lam|muoi|vai|may)"
FILEWORD = r"(?:file|cai|con|app|tool|game|chuong trinh|phan mem|ung dung|mod|ban|thang|bo)"
EXT = "exe|dll|msi|zip|rar|7z|doc|docx|xlsx|pptx|pdf|jpg|jpeg|png|bat|ps1|vbs|js|cmd|iso"
KIND_RULES = ((r"\bmsi\b", ["MSI"]), (r"\b(exe|file chay)\b", ["PE"]),
              (r"\b(file cai|cai dat|bo cai|phan mem|chuong trinh|ung dung|app|tool|game)\b", ["PE", "MSI"]),
              (r"\b(zip|rar|nen|7z)\b", ["ZIP"]), (r"\b(word|docx|(?<!ma )doc(?! hai)|van ban|excel|xlsx)\b", ["DOC"]),
              (r"\bpdf\b", ["PDF"]), (r"\b(anh|jpg|png|(?<!man )hinh(?! nhu)|buc hinh)\b", ["IMG"]),
              (r"\b(script|bat|ps1|vbs|cmd)\b", ["SCRIPT"]), (r"(?<!muc )\btai lieu\b", ["DOC", "PDF"]))
DIR_RULES = ((r"\b(downloads|thu muc tai|muc tai|tai xuong|trong tai)\b(?! lieu)", "Downloads"),
             (r"\b(desktop|man hinh)\b", "Desktop"), (r"\b(documents?|muc tai lieu)\b", "Documents"),
             (r"\btelegram\b", "Telegram"), (r"\bzalo\b", "Zalo"), (r"\b(temp|muc tam)\b", "Temp"))
# Loan words that are not file names.
LOAN = set("""file check quet virus chrome web website link windows win internet facebook google browser laptop
 desktop downloads documents telegram zalo temp oke please pls help app tool game exe msi zip rar pdf doc docx word excel
 jpg png bat script email mail gmail usb online offline lag update hack hacker malware trojan ransomware coin
 popup ads edge coccoc firefox admin task manager background user password pass the folder pro max iso com net""".split())
SYL = re.compile(r"^(ngh|ng|nh|gh|gi|kh|ph|qu|th|tr|ch|[bcdghklmnprstvx])?[aeiouy]{1,3}(ng|nh|ch|[cmnpt])?$")
STOP = set("""nay do kia ay cu moi vua toi minh ban la co khong gi nao tai ve hom qua trong o tu tren duoi ngoai nhan
 giup ho dum voi nhe di a thi ma nhung va hay hoac bi duoc cho xem kiem tra quet tim can phai chi thoi roi luon chua da
 dang se sang trua chieu dem khoang tam luc hoi gan day nhat dau cuoi thu nguoi gui ai sao the vay nhu hinh ten chu giong
 lay bo loai nen anh cai dat tat ca cac may het mot hai ba bon nam sau bay ngay tuan gio phut truoc con xoa cach ly
 an toan nguy hiem canh lo nham len vao ra mo chay bam xuat hien nua khac noi dung chac biet nho quen giay la
 liet ke danh sach vui long hien lam khi neu thay van de rat mat tieu bien rieng tru lai phan mem chuong trinh ung dung
 den tung dai lon ngoai kieu cung na ghe gium voi lai mat dung sang nhieu ca bat ky mac tim zum diet trai gai em sach bua goc nguon ro xuat phat xong ve ben hen tren mang di""" .split())


def norm(text: str) -> str:
    """Folded text that keeps clause marks as ' , ' and expands abbreviations."""
    parts = re.split(r"(?<!\d)[,;:!?\n]+|\.(?=\s|$)|\s[-–]\s", text)
    parts = [re.sub(r"\b(\d+)(p|ph|h)\b", r"\1 \2", fold(p)) for p in parts]
    return " , ".join(" ".join(ABBR.get(w, w) for w in p.split()) for p in parts if p)


def _n(w):
    return int(w) if w.isdigit() else NUM[w]


def _part(s):
    return ("MORNING" if re.search(r"\bsang\b", s) else "AFTERNOON" if re.search(r"\bchieu\b", s)
            else "EVENING" if re.search(r"\b(toi|dem|khuya)\b", s) else "ANY")


def times(s, now):
    """All time phrases with their position; earlier rules win over later ones on the same words."""
    out = []

    def add(rx, fn):
        for m in re.finditer(rx, s):
            if not any(a < m.end() and m.start() < b for a, b, _ in out):
                out.append((m.start(), m.end(), fn(m)))

    def T(kind, value=0, part="ANY"):
        return {"kind": kind, "value": value, "part": part}

    p = r"(?:\b(?:sang|trua|chieu|toi|dem|khuya) )?"
    add(r"\bnua (?:tieng|gio)\b", lambda m: T("LAST_MINUTES", 30))
    add(rf"\b{N} phut\b", lambda m: T("LAST_MINUTES", _n(m[1])))
    add(rf"\b{N} (?:tieng|gio)(?: ruoi)?(?= (?:truoc|nay|do|roi|qua|gan day)\b)",
        lambda m: T("LAST_HOURS", _n(m[1]) + ("ruoi" in m[0])))
    add(r"\bhon (?:mot |1 )?(?:tieng|gio)\b", lambda m: T("LAST_HOURS", 2))
    add(r"\b(?:tieng|gio) truoc\b", lambda m: T("LAST_HOURS", 1))
    add(r"\btu hom (?:qua|kia)\b(?= (?:den|toi|cho|gio)|$| ,)", lambda m: T("LAST_DAYS", 1 if "qua" in m[0] else 2))
    add(rf"{p}\bhom kia\b", lambda m: T("DAYS_AGO", 2, _part(m[0])))
    add(rf"{p}\bhom qua\b", lambda m: T("YESTERDAY", 0, _part(m[0])))
    add(r"\b(?:toi|dem|sang|chieu|khuya) qua\b", lambda m: T("YESTERDAY", 0, _part(m[0])))
    add(r"\b(?:vai|may) (?:hom|ngay|bua)\b", lambda m: T("LAST_DAYS", 7))
    add(rf"\b(khoang|tam|chung|do) {N} (?:hom|ngay|bua) (?:truoc|nay)\b", lambda m: T("LAST_DAYS", _n(m[2]) + 1))
    add(rf"{p}\b{N} (?:hom|ngay|bua) nay\b", lambda m: T("LAST_DAYS", _n(m[1])))
    add(rf"{p}\b{N} (?:hom|ngay|bua) truoc\b", lambda m: T("DAYS_AGO", _n(m[1]), _part(m[0])))
    wd = r"(?:thu (\d|hai|ba|tu|nam|sau|bay)|(chu nhat))"

    def weekday(m):
        day = 6 if m[2] else _n(m[1]) - 2
        return T("DAYS_AGO", ((now.weekday() - day) % 7) or 7)
    add(rf"\b(?:sang|chieu|toi|dem|khuya|hom|vao) {wd}\b", lambda m: {**weekday(m), "part": _part(m[0].split()[0])})
    add(rf"\b{wd} (?:tuan|vua|truoc|roi)\b|(?<=\btai ){wd}\b", lambda m: weekday(re.search(wd, m[0])))
    add(r"\btuan (?:truoc|roi)\b", lambda m: T("LAST_DAYS", 14))
    add(r"\btuan nay\b|\bgan day\b|\bdao nay\b|\b(?:hom|bua) (?:truoc|bua|no)\b", lambda m: T("LAST_DAYS", 7))
    add(r"\b(?:sang|chieu|toi|dem|khuya) nay\b", lambda m: T("TODAY", 0, _part(m[0])))
    add(r"\b(?:hoi|luc) (?:sang|chieu|toi)\b(?! hom| qua)", lambda m: T("TODAY", 0, _part(m[0])))
    add(r"(?<=\btai )(?:hoi |luc )?(?:sang|chieu)\b", lambda m: T("TODAY", 0, _part(m[0])))
    add(r"\b(?:trua nay|hom nay|sang gio|sang den gio|hoi trua|luc trua|trong ngay)\b", lambda m: T("TODAY"))
    add(r"\b(?:luc nay|hoi nay|ban nay|nay gio|khi nay|vua xong|vua nay|vua roi|moi day|moi nay)\b",
        lambda m: T("LAST_HOURS", 3))
    add(r"\b(?:vua|moi)(?= (?:\w+ ){0,2}(?:tai|cai|nhan|gui|luu)\b)|(?<=tai )(?:ve )?(?:moi|gan)\b|\bfile moi\b(?! nhat)",
        lambda m: T("LAST_HOURS", 3))
    return out


def pick_time(s, now):
    """Prefer an explicit phrase over 'vừa/mới', and the download time over the opening time."""
    good = []
    for a, b, t in times(s, now):
        before, after = s[:a].split(" , ")[-1], s[b:].split(" , ")[0]
        if re.search(r"khong phai(?: \w+){0,3} $", before):
            continue
        opened = bool(re.search(r"^ (?:\w+ ){0,2}(mo|chay|bam)\b", after))
        vague = t["kind"] == "LAST_HOURS" and t["value"] == 3 and not re.search(r"\d|\bba\b", s[a:b])
        good.append((opened, vague, a, t))
    return min(good, key=lambda x: x[:3])[3] if good else None


def kinds(s):
    out = []
    tool_word = re.search(r"\b(app|tool|phan mem|chuong trinh|ung dung)\b", s)
    for rx, ks in KIND_RULES:
        if re.search(rx, s) and not (tool_word and ks[0] in ("PDF", "DOC", "IMG", "ZIP")):
            out += ks
    if re.search(r"\bexe\b", s) and not re.search(r"\bmsi\b", s):
        out = [k for k in out if k != "MSI"]
    return list(dict.fromkeys(out))


def dirs(s):
    return [d for rx, d in DIR_RULES if re.search(rx, s)]


def names(s, raw=""):
    """Explicit file names, 'có chữ X', foreign-looking words, then words right after a file word."""
    m = re.findall(rf"[\w\-]+(?:\.[\w\-]+)*\.(?:{EXT})\b|\b[A-Za-z0-9]+_\w+\b", raw, re.I)
    if m:
        return fold(m[0])
    out = []
    m = re.search(r"\b(?:co chu|chu|ten)(?: (?:la|chu|nhu|kieu|co|hinh nhu|gan|giong|gan giong))* ((?:(?!,)\S+ ?){1,3})", s)
    if m:
        for w in m[1].split():
            if w in STOP:
                break
            out.append(w)
    tool_word = re.search(r"\b(app|tool|phan mem|chuong trinh)\b", s)
    for w in s.split():
        foreign = len(w) > 2 and re.search(r"[a-z]", w) and not SYL.match(w) and w not in LOAN and w not in STOP
        if foreign or (tool_word and w in ("pdf", "word", "excel")):
            out.append(w)
    if not out:
        for m in re.finditer(rf"\b{FILEWORD} ((?:(?!,)\S+ ?){{1,3}})", s):
            got = []
            for w in m[1].split():
                if w in LOAN and not got:
                    continue
                if w in STOP or w in LOAN:
                    break
                got.append(w)
            if got:
                out = got
                break
    return " ".join(dict.fromkeys(out))


NEG = re.compile(r"\b(?:khong phai|ngoai tru|tru|bo qua|loai tru|khong lay|dung lay|khong tinh|khong quet|dung quet|khong can|bo(?= (?:may|cac|nhung) ))"
                 r"(?: (?:la|cai|con|may|cac|file|ra|quet))* (?!ma\b)([^,]*?)(?= ma | ra\b| nhe\b| nha\b| thoi\b| nhung | chi | , |$)")
THIS = r"(?:file|cai|con|thang) (?:nay|do|ay|kia)"


def parse(text: str, ctx: dict):
    s, now, last = norm(text), ctx["now"], ctx["last_answer"]
    prior = bool(last or ctx["context_file"])

    def has(rx, t=s):
        return bool(re.search(rx, t))

    reject = bool(last) and has(rf"^(?:ua |a |o |u |uh )*khong(?: phai)? ,|\b{THIS} co\b|"
                                rf"\bkhong phai (?:la )?(?:{THIS}|no|cai|file)(?= ,|$| dau| ma)|"
                                rf"\b{THIS} (?:dau co |thi )?khong phai|\b(?:nham|sai) (?:file|roi|cai)\b")
    pos = re.sub(rf"\b{THIS} (?:thi )?khong phai\b|\bkhong phai (?:la )?{THIS}", " , ", s) if reject else s
    neg = []
    for m in list(NEG.finditer(pos)):
        if m[1].strip() and not re.fullmatch(r"nay|do|kia|ay", m[1].strip()):
            neg.append(m[1])
            pos = pos.replace(m[0], " , ")
    neg = " , ".join(neg)
    t = pick_time(pos, now)
    ks, nm = kinds(pos), names(pos, "" if neg else text)
    if nm and has(rf"\w\.({EXT})\b", text.lower()):
        ks = []                              # the extension came from a file name, not from a type filter
    src = re.search(r"\b([a-z0-9\-]+\.(?:com|net|org|vn|io|test|example|info|xyz))\b", text, re.I)
    if src:
        nm = " ".join(w for w in nm.split() if w not in fold(src[1]).split())
    idx = 0
    m = re.search(r"\b(?:cai|file|con|so|muc|dong)(?: file)? (?:thu |so )(\d+|nhat|hai|ba|tu|bon|nam|sau|bay)\b", pos)
    if m and prior:
        idx = _n(m[1])
    elif last and has(r"\b(?:cai|file|con)(?: \w+)? (?:cuoi|cu nhat|duoi cung)", pos):
        idx = -1
    elif last and has(r"\b(?:cai|file|con)(?: \w+)? (?:dau tien|dau$|dau ,|dau (?:co|thi) |moi nhat|tren cung)", pos):
        idx = 1
    wants = re.sub(r"\b(?:dung|khong|chua|khoan)(?: \w+){0,2} (?:cach ly|xoa|go)\b", " ", s)
    unknowable = has(r"\btung (?:\w+ )?(?:chay|mo|bam)|\bda (?:bi |duoc )?(?:chay|mo)(?: \w+){0,3} chua|\blo (?:mat khau|thong tin)|"
                     r"mat khau|tai khoan|\bbi (?:lo|hack)\b|danh cap|lay cap|an cap|gui (?:du lieu|thong tin)|"
                     r"\bai (?:da |len |tung )?(?:tai|gui|cai|mo|vao)\b|may (?:\w+ ){0,2}(?:co )?(?:bi )?(?:nhiem|dinh)(?: \w+){0,3} (?:chua|khong)|"
                     r"\bmay (?:\w+ ){0,3}(?:sach|an toan)|chac chan (?:an toan|sach|100)|\b100\b")
    history = has(r"\bda quet\b|lan quet|lich su|tung quet|quet (?:\w+ ){0,2}(?:truoc do|hom truoc)|dau mat|bien mat|"
                  r"mat tieu|(?:bi|da|dang) cach ly|mat dau|di dau|"
                  r"\bquet roi\b|ket qua (?:the nao|ra sao|quet)")
    symptom = has(r"\b(cham|lag|giat|nong|treo|quang cao|dao coin|popup|tu mo|tu bat|tu tat|man hinh xanh|bi sao|bi gi|bi loi|"
                  r"la lam|bat thuong)\b") and has(r"\bmay\b|quang cao|dao coin|popup")
    activity = has(r"dang chay|chay ngam|chay nen|khoi dong cung|tu khoi dong|tu chay|co chay khong|con chay")
    check = has(r"quet|kiem tra|check|virus|nguy hiem|an toan|sao khong|co sao|van de|doc hai|ma doc|co on khong")
    listing = has(r"liet ke|danh sach|(?:nhung|cac) file (?:nao|gi|moi)|co (?:nhung )?file (?:nao|gi)|file nao")
    quarantine = has(r"\b(cach ly|xoa|go bo|xu ly|chan)\b", wants) and not history
    ds, nds, nks = dirs(pos), dirs(neg), kinds(neg)
    crit = bool(t or ks or nm or ds or src)
    correction = "REJECT" if reject else "REFINE" if ctx["previous"] and not ctx["slot"] and has(
        r"^(?:a |ay |um |khong |, )*(?:thoi|nham|khoan|doi lai)\b|\by (?:toi |minh )?la\b|\bchi (?:quet|lay|can|kiem tra|xem)\b|"
        r"\bdoi (?:lai|sang|thanh)\b|\bthay vao\b|\bthe con\b|\bcon (?:hom|sang|toi|file)\b") else "NONE"
    pointing = has(rf"\b{THIS}\b|\bno\b|\bchung\b|vua quet|vua tim")
    flagged = has(r"bi canh bao|bi do|nguy hiem nhat|bi bao|co van de$|"
                  r"\bfile nao (?:\w+ ){0,2}(?:nguy hiem|virus|doc hai|van de|canh bao|ma doc|dang ngo)")
    previous = prior and not reject and not ctx["slot"] and (
        bool(idx) or (pointing and not nm and not ds) or (flagged and bool(last))
        or (quarantine and not crit and bool(last)))
    if correction == "REFINE" and not crit and (activity or quarantine) and last:
        previous = True
    if previous:
        correction = "NONE"
    asks_scan = has(r"\b(quet|kiem tra|check)\b")
    intent = ("QUARANTINE" if quarantine else "UNKNOWABLE" if unknowable else "HISTORY" if history else
              "ACTIVITY" if activity and not asks_scan else "LIST" if listing and (not check or has(r"\b(?:khoi|khong can|dung|chua can) (?:quet|kiem tra)")) else
              "SYMPTOM" if symptom and not has(r"\bfile\b") else "CHECK")
    if intent == "SYMPTOM" and crit and has(r"\btai\b|\bcai\b"):
        intent = "CHECK"
    if correction != "NONE" and not (check or listing or quarantine or activity):
        intent = ctx["previous"]["intent"]
    single = not has(r"\b(may|cac|nhung) (?:cai |con )?(?:file|chuong trinh|app|phan mem|tool|thu|cai|ung dung|anh)\b|"
                     r"tat ca|toan bo|file nao|deu|\b(?:hai|2|3|ba) file\b|\bhet (?:di|file|luon|may|cac|cho)|\bquet het\b")
    m = re.search(r"(?:\b(\d+|hai|ba|bon|nam) )?(?:file|cai|chuong trinh|app|phan mem)(?: \w+){0,4} (?:moi nhat|gan day nhat|gan nhat)", pos)
    newest = 0 if not m or idx else _n(m[1]) if m[1] else 1
    if t and t["kind"] == "LAST_HOURS" and t["value"] == 3 and not single:
        t = {"kind": "LAST_HOURS", "value": 16, "part": "ANY"}
    if ctx["slot"] is None and not (crit or prior or check or listing or quarantine or activity or history or
                                    unknowable or symptom or has(r"\bfile\b|\btai\b|\bcai\b")):
        return None
    return make_u(intent=intent, previous=previous, correction=correction, time=t, name=nm,
                  not_name=names(neg) if neg else "", dirs=[d for d in ds if d not in nds], not_dirs=nds,
                  kinds=[k for k in ks if k not in nks], not_kinds=nks, source=src[1] if src else "", index=idx,
                  single=single and newest < 2, newest=newest, only_flagged=flagged, then_activity=activity and intent != "ACTIVITY")
