"""HUMAN-60 situations. Participants see tables and facts, never a sample sentence.

* = the file(s) the person has in mind, x = files they do not want touched, hide = columns the person "does not remember"."""
import random
from datetime import datetime, timedelta

# distractors: name, folder, kind, source, scan
POOL = [r.split("|") for r in """ZoomInstaller.exe|Downloads|PE|zoom.test|NO_ALERT
bang_luong_t11.xlsx|Documents|DOC|-|UNSUPPORTED
IMG_4471.jpg|Zalo|IMG|zalo|UNSUPPORTED
hop_dong_thue_nha.pdf|Zalo|PDF|zalo|UNSUPPORTED
CapCut_setup.exe|Downloads|PE|capcut.test|NO_ALERT
slide_nhom3.pptx|Desktop|DOC|-|UNSUPPORTED
driver_canon_lbp.exe|Downloads|PE|canon-driver.test|NO_ALERT
nhac_nen.zip|Telegram|ZIP|telegram|UNSUPPORTED
Obsidian.msi|Downloads|MSI|obsidian.test|UNSUPPORTED
anh_ky_yeu.zip|Zalo|ZIP|zalo|UNSUPPORTED
mc_launcher.exe|Desktop|PE|choi-game.test|NO_ALERT
bao_cao_thuc_tap.docx|Documents|DOC|-|UNSUPPORTED
GifMaker.exe|Desktop|PE|gif-tools.test|ATTENTION
clean_temp.bat|Desktop|SCRIPT|-|UNSUPPORTED
Notion_Setup.exe|Downloads|PE|notion.test|NO_ALERT
de_cuong_on_tap.pdf|Downloads|PDF|lophoc.test|UNSUPPORTED
~tmp8841.exe|Temp|PE|-|NO_ALERT
wallpaper_4k.png|Downloads|IMG|hinhnen.test|UNSUPPORTED
AnyViewer.exe|Telegram|PE|telegram|NO_ALERT
hoa_don_dien.pdf|Downloads|PDF|dienluc.test|UNSUPPORTED
SteamTool.exe|Telegram|PE|telegram|ATTENTION
voice_note.m4a|Zalo|OTHER|zalo|UNSUPPORTED""".split("\n")]

F = lambda name, dir, ago, hm, source, scan, kind="PE", **kw: dict(name=name, dir=dir, ago=ago, hm=hm, source=source, scan=scan, kind=kind, **kw)
Z, TG = "zalo", "telegram"

# id: group, now, story, files (mark "*"/"x"), hide, options
S = {
# ---------------- set A
"A01": ("S01", "2026-12-23T09:20", "Bạn vừa bấm vào file ★. Trang của file đó đang mở trên màn hình.",
        [F("SubtitleEdit_vi.exe", "Downloads", 0, "08:52", "phude-viet.test", "ATTENTION", mark="*")], [], dict(context=0)),
"A02": ("S02", "2026-12-23T10:05", "Bạn thấy lo về file ★. Bạn không nhớ tên nó.",
        [F("VoiceChanger_Pro.exe", "Downloads", 1, "20:40", "am-thanh.test", "ATTENTION", mark="*"), F("lich_hoc_ky2.pdf", "Downloads", 1, "21:10", "lophoc.test", "UNSUPPORTED", "PDF")], ["name"], {}),
"A03": ("S03", "2026-12-24T15:30", "Bạn thấy lo về cả hai file ★.",
        [F("KiemTraDiem.exe", "Zalo", 0, "08:15", Z, "ATTENTION", mark="*"), F("DangKyMonHoc.exe", "Zalo", 0, "08:17", Z, "NO_ALERT", mark="*"), F("thoi_khoa_bieu.docx", "Zalo", 0, "08:20", Z, "UNSUPPORTED", "DOC"), F("UniKeyNT.exe", "Downloads", 0, "13:05", "unikey.test", "NO_ALERT")], [], {}),
"A04": ("S03", "2026-12-24T11:40", "Bạn thấy lo về các file ★. File ✕ do chính bạn làm ra, không cần đụng tới.",
        [F("PhotoFilter.exe", "Desktop", 0, "09:02", "loc-anh.test", "NO_ALERT", mark="*"), F("ColorPick.exe", "Desktop", 0, "09:10", "loc-anh.test", "ATTENTION", mark="*"), F("BaiTapCuoiKy.exe", "Desktop", 0, "10:25", "-", "NO_ALERT", mark="x")], [], {}),
"A05": ("S04", "2026-12-22T19:15", "Bạn thấy lo về file ★. Bạn chỉ nhớ một phần tên, không nhớ để ở đâu và tải lúc nào.",
        [F("bo_font_thuphap_2026.exe", "Documents", 6, "16:30", "font-chu.test", "ATTENTION", mark="*", partial="…thuphap…")], ["name", "dir", "time"], {}),
"A06": ("S04", "2026-12-22T08:45", "Bạn thấy lo về file ★. Bạn không nhớ tên và không nhớ để ở đâu.",
        [F("dl_9920x.exe", "Desktop", 3, "14:20", "fshare-link.test", "ATTENTION", mark="*")], ["name", "dir"], {}),
"A07": ("S06", "2026-12-23T16:10", "Trợ lý vừa hiện danh sách dưới đây. Bạn thấy lo về file ★ trong danh sách.",
        [F("PdfMerge.exe", "Downloads", 0, "15:20", "pdf-tien-ich.test", "NO_ALERT"), F("QuayManHinh.exe", "Downloads", 0, "11:05", "quayphim.test", "NO_ALERT"), F("TangTocMang.exe", "Downloads", 1, "19:30", "tang-toc.test", "ATTENTION", mark="*"), F("mau_cv.docx", "Downloads", 2, "10:00", "mau-cv.test", "UNSUPPORTED", "DOC")], [],
        dict(first=("Cho tôi xem các file trong thư mục Downloads.", "LIST", "Downloads"))),
"A08": ("S05", "2026-12-24T09:50", "Bạn vừa hỏi, nhưng trợ lý lại trả lời về một file khác. Thật ra bạn nghĩ tới file ★.",
        [F("TeamSpeak3.exe", "Downloads", 0, "09:12", "teamspeak.test", "NO_ALERT"), F("TeamNote.exe", "Desktop", 1, "21:45", "ghichu-nhom.test", "ATTENTION", mark="*")], [],
        dict(first=("Kiểm tra file TeamSpeak3.exe giúp tôi.", "CHECK", "TeamSpeak3.exe"))),
"A09": ("S07", "2026-12-23T21:30", "Từ lúc bạn mở file ★, máy tự bật lên nhiều cửa sổ lạ. Bạn không nhớ tên file.",
        [F("FreeSkin_Hub.exe", "Desktop", 0, "18:55", "skin-game.test", "ATTENTION", mark="*", running=True), F("anh_lop.jpg", "Zalo", 0, "19:10", Z, "UNSUPPORTED", "IMG")], ["name"], {}),
"A10": ("S08", "2026-12-24T20:00", "Bạn đã mở file ★ một lần rồi tắt đi. Bạn thắc mắc không biết giờ nó đã tắt hẳn chưa.",
        [F("RamBooster.exe", "Downloads", 4, "17:25", "tang-toc.test", "ATTENTION", mark="*", running=True, autostart=True)], [], {}),
"A11": ("S09", "2026-12-23T13:15", "Trợ lý từng kiểm tra file ★. Bây giờ bạn mở thư mục ra thì không còn thấy nó.",
        [F("CrackKey_Office.exe", "Downloads", 2, "09:40", "phan-mem-free.test", "ATTENTION", mark="*", scanned=("2", "09:50"), quarantined=True)], [], {}),
"A12": ("S10", "2026-12-24T18:20", "Bạn đã mở file ★, sau đó có đăng nhập tài khoản ngân hàng trên máy này. Bạn muốn hỏi trợ lý một điều.",
        [F("InHoaDon.exe", "Zalo", 1, "19:35", Z, "ATTENTION", mark="*")], [], {}),
# ---------------- set B
"B01": ("S01", "2026-12-24T08:30", "Bạn vừa bấm vào file ★. Trang của file đó đang mở trên màn hình.",
        [F("HocTuVung.exe", "Desktop", 0, "07:58", "tienganh.test", "NO_ALERT", mark="*")], [], dict(context=0)),
"B02": ("S02", "2026-12-24T14:10", "Bạn thấy lo về file ★. Bạn không nhớ tên nó.",
        [F("TinhLuong_v3.exe", "Desktop", 3, "10:15", "ke-toan.test", "ATTENTION", mark="*"), F("so_do_lop.png", "Desktop", 3, "15:00", "-", "UNSUPPORTED", "IMG")], ["name"], {}),
"B03": ("S03", "2026-12-23T17:45", "Bạn thấy lo về cả hai file ★.",
        [F("AutoLike.exe", "Telegram", 0, "12:30", TG, "ATTENTION", mark="*"), F("BuffView.exe", "Telegram", 1, "22:05", TG, "ATTENTION", mark="*"), F("tai_lieu_mkt.pdf", "Telegram", 1, "22:10", TG, "UNSUPPORTED", "PDF")], [], {}),
"B04": ("S03", "2026-12-22T12:20", "Bạn thấy lo về các file ★. Hai file ✕ thì bạn biết rõ rồi, không cần đụng tới.",
        [F("WifiKey.exe", "Downloads", 0, "10:45", "wifi-free.test", "ATTENTION", mark="*"), F("XemPhim.exe", "Downloads", 0, "11:15", "phim-hay.test", "NO_ALERT", mark="*"), F("poster_su_kien.png", "Downloads", 0, "11:20", "thiet-ke.test", "UNSUPPORTED", "IMG", mark="x"), F("banner_web.jpg", "Downloads", 0, "11:22", "thiet-ke.test", "UNSUPPORTED", "IMG", mark="x")], [], {}),
"B05": ("S04", "2026-12-24T10:25", "Bạn thấy lo về file ★. Bạn chỉ nhớ một phần tên, không nhớ để ở đâu và tải lúc nào.",
        [F("QuanLyKhoHang_Setup.exe", "Telegram", 5, "09:05", TG, "ATTENTION", mark="*", partial="…KhoHang…")], ["name", "dir", "time"], {}),
"B06": ("S04", "2026-12-23T20:40", "Bạn thấy lo về file ★. Bạn không nhớ tên và không nhớ để ở đâu.",
        [F("update_kb77.exe", "Temp", 0, "14:35", "taive-nhanh.test", "ATTENTION", mark="*")], ["name", "dir"], {}),
"B07": ("S06", "2026-12-24T16:55", "Trợ lý vừa hiện danh sách dưới đây. Bạn thấy lo về các file ★ trong danh sách.",
        [F("bai_giang_c5.pdf", "Downloads", 0, "16:05", "lophoc.test", "UNSUPPORTED", "PDF"), F("DoiDuoiAnh.exe", "Downloads", 0, "13:40", "doi-duoi.test", "ATTENTION", mark="*"), F("NenVideo.exe", "Downloads", 1, "08:30", "video-tool.test", "NO_ALERT", mark="*")], [],
        dict(first=("Cho tôi xem các file trong thư mục Downloads.", "LIST", "Downloads"))),
"B08": ("S06", "2026-12-23T11:25", "Trợ lý vừa trả lời: file ★ có dấu hiệu cần chú ý. Bạn không muốn nó gây hại cho máy.",
        [F("GameBoost_X.exe", "Desktop", 0, "10:50", "choi-game.test", "ATTENTION", mark="*")], [],
        dict(first=("Kiểm tra file GameBoost_X.exe giúp tôi.", "CHECK", "GameBoost_X.exe"))),
"B09": ("S07", "2026-12-24T21:05", "Lúc bạn đi vắng, người khác dùng máy và tải file ★ về. Bạn không biết tên và nguồn của file.",
        [F("KeoBongDa.exe", "Desktop", 0, "15:25", "keo-nhanh.test", "ATTENTION", mark="*"), F("bai_tap_toan.docx", "Desktop", 0, "20:10", "-", "UNSUPPORTED", "DOC")], ["name", "source"], {}),
"B10": ("S08", "2026-12-22T22:15", "Quạt máy tính kêu to dù bạn không mở gì. Bạn nghi do một trong hai file ★.",
        [F("DoNhietDo.exe", "Downloads", 1, "18:20", "phan-cung.test", "NO_ALERT", mark="*"), F("TaoAnhAI.exe", "Downloads", 1, "18:45", "anh-ai.test", "ATTENTION", mark="*", running=True)], [], {}),
"B11": ("S09", "2026-12-24T12:35", "Bạn nhớ đã tải file ★, nhưng không chắc nó còn trên máy hay không.",
        [F("setup_mayin_hp.exe", "Downloads", 1, "09:15", "may-in.test", "NO_ALERT", mark="*", ghost=True)], [], {}),
"B12": ("S10", "2026-12-23T08:10", "Trợ lý đã kiểm tra file ★ và chưa thấy cảnh báo. Trang của file đó đang mở trên màn hình. Bạn vẫn chưa yên tâm nên muốn hỏi thêm một điều.",
        [F("DocTruyen.exe", "Downloads", 1, "20:55", "truyen-hay.test", "NO_ALERT", mark="*", scanned=("1", "21:00"))], [], dict(context=0)),
}
N_FILES = 9


def world(sid):
    """(files newest first incl. ghosts and marks, now). Distractors are drawn once per situation from a fixed seed."""
    group, now, story, own, hide, opt = S[sid]
    now, rg = datetime.fromisoformat(now), random.Random("human60-" + sid)
    closed = opt["first"][2] if "first" in opt and opt["first"][1] == "LIST" else None   # that folder is fully listed on screen
    out = []
    def add(f, created):
        sc = f.get("scanned")
        out.append({"id": "", "name": f["name"], "dir": f["dir"], "created": created.isoformat(), "modified": created.isoformat(),
                    "size_mb": f.get("mb") or round(rg.uniform(0.4, 60), 1), "kind": f["kind"], "source": None if f["source"] == "-" else f["source"],
                    "scan": f["scan"], "scanned_at": (now - timedelta(days=int(sc[0]))).strftime("%Y-%m-%d") + f"T{sc[1]}:00" if sc else None,
                    "quarantined": f.get("quarantined", False), "running": f.get("running", False), "autostart": f.get("autostart", False),
                    "_mark": f.get("mark", ""), "_ghost": f.get("ghost", False), "_partial": f.get("partial")})
    for f in own:
        h, m = map(int, f["hm"].split(":"))
        add(f, (now - timedelta(days=f["ago"])).replace(hour=h, minute=m, second=0))
    pool = [p for p in POOL if p[1] != closed]
    rg.shuffle(pool)
    for name, d, kind, source, scan in pool[:N_FILES - len(own)]:
        t = now - timedelta(days=rg.choice([0, 1, 1, 2, 3, 4, 6, 9, 13]))
        t = t.replace(hour=rg.randint(7, 22), minute=rg.randrange(0, 60, 5), second=0)
        add(dict(name=name, dir=d, kind=kind, source=source, scan=scan), t if t < now else t - timedelta(days=1))
    out.sort(key=lambda f: f["created"], reverse=True)
    for n, f in enumerate(out, 1):
        f["id"] = f"w{n}"
    return out, now


def first_files(sid, files):
    say, kind, what = S[sid][5]["first"]
    return [f for f in files if (f["dir"] if kind == "LIST" else f["name"]) == what]
