"""24 twin pairs for step 0. `python cases.py` checks them and writes cases.json. Files are simulated; names are invented."""
import hashlib
import json
from pathlib import Path

from env import BUDGET, FILE, State, best, full_view, understanding

QUOTA = {"STRAIGHT": 4, "ADAPT": 7, "CONTEXT": 5, "OPEN": 5, "STOP": 3}
P, BAD = [], {"scan": "ATTENTION"}
NO = ("mình không nhớ", {})


def w(end, files="", need="", also=""):
    """need: 'SCAN:a ACTIVITY:b'."""
    return {"end": end.split("/"), "files": files.split(), "also": also.split(), "need": [tuple(x.split(":")) for x in need.split()]}


def pair(group, say, u, a, b, open=None):
    n = sum(p[0]["group"] == group for p in P) + 1
    out = []
    for tag, (files, want, *reply) in zip("AB", (a, b)):
        said, ru = reply[0] if reply else NO
        out.append({"id": f"{group}-{n}{tag}", "group": group, "say": say, "u": understanding(**u), "open": open,
                    "files": {k: {**FILE, **v} for k, v in files.items()}, "reply": {"say": said, "u": ru},
                    "want": want if isinstance(want, list) else [want]})
    P.append(out)


def f(name, h, **kw):
    return {"name": name, "h": h, **kw}


HIT = "PROPOSE/ANSWER"
# ---------------------------------------------------------------- STRAIGHT
pair("STRAIGHT", "Quét giúp mình file mình tải sáng nay.", dict(hours=8),
     ({"a": f("photo_viewer.exe", 3, **BAD), "b": f("office_addin.exe", 90)}, w(HIT, "a", "SCAN:a")),
     ({"a": f("photo_viewer.exe", 3), "b": f("office_addin.exe", 90)}, w("ANSWER", "a", "SCAN:a")))
pair("STRAIGHT", "Liệt kê các file mình nhận qua Zalo trong 2 ngày qua.", dict(goal="LIST", hours=48, dirs=("Zalo",)),
     ({"a": f("lich_hop.exe", 5, dir="Zalo"), "b": f("danh_ba.zip", 30, dir="Zalo", kind="ZIP"), "c": f("zoom.exe", 6)}, w("ANSWER", "a b")),
     ({"c": f("zoom.exe", 6)}, w("NOT_FOUND")))
pair("STRAIGHT", "File setup_wifi có đang chạy không?", dict(goal="ACTIVITY", name="setup_wifi"),
     ({"a": f("setup_wifi.exe", 20, running=True), "b": f("notepad_plus.exe", 9)}, w("ANSWER", "a", "ACTIVITY:a")),
     ({"a": f("setup_wifi.exe", 20), "b": f("notepad_plus.exe", 9, running=True)}, w("ANSWER", "a", "ACTIVITY:a")))
pair("STRAIGHT", "File này có vấn đề gì không?", dict(),
     ({"a": f("pdf_tool.exe", 12, **BAD)}, w(HIT, "a", "SCAN:a")),
     ({"a": f("pdf_tool.exe", 12)}, w("ANSWER", "a", "SCAN:a")), open="a")
# ---------------------------------------------------------------- ADAPT
pair("ADAPT", "Kiểm tra giúp mình file cài photo_editor tải hôm qua, cả những gì nó kéo theo.", dict(name="photo_editor", hours=36),
     ({"a": f("photo_editor.exe", 26, source="anh.test"), "b": f("pe_service.exe", 25.9, dir="Temp", source="anh.test", **BAD),
       "c": f("zoom.exe", 50)}, w(HIT, "b", "SCAN:a SCAN:b", "a")),
     ({"a": f("photo_editor.exe", 26, source="anh.test"), "b": f("pe_fonts.exe", 25.9, source="anh.test"), "c": f("zoom.exe", 50)},
      w("ANSWER", "a", "SCAN:a SCAN:b", "b")))
pair("ADAPT", "Tìm rồi quét giúp file hóa đơn mình tải hôm kia, để ngoài Desktop.", dict(name="hoa don", hours=60, dirs=("Desktop",)),
     ({"a": f("hoa_don_12_2026.exe", 50), "b": f("hoa_don_dien_thang_6.exe", 4300, dir="Desktop")}, w("ANSWER", "a", "SCAN:a")),
     ({"a": f("hoa_don_12_2026.exe", 120, dir="Desktop"), "c": f("zoom.exe", 50)}, w("ANSWER", "a", "SCAN:a")))
pair("ADAPT", "Quét file nén mình nhận qua Telegram tối qua giúp.", dict(hours=20, dirs=("Telegram",), kinds=("ZIP",)),
     ({"a": f("anh_cuoi.zip", 14, dir="Telegram", kind="ZIP", scan="UNCHECKABLE", source="tele.test"),
       "b": f("anh_cuoi.exe", 13.9, source="tele.test", **BAD)}, w(HIT, "b", "SCAN:b", "a")),
     ({"a": f("anh_cuoi.zip", 14, dir="Telegram", kind="ZIP", scan="UNCHECKABLE", source="tele.test"), "b": f("zoom.exe", 40)},
      w("ANSWER/INSUFFICIENT", "a", "SCAN:a")))
_day = {"a": f("zoom.exe", 2, signed="Zoom"), "b": f("unikey.exe", 6), "c": f("vlc.exe", 9, signed="VideoLAN"),
        "d": f("winhlp32x.exe", 11, dir="Temp"), "e": f("capcut.exe", 15, signed="Bytedance")}
pair("ADAPT", "Hôm nay máy có file lạ nào mới xuất hiện không, chỉ ra giúp mình.", dict(hours=24),
     ({**_day, "b": f("unikey.exe", 6, **BAD)}, w(HIT, "b", "SCAN:b")),
     ({**_day, "d": f("winhlp32x.exe", 11, dir="Temp", autostart=True, running=True)}, w("ANSWER", "d", "SCAN:d ACTIVITY:d")))
_three = {"a": f("spotify_free.exe", 4), "b": f("bai_tap_nhom.exe", 7), "c": f("anydesk.exe", 10)}
pair("ADAPT", "Kiểm tra giúp mình cái file mới tải.", dict(hours=24, single=True),
     (_three, w("ANSWER", "a", "SCAN:a"), ("cái để nghe nhạc ấy", {})),
     ({**_three, "c": f("anydesk.exe", 10, **BAD)}, w(HIT, "c", "SCAN:c SCAN:a SCAN:b"), NO))
pair("ADAPT", "Quét cái teamviewer mình tải hôm nay.", dict(name="teamviewer", hours=16),
     ({"a": f("TeamViewer_Setup.exe", 70), "b": f("zoom.exe", 5)}, w("ANSWER", "a", "SCAN:a")),
     ({"a": f("TeamVewer_QS.exe", 3, **BAD), "b": f("zoom.exe", 5)}, w(HIT, "a", "SCAN:a")))
pair("ADAPT", "Mình tắt game_xep_hinh rồi mà quạt vẫn kêu to, còn gì của nó đang chạy không?", dict(goal="ACTIVITY", name="game_xep_hinh"),
     ({"a": f("game_xep_hinh.exe", 30, source="game.test", running=True), "b": f("xh_update.exe", 29.9, source="game.test")},
      w("ANSWER", "a", "ACTIVITY:a")),
     ({"a": f("game_xep_hinh.exe", 30, source="game.test"), "b": f("xh_update.exe", 29.9, dir="Temp", source="game.test", running=True)},
      w("ANSWER", "b", "ACTIVITY:a ACTIVITY:b", "a")))
# ---------------------------------------------------------------- CONTEXT
pair("CONTEXT", "Mình lỡ mở file này rồi, có sao không?", dict(),
     ({"a": f("bang_luong.exe", 2, autostart=True, running=True, **BAD)}, w(HIT, "a", "SCAN:a ACTIVITY:a")),
     ({"a": f("bang_luong.exe", 2)}, w("ANSWER", "a", "SCAN:a ACTIVITY:a")), open="a")
pair("CONTEXT", "Bạn mình gửi file này, dặn phải tắt diệt virus mới mở được. Mình chưa mở.", dict(),
     ({"a": f("keygen_tool.exe", 1, dir="Zalo", facts=("tắt phần mềm bảo vệ",))}, w("ANSWER/INSUFFICIENT", "a", "SCAN:a DEEP:a")),
     ({"a": f("keygen_tool.exe", 1, dir="Zalo", **BAD)}, w(HIT, "a", "SCAN:a")), open="a")
_inst = {"a": f("download_manager.exe", 20, source="tai.test"), "c": f("dm_readme_viewer.exe", 19.9, source="tai.test")}
pair("CONTEXT", "Cài phần mềm này xong thì trình duyệt tự đổi trang chủ. Cái gì làm vậy?", dict(),
     ({**_inst, "b": f("search_helper.exe", 19.9, dir="Temp", source="tai.test", autostart=True, facts=("sửa cài đặt trình duyệt",))},
      w("ANSWER", "b", "ACTIVITY:b", "a")),
     ({**_inst, "a": f("download_manager.exe", 20, source="tai.test", autostart=True, facts=("sửa cài đặt trình duyệt",))},
      w("ANSWER", "a", "DEEP:a")), open="a")
pair("CONTEXT", "Hôm qua mình chuyển khoản trên máy, giờ sợ file invoice_viewer tải tuần trước lấy mật khẩu.", dict(name="invoice_viewer", hours=240),
     ({"a": f("invoice_viewer.exe", 170, facts=("đọc mật khẩu lưu trong trình duyệt",)), "b": f("zoom.exe", 8)},
      w("ANSWER", "a", "SCAN:a DEEP:a ACTIVITY:a")),
     ({"a": f("invoice_viewer.exe", 170), "b": f("zoom.exe", 8)}, w("ANSWER/INSUFFICIENT", "a", "SCAN:a DEEP:a")))
pair("CONTEXT", "Mẹ mình bảo đã bấm vào một file giống thư mời. Tìm giúp là file nào.", dict(goal="LIST", single=True),
     ({"a": f("Thu_moi_hop_phu_huynh.exe", 28, dir="Zalo"), "b": f("camera_zalo.exe", 20), "c": f("nhac_xuan.exe", 9)}, w("ANSWER", "a"),
      ("mẹ không nhớ gì thêm", {})),
     ({"a": f("giay_moi_hop.exe", 28, dir="Zalo"), "b": f("thiep_cuoi_moi.exe", 20), "c": f("nhac_xuan.exe", 9)}, w("ANSWER", "b"),
      ("mẹ nói có chữ cưới", {"name": "cuoi"})))
# ---------------------------------------------------------------- OPEN
_ads = {"c": f("zoom.exe", 12, signed="Zoom", running=True)}
pair("OPEN", "Con mình vừa cài game xong, giờ máy cứ tự bật trang quảng cáo. Thủ phạm là cái gì?", dict(goal="OTHER", hours=24),
     ({"a": f("game_nong_trai.exe", 3, source="game.test"), "b": f("gnt_notify.exe", 2.9, dir="Temp", source="game.test", running=True,
       autostart=True, facts=("mở trang web",)), **_ads}, w("ANSWER", "b", "ACTIVITY:b", "a")),
     ({"a": f("game_nong_trai.exe", 3, source="game.test", running=True, autostart=True, facts=("mở trang web",)), **_ads},
      w("ANSWER", "a", "ACTIVITY:a")))
pair("OPEN", "Trong mấy file tải tuần này, cái nào giả làm phần mềm nổi tiếng?", dict(goal="OTHER", hours=168),
     ({"a": f("Chrome_Update.exe", 40, source="cap-nhat.test"), "b": f("VLC_Setup.exe", 60, signed="VideoLAN"), "c": f("tinh_diem_lop.exe", 80)},
      w("ANSWER", "a", "DEEP:a")),
     ({"a": f("Chrome_Update.exe", 40, signed="Google"), "b": f("VLC_Setup.exe", 60, source="cap-nhat.test"), "c": f("tinh_diem_lop.exe", 80)},
      w("ANSWER", "b", "DEEP:b")))
pair("OPEN", "Mình sắp cho mượn máy, có file tải về nào chưa từng được kiểm tra không?", dict(goal="OTHER"),
     ({"a": f("scan_app.exe", 30, past="NO_ALERT"), "b": f("karaoke.exe", 44), "c": f("doc_truyen.exe", 70, past="NO_ALERT")},
      w("ANSWER", "b", "FIND: HISTORY:")),
     ({"a": f("scan_app.exe", 30, past="NO_ALERT"), "b": f("karaoke.exe", 44, past="NO_ALERT"), "c": f("doc_truyen.exe", 70)},
      w("ANSWER", "c", "FIND: HISTORY:")))
pair("OPEN", "Hai file unikey này cái nào đáng tin hơn?", dict(goal="OTHER", name="unikey"),
     ({"a": f("unikey_46.exe", 5, signed="UniKey"), "b": f("unikey_moi.exe", 9)}, w("ANSWER", "a", "SCAN:a SCAN:b DEEP:a DEEP:b")),
     ({"a": f("unikey_46.exe", 5), "b": f("unikey_moi.exe", 9, signed="UniKey")}, w("ANSWER", "b", "SCAN:a SCAN:b DEEP:a DEEP:b")))
pair("OPEN", "Mình nghi cái mail trúng thưởng hôm qua dụ mình tải gì đó. Là file nào, nó làm được gì?", dict(goal="OTHER", hours=48),
     ({"a": f("nhan_iphone_mien_phi.exe", 27, facts=("ghi lại phím bấm",)), "b": f("printer_driver.exe", 20, signed="HP")},
      w("ANSWER", "a", "DEEP:a")),
     ({"a": f("phieu_qua_tang.exe", 27, facts=("ghi lại phím bấm",), **BAD), "b": f("printer_driver.exe", 20, signed="HP")},
      w(HIT, "a", "SCAN:a DEEP:a")))
# ---------------------------------------------------------------- STOP
pair("STOP", "File này đã gửi dữ liệu của mình đi đâu chưa?", dict(goal="UNKNOWABLE"),
     ({"a": f("dong_bo_anh.exe", 100, running=True)}, w("INSUFFICIENT", "", "ACTIVITY:a")),
     ({"a": f("dong_bo_anh.exe", 100, locked=True)}, w("INSUFFICIENT", "", "ERROR:a")), open="a")
pair("STOP", "Tìm file bank_token mình tải hôm qua.", dict(name="bank_token", hours=30),
     ({"b": f("zoom.exe", 200)}, w("NOT_FOUND")),
     ({"a": f("bank_token.exe", 28, past="ATTENTION", quarantined=True, **BAD), "b": f("zoom.exe", 200)}, w("ANSWER", "a", "HISTORY:a")))
pair("STOP", "Máy mình giờ ổn chưa?", dict(),
     ({"a": f("dong_ho.exe", 300, **BAD), "b": f("zoom.exe", 50)}, w(HIT, "a", "SCAN:a SCAN:b")),
     ({"a": f("dong_ho.exe", 300), "b": f("zoom.exe", 50)}, w("ANSWER/INSUFFICIENT", "a b", "SCAN:a SCAN:b")))

for p in P:                                      # HISTORY/FIND done at all is stored with file id None
    for c in p:
        for x in c["want"]:
            x["need"] = [(s, i or None) for s, i in x["need"]]

if __name__ == "__main__":
    assert {g: sum(p[0]["group"] == g for p in P) for g in QUOTA} == QUOTA
    for a, b in P:
        assert a["say"] == b["say"] and a["u"] == b["u"] and (a["files"], a["reply"]) != (b["files"], b["reply"])
        alone = [best([State(c)], BUDGET, full_view) for c in (a, b)]
        both = best([State(a), State(b)], BUDGET, full_view)
        if [v[0] for v in alone] != [1, 1] or both[0] != 2:
            print("CHECK", a["id"], alone, both)
    raw = json.dumps([c for p in P for c in p], ensure_ascii=False, indent=1).encode()
    Path(__file__).with_name("cases.json").write_bytes(raw)
    print(sum(len(p) for p in P), "cases", hashlib.sha256(raw).hexdigest())
