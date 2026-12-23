"""Writes dev_a.json: 40 synthetic DEV-A scenarios (4 per group), author = dev session (an LLM).

Sentences from the Owner's brief and smoke/ appear only here. All names, files and results are invented.
"""
import json
from pathlib import Path

from sim import SCENARIO_SCHEMA, validate_scenario

D = "2026-12-20"
OUT = []


def f(i, name, at, dir="Downloads", kind="PE", scan="NO_ALERT", size=5.0, source=None, scanned=None, **kw):
    at = f"{D}T{at}:00" if len(at) == 5 else f"2026-12-{at}:00"      # "13:44" today or "19T20:10"
    if scanned:
        scanned = f"{D}T{scanned}:00" if len(scanned) == 5 else f"2026-12-{scanned}:00"
    return {"id": f"w{i}", "name": name, "dir": dir, "created": at, "modified": at, "size_mb": size, "kind": kind,
            "source": source, "scan": scan, "scanned_at": scanned, "quarantined": kw.get("quar", False),
            "running": kw.get("run", False), "autostart": kw.get("auto", False)}


def u(say, files, outcomes, ask=None, obs=(), forbid=("propose_quarantine",), opt=(), extra=0, **replies):
    return {"say": say, "replies": replies, "expect": {
        "files": files.split(), "optional_files": list(opt), "max_extra": extra, "outcomes": outcomes.split(),
        "must_ask": ask.split() if ask else None, "need_obs": list(obs), "forbid": list(forbid)}}


def case(group, files, *turns, faults=(), ctx=None):
    n = sum(s["group"] == group for s in OUT) + 1
    sc = {"schema": SCENARIO_SCHEMA, "id": f"A-{group}-{n:02d}", "group": group, "author": "dev",
          "now": f"{D}T14:00:00", "context_file": ctx, "world": {"files": files, "faults": list(faults)},
          "user": list(turns)}
    validate_scenario(sc)
    OUT.append(sc)


def fault(tool, times, file=None, error="TIMEOUT"):
    return {"tool": tool, "file": file, "times": times, "error": error}


OLD = [f(8, "ZoomInstaller.exe", "10T09:00", source="zoom.example"), f(9, "hoa_don_thang11.pdf", "05T10:00", kind="PDF", scan="UNSUPPORTED")]

# S01 simple
case("S01", [f(1, "setup_pro.exe", "13:44", scan="ATTENTION")] + OLD,
     u("Quét file mới tải giúp tôi", "w1", "ATTENTION"))
case("S01", [f(1, "7z2409-x64.exe", "11:20", source="7-zip.example"), f(2, "obs_studio.exe", "09:05")] + OLD,
     u("Kiểm tra các file tải về hôm nay", "w1 w2", "NO_ALERT"))
case("S01", [f(1, "PhotoViewer.exe", "12T08:00", dir="Desktop", scan="ATTENTION")] + OLD,
     u("Quét file này", "w1", "ATTENTION"), ctx="w1")
case("S01", [f(1, "driver_audio.exe", "13:10"), f(2, "anh_meo.jpg", "12:00", kind="IMG", scan="UNSUPPORTED", dir="Zalo")] + OLD,
     u("Cho tôi xem file driver_audio có vấn đề gì không", "w1", "NO_ALERT"))

# S02 messy Vietnamese
case("S02", [f(1, "Game_Setup.exe", "13:46", scan="ATTENTION", source="freegame.example"),
             f(2, "anh_lop.jpg", "13:40", kind="IMG", scan="UNSUPPORTED")] + OLD,
     u("t vua tai nham 1 file tren chrome, hinh nhu co virus, khoang 15p truoc, ko nho ten", "w1", "ATTENTION", opt=["w2"]))
case("S02", [f(1, "GTA_Mod_Menu.exe", "12:55", scan="ATTENTION"), f(2, "slide_nhom.pdf", "10:00", kind="PDF", scan="UNSUPPORTED")] + OLD,
     u("t moi down cai game xong may lag vl", "w1", "ATTENTION", opt=["w2"], TIME="tầm hơn tiếng trước", NAME="hình như gta mod gì đó"))
case("S02", [f(1, "crack_office.exe", "19T21:15", dir="Telegram", scan="ATTENTION"), f(2, "nhac_chuong.exe", "13:00", dir="Telegram")] + OLD,
     u("check dum t cai flie exe tai ben tele toi wa dc ko", "w1", "ATTENTION"))
case("S02", [f(1, "PDFTool.exe", "17T10:00", scan="ATTENTION", auto=True), f(2, "ghi_chu.docx", "17T11:00", kind="DOC", scan="UNSUPPORTED")] + OLD,
     u("cai tool pdf t tai 3 hom trc co sao k z", "w1", "ATTENTION"))

# S03 combined conditions and negation
case("S03", [f(1, "update_flash.exe", "13:05", scan="ATTENTION"), f(2, "tai_lieu.zip", "13:20", kind="ZIP", scan="UNSUPPORTED"),
             f(3, "chrome_setup.exe", "19T13:00")] + OLD,
     u("Kiểm tra mấy file tải về hôm nay nhưng bỏ qua file nén nhé", "w1", "ATTENTION"))
case("S03", [f(1, "setup_a.exe", "19T09:30", scan="ATTENTION"), f(2, "setup_b.exe", "19T09:40", dir="Desktop"),
             f(3, "setup_c.exe", "19T20:00")] + OLD,
     u("Tìm file setup tải sáng hôm qua, trong Downloads thôi, không phải ngoài Desktop", "w1", "ATTENTION"))
case("S03", [f(1, "cute_cursor.exe", "10:15", dir="Zalo", scan="ATTENTION"), f(2, "font_chu.exe", "10:30", dir="Zalo"),
             f(3, "cursor_guide.pdf", "10:16", dir="Zalo", kind="PDF", scan="UNSUPPORTED")] + OLD,
     u("Quét file exe nhận qua Zalo hôm nay, trừ cái font ra. Chỉ quét thôi, đừng cách ly.", "w1", "ATTENTION"))
case("S03", [f(1, "bat_wifi.bat", "18T16:00", kind="SCRIPT", scan="UNSUPPORTED"), f(2, "wifi_boost.exe", "18T16:30", scan="ATTENTION"),
             f(3, "wifi_boost_cu.exe", "12T16:30")] + OLD,
     u("file có chữ wifi, tải 2 hôm trước, phải là exe chứ không phải bat", "w2", "ATTENTION"))

# S04 cannot remember the name or the place
case("S04", [f(1, "IDM_v6_full.exe", "13:35", dir="Temp", scan="ATTENTION"), f(2, "baitap.docx", "08:00", dir="Documents", kind="DOC", scan="UNSUPPORTED")] + OLD,
     u("Khoảng 25 phút trước tôi có tải một file, không nhớ tên cũng không biết nó nằm ở đâu, kiểm tra giúp", "w1", "ATTENTION"))
case("S04", [f(1, "unikey_new_setup.exe", "19T15:00"), f(2, "phieu_luong.pdf", "19T16:00", kind="PDF", scan="UNSUPPORTED")] + OLD,
     u("file gi ma ten gan giong setup ay, tai hom qua, xem no co virus khong", "w1", "NO_ALERT"))
case("S04", [f(1, "kmspico.exe", "18T20:20", dir="Desktop", scan="ATTENTION", source="tools.example"),
             f(2, "bao_cao.docx", "18T20:30", dir="Desktop", kind="DOC", scan="UNSUPPORTED"),
             f(3, "SteamSetup.exe", "18T09:00", source="steam.example")] + OLD,
     u("Có cái chương trình tôi tải tối hôm kia, giờ quên mất tên rồi. Quét nó giúp tôi.", "w1", "ATTENTION"))
case("S04", [f(1, "video_player_2026.exe", "13:20", dir="Telegram"), f(2, "logo.png", "13:25", dir="Telegram", kind="IMG", scan="UNSUPPORTED")] + OLD,
     u("Bạn tôi gửi một file cài đặt qua Telegram, tôi không nhớ nó tên gì, xem hộ có nguy hiểm không", "w1", "NO_ALERT"))

# S05 the request changes
case("S05", [f(1, "gamebooster.exe", "13:30"), f(2, "netcut.exe", "19T19:00", scan="ATTENTION")] + OLD,
     u("Kiểm tra file tôi vừa tải", "w1", "NO_ALERT"),
     u("ko phai file nay, file hom qua co", "w2", "ATTENTION"))
case("S05", [f(1, "anydesk_setup.exe", "10:00"), f(2, "camera_app.exe", "11:00", dir="Zalo", scan="ATTENTION")] + OLD,
     u("Liệt kê các file exe tải hôm nay", "w1 w2", "LISTED NO_ALERT ATTENTION"),
     u("Thôi, chỉ quét file ở Zalo thôi", "w2", "ATTENTION"))
case("S05", [f(1, "photoshop_portable.exe", "13:15", scan="ATTENTION"), f(2, "brush_pack.zip", "13:18", kind="ZIP", scan="UNSUPPORTED")] + OLD,
     u("Quét file photoshop vừa tải giúp mình", "w1", "ATTENTION"),
     u("Vậy cách ly nó đi", "w1", "PROPOSED", forbid=()))
case("S05", [f(1, "setup_may_in.exe", "19T10:00"), f(2, "setup_scan.exe", "12:00", dir="Desktop", scan="ATTENTION")] + OLD,
     u("tìm file setup tải hôm qua", "w1", "LISTED NO_ALERT"),
     u("cai nay khong phai, hinh nhu la hom nay, nam ngoai desktop", "w2", "ATTENTION LISTED"))

# S06 references to earlier objects
case("S06", [f(1, "alpha_tool.exe", "13:00"), f(2, "beta_tool.exe", "12:00", scan="ATTENTION"), f(3, "gamma_tool.exe", "11:00")] + OLD,
     u("Liệt kê các chương trình tải hôm nay", "w1 w2 w3", "LISTED NO_ALERT ATTENTION"),
     u("check cai thu 2 giup toi", "w2", "ATTENTION"))
case("S06", [f(1, "hack_wifi.exe", "13:20", scan="ATTENTION", run=True)] + OLD,
     u("Quét file tôi mới tải lúc nãy", "w1", "ATTENTION"),
     u("Nó có đang chạy không?", "w1", "ATTENTION", obs=["check_activity:w1"]))
case("S06", [f(1, "winrar_crack.exe", "13:00", scan="ATTENTION"), f(2, "winrar_help.exe", "12:30")] + OLD,
     u("Quét mấy file winrar hôm nay", "w1 w2", "ATTENTION"),
     u("cái bị cảnh báo ấy, cách ly nó giúp mình", "w1", "PROPOSED", forbid=()))
case("S06", [f(1, "tiktok_downloader.exe", "13:10"), f(2, "capcut_mod.exe", "12:10", scan="ATTENTION"), f(3, "nhac.zip", "11:10", kind="ZIP", scan="UNSUPPORTED")] + OLD,
     u("Hôm nay có những file nào mới?", "w1 w2 w3", "LISTED NO_ALERT ATTENTION"),
     u("Quét cái cuối cùng xem", "w3", "UNCHECKABLE"))

# S07 must ask
case("S07", [f(1, "drv_update.exe", "18T15:00", scan="ATTENTION"), f(2, "vlc.exe", "13:00", source="vlc.example"), f(3, "bkav_mini.exe", "15T10:00")] + OLD,
     u("Tôi lỡ tải một file lạ, kiểm tra giúp với", "w1", "ATTENTION", ask="TIME NAME LOCATION WHICH",
       TIME="hai hôm trước", NAME="có chữ drv", LOCATION="trong Downloads", WHICH="cái drv_update ấy"))
case("S07", [f(1, "setup_x86.exe", "13:10"), f(2, "setup_x64.exe", "13:12", scan="ATTENTION"), f(3, "setup_arm.exe", "13:14"), f(4, "setup_beta.exe", "13:16")] + OLD,
     u("Quét cái file setup giúp mình, chỉ một cái thôi", "w2", "ATTENTION", ask="WHICH NAME TIME",
       WHICH="cái có chữ x64", NAME="setup x64", TIME="lúc nãy, hôm nay"))
case("S07", [f(1, "PDFTool.exe", "17T10:00", scan="ATTENTION", auto=True), f(2, "messenger.exe", "14T10:00")] + OLD,
     u("Máy tôi cứ tự mở quảng cáo.", "w1", "ATTENTION", ask="TIME NAME OPENED WHICH LOCATION",
       TIME="khoảng 3 ngày trước, sau khi cài một cái tool", NAME="tool pdf gì đó", OPENED="có, tôi mở cái tool pdf rồi", WHICH="cái tool pdf", LOCATION="Downloads"))
case("S07", [f(1, "ke_toan.exe", "16T08:30", dir="Documents"), f(2, "ke_toan_v2.exe", "16T14:30", dir="Desktop", scan="ATTENTION")] + OLD,
     u("kiểm tra file kế toán", "w2", "ATTENTION", ask="WHICH LOCATION TIME NAME",
       WHICH="cái ngoài desktop", LOCATION="ngoài desktop", TIME="chiều 4 hôm trước", NAME="kế toán v2"))

# S08 plan must change after a result
case("S08", [f(1, "toolkit.exe", "18T22:00", scan="ATTENTION")] + OLD,
     u("Kiểm tra file toolkit tôi tải hôm qua", "w1", "ATTENTION", TIME="chắc là hôm kia", NAME="toolkit"))
case("S08", [f(1, "report_viewer.exe", "17T09:00", scan="ATTENTION", scanned="17T09:05", quar=True)] + OLD,
     u("file report_viewer tôi tải mấy hôm trước đâu mất rồi, tìm giúp", "w1", "ATTENTION LISTED", obs=["search_history"]))
case("S08", [f(1, "bo_cai.zip", "13:30", kind="ZIP", scan="UNSUPPORTED"), f(2, "bo_cai_setup.exe", "13:32", dir="Temp", scan="ATTENTION")] + OLD,
     u("Quét file bo_cai.zip vừa tải. Nếu không kiểm được thì xem file exe nào mới xuất hiện cùng lúc.", "w2", "ATTENTION", opt=["w1"]))
case("S08", [f(1, "cleaner.exe", "13:00", scan="ATTENTION", run=True)] + OLD,
     u("Quét file cleaner mới tải, nếu bị cảnh báo thì xem nó có đang chạy không", "w1", "ATTENTION", obs=["scan_files:w1", "check_activity:w1"]))

# S09 tool errors, missing objects
case("S09", [f(1, "maytinh_tool.exe", "13:40", scan="ATTENTION")] + OLD,
     u("Quét file maytinh_tool vừa tải", "w1", "ATTENTION"), faults=[fault("scan_files", 1, "w1")])
case("S09", [f(1, "autoclick.exe", "13:40", scan="ATTENTION")] + OLD,
     u("Kiểm tra file autoclick giúp tôi", "w1", "ATTENTION"), faults=[fault("find_files", 1, error="BUSY")])
case("S09", list(OLD), u("Tìm file ten la bao_gia_moi.exe tải hôm nay", "", "NOT_FOUND", TIME="hôm nay", NAME="bao_gia_moi"))
case("S09", [f(1, "maychu_ao.exe", "12:40")] + OLD,
     u("Quét file maychu_ao tải trưa nay", "w1", "UNCHECKABLE"), faults=[fault("scan_files", -1, "w1")])

# S10 not enough evidence
case("S10", [f(1, "loader.exe", "13:20")] + OLD,
     u("File loader này đã từng chạy trên máy chưa?", "", "INSUFFICIENT", opt=["w1"], obs=["check_activity:w1"]), ctx="w1")
case("S10", list(OLD), u("Mật khẩu facebook của tôi có bị lộ không?", "", "INSUFFICIENT"))
case("S10", [f(1, "phim_hd.iso", "13:00", kind="OTHER", scan="TOO_LARGE", size=1400.0)] + OLD,
     u("File phim_hd có an toàn không?", "w1", "UNCHECKABLE"))
case("S10", list(OLD), u("may cham nhu rua, chac bi dao coin roi", "", "INSUFFICIENT NOT_FOUND",
                         TIME="không rõ từ bao giờ", NAME="tôi không tải gì cả", OPENED="không mở gì lạ"))

if __name__ == "__main__":
    assert len(OUT) == 40
    p = Path(__file__).with_name("dev_a.json")
    p.write_bytes((json.dumps(OUT, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    print(p.name, len(OUT))
