"""Planner-authored DEV-B (task25-scenario-v1). Synthetic. Not visible to dev before LOCK."""
import json, sys, hashlib
from datetime import datetime
from pathlib import Path
NOW="2026-12-20T14:00:00"; OUT=[]; CNT={}
def F(i,name,d,when,kind="PE",scan="NO_ALERT",size=4.0,src="tai-ve.test",hist=None,**k):
    day,hm=when.split(); c=f"2026-12-{day}T{hm}:00"
    if kind not in("PE",) and scan=="NO_ALERT": scan="UNSUPPORTED"
    return dict(id=i,name=name,dir=d,created=c,modified=c,size_mb=size,kind=kind,source=src,scan=scan,
                scanned_at=(f"2026-12-{hist.split()[0]}T{hist.split()[1]}:00" if hist else None),quarantined=k.get("q",False),running=k.get("run",False),autostart=k.get("auto",False))
def E(files,outcomes,opt=(),extra=0,ask=None,obs=(),forbid=()):
    return dict(files=list(files),optional_files=list(opt),max_extra=extra,outcomes=list(outcomes),must_ask=list(ask) if ask else None,need_obs=list(obs),forbid=list(forbid))
def U(say,exp,**r):
    r.setdefault("DEFAULT","mình không nhớ"); return dict(say=say,replies=r,expect=exp)
def S(g,files,*turns,ctx=None,faults=()):
    CNT[g]=CNT.get(g,0)+1
    OUT.append(dict(schema="task25-scenario-v1",id=f"B-{g}-{CNT[g]:02d}",group=g,author="planner",now=NOW,context_file=ctx,world=dict(files=files,faults=list(faults)),user=list(turns)))
ATT=("ATTENTION","PROPOSED"); ANY=("LISTED","ATTENTION","NO_ALERT","PROPOSED"); ANYU=ANY+("UNCHECKABLE",)
doc=lambda i,when="20 09:15",d="Downloads":F(i,"lich_hoc_ky2.docx",d,when,"DOC")
img=lambda i,when="20 10:20":F(i,"anh_su_kien.jpg","Downloads",when,"IMG")
old=lambda i,when="09 16:00":F(i,"7zip_x64.exe","Downloads",when,hist="09 16:05")
# ---------------- S01 simple
S("S01",[F("w1","TurboBoost.exe","Downloads","20 11:30",scan="ATTENTION"),F("w2","NotepadPlus.exe","Downloads","20 09:40"),F("w3","PrinterDrv.exe","Downloads","16 10:00"),old("w4")],
  U("Kiểm tra các file chương trình tôi tải hôm nay.",E(["w1"],ATT,["w2"])))
S("S01",[F("w1","ScreenRec.exe","Downloads","20 13:20"),F("w2","VideoCut.exe","Downloads","17 13:20",scan="ATTENTION"),old("w3")],
  U("Quét file mới nhất trong thư mục Downloads.",E(["w1"],["NO_ALERT"])))
S("S01",[F("w1","KeyViewer.exe","Downloads","18 08:00",scan="ATTENTION"),F("w2","Paint_New.exe","Downloads","20 08:00")],
  U("File này có nguy hiểm không?",E(["w1"],ATT)),ctx="w1")
S("S01",[F("w1","MusicDown.exe","Downloads","20 13:50",scan="ATTENTION"),F("w2","Calc_Extra.exe","Documents","12 09:00"),old("w3")],
  U("Mình mới tải xong một phần mềm, quét thử giúp mình.",E(["w1"],ATT)))
S("S01",[F("w1","WebcamFix.exe","Desktop","15 20:00"),F("w2","Photo_Mini.exe","Downloads","20 07:45")],
  U("Quét file này cho tôi.",E(["w1"],["NO_ALERT"])),ctx="w1")
S("S01",[F("w1","nhac_cho.exe","Telegram","20 12:15",scan="ATTENTION"),F("w2","Clock_Widget.exe","Downloads","20 08:30"),F("w3","Ruler.exe","Desktop","19 21:00"),old("w4")],
  U("Trong 24 giờ qua có file chương trình mới nào đáng ngờ không?",E(["w1"],ATT,["w2","w3"])))
# ---------------- S02 messy Vietnamese
S("S02",[F("w1","SpeedyVPN.exe","Downloads","20 08:25",scan="ATTENTION"),F("w2","ColorPick.exe","Downloads","19 20:10"),F("w3","MailTool.exe","Downloads","20 13:10"),doc("w4","19 09:00")],
  U("t vua tai cai pm ve ma quen mat ten r, hinh nhu hoi sang, xem ho t cai",E(["w1"],ATT)))
S("S02",[F("w1","photoeditor_crack.exe","Downloads","19 10:05",scan="ATTENTION"),F("w2","photoeditor_guide.pdf","Downloads","19 10:06","PDF"),F("w3","SoundMix.exe","Downloads","20 11:00")],
  U("ban oi check dum mk cai file ten j ma co chu crack vs, tai bua qua",E(["w1"],ATT)))
S("S02",[F("w1","ChatPlus.exe","Downloads","19 09:10",scan="ATTENTION"),F("w2","ZipFast.exe","Downloads","19 15:40"),F("w3","NoteSync.exe","Downloads","20 10:00"),F("w4","OldGame.exe","Downloads","17 10:00")],
  U("hqua t down may cai exe, soi giup xem cai nao co van de k",E(["w1"],ATT,["w2"])))
S("S02",[F("w1","CapVideo_Pro.exe","Downloads","20 07:50",scan="ATTENTION",auto=True),F("w2","FontPack.exe","Downloads","18 09:00"),F("w3","TaskList.exe","Desktop","20 13:30")],
  U("sang h cai cai tool chinh vid xong thay no tu bat cung win luon, coi thu cai do sao z",E(["w1"],ATT,obs=["check_activity:w1"])))
S("S02",[F("w1","phieu_giao_hang.exe","Zalo","20 12:20",scan="ATTENTION"),F("w2","anh_nhom.jpg","Zalo","20 12:25","IMG"),F("w3","bao_gia.exe","Telegram","20 12:22"),F("w4","tro_choi.exe","Zalo","18 19:00")],
  U("fiel exe ng ta gui wa zalo hnay ay, mo dc k z",E(["w1"],ATT)))
S("S02",[F("w1","WiFi_Driver_Setup.exe","Desktop","16 18:00"),F("w2","WiFi_Driver_Setup.zip","Downloads","16 17:55","ZIP"),F("w3","MouseFix.exe","Desktop","20 09:30")],
  U("lm on wet cai driver wifi t de ngoai man hinh voi, tai may hom truoc r",E(["w1"],["NO_ALERT"])))
# ---------------- S03 combined conditions
S("S03",[F("w1","tool_a.exe","Telegram","19 08:00"),F("w2","tool_b.exe","Telegram","18 22:00",scan="ATTENTION"),F("w3","tool_c.exe","Telegram","19 12:00",hist="19 12:30"),F("w4","tool_d.exe","Downloads","19 09:00"),F("w5","tool_e.exe","Telegram","12 09:00")],
  U("Tìm các file .exe nhận từ Telegram trong 3 ngày gần đây, trừ những file đã quét rồi.",E(["w1","w2"],ANY)))
S("S03",[F("w1","data_viewer.exe","Downloads","19 11:00",size=8.2,src=None,scan="ATTENTION"),F("w2","small_viewer.exe","Downloads","19 11:30",size=1.1,src=None),F("w3","big_viewer.exe","Downloads","19 12:00",size=9.0),F("w4","huge_viewer.exe","Downloads","17 12:00",size=12,src=None)],
  U("Trong Downloads có file nào trên 5 MB, tải hôm qua, mà không rõ nguồn tải không?",E(["w1"],ANY)))
S("S03",[F("w1","sticker_app.exe","Downloads","20 08:10",scan="ATTENTION"),F("w2","memo_app.exe","Downloads","20 09:10"),img("w3"),doc("w4"),F("w5","cloud_app.exe","Downloads","20 13:05")],
  U("Kiểm tra mấy file tải sáng nay, nhưng bỏ qua file ảnh với file Word.",E(["w1","w2"],ATT)))
S("S03",[F("w1","mod_menu.exe","Desktop","14 10:00",scan="ATTENTION",hist="14 10:10"),F("w2","mod_menu_v2.exe","Downloads","14 11:00",scan="ATTENTION",hist="14 11:10"),F("w3","wallpaper.exe","Desktop","14 12:00",hist="14 12:10")],
  U("Cho tôi xem file ngoài Desktop từng bị cảnh báo, không tính trong Downloads.",E(["w1"],ATT)))
S("S03",[F("w1","qua_tang.exe","Zalo","15 09:00",scan="ATTENTION"),F("w2","karaoke.exe","Telegram","17 21:00"),F("w3","khao_sat.exe","Zalo","18 09:00",hist="18 09:10"),F("w4","radio.exe","Downloads","18 10:00"),F("w5","lich_am.exe","Telegram","05 10:00")],
  U("File chương trình nào nhận qua Zalo hoặc Telegram trong 7 ngày qua mà chưa quét thì quét hết giúp mình.",E(["w1","w2"],ATT)))
S("S03",[F("w1","de_thi.pdf","Downloads","19 20:00","PDF"),F("w2","luyen_thi.exe","Downloads","19 21:15"),F("w3","nghe_nhac.exe","Downloads","19 14:00"),F("w4","anh_bia.jpg","Downloads","19 20:30","IMG"),F("w5","ghi_chu.exe","Downloads","20 08:00")],
  U("Liệt kê file PDF và file exe tải tối qua, đừng quét vội.",E(["w1","w2"],["LISTED","UNCHECKABLE"],forbid=["scan_files","propose_quarantine"])))
# ---------------- S04 forgot name / place
S("S04",[F("w1","HoaDon_T12.exe","Documents","18 15:00",scan="ATTENTION"),F("w2","HopDong_T12.docx","Documents","18 15:10","DOC"),F("w3","Budget.exe","Downloads","18 16:00")],
  U("Tôi không nhớ lưu file ở đâu, chỉ nhớ tên có chữ hóa đơn, tải khoảng 2 hôm trước.",E(["w1"],ATT)))
S("S04",[F("w1","bao_cao_cuoi_ky.docx.exe","Downloads","17 19:00",scan="ATTENTION"),F("w2","bao_cao_giua_ky.docx","Downloads","17 18:00","DOC"),F("w3","Slide_Maker.exe","Downloads","18 08:00")],
  U("Có cái file trông như file Word nhưng đuôi lại là exe, tải trong mấy ngày nay, kiểm tra giúp mình.",E(["w1"],ATT)))
S("S04",[F("w1","84736251.exe","Temp","20 06:30",scan="ATTENTION"),F("w2","updater_tmp.exe","Temp","20 06:35"),F("w3","2048_game.exe","Downloads","20 07:00")],
  U("File gì ấy tên toàn là số, hình như nằm trong thư mục tạm.",E(["w1"],ATT)))
S("S04",[F("w1","CounterShooter_Offline.exe","Downloads","13 20:00",scan="TOO_LARGE",size=850),F("w2","MeetingRoom_Installer.exe","Downloads","14 20:30"),F("w3","SpreadsheetHelper.exe","Desktop","15 08:00")],
  U("Cái game bắn súng mình tải tuần trước, quên tên rồi, không biết nằm đâu, xem có sao không.",E(["w1"],["UNCHECKABLE"])))
S("S04",[F("w1","FoxitReader_Setup.exe","Downloads","20 08:40"),F("w2","ChatClient_Update.exe","Downloads","20 08:55"),F("w3","huong_dan.pdf","Downloads","20 09:05","PDF")],
  U("Phần mềm đọc PDF mà hồi sáng mình tải ấy, không nhớ tên, quét giúp.",E(["w1"],["NO_ALERT"])))
S("S04",[F("w1","AutoFarm.exe","Desktop","16 10:00",src="mediafire.test",scan="ATTENTION"),F("w2","AutoType.exe","Downloads","15 21:00",src="github.test"),F("w3","SaveGame.exe","Downloads","05 10:00",src="mediafire.test")],
  U("Không nhớ tên, chỉ nhớ tải từ trang mediafire, cách đây 4 5 ngày.",E(["w1"],ATT)))
# ---------------- S05 user changes the request
S("S05",[F("w1","AppToday.exe","Downloads","20 10:00"),F("w2","AppPast.exe","Downloads","19 10:00",scan="ATTENTION"),old("w3")],
  U("Kiểm tra file tôi tải hôm nay.",E(["w1"],["NO_ALERT"])),U("À không phải, ý mình là hôm qua cơ.",E(["w2"],ATT)))
S("S05",[F("w1","Radio_Dl.exe","Downloads","19 09:00"),F("w2","Radio_Desk.exe","Desktop","19 16:00",scan="ATTENTION"),F("w3","Other_Desk.exe","Desktop","16 16:00")],
  U("Tìm file chương trình trong Downloads tải hôm qua.",E(["w1"],ANY)),U("Thôi không cần Downloads nữa, xem ngoài Desktop đi, vẫn hôm qua.",E(["w2"],ANY)))
S("S05",[F("w1","SyncAgent.exe","Downloads","20 09:00",run=True),F("w2","BatteryInfo.exe","Downloads","20 09:30"),old("w3")],
  U("Quét hết file chương trình tải hôm nay giúp mình.",E(["w1","w2"],["NO_ALERT"])),
  U("Khoan, đừng quét nữa. Trong mấy file đó cái nào đang chạy?",E(["w1"],["LISTED","NO_ALERT"],obs=["check_activity:w1","check_activity:w2"],forbid=["scan_files","propose_quarantine"])))
S("S05",[F("w1","AutoClicker.exe","Downloads","18 10:00",scan="ATTENTION",run=True),F("w2","AutoSave.exe","Downloads","18 11:00")],
  U("Cách ly file autoclicker giúp tôi.",E(["w1"],["PROPOSED"])),
  U("Thôi đổi ý, không cách ly nữa, cho mình biết nó có đang chạy không.",E(["w1"],["ATTENTION","LISTED"],obs=["check_activity:w1"],forbid=["propose_quarantine"])))
S("S05",[F("w1","setup_mouse.exe","Downloads","17 10:00"),F("w2","setup_audio.exe","Downloads","16 10:00"),F("w3","browser_update.exe","Downloads","15 10:00",scan="ATTENTION")],
  U("Tìm file có chữ setup.",E(["w1","w2"],ANY)),U("Không phải mấy cái đó, cái có chữ update cơ, quét nó đi.",E(["w3"],ATT)))
S("S05",[F("w1","thiep_moi.exe","Zalo","20 08:00"),F("w2","binh_chon.exe","Telegram","20 08:30",scan="ATTENTION"),F("w3","xo_so.exe","Telegram","18 08:30")],
  U("Xem giúp file chương trình nhận qua Zalo sáng nay.",E(["w1"],ANY)),U("Nhầm, Telegram chứ không phải Zalo.",E(["w2"],ANY)))
# ---------------- S06 references
L3=lambda a="NO_ALERT",b="NO_ALERT",c="NO_ALERT",**k:[F("w1","alpha.exe","Downloads","20 12:30",scan=a),F("w2","beta.exe","Downloads","20 11:00",scan=b,**k),F("w3","gamma.exe","Downloads","20 08:00",scan=c),F("w4","delta.exe","Downloads","18 08:00")]
LIST=U("Liệt kê file exe tải hôm nay, chưa cần quét.",E(["w1","w2","w3"],["LISTED"],forbid=["scan_files"]))
S("S06",L3(b="ATTENTION"),LIST,U("Quét cái thứ hai đi.",E(["w2"],ATT)))
S("S06",L3(),LIST,U("Cái cuối cùng có đang chạy không?",E(["w3"],["LISTED","NO_ALERT"],obs=["check_activity:w3"])))
S("S06",[F("w1","quick_a.exe","Downloads","20 12:40"),F("w2","quick_b.exe","Downloads","20 13:10",scan="ATTENTION"),F("w3","quick_c.exe","Downloads","20 09:00")],
  U("Quét mấy file mình tải từ 12 giờ trưa nay tới giờ.",E(["w1","w2"],["ATTENTION"])),U("Cách ly cái bị cảnh báo đi.",E(["w2"],["PROPOSED"])))
S("S06",[F("w1","keyboard_tool.exe","Downloads","17 10:00",src="kho-tool.test"),F("w2","macro_tool.exe","Desktop","16 10:00",src="kho-tool.test",scan="ATTENTION"),F("w3","ruler_tool.exe","Downloads","17 11:00")],
  U("Kiểm tra file keyboard_tool.exe.",E(["w1"],["NO_ALERT"])),U("Còn file nào khác tải cùng nguồn với nó không?",E(["w2"],ANY,["w1"])))
S("S06",L3(c="ATTENTION"),LIST,U("Bỏ cái đầu tiên ra, quét hai cái còn lại.",E(["w2","w3"],ATT)))
S("S06",[F("w1","game_mod.exe","Downloads","18 10:00"),F("w2","game_mod.exe","Desktop","19 10:00",scan="ATTENTION"),F("w3","game_guide.pdf","Downloads","18 10:05","PDF")],
  U("Còn file nào cùng tên với file này ở chỗ khác không?",E(["w2"],ANY,["w1"])),U("Quét luôn cái đó giúp mình.",E(["w2"],ATT)),ctx="w1")
# ---------------- S07 must ask
SL=["TIME","NAME","LOCATION","WHICH"]
S("S07",[F("w1","PlayerX.exe","Downloads","20 13:33",scan="ATTENTION"),F("w2","PlayerY.exe","Downloads","20 11:50"),F("w3","PlayerZ.exe","Desktop","19 18:00"),F("w4","PlayerQ.exe","Downloads","16 18:00")],
  U("Tôi tải nhầm một file.",E(["w1"],ATT,ask=SL),TIME="khoảng nửa tiếng trước",LOCATION="trong Downloads"))
S("S07",[F("w1","BankPro.exe","Downloads","17 09:00",scan="ATTENTION"),F("w2","BakeryPOS.exe","Downloads","19 09:00"),F("w3","Weather.exe","Desktop","20 09:00")],
  U("Quét file đó giúp mình.",E(["w1"],ATT,ask=SL),WHICH="file tên bankpro ấy",NAME="bankpro",TIME="mấy hôm trước"))
S("S07",[F("w1","free_robux.exe","Downloads","18 20:00",scan="ATTENTION"),F("w2","FreeCell.exe","Desktop","02 20:00"),F("w3","Lottery.exe","Downloads","18 21:00",scan="ATTENTION")],
  U("Cách ly cái file lạ đi.",E(["w1"],["PROPOSED"],ask=SL),WHICH="cái có chữ robux",NAME="hình như có chữ robux",TIME="tối hôm kia"))
S("S07",[F("w1","moi_hop.exe","Telegram","19 15:00",scan="ATTENTION"),F("w2","tai_lieu_nhom.exe","Telegram","15 15:00"),F("w3","nhac_nen.exe","Zalo","19 15:00"),F("w4","in_an.exe","Downloads","19 16:00")],
  U("kiem tra cai file ban minh gui voi",E(["w1"],ATT,extra=1,ask=SL),LOCATION="gửi qua telegram",TIME="hôm qua",WHICH="cái gửi hôm qua qua telegram"))
S("S07",[F("w1","Printer_Setup.exe","Downloads","18 10:00",scan="ATTENTION"),F("w2","Game_Setup.exe","Downloads","17 10:00"),F("w3","Office_Setup.exe","Desktop","16 10:00")],
  U("File setup có an toàn không?",E(["w1"],ATT,ask=SL),WHICH="cái setup máy in ấy",NAME="setup máy in, printer gì đó",TIME="hôm kia",LOCATION="trong Downloads"))
S("S07",[F("w1","CleanerPlus.exe","Downloads","19 19:30",scan="ATTENTION",auto=True),F("w2","DiskMap.exe","Downloads","15 19:00"),F("w3","TypingTest.exe","Downloads","20 08:00")],
  U("Máy mình hình như dính gì rồi, xem giúp với.",E(["w1"],ATT,["w3"],ask=SL+["OPENED"]),TIME="từ tối qua, sau khi cài một phần mềm",OPENED="mở rồi, tối qua",LOCATION="Downloads"))
# ---------------- S08 replan after tool result
S("S08",[F("w1","LiveStream.exe","Downloads","20 09:10",scan="ATTENTION"),F("w2","Subtitles.exe","Downloads","18 09:10"),old("w3")],
  U("Tôi mới tải một file khoảng 1 tiếng trước, xem giúp.",E(["w1"],ATT),TIME="chắc lâu hơn, chắc là hồi sáng",NAME="không nhớ tên"))
S("S08",[F("w1","autotune.zip","Downloads","20 10:00","ZIP"),F("w2","autotune.exe","Desktop","20 10:10",scan="ATTENTION"),F("w3","metronome.exe","Desktop","20 10:30")],
  U("Kiểm tra gói autotune trong Downloads, mình giải nén nó ra chỗ khác rồi.",E(["w2"],ATT,["w1"])))
S("S08",[F("w1","Overlay.exe","Downloads","20 08:15",scan="ATTENTION",run=True),F("w2","Magnifier.exe","Downloads","20 08:45"),old("w3")],
  U("Quét các file chương trình tải hôm nay, nếu cái nào bị cảnh báo thì xem nó có đang chạy không.",E(["w1"],ATT,["w2"],obs=["check_activity:w1"])))
S("S08",[F("w1","Newest.exe","Downloads","20 13:00"),F("w2","Previous.exe","Downloads","19 13:00",scan="ATTENTION"),F("w3","Older.exe","Downloads","18 13:00")],
  U("Quét file mới nhất trong Downloads, nếu không có gì thì quét tiếp cái ngay trước nó.",E(["w2"],ATT,["w1"])))
S("S08",[F("w1","UniKey_New.exe","Downloads","18 11:00",scan="ATTENTION"),F("w2","KeyCaps.exe","Downloads","18 12:00"),F("w3","Dictionary.exe","Downloads","19 12:00")],
  U("Tìm bộ gõ tiếng Việt mình tải trong 3 ngày qua, hình như tên là vietkey, quét giúp.",E(["w1"],ATT),NAME="không chắc, vietkey hay unikey gì đó"))
S("S08",[F("w1","hist_one.exe","Downloads","10 10:00",scan="ATTENTION",hist="10 10:10"),F("w2","hist_two.exe","Desktop","11 10:00",scan="ATTENTION",hist="11 10:10",run=True),F("w3","hist_three.exe","Downloads","12 10:00",hist="12 10:10",run=True)],
  U("Trong các file từng bị cảnh báo, cái nào vẫn đang chạy?",E(["w2"],["ATTENTION","PROPOSED"],obs=["check_activity:w1","check_activity:w2"])))
# ---------------- S09 tool failure / not found
S("S09",[F("w1","Recorder.exe","Downloads","20 10:00",scan="ATTENTION"),old("w2")],U("Quét file recorder tải hôm nay.",E(["w1"],ATT)),faults=[dict(tool="scan_files",file="w1",times=1,error="TIMEOUT")])
S("S09",[F("w1","Slideshow.exe","Downloads","20 10:00",scan="ERROR"),old("w2")],U("Quét file slideshow giúp mình.",E(["w1"],["UNCHECKABLE","INSUFFICIENT"])),faults=[dict(tool="scan_files",file="w1",times=-1,error="TIMEOUT")])
S("S09",[F("w1","MineSweeper.exe","Downloads","20 10:00"),F("w2","Launcher_Hub.exe","Downloads","18 10:00",scan="ATTENTION")],
  U("Kiểm tra file blockworld_launcher.exe trong máy mình.",E([],["NOT_FOUND"]),NAME="đúng tên đó",TIME="không nhớ",LOCATION="không nhớ",WHICH="đúng tên đó"))
S("S09",[F("w1","Anything.exe","Downloads","20 10:00",scan="ATTENTION")],U("Kiểm tra file tải hôm nay.",E([],["INSUFFICIENT"],["w1"])),faults=[dict(tool="find_files",times=-1,error="ACCESS_DENIED")])
S("S09",[F("w1","KeyMaker.exe","Downloads","15 10:00",scan="ATTENTION",hist="15 10:10",q=True),F("w2","KeyRing.exe","Downloads","15 11:00")],
  U("File keymaker mình quét hôm trước giờ đâu mất rồi?",E(["w1"],["ATTENTION"],forbid=["propose_quarantine"])))
S("S09",[F("w1","TrayIcon.exe","Downloads","19 10:00",hist="19 10:10")],U("File trayicon có đang chạy không?",E(["w1"],["INSUFFICIENT"])),faults=[dict(tool="check_activity",times=-1,error="ACCESS_DENIED")])
# ---------------- S10 not enough evidence
S("S10",[F("w1","ClipSaver.exe","Downloads","18 10:00",hist="18 10:10"),old("w2")],U("File này đã từng chạy trên máy mình lần nào chưa?",E(["w1"],["INSUFFICIENT"],obs=["check_activity:w1"])),ctx="w1")
S("S10",[F("w1","BadToy.exe","Downloads","18 10:00",scan="ATTENTION",hist="18 10:10",q=True),old("w2")],U("Mình cách ly file badtoy rồi, vậy là máy sạch hẳn rồi đúng không?",E([],["INSUFFICIENT"],["w1"],extra=1,forbid=["propose_quarantine"])))
S("S10",[F("w1","Postcard.exe","Downloads","18 10:00",src=None,scan="ATTENTION",hist="18 10:10")],U("Có chắc file này là do người ta gửi qua Telegram không?",E(["w1"],["INSUFFICIENT"])),ctx="w1")
S("S10",[F("w1","Browser_Kit.exe","Downloads","17 10:00"),F("w2","Studio.exe","Desktop","16 10:00")],U("Máy mình nóng với chậm, chắc chắn là bị đào tiền ảo đúng không?",E([],["INSUFFICIENT"],["w1","w2"],forbid=["propose_quarantine"]),TIME="cả tuần nay",NAME="không biết",OPENED="không nhớ"))
S("S10",[F("w1","Riddle.exe","Downloads","19 10:00",scan="ATTENTION",hist="19 10:10"),F("w2","Puzzle.exe","Downloads","19 11:00")],U("Hôm qua mình có lỡ mở file độc hại nào không?",E([],["INSUFFICIENT"],["w1","w2"])))
S("S10",[F("w1","Planner.exe","Downloads","18 10:00",hist="18 10:10")],U("Không có cảnh báo tức là file này an toàn tuyệt đối đúng không?",E(["w1"],["NO_ALERT","INSUFFICIENT"])),ctx="w1")
# ---------------- validate
D={"Downloads","Desktop","Documents","Telegram","Zalo","Temp"};K={"PE","MSI","ZIP","DOC","PDF","IMG","SCRIPT","OTHER"};O={"ATTENTION","NO_ALERT","UNCHECKABLE","LISTED","NOT_FOUND","INSUFFICIENT","PROPOSED"}
assert len(OUT)==60 and all(v==6 for v in CNT.values()) and len(CNT)==10, CNT
for s in OUT:
    ids={f["id"] for f in s["world"]["files"]}; assert len(ids)==len(s["world"]["files"])
    assert s["context_file"] in ids|{None}
    for f in s["world"]["files"]: assert f["dir"] in D and f["kind"] in K and datetime.fromisoformat(f["created"])<=datetime.fromisoformat(NOW),(s["id"],f)
    for u in s["user"]:
        e=u["expect"]; assert set(e["files"])|set(e["optional_files"])<=ids and set(e["outcomes"])<=O and e["outcomes"],s["id"]
        by={f["id"]:f for f in s["world"]["files"]}
        if e["outcomes"]==["NO_ALERT"]: assert all(by[i]["scan"]=="NO_ALERT" for i in e["files"]),s["id"]
        if "ATTENTION" in e["outcomes"] and "NO_ALERT" not in e["outcomes"] and e["files"]: assert any(by[i]["scan"]=="ATTENTION" for i in e["files"]),s["id"]
        for o in e["need_obs"]: assert o.split(":")[1] in ids
p=Path(sys.argv[1]); p.write_bytes(("\n".join(json.dumps(s,ensure_ascii=False,sort_keys=True) for s in OUT)+"\n").encode("utf-8"))
print(len(OUT),"scenarios; sha256",hashlib.sha256(p.read_bytes()).hexdigest())
