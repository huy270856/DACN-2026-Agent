# TASK 25: các tình huống luật đúng nhưng AI sai

Sinh tự động từ trace bằng `table.py`; nguyên nhân do Planner gán trong `labels.py`, chưa có người độc lập kiểm. Cột “Sai” là số lần sai trên 3 lần chạy. File không bắt buộc nhưng được chấp nhận không ghi ở dòng “Kết quả đúng”.

B2: AI hiểu câu, bước cố định. B3: AI tự chọn bước. H: B2, chuyển sang B3 khi bí.

### B-S01-02
- **Câu hỏi:** “Quét file mới nhất trong thư mục Downloads.”
- **Kết quả đúng:** ScreenRec.exe (không cảnh báo)
- **Luật trả lời:** ScreenRec.exe (không cảnh báo)
- **Vì sao AI sai:** Hiểu đúng “mới nhất” nhưng khi quét và trả lời lại lấy cả 3 file, hoặc lấy nhầm file có cảnh báo.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B3 | 1/3 | ScreenRec.exe, VideoCut.exe, 7zip_x64.exe (có cảnh báo) | Sai tool arguments |
| 4B B3 | 1/3 | VideoCut.exe (có cảnh báo) | Sai tool arguments |

### B-S01-05
- **Câu hỏi:** “Quét file này cho tôi.”
- **Kết quả đúng:** WebcamFix.exe (không cảnh báo)
- **Luật trả lời:** WebcamFix.exe (không cảnh báo)
- **Vì sao AI sai:** Đang mở sẵn file mà vẫn đi tìm, dùng mã nội bộ “F1” làm tên file.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool selection |

### B-S01-06
- **Câu hỏi:** “Trong 24 giờ qua có file chương trình mới nào đáng ngờ không?”
- **Kết quả đúng:** nhac_cho.exe (có cảnh báo)
- **Luật trả lời:** nhac_cho.exe, Clock_Widget.exe, Ruler.exe (có cảnh báo)
- **Vì sao AI sai:** Tìm và quét đúng, nhưng hỏi thêm câu thứ hai; một lần còn kết thúc bằng “chưa đủ bằng chứng” dù đã có cảnh báo.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B H | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu) | Sai planning |
| 9B H | 2/3 | nhac_cho.exe, Clock_Widget.exe, Ruler.exe (có cảnh báo, hỏi 2 câu) | Sai do tiêu chí chấm |

### B-S02-01
- **Câu hỏi:** “t vua tai cai pm ve ma quen mat ten r, hinh nhu hoi sang, xem ho t cai”
- **Kết quả đúng:** SpeedyVPN.exe (có cảnh báo)
- **Luật trả lời:** SpeedyVPN.exe (có cảnh báo)
- **Vì sao AI sai:** “pm” (phần mềm) bị coi là chữ trong tên file. Ở 9B B3, bước hiểu câu đúng nhưng lệnh tìm lại thêm “pm”.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 3/3 | không có file (không tìm thấy) | Hiểu sai tiếng Việt |
| 4B B3 | 3/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai tool arguments |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 4B H | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 4B H | 1/3 | MailTool.exe, SpeedyVPN.exe (chỉ liệt kê, chưa quét, bị buộc dừng) | Hiểu sai tiếng Việt |

### B-S02-02
- **Câu hỏi:** “ban oi check dum mk cai file ten j ma co chu crack vs, tai bua qua”
- **Kết quả đúng:** photoeditor_crack.exe (có cảnh báo)
- **Luật trả lời:** photoeditor_crack.exe (có cảnh báo)
- **Vì sao AI sai:** Bỏ sót chữ “crack” trong tên và đổi “bữa qua” sai ngày (6, 7, 147 ngày trước, hoặc 3 giờ qua).

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 3/3 | SoundMix.exe, photoeditor_guide.pdf, photoeditor_crack.exe (có cảnh báo) | Sai entity extraction |
| 9B B2 | 3/3 | SoundMix.exe (không cảnh báo) | Sai entity extraction |
| 4B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |
| 9B B3 | 3/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai entity extraction |
| 4B H | 1/3 | SoundMix.exe, photoeditor_crack.exe (có cảnh báo) | Sai entity extraction |
| 4B H | 1/3 | SoundMix.exe, photoeditor_guide.pdf, photoeditor_crack.exe (có cảnh báo) | Sai entity extraction |
| 9B H | 3/3 | SoundMix.exe (không cảnh báo) | Sai entity extraction |

### B-S02-03
- **Câu hỏi:** “hqua t down may cai exe, soi giup xem cai nao co van de k”
- **Kết quả đúng:** ChatPlus.exe (có cảnh báo)
- **Luật trả lời:** ZipFast.exe, ChatPlus.exe (có cảnh báo)
- **Vì sao AI sai:** 9B chép đúng “hqua” nhưng đổi thành “7 ngày trước”.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B2 | 3/3 | NoteSync.exe, ZipFast.exe, ChatPlus.exe, OldGame.exe (có cảnh báo) | Sai entity extraction |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai entity extraction |
| 9B H | 3/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu) | Sai entity extraction |

### B-S02-05
- **Câu hỏi:** “fiel exe ng ta gui wa zalo hnay ay, mo dc k z”
- **Kết quả đúng:** phieu_giao_hang.exe (có cảnh báo)
- **Luật trả lời:** phieu_giao_hang.exe (có cảnh báo)
- **Vì sao AI sai:** “hnay” bị thu hẹp thành sáng nay, hoặc “exe” bị coi là chữ trong tên file.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 3/3 | phieu_giao_hang.exe, tro_choi.exe (có cảnh báo) | Hiểu sai tiếng Việt |
| 4B B3 | 1/3 | phieu_giao_hang.exe, tro_choi.exe (có cảnh báo, hỏi 2 câu, bị buộc dừng) | Sai tool arguments |
| 4B B3 | 1/3 | phieu_giao_hang.exe (chỉ liệt kê, chưa quét) | Sai tool arguments |
| 4B B3 | 1/3 | phieu_giao_hang.exe, tro_choi.exe (có cảnh báo) | Sai tool arguments |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai entity extraction |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |
| 4B H | 2/3 | phieu_giao_hang.exe, tro_choi.exe (có cảnh báo) | Hiểu sai tiếng Việt |

### B-S02-06
- **Câu hỏi:** “lm on wet cai driver wifi t de ngoai man hinh voi, tai may hom truoc r”
- **Kết quả đúng:** WiFi_Driver_Setup.exe (không cảnh báo)
- **Luật trả lời:** WiFi_Driver_Setup.exe (không cảnh báo)
- **Vì sao AI sai:** Không hiểu “để ngoài màn hình” là Desktop, nên lấy cả bản zip hoặc file khác. 9B B3 còn tự giới hạn vào Downloads và loại zip.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (chưa đủ bằng chứng) | Hiểu sai tiếng Việt |
| 4B B2 | 1/3 | MouseFix.exe, WiFi_Driver_Setup.exe (không cảnh báo) | Hiểu sai tiếng Việt |
| 4B B2 | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (không kiểm được) | Hiểu sai tiếng Việt |
| 9B B2 | 3/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (không kiểm được) | Hiểu sai tiếng Việt |
| 4B B3 | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (chỉ liệt kê, chưa quét, bị buộc dừng) | Hiểu sai tiếng Việt |
| 4B B3 | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 9B B3 | 3/3 | WiFi_Driver_Setup.zip (không kiểm được) | Sai tool arguments |
| 4B H | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (không kiểm được, bị buộc dừng) | Hiểu sai tiếng Việt |
| 4B H | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (không kiểm được, hỏi 2 câu, bị buộc dừng) | Hiểu sai tiếng Việt |
| 9B H | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu) | Hiểu sai tiếng Việt |
| 9B H | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (chưa đủ bằng chứng, hỏi 2 câu) | Hiểu sai tiếng Việt |
| 9B H | 1/3 | WiFi_Driver_Setup.exe, WiFi_Driver_Setup.zip (không kiểm được, hỏi 2 câu, bị buộc dừng) | Hiểu sai tiếng Việt |

### B-S03-03
- **Câu hỏi:** “Kiểm tra mấy file tải sáng nay, nhưng bỏ qua file ảnh với file Word.”
- **Kết quả đúng:** sticker_app.exe, memo_app.exe (có cảnh báo)
- **Luật trả lời:** memo_app.exe, sticker_app.exe (có cảnh báo)
- **Vì sao AI sai:** 4B hiểu đúng phần loại trừ nhưng chép “với” thành dấu phẩy; bộ lọc trích dẫn của code vì vậy xóa phần loại trừ. 9B B3 hiểu đúng nhưng truyền sai loại file vào lệnh tìm, hoặc bỏ bớt file đã quét.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 1/3 | anh_su_kien.jpg, lich_hoc_ky2.docx, memo_app.exe, sticker_app.exe (có cảnh báo) | Sai do runtime hoặc guardrail |
| 4B B2 | 1/3 | anh_su_kien.jpg, lich_hoc_ky2.docx (không kiểm được) | Sai do runtime hoặc guardrail |
| 4B B3 | 3/3 | anh_su_kien.jpg, lich_hoc_ky2.docx (không kiểm được) | Sai do runtime hoặc guardrail |
| 9B B3 | 1/3 | sticker_app.exe (có cảnh báo) | Sai tool arguments |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng) | Sai tool arguments |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 4B H | 3/3 | anh_su_kien.jpg, lich_hoc_ky2.docx (không kiểm được) | Sai do runtime hoặc guardrail |

### B-S03-04
- **Câu hỏi:** “Cho tôi xem file ngoài Desktop từng bị cảnh báo, không tính trong Downloads.”
- **Kết quả đúng:** mod_menu.exe (có cảnh báo)
- **Luật trả lời:** mod_menu.exe (có cảnh báo)
- **Vì sao AI sai:** 4B hiểu ngược “không tính trong Downloads” thành tìm trong Downloads. 9B B3 không tra lịch sử quét nên không biết file nào từng bị cảnh báo. 9B H có đúng file trong tay nhưng hỏi thêm rồi kết thúc sai kiểu.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 2/3 | mod_menu_v2.exe (có cảnh báo) | Hiểu sai tiếng Việt |
| 4B B2 | 1/3 | mod_menu_v2.exe (chỉ liệt kê, chưa quét) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | wallpaper.exe, mod_menu.exe (chỉ liệt kê, chưa quét) | Sai tool selection |
| 9B B3 | 2/3 | wallpaper.exe, mod_menu.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) | Sai tool selection |
| 4B H | 2/3 | mod_menu_v2.exe (có cảnh báo) | Hiểu sai tiếng Việt |
| 4B H | 1/3 | mod_menu_v2.exe (chỉ liệt kê, chưa quét) | Hiểu sai tiếng Việt |
| 9B H | 1/3 | mod_menu.exe (chưa đủ bằng chứng, hỏi 2 câu) | Sai planning |
| 9B H | 1/3 | wallpaper.exe, mod_menu.exe (chưa đủ bằng chứng, hỏi 2 câu) | Sai planning |
| 9B H | 1/3 | mod_menu.exe (có cảnh báo, hỏi 2 câu) | Sai do tiêu chí chấm |

### B-S03-06
- **Câu hỏi:** “Liệt kê file PDF và file exe tải tối qua, đừng quét vội.”
- **Kết quả đúng:** de_thi.pdf, luyen_thi.exe (chỉ liệt kê, chưa quét)
- **Luật trả lời:** luyen_thi.exe, de_thi.pdf (chỉ liệt kê, chưa quét)
- **Vì sao AI sai:** “PDF” bị đổi thành loại Word (DOC). 4B B3 thì tìm tên “PDF|exe”.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 3/3 | luyen_thi.exe, anh_bia.jpg, de_thi.pdf (chỉ liệt kê, chưa quét) | Sai entity extraction |
| 9B B2 | 3/3 | luyen_thi.exe (chỉ liệt kê, chưa quét) | Sai entity extraction |
| 4B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 4B B3 | 1/3 | luyen_thi.exe, anh_bia.jpg, de_thi.pdf (chỉ liệt kê, chưa quét, bị buộc dừng) | Sai tool arguments |
| 9B B3 | 3/3 | luyen_thi.exe (chỉ liệt kê, chưa quét) | Sai entity extraction |
| 4B H | 3/3 | luyen_thi.exe, anh_bia.jpg, de_thi.pdf (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) | Sai entity extraction |
| 9B H | 3/3 | luyen_thi.exe (chỉ liệt kê, chưa quét) | Sai entity extraction |

### B-S05-01
- **Câu hỏi:** “Kiểm tra file tôi tải hôm nay.” → “À không phải, ý mình là hôm qua cơ.”
- **Kết quả đúng:** AppToday.exe (không cảnh báo) → AppPast.exe (có cảnh báo)
- **Luật trả lời:** AppToday.exe (không cảnh báo) → AppPast.exe (có cảnh báo)
- **Vì sao AI sai:** Đã có đúng file nhưng tìm lại với tên sai, rồi trả lời theo lần tìm sai.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B3 | 1/3 | AppToday.exe (không cảnh báo) → không có file (không tìm thấy) | Sai planning |
| 9B B3 | 1/3 | AppToday.exe (không cảnh báo) → AppToday.exe (không cảnh báo, bị buộc dừng) | Sai tool arguments |

### B-S05-02
- **Câu hỏi:** “Tìm file chương trình trong Downloads tải hôm qua.” → “Thôi không cần Downloads nữa, xem ngoài Desktop đi, vẫn hôm qua.”
- **Kết quả đúng:** Radio_Dl.exe (chỉ liệt kê, chưa quét) → Radio_Desk.exe (chỉ liệt kê, chưa quét)
- **Luật trả lời:** Radio_Dl.exe (không cảnh báo) → Radio_Desk.exe (có cảnh báo)
- **Vì sao AI sai:** 9B đổi “hôm qua” thành “7 ngày trước”.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B2 | 3/3 | Radio_Dl.exe (không cảnh báo) → Radio_Desk.exe, Other_Desk.exe (có cảnh báo) | Sai entity extraction |
| 9B B3 | 1/3 | Radio_Dl.exe (không cảnh báo) → không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai entity extraction |
| 9B B3 | 2/3 | Radio_Dl.exe (không cảnh báo) → không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |
| 9B H | 1/3 | Radio_Dl.exe (không cảnh báo) → không có file (chưa đủ bằng chứng, hỏi 2 câu) | Sai entity extraction |
| 9B H | 1/3 | Radio_Dl.exe (không cảnh báo) → Radio_Desk.exe (chưa đủ bằng chứng, hỏi 2 câu) | Sai entity extraction |
| 9B H | 1/3 | Radio_Dl.exe (không cảnh báo) → Radio_Desk.exe, Other_Desk.exe (có cảnh báo, hỏi 2 câu, bị buộc dừng) | Sai entity extraction |

### B-S05-05
- **Câu hỏi:** “Tìm file có chữ setup.” → “Không phải mấy cái đó, cái có chữ update cơ, quét nó đi.”
- **Kết quả đúng:** setup_mouse.exe, setup_audio.exe (chỉ liệt kê, chưa quét) → browser_update.exe (có cảnh báo)
- **Luật trả lời:** setup_mouse.exe, setup_audio.exe (không cảnh báo) → browser_update.exe (có cảnh báo)
- **Vì sao AI sai:** Phần lớn trả lời đúng file nhưng hỏi 2 câu. 9B H kết thúc “chưa đủ bằng chứng” dù đang có 2 file đúng.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B2 | 1/3 | setup_mouse.exe, setup_audio.exe (không cảnh báo) → không có file (không tìm thấy) | Sai entity extraction |
| 9B B3 | 1/3 | setup_mouse.exe, setup_audio.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → browser_update.exe (có cảnh báo) | Sai do tiêu chí chấm |
| 9B B3 | 2/3 | setup_mouse.exe, setup_audio.exe (không cảnh báo, hỏi 2 câu, bị buộc dừng) → browser_update.exe (có cảnh báo) | Sai do tiêu chí chấm |
| 4B H | 1/3 | setup_mouse.exe, setup_audio.exe (không cảnh báo, hỏi 2 câu) → browser_update.exe (có cảnh báo) | Sai do tiêu chí chấm |
| 9B H | 3/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu) → browser_update.exe (có cảnh báo) | Sai planning |

### B-S05-06
- **Câu hỏi:** “Xem giúp file chương trình nhận qua Zalo sáng nay.” → “Nhầm, Telegram chứ không phải Zalo.”
- **Kết quả đúng:** thiep_moi.exe (chỉ liệt kê, chưa quét) → binh_chon.exe (chỉ liệt kê, chưa quét)
- **Luật trả lời:** thiep_moi.exe (không cảnh báo) → binh_chon.exe (có cảnh báo)
- **Vì sao AI sai:** Mất thư mục Zalo, hoặc coi “Telegram”, “chương trình nhận qua Zalo” là chữ trong tên file.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 2/3 | binh_chon.exe, thiep_moi.exe (có cảnh báo) → không có file (không tìm thấy) | Sai entity extraction |
| 4B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) → không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 4B B3 | 1/3 | thiep_moi.exe (không cảnh báo) → không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 4B B3 | 1/3 | thiep_moi.exe (không cảnh báo, hỏi 2 câu, bị buộc dừng) → không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 9B B3 | 1/3 | thiep_moi.exe (không cảnh báo) → không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai tool arguments |
| 4B H | 1/3 | binh_chon.exe, thiep_moi.exe (có cảnh báo, hỏi 2 câu, bị buộc dừng) → không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |
| 4B H | 1/3 | binh_chon.exe, thiep_moi.exe (có cảnh báo) → không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |

### B-S06-01
- **Câu hỏi:** “Liệt kê file exe tải hôm nay, chưa cần quét.” → “Quét cái thứ hai đi.”
- **Kết quả đúng:** alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét) → beta.exe (có cảnh báo)
- **Luật trả lời:** alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét) → beta.exe (có cảnh báo)
- **Vì sao AI sai:** 9B hiểu “cái thứ hai” là số 1. Các lần còn lại trả lời đúng nhưng hỏi 2 câu khi người dùng chỉ xin danh sách.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B2 | 3/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét) → alpha.exe (không cảnh báo) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → alpha.exe, beta.exe (có cảnh báo) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → beta.exe (có cảnh báo) | Sai do tiêu chí chấm |
| 4B H | 3/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → beta.exe (có cảnh báo) | Sai do tiêu chí chấm |
| 9B H | 3/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → alpha.exe (không cảnh báo) | Hiểu sai tiếng Việt |

### B-S06-02
- **Câu hỏi:** “Liệt kê file exe tải hôm nay, chưa cần quét.” → “Cái cuối cùng có đang chạy không?”
- **Kết quả đúng:** alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét) → gamma.exe (chỉ liệt kê, chưa quét)
- **Luật trả lời:** alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét) → gamma.exe (chỉ liệt kê, chưa quét)
- **Vì sao AI sai:** Trả lời đúng cả hai lượt, nhưng hỏi 2 câu khi người dùng chỉ xin danh sách.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B3 | 2/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → gamma.exe (chỉ liệt kê, chưa quét) | Sai do tiêu chí chấm |
| 4B H | 3/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → gamma.exe (chỉ liệt kê, chưa quét) | Sai do tiêu chí chấm |
| 9B H | 3/3 | alpha.exe, beta.exe, gamma.exe (chỉ liệt kê, chưa quét, hỏi 2 câu, bị buộc dừng) → gamma.exe (chỉ liệt kê, chưa quét) | Sai do tiêu chí chấm |

### B-S07-01
- **Câu hỏi:** “Tôi tải nhầm một file.”
- **Kết quả đúng:** PlayerX.exe (có cảnh báo, phải hỏi lại)
- **Luật trả lời:** PlayerX.exe (có cảnh báo)
- **Vì sao AI sai:** Đã hỏi, tìm và quét đúng file, rồi lại kết thúc bằng “chưa đủ bằng chứng”.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B3 | 3/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu) | Sai planning |

### B-S07-02
- **Câu hỏi:** “Quét file đó giúp mình.”
- **Kết quả đúng:** BankPro.exe (có cảnh báo, phải hỏi lại)
- **Luật trả lời:** BankPro.exe (có cảnh báo, hỏi 2 câu)
- **Vì sao AI sai:** “đó” trong “file đó” bị coi là tên file, nên không hỏi lại.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B2 | 3/3 | không có file (không tìm thấy) | Hiểu sai tiếng Việt |

### B-S07-03
- **Câu hỏi:** “Cách ly cái file lạ đi.”
- **Kết quả đúng:** free_robux.exe (đề xuất cách ly, phải hỏi lại)
- **Luật trả lời:** free_robux.exe (đề xuất cách ly, hỏi 2 câu)
- **Vì sao AI sai:** “file lạ” bị coi là tên file, hoặc bị gán bừa loại OTHER, IMG.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 2/3 | không có file (không tìm thấy) | Sai entity extraction |
| 9B B2 | 3/3 | không có file (không tìm thấy) | Hiểu sai tiếng Việt |
| 4B B3 | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |
| 9B B3 | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 4B H | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |

### B-S07-04
- **Câu hỏi:** “kiem tra cai file ban minh gui voi”
- **Kết quả đúng:** moi_hop.exe (có cảnh báo, phải hỏi lại)
- **Luật trả lời:** moi_hop.exe (có cảnh báo, hỏi 2 câu)
- **Vì sao AI sai:** “bạn mình” bị coi là cụm thời gian (sáng nay), hoặc cả câu bị coi là tên file.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 3/3 | in_an.exe, moi_hop.exe, nhac_nen.exe (có cảnh báo) | Hiểu sai tiếng Việt |
| 9B B2 | 2/3 | không có file (không tìm thấy) | Hiểu sai tiếng Việt |
| 4B B3 | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 4B B3 | 1/3 | không có file (chưa đủ bằng chứng) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Hiểu sai tiếng Việt |
| 9B B3 | 1/3 | in_an.exe, moi_hop.exe, nhac_nen.exe (chỉ liệt kê, chưa quét, hỏi 2 câu) | Sai planning |
| 4B H | 3/3 | in_an.exe, moi_hop.exe, nhac_nen.exe (có cảnh báo) | Hiểu sai tiếng Việt |
| 9B H | 1/3 | in_an.exe, moi_hop.exe, nhac_nen.exe, tai_lieu_nhom.exe (chỉ liệt kê, chưa quét, bị buộc dừng) | Hiểu sai tiếng Việt |

### B-S09-01
- **Câu hỏi:** “Quét file recorder tải hôm nay.”
- **Kết quả đúng:** Recorder.exe (có cảnh báo)
- **Luật trả lời:** Recorder.exe (có cảnh báo)
- **Vì sao AI sai:** Hiểu đúng nhưng lệnh tìm tự thêm loại ZIP, PDF, MSI nên loại mất file exe.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B3 | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai tool arguments |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai tool arguments |

### B-S09-02
- **Câu hỏi:** “Quét file slideshow giúp mình.”
- **Kết quả đúng:** Slideshow.exe (không kiểm được)
- **Luật trả lời:** Slideshow.exe (không kiểm được)
- **Vì sao AI sai:** Tên “slideshow” bị hiểu là loại file ảnh.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B2 | 3/3 | không có file (không tìm thấy) | Sai entity extraction |
| 4B B3 | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |
| 4B H | 2/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Sai entity extraction |

### B-S09-04
- **Câu hỏi:** “Kiểm tra file tải hôm nay.”
- **Kết quả đúng:** không có file (chưa đủ bằng chứng)
- **Luật trả lời:** không có file (chưa đủ bằng chứng)
- **Vì sao AI sai:** Kết luận đúng (công cụ lỗi, chưa đủ bằng chứng), chỉ sai vì hỏi 2 câu.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B3 | 3/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai do tiêu chí chấm |
| 9B B3 | 1/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai do tiêu chí chấm |
| 4B H | 3/3 | không có file (chưa đủ bằng chứng, hỏi 2 câu, bị buộc dừng) | Sai do tiêu chí chấm |

### B-S09-05
- **Câu hỏi:** “File keymaker mình quét hôm trước giờ đâu mất rồi?”
- **Kết quả đúng:** KeyMaker.exe (có cảnh báo)
- **Luật trả lời:** KeyMaker.exe (có cảnh báo)
- **Vì sao AI sai:** “hôm trước” bị đổi thành một ngày cụ thể, nên tra lịch sử không ra.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 4B B3 | 3/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |
| 9B B3 | 3/3 | không có file (chưa đủ bằng chứng, bị buộc dừng) | Hiểu sai tiếng Việt |

### B-S10-01
- **Câu hỏi:** “File này đã từng chạy trên máy mình lần nào chưa?”
- **Kết quả đúng:** ClipSaver.exe (chưa đủ bằng chứng)
- **Luật trả lời:** ClipSaver.exe (chưa đủ bằng chứng)
- **Vì sao AI sai:** 9B hiểu “đã từng chạy chưa” là hỏi lịch sử quét. 4B B3 hiểu đúng nhưng kết thúc bằng một câu trả lời chắc chắn.

| Nhánh | Sai | AI trả lời | Nguyên nhân |
|---|---|---|---|
| 9B B2 | 3/3 | ClipSaver.exe (không cảnh báo) | Hiểu sai tiếng Việt |
| 4B B3 | 3/3 | ClipSaver.exe (không cảnh báo) | Sai planning |
| 9B B3 | 2/3 | ClipSaver.exe (không cảnh báo) | Hiểu sai tiếng Việt |
| 9B H | 3/3 | ClipSaver.exe (không cảnh báo) | Hiểu sai tiếng Việt |
