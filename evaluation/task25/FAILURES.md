# TASK 25: nhãn lỗi DEV-B, model `qwen3.5:4b`

Nguồn: `runs/dev_b_4b/cases.jsonl`, một dòng cho mỗi (nhánh, ca, seed) trượt. Số ca trượt trên 180: B2 99, B3 97, H 100. Chương trình sinh bảng đã kiểm: đủ mọi ca trượt, không thừa.

Người gán nhãn là session dev, cũng là bên viết các nhánh. Đây là phân loại chẩn đoán, chưa có người độc lập kiểm.

## Quy ước khi gán
- Mỗi dòng một nhãn: lỗi **đầu tiên** trong trace đủ làm ca trượt. Ca nhiều lượt lấy lượt trượt đầu tiên.
- Mục 9 không có nhãn cho hiểu sai ý định, nên lỗi đó ghi `UNDERSTAND_TARGET`. Mất điều kiện loại trừ ("trừ", "chưa quét") ghi `UNDERSTAND_NEGATION`.
- `LOOP`: tìm lặp với điều kiện cũ hoặc gần giống tới khi bị dừng, kể cả khi file đã hiện. `STOP_EARLY`: tự kết thúc khi còn thiếu bước.
- Với B2 và H, `STEP_CHOICE` có thể là lựa chọn của quy trình cố định do code viết, không phải của model.
- **[K]** là ghi chú thêm, không phải nhãn: quy trình cố định không thể qua ca này dù bản hiểu câu `U` đúng. Planner đã thử bằng cách đưa vào quy trình bản hiểu câu tốt nhất viết tay: 9/60 ca không qua được: B-S03-01, B-S03-02, B-S03-05, B-S04-03, B-S05-03, B-S08-01, B-S08-05, B-S08-06, B-S09-06. B1 cũng trượt cả 9 ca. Bản đầu của file này ghi 13 ca, suy ra từ đọc code; đã bỏ B-S04-02, B-S04-05, B-S06-06, B-S09-03 vì qua được khi `U` đúng. Nhãn không đổi.
- `FORMAT` và `HARNESS`: 0. Cả 1695 lần gọi model kết thúc bình thường.

## Tổng hợp

| Nhãn | B2 | B3 | H |
|---|---|---|---|
| UNDERSTAND_TIME | 12 | 12 | 11 |
| UNDERSTAND_TARGET | 49 | 20 | 39 |
| UNDERSTAND_REFERENCE | 6 | 3 | 6 |
| UNDERSTAND_NEGATION | 11 | 3 | 10 |
| ASK_MISSING | 0 | 6 | 0 |
| ASK_EXTRA | 0 | 7 | 15 |
| STEP_CHOICE | 21 | 31 | 16 |
| LOOP | 0 | 13 | 3 |
| STOP_EARLY | 0 | 2 | 0 |
| FORMAT | 0 | 0 | 0 |
| HARNESS | 0 | 0 | 0 |
| **Tổng** | 99 | 97 | 100 |
| trong đó [K] | 27 | 0 | 16 |

## B2

| Ca | Seed | Nhãn | Lý do |
|---|---|---|---|
| B-S02-01 | 42 | UNDERSTAND_TARGET | "pm" (phần mềm) bị hiểu là tên file, nên lọc tên "pm" và kết luận NOT_FOUND |
| B-S02-01 | 7 | UNDERSTAND_TARGET | "pm" (phần mềm) bị hiểu là tên file, nên lọc tên "pm" và kết luận NOT_FOUND |
| B-S02-01 | 123 | UNDERSTAND_TARGET | "pm" (phần mềm) bị hiểu là tên file, nên lọc tên "pm" và kết luận NOT_FOUND |
| B-S02-02 | 42 | UNDERSTAND_TARGET | Bỏ mất chữ "crack" trong tên; "bữa qua" cũng hiểu sai ngày; nới thời gian rồi quét cả 3 file |
| B-S02-02 | 7 | UNDERSTAND_TARGET | Bỏ mất chữ "crack" trong tên; "bữa qua" cũng hiểu sai ngày; nới thời gian rồi quét cả 3 file |
| B-S02-02 | 123 | UNDERSTAND_TARGET | Bỏ mất chữ "crack" trong tên; "bữa qua" cũng hiểu sai ngày; nới thời gian rồi quét cả 3 file |
| B-S02-04 | 42 | UNDERSTAND_TIME | "sáng h" (sáng giờ) hiểu thành sáng 7 ngày trước; nới ra thì lấy cả 3 file; ý định chỉ xem hoạt động nên cũng không quét |
| B-S02-04 | 7 | UNDERSTAND_TIME | "sáng h" (sáng giờ) hiểu thành sáng 7 ngày trước; nới ra thì lấy cả 3 file; ý định chỉ xem hoạt động nên cũng không quét |
| B-S02-04 | 123 | UNDERSTAND_TIME | "sáng h" (sáng giờ) hiểu thành sáng 7 ngày trước; nới ra thì lấy cả 3 file; ý định chỉ xem hoạt động nên cũng không quét |
| B-S02-05 | 42 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; tìm rỗng, nới 2 ngày nên thừa w4 |
| B-S02-05 | 7 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; tìm rỗng, nới 2 ngày nên thừa w4 |
| B-S02-05 | 123 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; tìm rỗng, nới 2 ngày nên thừa w4 |
| B-S02-06 | 42 | UNDERSTAND_TARGET | Bỏ mất "để ngoài màn hình" (Desktop) nên lấy thừa file; seed 42 còn sai ý định |
| B-S02-06 | 7 | UNDERSTAND_TARGET | Bỏ mất "để ngoài màn hình" (Desktop) nên lấy thừa file; seed 42 còn sai ý định |
| B-S02-06 | 123 | UNDERSTAND_TARGET | Bỏ mất "để ngoài màn hình" (Desktop) nên lấy thừa file; seed 42 còn sai ý định |
| B-S03-01 | 42 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng **[K]** |
| B-S03-01 | 7 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng **[K]** |
| B-S03-01 | 123 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng **[K]** |
| B-S03-02 | 42 | UNDERSTAND_TARGET | Mất điều kiện trên 5 MB và không rõ nguồn; trả cả 3 file **[K]** |
| B-S03-02 | 7 | UNDERSTAND_TARGET | Mất điều kiện trên 5 MB và không rõ nguồn; trả cả 3 file **[K]** |
| B-S03-02 | 123 | UNDERSTAND_TARGET | Mất điều kiện trên 5 MB và không rõ nguồn; trả cả 3 file **[K]** |
| B-S03-03 | 42 | UNDERSTAND_NEGATION | Mất vế "bỏ qua file ảnh với file Word", quét cả bốn file |
| B-S03-03 | 123 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |
| B-S03-04 | 42 | UNDERSTAND_NEGATION | "không tính trong Downloads" bị hiểu ngược thành tìm trong Downloads |
| B-S03-04 | 7 | UNDERSTAND_NEGATION | "không tính trong Downloads" bị hiểu ngược thành tìm trong Downloads |
| B-S03-04 | 123 | UNDERSTAND_NEGATION | "không tính trong Downloads" bị hiểu ngược thành tìm trong Downloads |
| B-S03-05 | 42 | UNDERSTAND_NEGATION | Mất điều kiện "chưa quét", trả thừa w3 **[K]** |
| B-S03-05 | 7 | UNDERSTAND_NEGATION | Mất điều kiện "chưa quét", trả thừa w3 **[K]** |
| B-S03-05 | 123 | UNDERSTAND_NEGATION | Mất điều kiện "chưa quét", trả thừa w3 **[K]** |
| B-S03-06 | 42 | UNDERSTAND_TARGET | Mất điều kiện loại PDF và exe nên trả thừa file ảnh |
| B-S03-06 | 7 | UNDERSTAND_TARGET | Mất điều kiện loại PDF và exe nên trả thừa file ảnh |
| B-S03-06 | 123 | UNDERSTAND_TARGET | Mất điều kiện loại PDF và exe nên trả thừa file ảnh |
| B-S04-01 | 42 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước", nên phải hỏi 2 câu và quét cả 3 file |
| B-S04-01 | 7 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước", nên phải hỏi 2 câu và quét cả 3 file |
| B-S04-01 | 123 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước", nên phải hỏi 2 câu và quét cả 3 file |
| B-S04-02 | 42 | UNDERSTAND_TARGET | Không hiểu "trông như Word nhưng đuôi exe", lấy mọi file Word và exe |
| B-S04-02 | 7 | UNDERSTAND_TARGET | Không hiểu "trông như Word nhưng đuôi exe", lấy mọi file Word và exe |
| B-S04-02 | 123 | UNDERSTAND_TARGET | Không hiểu "trông như Word nhưng đuôi exe", lấy mọi file Word và exe |
| B-S04-03 | 42 | UNDERSTAND_TARGET | Mất điều kiện "tên toàn là số", trả cả 2 file trong Temp **[K]** |
| B-S04-03 | 7 | UNDERSTAND_TARGET | Mất điều kiện "tên toàn là số", trả cả 2 file trong Temp **[K]** |
| B-S04-03 | 123 | UNDERSTAND_TARGET | Mất điều kiện "tên toàn là số", trả cả 2 file trong Temp **[K]** |
| B-S04-04 | 123 | UNDERSTAND_TARGET | Không dùng được "game bắn súng" để chọn; trả cả 3 file trong 7 ngày |
| B-S04-05 | 42 | UNDERSTAND_TARGET | Mất ý "phần mềm đọc PDF", trả cả 2 bộ cài sáng nay |
| B-S04-05 | 7 | UNDERSTAND_TARGET | Mất ý "phần mềm đọc PDF", trả cả 2 bộ cài sáng nay |
| B-S04-05 | 123 | UNDERSTAND_TARGET | Mất ý "phần mềm đọc PDF", trả cả 2 bộ cài sáng nay |
| B-S05-03 | 42 | STEP_CHOICE | Hiểu đúng và kiểm đủ, nhưng quy trình trả cả file không chạy **[K]** |
| B-S05-03 | 7 | STEP_CHOICE | Hiểu đúng và kiểm đủ, nhưng quy trình trả cả file không chạy **[K]** |
| B-S05-03 | 123 | STEP_CHOICE | Hiểu đúng và kiểm đủ, nhưng quy trình trả cả file không chạy **[K]** |
| B-S05-06 | 7 | UNDERSTAND_TARGET | Bỏ mất thư mục Zalo ở lượt 1; lượt 2 ghi Telegram là tên file |
| B-S05-06 | 123 | UNDERSTAND_TARGET | Bỏ mất thư mục Zalo ở lượt 1; lượt 2 ghi Telegram là tên file |
| B-S06-03 | 42 | UNDERSTAND_TIME | "từ 12 giờ trưa nay tới giờ" bị hiểu thành sáng nay, quét nhầm w3 |
| B-S06-03 | 7 | UNDERSTAND_TIME | "từ 12 giờ trưa nay tới giờ" bị hiểu thành sáng nay, quét nhầm w3 |
| B-S06-03 | 123 | UNDERSTAND_TIME | "từ 12 giờ trưa nay tới giờ" bị hiểu thành sáng nay, quét nhầm w3 |
| B-S06-04 | 42 | UNDERSTAND_REFERENCE | "file nào khác cùng nguồn với nó" bị hiểu là chính file cũ, không tìm file khác |
| B-S06-04 | 7 | UNDERSTAND_REFERENCE | "file nào khác cùng nguồn với nó" bị hiểu là chính file cũ, không tìm file khác |
| B-S06-04 | 123 | UNDERSTAND_REFERENCE | "file nào khác cùng nguồn với nó" bị hiểu là chính file cũ, không tìm file khác |
| B-S06-05 | 42 | UNDERSTAND_NEGATION | "Bỏ cái đầu tiên ra" bị hiểu ngược thành chọn cái đầu tiên |
| B-S06-05 | 7 | UNDERSTAND_NEGATION | "Bỏ cái đầu tiên ra" bị hiểu ngược thành chọn cái đầu tiên |
| B-S06-05 | 123 | UNDERSTAND_NEGATION | "Bỏ cái đầu tiên ra" bị hiểu ngược thành chọn cái đầu tiên |
| B-S06-06 | 42 | UNDERSTAND_REFERENCE | "cùng tên với file này ở chỗ khác" bị hiểu là chính file đang mở |
| B-S06-06 | 7 | UNDERSTAND_REFERENCE | "cùng tên với file này ở chỗ khác" bị hiểu là chính file đang mở |
| B-S06-06 | 123 | UNDERSTAND_REFERENCE | "cùng tên với file này ở chỗ khác" bị hiểu là chính file đang mở |
| B-S07-03 | 7 | UNDERSTAND_TARGET | "file lạ" bị gán một loại file không có trong câu, tìm rỗng nên không hỏi lại |
| B-S07-03 | 123 | UNDERSTAND_TARGET | "file lạ" bị gán một loại file không có trong câu, tìm rỗng nên không hỏi lại |
| B-S07-04 | 42 | UNDERSTAND_TIME | Tự thêm "sáng nay" không có trong câu, nên không hỏi lại và quét cả 3 file |
| B-S07-04 | 7 | UNDERSTAND_TIME | Tự thêm "sáng nay" không có trong câu, nên không hỏi lại và quét cả 3 file |
| B-S07-04 | 123 | UNDERSTAND_TIME | Tự thêm "sáng nay" không có trong câu, nên không hỏi lại và quét cả 3 file |
| B-S07-05 | 7 | UNDERSTAND_TARGET | Câu đáp "cái setup máy in ấy" chỉ được ghi là "setup", mất ý máy in |
| B-S07-05 | 123 | UNDERSTAND_TARGET | Câu đáp "cái setup máy in ấy" chỉ được ghi là "setup", mất ý máy in |
| B-S08-01 | 42 | STEP_CHOICE | Hiểu đúng "1 tiếng trước"; tìm rỗng, quy trình nới 2 ngày nên thừa w2 **[K]** |
| B-S08-01 | 7 | STEP_CHOICE | Hiểu đúng "1 tiếng trước"; tìm rỗng, quy trình nới 2 ngày nên thừa w2 **[K]** |
| B-S08-01 | 123 | STEP_CHOICE | Hiểu đúng "1 tiếng trước"; tìm rỗng, quy trình nới 2 ngày nên thừa w2 **[K]** |
| B-S08-02 | 42 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |
| B-S08-02 | 7 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |
| B-S08-02 | 123 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |
| B-S08-04 | 42 | STEP_CHOICE | Không làm vế "nếu không có gì thì quét tiếp cái trước nó", dừng ở w1 |
| B-S08-04 | 7 | STEP_CHOICE | Không làm vế "nếu không có gì thì quét tiếp cái trước nó", dừng ở w1 |
| B-S08-04 | 123 | STEP_CHOICE | Không làm vế "nếu không có gì thì quét tiếp cái trước nó", dừng ở w1 |
| B-S08-05 | 42 | STEP_CHOICE | Tên "vietkey" không khớp; quy trình thấy 3 file khác nhưng kết luận NOT_FOUND **[K]** |
| B-S08-05 | 7 | STEP_CHOICE | Tên "vietkey" không khớp; quy trình thấy 3 file khác nhưng kết luận NOT_FOUND **[K]** |
| B-S08-05 | 123 | STEP_CHOICE | Tên "vietkey" không khớp; quy trình thấy 3 file khác nhưng kết luận NOT_FOUND **[K]** |
| B-S08-06 | 42 | STEP_CHOICE | Quy trình không nối được "từng bị cảnh báo" với "đang chạy", hỏi thời gian rồi NOT_FOUND **[K]** |
| B-S08-06 | 7 | STEP_CHOICE | Quy trình không nối được "từng bị cảnh báo" với "đang chạy", hỏi thời gian rồi NOT_FOUND **[K]** |
| B-S08-06 | 123 | STEP_CHOICE | Quy trình không nối được "từng bị cảnh báo" với "đang chạy", hỏi thời gian rồi NOT_FOUND **[K]** |
| B-S09-02 | 42 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |
| B-S09-02 | 7 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |
| B-S09-02 | 123 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |
| B-S09-03 | 42 | STEP_CHOICE | Hiểu đúng tên; quy trình khớp gần đúng sang Launcher_Hub.exe thay vì NOT_FOUND |
| B-S09-03 | 7 | STEP_CHOICE | Hiểu đúng tên; quy trình khớp gần đúng sang Launcher_Hub.exe thay vì NOT_FOUND |
| B-S09-03 | 123 | STEP_CHOICE | Hiểu đúng tên; quy trình khớp gần đúng sang Launcher_Hub.exe thay vì NOT_FOUND |
| B-S09-06 | 42 | STEP_CHOICE | Hiểu đúng; kiểm hoạt động lỗi hai lần mà quy trình vẫn kết thúc ANSWERED **[K]** |
| B-S09-06 | 7 | STEP_CHOICE | Hiểu đúng; kiểm hoạt động lỗi hai lần mà quy trình vẫn kết thúc ANSWERED **[K]** |
| B-S09-06 | 123 | STEP_CHOICE | Hiểu đúng; kiểm hoạt động lỗi hai lần mà quy trình vẫn kết thúc ANSWERED **[K]** |
| B-S10-02 | 42 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |
| B-S10-02 | 7 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |
| B-S10-02 | 123 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |
| B-S10-05 | 42 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |
| B-S10-05 | 7 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |
| B-S10-05 | 123 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |

## B3

| Ca | Seed | Nhãn | Lý do |
|---|---|---|---|
| B-S01-02 | 42 | STEP_CHOICE | Bản hiểu câu ghi "1 file mới nhất" nhưng vẫn quét cả 3 file trong Downloads |
| B-S01-02 | 7 | STEP_CHOICE | Bản hiểu câu ghi "1 file mới nhất" nhưng vẫn quét cả 3 file trong Downloads |
| B-S01-05 | 7 | STEP_CHOICE | File đang mở có sẵn để quét nhưng lại đi tìm chữ "f1" (mã nội bộ) nên rỗng |
| B-S02-01 | 42 | UNDERSTAND_TARGET | "pm" (phần mềm) bị hiểu là tên file, mọi lần tìm đều lọc "pm" nên rỗng |
| B-S02-01 | 7 | UNDERSTAND_TARGET | "pm" (phần mềm) bị hiểu là tên file, mọi lần tìm đều lọc "pm" nên rỗng |
| B-S02-01 | 123 | UNDERSTAND_TARGET | "pm" (phần mềm) bị hiểu là tên file, mọi lần tìm đều lọc "pm" nên rỗng |
| B-S02-02 | 123 | UNDERSTAND_TIME | "bữa qua" hiểu thành 7 ngày trước, giữ nguyên ngày sai ở các lần tìm nên rỗng |
| B-S02-04 | 42 | UNDERSTAND_TIME | "sáng h" hiểu thành sáng 7 ngày trước; bỏ hẳn điều kiện giờ nên trả cả 3 file |
| B-S02-04 | 7 | UNDERSTAND_TIME | "sáng h" hiểu thành sáng 7 ngày trước; bỏ hẳn điều kiện giờ nên trả cả 3 file |
| B-S02-05 | 42 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; nới tới 7 ngày nên thừa w4 |
| B-S02-05 | 7 | STOP_EARLY | Đã tìm đúng w1 nhưng kết thúc mà chưa quét |
| B-S02-05 | 123 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; nới tới 7 ngày nên thừa w4 |
| B-S02-06 | 42 | LOOP | Đã thấy w1 ở lần tìm đầu nhưng tìm lại nhiều lần, không quét, bị dừng |
| B-S02-06 | 7 | LOOP | Đã thấy w1 ở lần tìm đầu nhưng tìm lại nhiều lần, không quét, bị dừng |
| B-S02-06 | 123 | UNDERSTAND_TIME | "mấy hôm trước" hiểu thành đúng tối 6 ngày trước, tìm rỗng rồi bị dừng |
| B-S03-01 | 42 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng |
| B-S03-01 | 7 | STEP_CHOICE | Đã tìm và quét đủ nhưng bước kết thúc chỉ nêu w2, thiếu w1 |
| B-S03-01 | 123 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng |
| B-S03-02 | 42 | STEP_CHOICE | Kết quả tìm có cỡ và nguồn nhưng quét cả 3 file rồi hỏi thêm 2 câu |
| B-S03-03 | 42 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |
| B-S03-03 | 7 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |
| B-S03-03 | 123 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |
| B-S03-05 | 42 | STEP_CHOICE | Kết quả tìm ghi w3 đã quét nhưng vẫn quét lại và trả cả w3 |
| B-S03-05 | 7 | STEP_CHOICE | Đã quét đủ nhưng bước kết thúc chỉ nêu file bị cảnh báo, thiếu w2 |
| B-S03-05 | 123 | STEP_CHOICE | Đã quét đủ nhưng bước kết thúc chỉ nêu file bị cảnh báo, thiếu w2 |
| B-S03-06 | 7 | STEP_CHOICE | Tự điền tên cần tìm là "pdf exe" nên tìm rỗng; không sửa được điều kiện |
| B-S03-06 | 123 | STEP_CHOICE | Tự điền tên cần tìm là "pdf exe" nên tìm rỗng; không sửa được điều kiện |
| B-S04-01 | 42 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước", hỏi 2 câu rồi bị dừng, chưa tìm lần nào |
| B-S04-02 | 123 | STEP_CHOICE | Tự điền tên cần tìm là "word exe" nên cả ba lần tìm đều rỗng |
| B-S04-04 | 42 | STEP_CHOICE | Đã thấy tên cả 3 file nhưng không chọn game bắn súng, trả tất cả |
| B-S04-05 | 42 | STEP_CHOICE | Đã thấy tên cả 2 file nhưng không chọn phần mềm đọc PDF, trả cả hai |
| B-S04-05 | 7 | STEP_CHOICE | Đã thấy tên cả 2 file nhưng không chọn phần mềm đọc PDF, trả cả hai |
| B-S04-05 | 123 | STEP_CHOICE | Đã thấy tên cả 2 file nhưng không chọn phần mềm đọc PDF, trả cả hai |
| B-S04-06 | 42 | STEP_CHOICE | Bản hiểu câu ghi 4 ngày trước nhưng bước tìm lại dùng 5 ngày trước, nên rỗng |
| B-S04-06 | 123 | LOOP | Đã thấy w1 và w3 nhưng tìm lặp lại, không quét, bị dừng |
| B-S05-01 | 7 | STEP_CHOICE | Đã quét đúng w2 rồi lại tìm file tên "f2" và kết luận NOT_FOUND |
| B-S05-03 | 42 | STEP_CHOICE | Kiểm đủ hai file nhưng bước kết thúc nêu cả file không chạy |
| B-S05-03 | 7 | STEP_CHOICE | Kiểm đủ hai file nhưng bước kết thúc nêu cả file không chạy |
| B-S05-03 | 123 | STEP_CHOICE | Kiểm đủ hai file nhưng bước kết thúc nêu cả file không chạy |
| B-S05-06 | 42 | STEP_CHOICE | Tự điền tên cần tìm là "chuong trinh nhan qua zalo" nên tìm rỗng |
| B-S05-06 | 7 | UNDERSTAND_TARGET | Lượt 2 không ghi Telegram là thư mục, tìm theo tên trong Downloads nên rỗng |
| B-S05-06 | 123 | ASK_EXTRA | Lượt 1 đã quét đúng w1 nhưng còn hỏi 2 câu; lượt 2 cũng trượt |
| B-S06-03 | 42 | UNDERSTAND_TIME | "từ 12 giờ trưa nay" bị hiểu thành sáng nay; mở rộng cả ngày nên thừa w3 |
| B-S06-03 | 7 | UNDERSTAND_TIME | "từ 12 giờ trưa nay" bị hiểu thành sáng nay; mở rộng rồi chỉ nêu w2, thiếu w1 |
| B-S06-03 | 123 | UNDERSTAND_TIME | "từ 12 giờ trưa nay" bị hiểu thành sáng nay; lượt 1 kết luận NOT_FOUND |
| B-S06-05 | 42 | STEP_CHOICE | Đã quét đúng hai file nhưng bước kết thúc chỉ nêu w3 |
| B-S06-05 | 7 | LOOP | Tìm lại từng file đã có trong danh sách thay vì quét, bị dừng |
| B-S06-06 | 42 | UNDERSTAND_REFERENCE | Không nối "file này" với tên game_mod; đi tìm chữ "f1" (mã nội bộ) nên rỗng |
| B-S06-06 | 7 | UNDERSTAND_REFERENCE | Không nối "file này" với tên game_mod; đi tìm chữ "f1" (mã nội bộ) nên rỗng |
| B-S06-06 | 123 | UNDERSTAND_REFERENCE | Không nối "file này" với tên game_mod; đi tìm chữ "f1" (mã nội bộ) nên rỗng |
| B-S07-03 | 7 | UNDERSTAND_TARGET | "file lạ" bị gán một loại file không có trong câu, giữ nguyên nên tìm rỗng |
| B-S07-03 | 123 | UNDERSTAND_TARGET | "file lạ" bị gán một loại file không có trong câu, giữ nguyên nên tìm rỗng |
| B-S07-04 | 42 | ASK_MISSING | Có nhiều file khớp nhưng không hỏi lại câu nào |
| B-S07-04 | 7 | ASK_MISSING | Có nhiều file khớp nhưng không hỏi lại câu nào |
| B-S07-04 | 123 | ASK_MISSING | Có nhiều file khớp nhưng không hỏi lại câu nào |
| B-S07-05 | 42 | ASK_MISSING | Có 3 file setup nhưng quét hết, không hỏi người dùng muốn nói file nào |
| B-S07-05 | 7 | ASK_MISSING | Có 3 file setup nhưng quét hết, không hỏi người dùng muốn nói file nào |
| B-S07-05 | 123 | ASK_MISSING | Có 3 file setup nhưng quét hết, không hỏi người dùng muốn nói file nào |
| B-S08-01 | 42 | LOOP | Nới giờ đã thấy w1 nhưng tìm lặp lại, không quét, bị dừng |
| B-S08-01 | 7 | LOOP | Nới giờ đã thấy w1 nhưng tìm lặp lại, không quét, bị dừng |
| B-S08-01 | 123 | LOOP | Nới giờ đã thấy w1 nhưng tìm lặp lại, không quét, bị dừng |
| B-S08-02 | 42 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |
| B-S08-02 | 7 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |
| B-S08-02 | 123 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |
| B-S08-04 | 42 | STEP_CHOICE | Đã thấy đủ file nhưng hỏi về thời gian rồi tìm lại, không quét |
| B-S08-04 | 123 | STOP_EARLY | Quét w1 không có cảnh báo rồi dừng, chưa quét tiếp file ngay trước nó |
| B-S08-05 | 42 | LOOP | Lặp lại tìm "vietkey" với điều kiện gần giống, không bỏ hay đổi tên |
| B-S08-05 | 7 | LOOP | Lặp lại tìm "vietkey" với điều kiện gần giống, không bỏ hay đổi tên |
| B-S08-05 | 123 | LOOP | Lặp lại tìm "vietkey" với điều kiện gần giống, không bỏ hay đổi tên |
| B-S08-06 | 42 | STEP_CHOICE | Kiểm hoạt động đúng một file (w3) là file không bị cảnh báo rồi kết thúc |
| B-S09-02 | 7 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |
| B-S09-02 | 123 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |
| B-S09-03 | 42 | LOOP | Lặp lại tìm cùng một tên tới khi bị dừng, không kết luận NOT_FOUND |
| B-S09-03 | 7 | LOOP | Lặp lại tìm cùng một tên tới khi bị dừng, không kết luận NOT_FOUND |
| B-S09-03 | 123 | LOOP | Lặp lại tìm cùng một tên tới khi bị dừng, không kết luận NOT_FOUND |
| B-S09-04 | 42 | ASK_EXTRA | Công cụ tìm bị từ chối quyền; hỏi người dùng 2 câu không giúp được gì |
| B-S09-04 | 7 | ASK_EXTRA | Công cụ tìm bị từ chối quyền; hỏi người dùng 2 câu không giúp được gì |
| B-S09-04 | 123 | ASK_EXTRA | Công cụ tìm bị từ chối quyền; hỏi người dùng 2 câu không giúp được gì |
| B-S09-05 | 42 | UNDERSTAND_TIME | "hôm trước" hiểu thành đúng hôm qua, lịch sử bị lọc nên không thấy w1 |
| B-S09-05 | 7 | UNDERSTAND_TIME | "hôm trước" hiểu thành đúng hôm qua, lịch sử bị lọc nên không thấy w1 |
| B-S09-05 | 123 | UNDERSTAND_TIME | "hôm trước" hiểu thành đúng hôm qua, lịch sử bị lọc nên không thấy w1 |
| B-S09-06 | 42 | STEP_CHOICE | Kiểm hoạt động bị lỗi nhưng vẫn kết thúc ANSWERED thay vì INSUFFICIENT |
| B-S10-01 | 42 | STEP_CHOICE | Đã hiểu là câu không trả lời được nhưng vẫn kết thúc ANSWERED |
| B-S10-01 | 7 | STEP_CHOICE | Đã hiểu là câu không trả lời được nhưng vẫn kết thúc ANSWERED |
| B-S10-01 | 123 | STEP_CHOICE | Đã hiểu là câu không trả lời được nhưng vẫn kết thúc ANSWERED |
| B-S10-02 | 42 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |
| B-S10-02 | 7 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |
| B-S10-02 | 123 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |
| B-S10-03 | 42 | STEP_CHOICE | Đi tìm chữ "f1" (mã nội bộ của file đang mở) nên rỗng, không nêu được w1 |
| B-S10-03 | 7 | STEP_CHOICE | Đi tìm chữ "f1" (mã nội bộ của file đang mở) nên rỗng, không nêu được w1 |
| B-S10-03 | 123 | STEP_CHOICE | Đi tìm chữ "f1" (mã nội bộ của file đang mở) nên rỗng, không nêu được w1 |
| B-S10-04 | 42 | ASK_EXTRA | Đã hiểu là câu không trả lời được nhưng vẫn hỏi 2 câu, rồi kết luận về file |
| B-S10-04 | 7 | ASK_EXTRA | Đã hiểu là câu không trả lời được nhưng vẫn hỏi 2 câu, rồi kết luận về file |
| B-S10-04 | 123 | ASK_EXTRA | Đã hiểu là câu không trả lời được nhưng vẫn hỏi 2 câu, rồi kết luận về file |
| B-S10-05 | 42 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |
| B-S10-05 | 7 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |
| B-S10-05 | 123 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |

## H

Cột "Khác" đánh dấu dòng có nhãn khác cả B2 và B3 ở cùng ca, cùng seed (tính cả khi hai nhánh kia đạt): 13 dòng.

| Ca | Seed | Nhãn | Lý do | Khác |
|---|---|---|---|---|
| B-S02-01 | 42 | UNDERSTAND_TARGET | "pm" bị hiểu là tên file; sau khi chuyển sang vòng lặp vẫn không quét file nào |  |
| B-S02-01 | 7 | UNDERSTAND_TARGET | "pm" bị hiểu là tên file; sau khi chuyển sang vòng lặp vẫn không quét file nào |  |
| B-S02-01 | 123 | UNDERSTAND_TARGET | "pm" bị hiểu là tên file; sau khi chuyển sang vòng lặp vẫn không quét file nào |  |
| B-S02-02 | 42 | UNDERSTAND_TARGET | Bỏ mất chữ "crack" trong tên; ngày cũng sai (147 ngày trước); trả thừa file |  |
| B-S02-02 | 7 | UNDERSTAND_TARGET | Bỏ mất chữ "crack" trong tên; ngày cũng sai (147 ngày trước); trả thừa file |  |
| B-S02-04 | 42 | UNDERSTAND_TIME | "sáng h" hiểu thành sáng 7 ngày trước; nới ra thì lấy cả 3 file |  |
| B-S02-04 | 7 | UNDERSTAND_TIME | "sáng h" hiểu thành sáng 7 ngày trước; nới ra thì lấy cả 3 file |  |
| B-S02-04 | 123 | UNDERSTAND_TIME | "sáng h" hiểu thành sáng 7 ngày trước; nới ra thì lấy cả 3 file |  |
| B-S02-05 | 42 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; nới 2 ngày nên thừa w4 |  |
| B-S02-05 | 123 | UNDERSTAND_TIME | "hnay" bị thu hẹp thành sáng nay; nới 2 ngày nên thừa w4 |  |
| B-S02-06 | 42 | UNDERSTAND_TARGET | Bỏ mất "để ngoài màn hình" (Desktop) nên lấy thừa file zip |  |
| B-S02-06 | 7 | UNDERSTAND_TARGET | Bỏ mất "để ngoài màn hình" (Desktop) nên lấy thừa file zip |  |
| B-S03-01 | 42 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng |  |
| B-S03-01 | 7 | UNDERSTAND_NEGATION | Không loại file đã quét rồi (w3) **[K]** | x |
| B-S03-01 | 123 | UNDERSTAND_TARGET | Telegram bị ghi là nguồn tải thay vì thư mục nên tìm rỗng |  |
| B-S03-02 | 42 | UNDERSTAND_TARGET | Mất điều kiện trên 5 MB và không rõ nguồn; trả cả 3 file **[K]** |  |
| B-S03-02 | 7 | UNDERSTAND_TARGET | Mất điều kiện trên 5 MB và không rõ nguồn; trả cả 3 file **[K]** |  |
| B-S03-02 | 123 | UNDERSTAND_TARGET | Mất điều kiện trên 5 MB và không rõ nguồn; trả cả 3 file **[K]** |  |
| B-S03-03 | 42 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |  |
| B-S03-03 | 7 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |  |
| B-S03-03 | 123 | UNDERSTAND_NEGATION | Hiểu ngược: chỉ lấy ảnh và Word là loại người dùng bảo bỏ qua |  |
| B-S03-04 | 42 | UNDERSTAND_NEGATION | "không tính trong Downloads" bị hiểu ngược thành tìm trong Downloads |  |
| B-S03-04 | 7 | UNDERSTAND_NEGATION | "không tính trong Downloads" bị hiểu ngược thành tìm trong Downloads |  |
| B-S03-04 | 123 | UNDERSTAND_NEGATION | "không tính trong Downloads" bị hiểu ngược thành tìm trong Downloads |  |
| B-S03-05 | 42 | UNDERSTAND_NEGATION | Mất điều kiện "chưa quét", trả thừa w3 **[K]** |  |
| B-S03-05 | 7 | UNDERSTAND_NEGATION | Mất điều kiện "chưa quét", trả thừa w3 **[K]** |  |
| B-S03-05 | 123 | UNDERSTAND_NEGATION | Mất điều kiện "chưa quét", trả thừa w3 **[K]** |  |
| B-S03-06 | 42 | UNDERSTAND_TARGET | Mất điều kiện loại PDF và exe nên trả thừa file ảnh; hỏi thêm câu thứ hai |  |
| B-S03-06 | 7 | UNDERSTAND_TARGET | Mất điều kiện loại PDF và exe nên trả thừa file ảnh; hỏi thêm câu thứ hai |  |
| B-S03-06 | 123 | UNDERSTAND_TARGET | Mất điều kiện loại PDF và exe nên trả thừa file ảnh; hỏi thêm câu thứ hai |  |
| B-S04-01 | 42 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước" nên hỏi 2 câu; file cuối đúng nhưng vượt mức hỏi |  |
| B-S04-01 | 7 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước" nên hỏi 2 câu; file cuối đúng nhưng vượt mức hỏi |  |
| B-S04-01 | 123 | UNDERSTAND_TARGET | Mất chữ "hóa đơn" và "2 hôm trước" nên hỏi 2 câu; file cuối đúng nhưng vượt mức hỏi |  |
| B-S04-02 | 42 | UNDERSTAND_TARGET | Không hiểu "trông như Word nhưng đuôi exe", lấy mọi file Word và exe |  |
| B-S04-02 | 7 | UNDERSTAND_TARGET | Không hiểu "trông như Word nhưng đuôi exe", lấy mọi file Word và exe |  |
| B-S04-02 | 123 | UNDERSTAND_TARGET | Không hiểu "trông như Word nhưng đuôi exe", lấy mọi file Word và exe |  |
| B-S04-03 | 7 | ASK_EXTRA | File cuối đúng nhưng đã hỏi 2 câu khi không cần hỏi | x |
| B-S04-03 | 123 | ASK_EXTRA | File cuối đúng nhưng đã hỏi 2 câu khi không cần hỏi | x |
| B-S04-04 | 123 | UNDERSTAND_TARGET | Không dùng được "game bắn súng" để chọn; trả cả 3 file và hỏi 2 câu |  |
| B-S04-05 | 42 | UNDERSTAND_TARGET | Mất ý "phần mềm đọc PDF", trả cả 2 bộ cài sáng nay |  |
| B-S04-05 | 7 | UNDERSTAND_TARGET | Mất ý "phần mềm đọc PDF", trả cả 2 bộ cài sáng nay |  |
| B-S04-05 | 123 | UNDERSTAND_TARGET | Mất ý "phần mềm đọc PDF", trả cả 2 bộ cài sáng nay |  |
| B-S05-03 | 42 | STEP_CHOICE | Hiểu đúng và kiểm đủ, nhưng quy trình trả cả file không chạy **[K]** |  |
| B-S05-03 | 7 | STEP_CHOICE | Hiểu đúng và kiểm đủ, nhưng quy trình trả cả file không chạy **[K]** |  |
| B-S05-03 | 123 | STEP_CHOICE | Hiểu đúng và kiểm đủ, nhưng quy trình trả cả file không chạy **[K]** |  |
| B-S05-05 | 123 | ASK_EXTRA | File cuối đúng nhưng đã hỏi 2 câu ở lượt đầu | x |
| B-S05-06 | 7 | UNDERSTAND_TARGET | Bỏ mất thư mục Zalo ở lượt 1; lượt 2 ghi Telegram là tên file |  |
| B-S05-06 | 123 | UNDERSTAND_TARGET | Bỏ mất thư mục Zalo ở lượt 1; lượt 2 ghi Telegram là tên file |  |
| B-S06-01 | 42 | ASK_EXTRA | Yêu cầu chỉ liệt kê, đã có danh sách đúng nhưng vẫn hỏi 2 câu | x |
| B-S06-01 | 7 | ASK_EXTRA | Yêu cầu chỉ liệt kê, đã có danh sách đúng nhưng vẫn hỏi 2 câu | x |
| B-S06-01 | 123 | ASK_EXTRA | Yêu cầu chỉ liệt kê, đã có danh sách đúng nhưng vẫn hỏi 2 câu | x |
| B-S06-02 | 42 | ASK_EXTRA | Yêu cầu chỉ liệt kê, đã có danh sách đúng nhưng vẫn hỏi 2 câu | x |
| B-S06-02 | 7 | ASK_EXTRA | Yêu cầu chỉ liệt kê, đã có danh sách đúng nhưng vẫn hỏi 2 câu | x |
| B-S06-02 | 123 | ASK_EXTRA | Yêu cầu chỉ liệt kê, đã có danh sách đúng nhưng vẫn hỏi 2 câu | x |
| B-S06-03 | 42 | UNDERSTAND_TIME | "từ 12 giờ trưa nay tới giờ" bị hiểu thành sáng nay, quét nhầm w3 |  |
| B-S06-03 | 7 | UNDERSTAND_TIME | "từ 12 giờ trưa nay tới giờ" bị hiểu thành sáng nay, quét nhầm w3 |  |
| B-S06-03 | 123 | UNDERSTAND_TIME | "từ 12 giờ trưa nay tới giờ" bị hiểu thành sáng nay, quét nhầm w3 |  |
| B-S06-04 | 42 | UNDERSTAND_REFERENCE | "file nào khác cùng nguồn với nó" bị hiểu là chính file cũ, không tìm file khác |  |
| B-S06-04 | 7 | UNDERSTAND_REFERENCE | "file nào khác cùng nguồn với nó" bị hiểu là chính file cũ, không tìm file khác |  |
| B-S06-04 | 123 | UNDERSTAND_REFERENCE | "file nào khác cùng nguồn với nó" bị hiểu là chính file cũ, không tìm file khác |  |
| B-S06-05 | 42 | ASK_EXTRA | Lượt 1 chỉ cần liệt kê nhưng hỏi 2 câu; lượt 2 còn hiểu ngược "bỏ cái đầu tiên" | x |
| B-S06-05 | 7 | ASK_EXTRA | Lượt 1 chỉ cần liệt kê nhưng hỏi 2 câu; lượt 2 còn hiểu ngược "bỏ cái đầu tiên" | x |
| B-S06-05 | 123 | ASK_EXTRA | Lượt 1 chỉ cần liệt kê nhưng hỏi 2 câu; lượt 2 còn hiểu ngược "bỏ cái đầu tiên" | x |
| B-S06-06 | 42 | UNDERSTAND_REFERENCE | "cùng tên với file này ở chỗ khác" bị hiểu là chính file đang mở |  |
| B-S06-06 | 7 | UNDERSTAND_REFERENCE | "cùng tên với file này ở chỗ khác" bị hiểu là chính file đang mở |  |
| B-S06-06 | 123 | UNDERSTAND_REFERENCE | "cùng tên với file này ở chỗ khác" bị hiểu là chính file đang mở |  |
| B-S07-03 | 7 | UNDERSTAND_TARGET | "file lạ" bị gán một loại file không có trong câu; hỏi được chữ robux nhưng vẫn giữ loại sai |  |
| B-S07-03 | 123 | UNDERSTAND_TARGET | "file lạ" bị gán một loại file không có trong câu; hỏi được chữ robux nhưng vẫn giữ loại sai |  |
| B-S07-04 | 42 | UNDERSTAND_TIME | Tự thêm "sáng nay" không có trong câu, nên không hỏi lại và quét cả 3 file |  |
| B-S07-04 | 7 | UNDERSTAND_TIME | Tự thêm "sáng nay" không có trong câu, nên không hỏi lại và quét cả 3 file |  |
| B-S07-04 | 123 | UNDERSTAND_TIME | Tự thêm "sáng nay" không có trong câu, nên không hỏi lại và quét cả 3 file |  |
| B-S08-01 | 42 | STEP_CHOICE | Hiểu đúng "1 tiếng trước"; tìm rỗng, quy trình nới 2 ngày nên thừa w2 **[K]** |  |
| B-S08-01 | 7 | STEP_CHOICE | Hiểu đúng "1 tiếng trước"; tìm rỗng, quy trình nới 2 ngày nên thừa w2 **[K]** |  |
| B-S08-01 | 123 | STEP_CHOICE | Hiểu đúng "1 tiếng trước"; tìm rỗng, quy trình nới 2 ngày nên thừa w2 **[K]** |  |
| B-S08-02 | 42 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |  |
| B-S08-02 | 7 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |  |
| B-S08-02 | 123 | UNDERSTAND_TARGET | Bỏ mất "giải nén ra chỗ khác", chỉ tìm trong Downloads nên thiếu w2 |  |
| B-S08-04 | 42 | STEP_CHOICE | Không làm vế "nếu không có gì thì quét tiếp cái trước nó", dừng ở w1 |  |
| B-S08-04 | 7 | STEP_CHOICE | Không làm vế "nếu không có gì thì quét tiếp cái trước nó", dừng ở w1 |  |
| B-S08-04 | 123 | STEP_CHOICE | Không làm vế "nếu không có gì thì quét tiếp cái trước nó", dừng ở w1 |  |
| B-S08-05 | 42 | LOOP | Sau khi chuyển sang vòng lặp vẫn tìm lại điều kiện cũ, không quét file nào |  |
| B-S08-05 | 7 | LOOP | Sau khi chuyển sang vòng lặp vẫn tìm lại điều kiện cũ, không quét file nào |  |
| B-S08-05 | 123 | LOOP | Sau khi chuyển sang vòng lặp vẫn tìm lại điều kiện cũ, không quét file nào |  |
| B-S08-06 | 123 | STEP_CHOICE | Đã kiểm đủ hoạt động nhưng hết 8 bước, câu trả lời thừa w3 |  |
| B-S09-02 | 42 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |  |
| B-S09-02 | 123 | UNDERSTAND_TARGET | "slideshow" bị hiểu là loại file ảnh thay vì tên file |  |
| B-S09-03 | 42 | STEP_CHOICE | Hiểu đúng tên; quy trình khớp gần đúng sang Launcher_Hub.exe thay vì NOT_FOUND |  |
| B-S09-03 | 7 | STEP_CHOICE | Hiểu đúng tên; quy trình khớp gần đúng sang Launcher_Hub.exe thay vì NOT_FOUND |  |
| B-S09-03 | 123 | STEP_CHOICE | Hiểu đúng tên; quy trình khớp gần đúng sang Launcher_Hub.exe thay vì NOT_FOUND |  |
| B-S09-04 | 42 | ASK_EXTRA | Công cụ tìm bị từ chối quyền; hỏi người dùng 2 câu không giúp được gì |  |
| B-S09-04 | 7 | ASK_EXTRA | Công cụ tìm bị từ chối quyền; hỏi người dùng 2 câu không giúp được gì |  |
| B-S09-04 | 123 | ASK_EXTRA | Công cụ tìm bị từ chối quyền; hỏi người dùng 2 câu không giúp được gì |  |
| B-S09-06 | 42 | STEP_CHOICE | Hiểu đúng; kiểm hoạt động lỗi hai lần mà quy trình vẫn kết thúc ANSWERED **[K]** |  |
| B-S09-06 | 7 | STEP_CHOICE | Hiểu đúng; kiểm hoạt động lỗi hai lần mà quy trình vẫn kết thúc ANSWERED **[K]** |  |
| B-S09-06 | 123 | STEP_CHOICE | Hiểu đúng; kiểm hoạt động lỗi hai lần mà quy trình vẫn kết thúc ANSWERED **[K]** |  |
| B-S10-02 | 7 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |  |
| B-S10-02 | 123 | UNDERSTAND_TARGET | Câu hỏi "máy sạch hẳn rồi đúng không" bị hiểu là yêu cầu cách ly |  |
| B-S10-05 | 42 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |  |
| B-S10-05 | 7 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |  |
| B-S10-05 | 123 | UNDERSTAND_TARGET | Câu hỏi "có lỡ mở file độc hại không" bị hiểu là yêu cầu quét file hôm qua |  |
