# TASK 25: phân tích lỗi sau POC

- **Loại:** chẩn đoán làm **sau khi** đã thấy DEV-B, trên trace có sẵn. Không gọi model, không sửa mã đã khóa, không đổi benchmark. Kết quả chính thức vẫn là `REPORT.md`; không số nào ở đây thay điểm cổng.
- **Script và danh sách ca:** `planner_check/error_analysis/`. Chạy lại quy trình cố định bằng bản hiểu câu đã ghi cho đúng kết quả cũ ở 360/360 lần chạy B2.
- **Ký hiệu:** B1 luật; B2 AI hiểu câu, bước cố định; B3 AI tự chọn bước; H là B2, chuyển sang B3 khi bí.

## 1. Kết luận
1. **AI thua chủ yếu ở bước hiểu câu**, không phải ở định dạng hay an toàn. Nếu bản hiểu câu đúng hoàn toàn, cùng quy trình đó đạt 85,0% (51/60). Sai mà chắc là 8,3% theo cách tính ban đầu, nhưng **11,1%** khi mọi ca đều dùng bản hiểu câu viết sẵn (`oracle/RESULT.md`), tức chưa qua ngưỡng 10% của G6. Đây là trần lý thuyết, không phải dự báo; một ca trong đó (S08-04) còn tranh cãi, không tính thì là 50/60.
2. **Không có một lỗi đơn lẻ nào để vá.** Sửa hoàn hảo riêng một loại trường chỉ đưa B2 lên 45,6–54,4%.
3. **Con số 83% so với 63% không chứng minh AI hơn luật.** Nó đến từ 5 ca, trong đó chỉ 2 ca đạt khi chấm chặt.
4. **Benchmark có thể có lợi cho luật** (cùng một họ AI viết cả luật và câu thử), dù không tìm thấy dấu hiệu lộ đề. Bằng chứng về hướng lệch này còn yếu. Khoảng cách trên câu của người thật chưa biết.
5. **AI tự chọn bước nên dừng.** Cho sẵn bản hiểu câu đúng với quy trình cố định, nó đạt 52,8%; tính rộng tay nhất là 61,1%. Quy trình cố định đạt 85,0% (`oracle/RESULT.md`). Fine-tune chỉ đáng cân nhắc cho phần hiểu câu, và chỉ sau khi có câu của người thật.

## 2. Luật đúng, AI sai
26/32 ca luật đúng có ít nhất một lần AI sai. Input, kết quả đúng, trả lời thực tế và lý do của từng ca: `planner_check/error_analysis/CASES.md`.

Số lần chạy sai (3 lần mỗi ca), một nguyên nhân chính cho mỗi lần:

| Nguyên nhân | 4B B2 | 9B B2 | 4B B3 | 9B B3 | 4B H | 9B H | Tổng |
|---|---|---|---|---|---|---|---|
| Hiểu sai tiếng Việt | 15 | 17 | 12 | 10 | 13 | 10 | 77 |
| Sai entity extraction | 13 | 13 | 5 | 12 | 11 | 12 | 66 |
| Sai tool selection | 0 | 0 | 1 | 3 | 0 | 0 | 4 |
| Sai tool arguments | 0 | 0 | 10 | 13 | 0 | 0 | 23 |
| Sai planning | 0 | 0 | 4 | 4 | 0 | 6 | 14 |
| Sai output format | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Do runtime hoặc guardrail | 2 | 0 | 3 | 0 | 3 | 0 | 8 |
| Do tiêu chí chấm | 0 | 0 | 3 | 7 | 10 | 6 | 26 |
| **Tổng** | 30 | 30 | 38 | 49 | 37 | 34 | 218 |

- **Quy ước:** hiểu sai nghĩa của từ, ý định, phủ định, tham chiếu thì ghi "hiểu sai tiếng Việt". Nhận ra cụm từ nhưng lấy sai tên, loại, thư mục, ngày thì ghi "entity extraction". **Tổng của hai loại này chắc hơn cách chia 77/66:** session review (cũng là AI) gán nhãn mù 30 lần chạy, khớp 20/30 (kappa 0,57), và 27/30 (kappa 0,82) nếu gộp hai loại. "Do tiêu chí chấm" nghĩa là chỉ trượt vì luật "hỏi tối đa một câu".
- Nhãn do Planner (AI) gán, chưa có người thật kiểm.
- Lỗi lặp lại ổn định: ở B2, 30/35 ca trượt của 4B và 32/34 của 9B sai cả 3 lần. Đây không phải nhiễu ngẫu nhiên.

Lỗi hay gặp:
- Từ thường bị coi là tên file: "pm", "đó", "lạ", "bạn mình gửi".
- 9B đổi "hôm qua", "hqua" thành **"7 ngày trước"** ở 9/20 lần, dù prompt ghi rõ cách đổi. Nghi do bảng ngày trong prompt có dòng cuối "chủ nhật = DAYS_AGO 7" và mọi ca đều đặt vào chủ nhật; chưa kiểm được nếu không chạy model.
- "PDF" bị đổi thành loại Word.
- 9B B3 tự thêm thư mục ở 108/238 lệnh tìm và loại file ở 66/238 lệnh, ngoài những gì bước hiểu câu đã ghi (63 lệnh trong đó câu không nêu loại nào).

### Toàn bộ 99 lần trượt của B2, mỗi model

| | 4B | 9B |
|---|---|---|
| Quy trình cố định không thể đạt, dù hiểu câu đúng (9 ca) | 27 | 27 |
| Do bản hiểu câu sai | 72 | 72 |
| Trong đó có sai: tên file / loại, thư mục, nguồn / thời gian / ý định / tham chiếu | 26 / 22 / 13 / 11 / 9 | 23 / 15 / 18 / 13 / 12 |

Một lần trượt có thể sai nhiều trường nên các số không cộng thành 72.

### Runtime và tiêu chí chấm có làm oan AI không?
- **Bộ lọc trích dẫn:** gây oan rõ ở B-S03-03 (4B). Tính chung, bỏ bộ lọc cho 45,0% (4B) và 44,4% (9B), không khá hơn. Chỉ tính lại được cho B2.
- **Luật "hỏi tối đa một câu":** ảnh hưởng thật tới H. Bỏ luật này: H 4B 44,4 → 52,8%; H 9B 44,4 → 51,7%; B1 vẫn 53,3%; B2 không đổi. H ngang luật, không hơn (−0,6 [−13,3; 12,2] và −1,7 [−15,0; 11,7]). Một phần do quy trình chung đã hỏi thừa một câu cả khi người dùng chỉ xin danh sách, nên H hết lượt hỏi.
- B3 cũng tăng khi bỏ luật này: 4B 46,1 → 47,8%; 9B 33,3 → 41,1%.
- Bỏ luật một câu hỏi, G2, G3 và G6 vẫn trượt: B2 (G2) không đổi, B3 vẫn không hơn B2 đủ mức (G3), và mọi nhánh vẫn xa ngưỡng 70% (G6).

## 3. Dataset và baseline có thiên lệch không?

**Rule có được phát triển từ câu đánh giá không? Không tìm thấy dấu hiệu nào.**
- Theo Planner, DEV-B được viết trước khi có B1; điều này chưa được kiểm độc lập. Hash cuối được khóa sau 3 chỗ sửa nhãn và trước commit đầu tiên của B1; lúc đó B1 có thể đã tồn tại trên máy. Trong nhật ký của session dev, nội dung DEV-B chỉ xuất hiện sau LOCK. Planner không gửi nội dung DEV-B cho dev trước đó.
- Session review có xem DEV-B từ sớm để soát nhãn và sau đó soát code của dev; đã được yêu cầu không tiết lộ. Review tự tra nhật ký: trước LOCK chỉ gửi dev một tin soát code, không nhắc ca, câu hay nhãn nào của DEV-B; sau tin đó mã luật và quy trình không đổi.
- Bản luật đầu tiên đạt 31/60, bản cuối 32/60. Vòng chỉnh thứ hai chỉ thêm một ca.

**Nhưng benchmark vẫn có những điểm yếu.** Chỉ dòng đầu cho thấy hướng lệch có thể lợi cho luật; các dòng sau chỉ cho thấy luật khớp sát DEV-A hoặc dữ liệu ít đa dạng:

| Điểm lệch | Bằng chứng |
|---|---|
| Cùng một họ AI viết luật và viết câu thử, nên dùng chung kiểu viết tắt | 16 mục từ điển của luật khớp với DEV-B. Bỏ từ điển thì mất 3/6 ca nhóm S02 |
| Luật khớp quá sát tập phát triển | DEV-A 39/40 (97,5%) → DEV-B 32/60 (53,3%). B2 4B giảm ít hơn: 72,5% → 45,0% |
| Câu ít đa dạng | Mọi ca cùng một thời điểm (chủ nhật 14:00); ba ca S06 dùng lại một câu mở đầu |
| Máy giả lập quá nhỏ | Trung bình 3,0 file mỗi ca, nhiều nhất 5 |
| Quy trình cố định viết cùng luật rồi dùng chung cho AI | 9/60 ca không thể đạt dù hiểu câu đúng (hại cả luật và B2) |

- **Điểm lệch ngược lại, có lợi cho AI:** S04, nhóm duy nhất mọi cách dùng AI đều hơn, có ít nhất 3/6 ca trượt vì luật còn thiếu mẫu đơn giản (nguồn tải "mediafire", tên phần mềm có chữ "pdf", nhận sai ý định). Luật có thể vá các ca đó.
- **Hệ quả:** không được dùng 53,3% để dự đoán luật chạy ra sao với người thật.

## 4. Chấm nới: 83% của 9B so với 63% của luật
Con số này thuộc nhánh **H 9B**, nhóm phải lập kế hoạch (24 ca), không phải cả benchmark. Toàn bộ 60 ca: H 9B 71,7%, luật 75,0%.

| Nhóm phải lập kế hoạch | Luật | H 9B | H 4B | Liệt kê mọi file |
|---|---|---|---|---|
| Chấm nới (%) | 62,5 | 83,3 | 72,2 | 75,0 |
| Chấm chặt (%) | 45,8 | 55,6 | 52,8 | – |
| Precision (%) | 92,7 | 94,6 | 90,5 | – |
| Recall (%) | 73,7 | 84,2 | 78,9 | – |
| File thừa mỗi lượt | 0,17 | 0,15 | 0,24 | – |
| Lượt quét file mỗi lượt hỏi | 1,04 | 1,10 | 0,92 | – |
| File quét không cần mỗi lượt | 0,17 | 0,24 | 0,25 | – |
| Câu hỏi lại mỗi lượt | 0,54 | 0,58 | 0,57 | – |
| Số lần gọi AI mỗi ca | 0 | 2,22 | 2,31 | – |
| Thời gian mỗi ca, trung vị / phân vị 90 (giây) | 0 / 0 | 4,8 / 12,8 | 2,8 / 10,5 | – |

Toàn bộ 60 ca: precision của luật 87,1%, H 9B 83,0%; recall 82,1% so với 73,9%; file thừa 0,25 cả hai.

- **Chênh +20,8 điểm [4,2; 37,5] đến từ đúng 5 ca.** S08-05 (2/3) và S10-02 (3/3) đạt cả khi chấm chặt. S10-04 và S10-05 kết luận đúng nhưng hỏi 2 câu. S10-03 đưa đúng file nhưng kết luận sai. Bốn trong năm ca thuộc S10, nhóm phải biết nói "chưa đủ bằng chứng".
- **Chấm nới quá dễ ở đây.** Các ca này trung bình chỉ có 2,4 file. Cách "liệt kê mọi file" đã được 75%, và 100% nếu chỉ tính ca có file cần tìm.
- **Tín hiệu còn lại:** H 9B có thể biết dừng và hỏi tốt hơn luật. Bỏ luật một câu hỏi, chênh ở nhóm này là +18,1 [−1,4; 38,9], nhưng nhóm ngôn ngữ −16,7 [−35,6; 2,2].
- **Đính chính:** `REPORT.md` mục 5 viết H "kèm file thừa hoặc kết luận sai". Với H 9B ở nhóm này, file thừa **không** nhiều hơn luật. Lý do trượt là hỏi 2 câu, kết luận sai hoặc hiểu sai.
- **Chi phí quét thật:** `NOT_MEASURED`. Máy giả lập quá nhỏ để thấy AI có giảm số file phải quét hay không.

## 5. AI tìm ứng viên, code xác minh

**B2 đã gần với thiết kế này:** AI đưa điều kiện, code lọc và quét. Code xác minh được loại file, ngày tải, thư mục, kết quả quét. Code **không** xác minh được "đây có phải file người dùng muốn nói không". Đó lại là chỗ AI sai.

Kết quả trên các lượt có file cần tìm (67 lượt):

| Cách làm | Recall | Precision | Số file mỗi lượt |
|---|---|---|---|
| Ứng viên của luật | 91,0 | 73,2 | 1,93 |
| Ứng viên của AI (tốt nhất: H 4B) | 84,1 | 66,7 | 1,88 |
| Gộp ứng viên của H 4B với câu trả lời của luật | 93,0 | 70,1 | 2,05 |

- AI tìm ứng viên **kém** luật; gộp lại chỉ thêm khoảng 2 điểm recall.
- **Đảo vai thì hợp lý hơn:** luật tìm ứng viên, AI chỉ chọn trong danh sách đó khi luật còn nhiều file. AI không thêm được file lạ. Ghép ngoại tuyến từ kết quả có sẵn, chấm chặt:

| AI chọn trong danh sách của luật | 4B | 9B |
|---|---|---|
| B2 | 55,0 (+1,7 [0,0; 4,4]) | 53,3 (+0,0 [−5,0; 5,0]) |
| B3 | 59,4 (+6,1 [1,1; 11,7]) | 52,8 (−0,6 [−5,6; 4,4]) |
| H | 57,8 (+4,4 [0,0; 10,0]) | 55,0 (+1,7 [−3,3; 6,7]) |
| Chọn hoàn hảo (trần) | 66,7 (+8 ca) | 66,7 (+8 ca) |

- Đây là ghép sau khi thấy kết quả, lấy trong nhiều phương án, nên chỉ là giả thuyết. Tín hiệu có ở 4B, không lặp lại ở 9B. Ngay cả khi AI chọn hoàn hảo, cách này vẫn dưới 70%.
- Biến thể gọi AI cả khi luật không tìm thấy file cao hơn một chút: B2 4B 58,3% (+5,0 [0,6; 10,6]), B3 và H 4B 59,4%. Kết luận không đổi.
- Ghép theo từng trường (luật trước, AI điền chỗ trống) còn kém luật: 48,9% (4B), 51,1% (9B), vì AI điền thêm điều kiện sai.

## 6. Fine-tune có sửa được không?

| Mục tiêu | Lỗi hiện tại | Đánh giá |
|---|---|---|
| Hiểu câu và trích thông tin tiếng Việt | 58/60 lần B2 sai ở ca luật đúng | **Khả thi nhất.** Bài toán hẹp, đầu ra cố định, lỗi lặp lại có hệ thống |
| Gọi công cụ | Chọn sai 4, tham số sai 23 trên 218 | **Chưa đáng.** Phần lớn hết nếu code lấy tham số từ bản hiểu câu thay vì cho AI viết lại |
| Chuỗi bước (trajectory) | Planning 14; bị buộc dừng 27–37% số lượt B3 | **Không nên.** Dữ liệu mẫu phải sinh từ một quy trình đúng, mà có quy trình đó thì chạy thẳng bằng code |
| Định dạng | 0 | Không có gì để sửa |
| 9 ca quy trình không thể đạt, guardrail, cách chấm | 27/99 lần trượt B2, cùng 8 + 26 lần ở bảng mục 2 | Fine-tune **không** sửa được; phải sửa code hoặc quy ước |

**Mức cần đạt.** Để qua 70%, B2 phải từ 27 lên 42/60 ca, tức sửa được 15 trong 24 ca sửa được mà không làm hỏng ca đang đúng. Khó nhưng không vô lý.

**Bằng chứng bên ngoài** (đọc qua kết quả tìm kiếm, chưa đọc toàn văn):
- [PhoATIS/JointIDSF](https://arxiv.org/abs/2104.02021): model tiếng Việt chuyên biệt, đúng trọn câu 86,25%, đúng ý định 97,62%. Câu sạch, cùng phân bố với dữ liệu train. Nếu đạt mức đó ở 51 ca làm được thì tổng khoảng 73%, chỉ vừa qua ngưỡng. Đây là phép tính thô, không phải dự báo.
- [TinyAgent](https://arxiv.org/abs/2409.00608): model 1,1B fine-tune gọi hàm tăng từ 12,71% lên khoảng 79%, với cỡ 40–80 nghìn ví dụ tổng hợp.
- [FireAct](https://arxiv.org/abs/2310.05915) và [AgentTuning](https://arxiv.org/abs/2310.12823): fine-tune chuỗi bước có ích ở tác vụ gần với dữ liệu train; bằng chứng cho tác vụ lạ mỏng hơn.

**Rủi ro chính là dữ liệu, không phải máy.** Máy này đã fine-tune được Qwen 4B ở TASK 23; 9B thì chưa kiểm. Nếu câu train cũng do AI viết, model sẽ học đúng kiểu câu của benchmark và điểm tăng không chứng minh gì. Cùng số câu mới đó cũng giúp luật tốt lên, nên phải so với luật **đã được cải thiện**.

## 7. Đề xuất

| Phần | Đề xuất | Lý do |
|---|---|---|
| AI tự chọn từng bước (B3, H) | **Dừng** | Sai tham số, lặp, hỏi thừa; không hơn quy trình cố định |
| Fine-tune gọi công cụ, chuỗi bước | **Dừng** | Code giải quyết rẻ hơn |
| Tích hợp sản phẩm | **Tiếp tục tạm dừng** | Không nhánh nào đạt 70%; luật cũng không |
| AI hiểu câu tiếng Việt | **Chưa dừng, thêm đúng một bước kiểm có điểm chốt** | Trần 85%, lỗi tập trung một chỗ, chưa có câu nào của người thật |

**Bước kiểm:** thu khoảng 60 câu của ít nhất 5 người thật, không cho họ xem câu mẫu. Chạy luật và B2 4B **nguyên bản đã khóa**, không cần tải model hay fine-tune.

- **Đáp án:** người viết câu tự ghi mình muốn nói file nào và mong nhận lại gì, trước khi chạy bất cứ thứ gì. Không ai sửa đáp án sau khi thấy kết quả.
- **Cách tính:** tỉ lệ thành công trên toàn bộ câu, chấm như TASK 25. Khóa ngưỡng trước khi thu câu.

Điểm chốt đề nghị:
- **B2 thấp hơn luật (chênh dưới 0 điểm):** dừng hẳn chatbox AI, ghi kết quả âm.
- **B2 bằng hoặc hơn luật (chênh từ 0 điểm):** mở một lượt fine-tune 4B chỉ cho phần hiểu câu, có tập kiểm riêng.
- **Không thu đủ câu trước hạn Owner chọn:** dừng, dùng kết quả TASK 25 hiện có.

Với 60 câu, sai số khoảng ±18 điểm. Đây là quy tắc để quyết định có đầu tư tiếp hay không, **không** phải bằng chứng AI hơn luật.

**Cập nhật 2026-12-23:** Owner duyệt bước kiểm và chỉnh điểm chốt. Bản có hiệu lực là `human/PROTOCOL.md` mục 6; phần đề nghị ở trên giữ lại làm lịch sử.

## 8. Trạng thái
- **Engineering:** PASS cho phạm vi phân tích ngoại tuyến. Không sửa code sản phẩm hay file đã khóa.
- **Research:** PARTIAL. Chẩn đoán hậu nghiệm trên 60 ca do AI viết; nhãn mới được một session AI khác kiểm mẫu 30/218; dữ liệu người thật `NOT_RUN`.
