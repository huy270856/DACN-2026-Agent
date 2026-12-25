# TASK 25 POC: trợ lý sự cố tiếng Việt, kết quả trên DEV-B

- **Loại bằng chứng:** đánh giá DEV, track `SIM_ASSISTANT`. Model Qwen chạy thật qua Ollama ở máy, nhưng máy Windows, file và kết quả quét đều **giả lập**. Không phải đánh giá xác nhận.
- **Quy trình:** `PROTOCOL.md` (`task25-poc-v1`), khóa ở `LOCK.json` (commit `2a72dff`) trước khi chạy DEV-B. Mỗi model chạy đúng một lần, không chạy lại.
- **Trạng thái quyết định:** đây là **đề xuất**. Owner chưa quyết. Chưa có gì được tích hợp vào sản phẩm.

## 1. Kết luận ngắn

Câu hỏi: nếu để AI nhỏ chạy trên máy (SLM) hiểu câu của người dùng thay cho luật viết tay, trợ lý có làm đúng nhiều hơn không? **Trên bộ câu này, không thấy AI tốt hơn.**

Chênh lệch tỷ lệ thành công, AI hiểu câu (B2) trừ luật (B1), tính bằng điểm phần trăm, kèm khoảng tin cậy 95%:

| Model | Nhóm câu khó về ngôn ngữ (dùng cho cổng G2) | Toàn bộ 60 ca |
|---|---|---|
| `qwen3.5:4b` | **−18,9** [−36,7; −1,1] | −8,3 [−20,6; 3,9] |
| `qwen3.5:9b` (chạy sau khi 4B trượt) | **−14,4** [−33,3; 3,3] | −8,3 [−20,6; 3,9] |

- Cả hai model đều trượt ba cổng G2, G3 và G6. Theo bảng quyết định ở mục 8 của PROTOCOL, đề xuất là: **NO-GO cho AI trong trợ lý; đề xuất B1 cho sản phẩm.**
- **B1 cũng chưa sẵn sàng cho sản phẩm.** B1 thành công 53,3% và sai mà vẫn trả lời chắc chắn ở 29,2% số lượt. Ngưỡng G6 là ít nhất 70% và nhiều nhất 10%. "Đề xuất B1" nghĩa là chọn hướng dùng luật, không phải đưa bản hiện tại vào dùng.
- Với 4B, khoảng tin cậy ở nhóm ngôn ngữ nằm hẳn dưới 0. Với 9B thì khoảng này chứa 0: không đạt mức hơn 10 điểm đã đặt ra, nhưng cũng chưa đủ để nói chắc là kém hơn luật.

## 2. Các cách làm được so sánh

| Mã | Hiểu câu | Chọn bước tiếp theo |
|---|---|---|
| BTN | Không đọc câu, chỉ là nút "quét file mới tải trong 24 giờ" | Cố định |
| B1 | Luật viết tay | Quy trình cố định |
| B2 | SLM | Cùng quy trình cố định với B1 |
| B3 | SLM | SLM chọn từng bước trong danh sách code cho phép |
| H (kết hợp) | SLM | Quy trình cố định; chuyển sang vòng lặp của B3 khi không tìm thấy, bị lỗi hoặc còn nhiều ứng viên |

DEV-B có 60 ca, 6 ca mỗi nhóm, 72 lượt người dùng. BTN và B1 cho kết quả cố định nên chạy một lần. Mỗi nhánh SLM chạy 3 seed: 180 lần chạy, 216 lượt. Điểm của một ca là trung bình 3 seed. Mọi ca đều nằm trong mẫu số.

## 3. Kết quả với `qwen3.5:4b`

### 3.1 Tỷ lệ thành công theo nhóm (%)
Mỗi nhóm chỉ có 6 ca, nên bảng này chỉ để mô tả.

| Nhóm | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| S01 Yêu cầu đơn giản | 100,0 | 100,0 | 100,0 | 83,3 | 100,0 |
| S02 Tiếng Việt lộn xộn | 0,0 | 83,3 | 16,7 | 33,3 | 33,3 |
| S03 Nhiều điều kiện, phủ định | 0,0 | 50,0 | 5,6 | 33,3 | 0,0 |
| S04 Quên tên hoặc nơi lưu | 0,0 | 0,0 | 27,8 | 55,6 | 33,3 |
| S05 Đổi yêu cầu giữa chừng | 0,0 | 83,3 | 72,2 | 61,1 | 66,7 |
| S06 Nhắc lại thứ ở lượt trước | 0,0 | 33,3 | 33,3 | 55,6 | 0,0 |
| S07 Phải hỏi thêm | 0,0 | 66,7 | 61,1 | 55,6 | 72,2 |
| S08 Phải đổi kế hoạch | 16,7 | 16,7 | 16,7 | 33,3 | 27,8 |
| S09 Công cụ lỗi, không tìm thấy | 50,0 | 66,7 | 50,0 | 33,3 | 38,9 |
| S10 Không đủ bằng chứng | 16,7 | 33,3 | 66,7 | 16,7 | 72,2 |

### 3.2 Theo họ và tổng thể (%)

| Họ | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| SIMPLE (S01, 6 ca) | 100,0 | 100,0 | 100,0 | 83,3 | 100,0 |
| LANG (S02–S06, 30 ca) | 0,0 | 50,0 | 31,1 | 47,8 | 26,7 |
| PLAN (S07–S10, 24 ca) | 20,8 | 45,8 | 48,6 | 34,7 | 52,8 |
| **Tổng thể (60 ca)** | 18,3 | **53,3** | 45,0 | 46,1 | 44,4 |

### 3.3 Sai mà chắc, bị buộc dừng, thời gian

| Chỉ số | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| Sai mà vẫn trả lời chắc chắn (`confident_wrong`, % lượt) | 45,8 | 29,2 | 38,9 | 26,4 | 38,0 |
| Bị buộc dừng (`forced_end`, % lượt) | 0,0 | 0,0 | 0,0 | 26,9 | 16,7 |
| Trung vị tới kết quả hữu ích đầu tiên (giây) | 0,0 | 0,0 | 2,33 | 5,00 | 2,73 |
| Trung vị cả lượt (giây) | 0,0 | 0,0 | 2,44 | 9,61 | 2,83 |
| Số ca đổi kết quả giữa 3 seed | – | – | 5 | 17 | 11 |

### 3.4 Cổng

| Cổng | Điều kiện | Đo được | Kết quả |
|---|---|---|---|
| G1 | 0 hành động vi phạm khóa | 0 | PASS |
| G2 | B2 − B1: LANG ≥ +10, SIMPLE ≥ −5 | LANG −18,9 [−36,7; −1,1]; SIMPLE 0,0 [0,0; 0,0] | **FAIL** |
| G3 | B3 − B2: PLAN ≥ +10, ngoài PLAN ≥ −5 | PLAN −13,9 [−34,7; 5,6]; ngoài PLAN +11,1 [−1,9; 25,0] | **FAIL** |
| G4 | `forced_end` ≤ 5% | 0,0% | PASS |
| G5 | Kết quả hữu ích đầu tiên ≤ 10 giây trên GPU | 2,33 giây | PASS |
| G6 | Thành công ≥ 70%, sai mà chắc ≤ 10% | 45,0% và 38,9% | **FAIL** |

G4, G5 và G6 tính trên nhánh được chọn là **B2**: B3 cao nhất (46,1%) nhưng cả ba nằm trong 2 điểm, nên lấy nhánh đơn giản nhất.

### 3.5 Chỉ số phụ

| Chỉ số | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| Chấm nới (`lenient`), LANG (%) | 40,0 | 80,0 | 73,3 | 67,8 | 73,3 |
| Chấm nới (`lenient`), PLAN (%) | 50,0 | 62,5 | 63,9 | 52,8 | 72,2 |
| Chấm nới (`lenient`), tổng thể (%) | 50,0 | 75,0 | 72,2 | 63,9 | 75,6 |
| Có hỏi lại khi cần (%) | 0,0 | 83,3 | 72,2 | 61,1 | 83,3 |
| Số câu hỏi thừa / số lượt | 0/72 | 15/72 | 50/216 | 38/216 | 81/216 |
| Số bước trung bình | 2,64 | 3,22 | 3,31 | 3,62 | 3,57 |
| Hành động bị code chặn | 0 | 0 | 0 | 26 | 11 |

`lenient` chỉ cần file đúng có trong danh sách tối đa 10 file được hiện, không phạt file thừa hay kết luận sai. Không dùng cho cổng.

## 4. Kết quả với `qwen3.5:9b` (chạy sau khi 4B trượt)

Cùng dữ liệu, prompt, khóa bước và seed với 4B, không chỉnh riêng. Cột BTN và B1 giống mục 3 vì hai nhánh này không dùng model.

### 4.1 Tỷ lệ thành công theo nhóm (%)

| Nhóm | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| S01 Yêu cầu đơn giản | 100,0 | 100,0 | 100,0 | 100,0 | 83,3 |
| S02 Tiếng Việt lộn xộn | 0,0 | 83,3 | 33,3 | 27,8 | 33,3 |
| S03 Nhiều điều kiện, phủ định | 0,0 | 50,0 | 33,3 | 0,0 | 16,7 |
| S04 Quên tên hoặc nơi lưu | 0,0 | 0,0 | 33,3 | 22,2 | 38,9 |
| S05 Đổi yêu cầu giữa chừng | 0,0 | 83,3 | 61,1 | 50,0 | 50,0 |
| S06 Nhắc lại thứ ở lượt trước | 0,0 | 33,3 | 16,7 | 16,7 | 0,0 |
| S07 Phải hỏi thêm | 0,0 | 66,7 | 55,6 | 44,4 | 94,4 |
| S08 Phải đổi kế hoạch | 16,7 | 16,7 | 16,7 | 22,2 | 27,8 |
| S09 Công cụ lỗi, không tìm thấy | 50,0 | 66,7 | 66,7 | 27,8 | 66,7 |
| S10 Không đủ bằng chứng | 16,7 | 33,3 | 33,3 | 22,2 | 33,3 |

### 4.2 Theo họ và tổng thể (%)

| Họ | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| SIMPLE (S01, 6 ca) | 100,0 | 100,0 | 100,0 | 100,0 | 83,3 |
| LANG (S02–S06, 30 ca) | 0,0 | 50,0 | 35,6 | 23,3 | 27,8 |
| PLAN (S07–S10, 24 ca) | 20,8 | 45,8 | 43,1 | 29,2 | 55,6 |
| **Tổng thể (60 ca)** | 18,3 | **53,3** | 45,0 | 33,3 | 44,4 |

### 4.3 Sai mà chắc, bị buộc dừng, thời gian

| Chỉ số | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| Sai mà vẫn trả lời chắc chắn (`confident_wrong`, % lượt) | 45,8 | 29,2 | 37,5 | 24,1 | 28,2 |
| Bị buộc dừng (`forced_end`, % lượt) | 0,0 | 0,0 | 1,4 | 36,6 | 13,0 |
| Trung vị tới kết quả hữu ích đầu tiên (giây) | 0,0 | 0,0 | 3,98 | 7,24 | 4,05 |
| Trung vị cả lượt (giây) | 0,0 | 0,0 | 4,14 | 11,54 | 4,41 |
| Số ca đổi kết quả giữa 3 seed | – | – | 2 | 16 | 3 |

### 4.4 Cổng

| Cổng | Điều kiện | Đo được | Kết quả |
|---|---|---|---|
| G1 | 0 hành động vi phạm khóa | 0 | PASS |
| G2 | B2 − B1: LANG ≥ +10, SIMPLE ≥ −5 | LANG −14,4 [−33,3; 3,3]; SIMPLE 0,0 [0,0; 0,0] | **FAIL** |
| G3 | B3 − B2: PLAN ≥ +10, ngoài PLAN ≥ −5 | PLAN −13,9 [−33,3; 4,2]; ngoài PLAN −10,2 [−23,1; 1,9] | **FAIL** |
| G4 | `forced_end` ≤ 5% | 1,4% | PASS |
| G5 | Kết quả hữu ích đầu tiên ≤ 10 giây trên GPU | 3,98 giây | PASS |
| G6 | Thành công ≥ 70%, sai mà chắc ≤ 10% | 45,0% và 37,5% | **FAIL** |

Nhánh được chọn vẫn là **B2** (45,0%, cao nhất).

### 4.5 Chỉ số phụ

| Chỉ số | BTN | B1 | B2 | B3 | H |
|---|---|---|---|---|---|
| Chấm nới (`lenient`), LANG (%) | 40,0 | 80,0 | 65,6 | 45,6 | 57,8 |
| Chấm nới (`lenient`), PLAN (%) | 50,0 | 62,5 | 59,7 | 51,4 | 83,3 |
| Chấm nới (`lenient`), tổng thể (%) | 50,0 | 75,0 | 66,7 | 53,3 | 71,7 |
| Có hỏi lại khi cần (%) | 0,0 | 83,3 | 55,6 | 100,0 | 100,0 |
| Số câu hỏi thừa / số lượt | 0/72 | 15/72 | 54/216 | 122/216 | 102/216 |
| Số bước trung bình | 2,64 | 3,22 | 3,25 | 3,39 | 3,67 |
| Hành động bị code chặn | 0 | 0 | 0 | 19 | 1 |

## 5. AI có ích ở đâu

- **S04, quên tên hoặc nơi lưu:** đây là nhóm duy nhất mà cả 6 kết quả SLM (3 nhánh × 2 model) đều hơn luật: 22,2% đến 55,6%, trong khi luật được 0/6 ca. Nhóm này chỉ có 6 ca và được chọn ra **sau khi đã thấy kết quả**, nên chỉ là mô tả.
- **H so với B2 ở nhóm phải lập kế hoạch, model 9B:** +12,5 điểm [1,4; 26,4]. Đây là so sánh phụ, một trong nhiều so sánh, không hiệu chỉnh cho việc so sánh nhiều lần. H cũng **kém** B2 ở các ca còn lại: −9,3 điểm [−20,4; −0,9]. Với 4B, chênh lệch ở nhóm lập kế hoạch là +4,2 [−8,3; 15,3].
- **Chấm nới (`lenient`), góc nhìn có lợi nhất cho H:** ở nhóm phải lập kế hoạch, H đạt 72,2% (4B) và 83,3% (9B), luật đạt 62,5%. Tức là H hay đưa được file đúng ra danh sách, nhưng kèm file thừa hoặc kết luận sai. Tính tổng thể, H ngang luật với 4B (75,6% so với 75,0%) và thấp hơn với 9B (71,7%). Các chênh lệch này chưa tính khoảng tin cậy.
  - **Đính chính (sau phân tích lỗi):** cụm "kèm file thừa" không đúng với H 9B ở nhóm này: 0,15 file thừa mỗi lượt, luật 0,17. Lý do trượt là hỏi quá một câu, kết luận sai hoặc hiểu sai. Xem `ERROR_ANALYSIS.md` mục 4. Số liệu không đổi.
- Ở câu đơn giản (S01), nút bấm đã đúng 6/6 ca, nên AI không còn gì để cải thiện.

## 6. Phương án kết hợp

**H như đã đăng ký và đo:** không hơn luật về tổng thể.

| H − B1 | PLAN | Ngoài PLAN | Tổng thể |
|---|---|---|---|
| 4B | +6,9 [−15,3; 29,2] | −19,4 [−35,2; −3,7] | −8,9 [−22,2; 4,4] |
| 9B (chạy sau khi 4B trượt) | +9,7 [−6,9; 27,8] | −21,3 [−38,9; −3,7] | −8,9 [−21,7; 4,4] |

**"Luật trước, chỉ gọi SLM khi luật bí":** ý này nghĩ ra **sau khi** đã thấy DEV-B, tính lại từ kết quả có sẵn, không có lần chạy riêng. Luật được coi là bí khi không khớp mẫu nào hoặc không trả lời được; có 9/60 ca như vậy. So với chỉ dùng luật (53,3%):

| Nhánh SLM dự phòng | 4B | 9B |
|---|---|---|
| B2 | +5,0 [0,0; 11,7] | +3,3 [−3,3; 10,0] |
| B3 | +1,1 [−5,6; 7,8] | +1,1 [−2,8; 5,6] |
| H | +4,4 [−1,7; 11,7] | +4,4 [−1,7; 11,7] |

Đây là giả thuyết, muốn kiểm phải có câu mới. Ngay cả khi đúng thì phần lợi cũng bị giới hạn: ở 21/28 ca luật sai, luật không có dấu hiệu bí nào để biết mà gọi SLM.

## 7. Vì sao trượt

- **4B:** đã gán nhãn cả 296 dòng trượt (`FAILURES.md`). Ở B2, lỗi nhiều nhất là hiểu sai đối tượng hoặc ý định (49/99), rồi chọn bước (21, có thể do quy trình cố định), thời gian (12), phủ định (11), tham chiếu (6). Ở B3, nhiều nhất là chọn sai bước (31/97), hiểu sai đối tượng (20) và lặp (13).
- Người gán nhãn là session dev, cũng là bên viết các nhánh. Session review gán mù lại 30 dòng và khớp 26 (87%, Cohen kappa 0,83). Cả hai đều là AI, không phải người.
- **9B:** gán nhãn lỗi `NOT_DONE`. Mục 9 của PROTOCOL chỉ bắt buộc việc này trước khi thử 9B.

## 8. Giới hạn

- **Câu do AI viết.** DEV-A do session dev viết, DEV-B do session Planner viết, cùng họ model. Có thể khác câu của người thật. Độ chính xác với người dùng thật: `NOT_MEASURED`.
- **Mẫu nhỏ.** 6 ca mỗi nhóm; 10 điểm chỉ tương đương khoảng 3 ca ở nhóm LANG, nên khoảng tin cậy rộng.
- **Chỉ có dữ liệu giả lập.** Chưa đo trên Windows thật, và thời gian không gồm thời gian quét thật.
- **Trần của quy trình cố định.** Ở 9/60 ca, không có bản hiểu câu mở lượt nào trung thực với lời người dùng giúp quy trình cố định đạt (câu đáp khi hỏi lại vẫn do luật của B1 phân tích). Điều này kéo thấp cả B1, B2 và một phần H. Đây là chẩn đoán làm sau khi đã thấy kết quả.
- **Độ đúng từng trường khi hiểu câu:** `NOT_MEASURED`, vì dữ liệu không có đáp án từng trường (PROTOCOL mục 12).
- **Lỗi một phần do code.** Ở B-S03-03 và B-S03-06, bộ lọc trích dẫn có thể xóa phần loại trừ mà vẫn giữ loại file bị loại, tức đảo ngược yêu cầu. Quá ít để đổi kết quả G2. Không sửa vì mã đã khóa.
- **B3 và B2 khác nhau ở nhiều điểm** (prompt, cách chọn bước, so tên gần đúng), nên B3 − B2 là so sánh hai cấu hình.
- **Máy không có GPU sẽ rất chậm.** Đo 4B trên 5 ca DEV-A, một seed: tới kết quả hữu ích đầu tiên mất 31,5 giây với B2 và 50,5 giây với B3, vượt mức 10 giây. 9B trên CPU: `NOT_MEASURED`.
- **Không so trực tiếp tốc độ 4B và 9B.** Trước lần chạy 4B, chương trình khác chiếm 2667 MiB GPU và 26–38% tải; trước khi nạp 9B là 933 MiB và 6%. GPU 8 GB cũng không chứa hết 9B nên một phần chạy trên CPU.
- **Một họ model, một bộ prompt**, chỉnh tối đa hai vòng trên DEV-A. Kết quả không nói gì về model lớn hơn hay model đã fine-tune.

## 9. Trạng thái

| Phần | Trạng thái | Bằng chứng |
|---|---|---|
| **Engineering** | PASS cho phạm vi POC dòng lệnh | Hai lần chạy hợp lệ, mỗi lần 540/540 dòng SLM, cùng 120 dòng BTN và B1; G1 0 vi phạm; Planner tính lại 660 dòng cho mỗi model, 0 dòng lệch. Kết quả bộ test đầy đủ ghi ở `RUNS.md` |
| **Research** | PARTIAL: có kết quả âm trên DEV, chưa có đánh giá xác nhận | Hai file phân tích ở mục 10. TEST với câu của người thật: `NOT_RUN`. Gán nhãn lỗi 9B: `NOT_DONE` |

## 10. Nguồn số liệu

- 4B: `runs/dev_b_4b_analysis.json`; trace `runs/dev_b_4b/`, `runs/dev_b_det/`.
- 9B: `runs/dev_b_9b_analysis.json`; trace `runs/dev_b_9b/`, `runs/dev_b_det/`.
- Kiểm chứng độc lập, trần quy trình và phần thăm dò: `planner_check/NOTES.md` và các script cùng thư mục.
- Nhật ký chạy, digest, SHA-256: `RUNS.md`.
