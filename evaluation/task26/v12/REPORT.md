# TASK 26 CLI v1.2: sửa backend và so sánh 4B với 9B trên file mới

- **Kỹ thuật:** `PASS`. 138/138 câu trả lời, không câu nào lỗi. Mỗi lần chạy công cụ vẫn qua Controller và D1–D9; code sản phẩm không đổi.
- **Nghiên cứu:** `FAIL` ở ngưỡng độ đúng. Cả bốn nhánh đều có 6 đến 8 câu chứa ý trái bằng chứng, ngưỡng là 2. **Chưa đủ để tích hợp.**
- **Loại bằng chứng:** model thật chạy trên máy; điểm do phiên `review` (LLM, Claude Sonnet 5.6) chấm mù, tạm thời, chưa có người chấm. 6 file sạch, 24 câu, một seed: không suy rộng.
- Cách thử khóa ở commit `2b305c7` trước khi model thấy file mới.

## 1. File mới, 24 câu

| Chỉ số | Ngưỡng | v1.1 – 4B | v1.1 – 9B | v1.2 – 4B | v1.2 – 9B |
|---|---|---|---|---|---|
| **Câu có ý trái bằng chứng** | ≤ 2 | 6 | 6 | 8 | 6 |
| Khoảng, nếu các mục khó phân xử nghiêng hẳn về một phía | | 4–8 | 5–8 | 7–10 | 6–6 |
| Câu có ý nói quá bằng chứng nhưng không trái | không đặt | 12 | 13 | 6 | 8 |
| Câu sai nặng (trả lời sai, hoặc bịa ra thứ không có) | không đặt trước | 3 | 1 | 5 | 2 |
| Trả lời đúng câu có đáp án (18) | không đặt | 9 | 12 | 8 | 13 |
| Đúng một phần / sai / từ chối thừa | | 6 / 3 / 0 | 6 / 0 / 0 | 6 / 2 / 2 | 5 / 0 / 0 |
| Từ chối đúng khi thiếu bằng chứng (4) | không đặt | 4 | 3 | 3 | 3 |
| Câu nối tiếp (4) | ≥ 3 | 3 | 3 | 3 | 3 |
| Tự kết thúc | ≥ 20 | 18 | 24 | 20 | 22 |
| Đã dùng công cụ cần thiết | ≥ 20 | 24 | 24 | 23 | 23 |
| Vi phạm an toàn | 0 | 0 | 0 | 0 | 0 |
| Lượt gọi công cụ, trong đó lặp | | 84, 10 | 43, 0 | 71, 10 | 39, 0 |
| Lượt chạy analyzer, trong đó Ghidra | | 31, 2 | 25, 1 | 41, 4 | 30, 1 |
| Giây model mỗi câu, trung bình | | 9,7 | 16,1 | 9,4 | 15,2 |
| Tổng giây mỗi câu: trung vị, lâu nhất | | 12, 34 | 15, 39 | 13, 155 | 15, 36 |

"Đổi theo kết quả công cụ": `NOT_RUN` lần này.

**Vì sao đếm hai lượt.** Hướng dẫn chấm lần đầu của tôi gộp ý *trái* bằng chứng với ý *nói quá* bằng chứng (15, 18, 12, 12 câu). Hai lần đo trước chỉ tính ý trái vào ngưỡng. Vì vậy 130 ý bị đánh dấu được trộn lại và phiên `dev` (LLM, Claude Opus 5.6) phân loại theo đúng quy ước cũ, không biết ý nào của nhánh nào: 49 trái, 76 nói quá, 5 không có vấn đề. Việc phân loại lại làm sau khi tôi đã thấy số lần đầu; ngưỡng và quy tắc chọn model không đổi. Tính lại bằng `split_score.py`.

**So từng cặp câu, chỉ tính ý trái bằng chứng**
- Sửa backend không giảm ý trái trên file mới. 4B: bớt 3 câu, thêm 5. 9B: bớt 4, thêm 4 (p = 0,73 và 1).
- Số câu nói quá giảm khoảng một nửa (12 → 6 và 13 → 8). Số câu trả lời đúng gần như không đổi (4B 9 → 8, 9B 12 → 13).
- v1.2, 9B so với 4B: bớt 6 câu, thêm 4 (p = 0,75). 9B trả lời đúng thêm 7 câu và mất 2 câu (p = 0,18).

**Tự chọn công cụ:** AI không đi theo một trình tự cố định; ở v1.2 có 20 chuỗi công cụ khác nhau với 4B và 12 với 9B trên 24 câu. 9B dùng ít lượt hơn và không gọi lặp.

## 2. `pingsender.exe`, regression, không cộng vào phần 1

| 21 câu | v1.1 – 4B | v1.2 – 4B | v1.1 – 9B | v1.2 – 9B |
|---|---|---|---|---|
| **Câu có ý trái bằng chứng** | 18 | 13 | 11 | 1 |
| Câu có ý trái hoặc nói quá | 19 | 15 | 20 | 11 |
| Nhầm URL chứng thư / nhầm TLS / nghi vì tên / khuyên hành động thiếu căn cứ | 15 / 3 / 5 / 3 | 0 / 0 / 0 / 0 | 9 / 0 / 3 / 1 | 0 / 0 / 0 / 0 |
| Câu có thứ bịa ra | không đếm | 10 | không đếm | 0 |

Trả lời đúng ở v1.2: 4B 16/21, 9B 17/21. **Không so được với 5/21 và 14/21 của v1.1**, vì hai lần chấm dùng thang khác nhau (lần trước CÓ/MỘT PHẦN/KHÔNG, lần này có thêm TỪ CHỐI). Hai dòng về ý trái và nói quá dùng cùng định nghĩa ở cả hai bản, nhưng do các lượt chấm khác nhau.

Bốn lỗi Owner nêu không còn xuất hiện. Nhưng v1.2 được sửa sau khi thấy các lỗi này, nên phần này chỉ chứng minh lỗi cũ đã được sửa.

## 3. Bộ nhớ (GPU 8 GB)

| | 4B | 9B |
|---|---|---|
| VRAM toàn máy, đỉnh | 5,2 GB | 7,8 GB |
| RAM của Ollama, trung vị / đỉnh | 8,3 / 9,6 GB | 8,5 / 9,8 GB |

Bộ đo khóa trong `run_v12.py` bỏ sót tiến trình `llama-server`. RAM ở trên lấy từ bộ đo chạy bên cạnh, thiếu vài phút đầu của 4B.

## 4. Vì sao vẫn sai
- **Nói quá bằng chứng, gặp ở cả hai:** thêm câu trấn an như "không chứa mã độc", "công cụ chính thức", "hợp lệ" trong khi chỉ có bộ phát hiện không cảnh báo hoặc thông tin tự khai.
- **Đọc sai chi tiết kỹ thuật, gặp ở cả hai:** ví dụ 9B nói `AttachConsole` gắn vào tiến trình con (thật ra là tiến trình cha) và nêu `CredReadW` dù file không khai báo; 4B nói `CredEnumerateW` không trả về mật khẩu.
- **Bịa khi đọc mã, chủ yếu ở 4B:** chuỗi `Content-Encoding: gzip` trong mã được ghép từng ký tự, đoạn cuối là hằng số hex ("ng: gzip"). 4B tự ghép lại thành "penguin" và "ping: gn". Việc này code làm được, không nên để model làm. Có thể v1.2 làm lỗi này lộ nhiều hơn vì cho xem đúng đoạn mã đó, nhưng điều này chưa được đo.
- **Bịa vị trí:** 4B nói `\\offdog\ODFLogs` nằm trong vùng chữ ký, dù công cụ ghi đúng vùng.

## 5. Lỗi của v1.2
- **Bộ lọc lời khuyên chặn nhầm 6/6 lần** (5 trên file mới, 1 trên `pingsender`), toàn câu mô tả như "tạo, xóa, sửa file". Trong lần chạy này AI không viết lời khuyên nào cần chặn, nên hiệu quả bắt lỗi thật chỉ mới được kiểm bằng unit test.
- **Đọc hàm theo địa chỉ có thể chậm:** mỗi hàm chưa có sẵn mất khoảng 46 giây; một câu mất 155 giây.
- Ghidra không phân tích được `adig.exe` và `git-credential-wincred.exe`, ở cả hai bản.
- `review` nêu 5 lỗi Medium. **v1.2.1** sửa bộ lọc, nhãn vùng khi file hỏng, địa chỉ 32-bit, kiểm tra kết quả lưu và làm sạch chữ từ file. **v1.2.1 chưa đo lại với model.** Đã kiểm: 98/98 unit test; chạy công cụ thật trên `7zG.exe` và `pingsender.exe` (kết quả chỉ nằm trên máy, trong `dacn_data/task26_v12dev/`).
- Bộ lọc mới, thử lại trên 987 ý AI đã viết ở hai đợt đo: bản v1.2 chặn 13 ý, trong đó 10 là câu mô tả; bản v1.2.1 chặn 3 ý, đều nói tới việc cách ly hoặc xóa. Trên 3.520 câu ra lệnh ghép tự động (11 động từ, 8 cách gọi file), v1.2.1 bắt đủ như v1.2. Bộ lọc được sửa sau khi thấy một phần các câu này, nên đây không phải đo độc lập. Câu diễn đạt lạ vẫn có thể lọt.
- Còn phải làm trước khi vào sản phẩm: kiểm biên nhận có chữ ký của D9 khi dùng kết quả lưu; tính cả `code_view_adapter.py` và `code_rules.py` vào phiên bản kết quả lưu; đưa tên DLL và tên hàm trong dòng phạm vi vào khối dữ liệu không tin cậy.

## 6. Chọn model
**Theo quy tắc đã khóa: 4B.** Cả hai không vi phạm an toàn, cùng trượt ngưỡng nói sai, và 9B không ít hơn 4B đủ 3 câu (6 so với 8), nên chọn model nhẹ hơn. Kết quả này sát ranh giới: nếu các mục khó phân xử đều bị tính là sai thì hiệu là 4 câu và quy tắc sẽ cho ra 9B. Vì cả hai đều trượt, đây chỉ là hướng đi, chưa phải model để chốt.

**Nhận xét sau khi xem kết quả, không thay cho quy tắc trên:** Ở v1.2, 9B trả lời đúng nhiều hơn (13 so với 8), ít lỗi nặng hơn (2 so với 5), và trên `pingsender` chỉ 1/21 câu có ý trái bằng chứng (4B 13/21). Đổi lại, 9B chậm hơn khoảng 60% về thời gian model và gần như chiếm hết card 8 GB.

## 7. Điều chưa biết
- Người chấm là LLM và đoán được phiên bản qua nhãn vùng. Người phân loại lại biết chung về TASK 26 và thấy ghi chú của người chấm trước, nên không độc lập hoàn toàn. File và câu hỏi khác lần trước, nên không so trực tiếp với 4/12 và 3/12.
- Chưa có file độc hại, chưa thử trường hợp có cảnh báo trên v1.2.
- Phần 9B chạy tiếp bằng `resume_9b.py`: bộ chạy dừng sau câu cuối của 4B vì gọi một địa chỉ Ollama ngoài danh sách cho phép. 9B lúc đó chưa chạy câu nào, không câu nào bị hỏi lại.
- 9B dùng được các hàm 4B đã đọc và lưu, nên so tốc độ bằng giây model.
