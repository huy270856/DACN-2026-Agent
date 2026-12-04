# TASK 11H: PROTOCOL thử nghiệm nhỏ với người chấm (`task11h-pilot-v1`)

Khóa trước khi có người chấm. Đây là **pilot**, không phải đánh giá xác nhận. Không có LLM nào chạy hoặc chấm trong task này.

## 1. Câu hỏi

Với cùng một cảnh báo, hồ sơ do SLM soạn (C) có giúp người quyết định nhanh hơn mà không kém chính xác hơn bản tóm tắt do code tạo (B) không?

## 2. Ca thử

- Toàn bộ 20 cảnh báo của cohort TASK 08 (10 TP, 10 FP), không chọn lọc. Track `FEATURE_RECORD_REPLAY`.
- Hồ sơ C lấy từ trace đóng băng `evaluation/task08/results/frozen/AGENT_s42` (investigation-v4.3, seed 42).
- Hai ca tập `smoke_0001`, `smoke_0004` lấy từ `dev_smoke_1`, run DEV_SMOKE duy nhất có trong repo. Không tính điểm.
- Nhãn của dataset chỉ dùng để chia ca, quét lộ thông tin và phân tích. Nhãn không có trong phiếu.

## 3. Hai kiểu hồ sơ

- **B:** dấu hiệu do luật `pe-structure-rules-v1` phát hiện, kèm câu mô tả của luật.
- **C:** phát hiện, nhận định, câu hỏi còn mở, bằng chứng còn thiếu và bước kiểm tiếp theo của SLM, giữ nguyên văn. Nhận định là một mã do SLM chọn và được hiện bằng câu tiếng Việt cố định. Dòng "Không thấy" do code viết từ `absence_claims` của SLM.
- **Bằng chứng gốc** (cấu trúc PE, bảng import) giống hệt ở hai kiểu, đóng sẵn, bấm để mở.
- **Câu bị loại không hiện:** phát hiện có câu phủ định (quy tắc sẵn có của v4.3) và `absence_claims` không qua `absence-rules-v1.1`. Số lượng nằm trong `build_report.json`: 39/88 phát hiện bị ẩn, còn 49; 6/16 câu "không thấy" từng được chấp nhận nay bị loại.
- **Dựng lại bằng chứng:** dùng analyzer TASK 08 trên bản ghi local đã kiểm SHA. Nơi trace có sẵn thì phải giống hệt. `sample_0031` thiếu cấu trúc và được dựng lại. `sample_0004` không đọc được bảng import (analyzer báo vượt giới hạn); cả B và C hiện cùng một ghi chú trung tính rằng công cụ không đọc được, không nêu lý do.
- **Ẩn:** điểm detector, nhãn, bucket, họ malware, SHA, alias, đường dẫn máy, tỷ lệ TP/FP. Phần phải che trong câu của SLM được thay bằng `[đã che]` và ghi log. Bản này không phải che chỗ nào.

## 4. Người chấm và cách chia

- Mục tiêu 4 người (G1–G4), tối thiểu 3. Không ghi tên thật trong repo.
- Mỗi người xem đủ 20 ca, mỗi ca một lần: 10 B và 10 C, mỗi kiểu 5 TP và 5 FP. G2 đổi B/C của G1; G4 đổi B/C của G3. Hai người trong cặp có cùng thứ tự.
- Thứ tự sinh từ RNG cố định (`RNG_SEED = 20261204`). Mỗi nửa buổi có 5 B và 5 C, không quá 3 ca cùng kiểu liên tiếp.
- Năm TP (0005, 0011, 0014, 0017, 0018) có cùng dấu hiệu luật và cùng bảng import. Chúng được chia 2/3 giữa hai kiểu, phiếu đảo có 3/2, và không đứng liền nhau.
- Nếu chỉ có 3 người, dùng ba phiếu đầu tiên hoàn thành. Thiết kế khi đó không cân bằng; mô hình ở mục 6 vẫn tính người và ca, và báo cáo phải ghi `balanced = false`. Không tìm người thay để lấy kết quả đẹp hơn.
- Nếu có 4 phiếu hoàn thành trong hạn thì phải dùng cả 4. Chỉ phân tích một lần: khi đủ 4 phiếu, hoặc khi hết hạn 5 ngày và có ít nhất 3 phiếu.

## 5. Quy trình của một người

1. Đọc `HUONG_DAN.html`, làm 2 ca tập.
2. Phần bấm giờ: 20 ca. Chọn malware thật hoặc báo nhầm, và độ chắc chắn 1–3. Ca đã nộp không xem lại được.
3. Phần không bấm giờ, chỉ mở sau ca 20: chấm từng phát hiện và từng dòng "Không thấy" của 10 hồ sơ C đã xem (đúng, sai, không kiểm được; có ích hay không).

## 6. Đo

**Thời gian.**
- Chỉ tính lúc nội dung ca đang hiện. Không tính lúc tạm dừng, lúc tab bị ẩn và lúc trang đóng. Bước nhảy đồng hồ trên 5 giây (máy ngủ) không được tính và được ghi lại.
- Ca có tạm dừng vẫn ở trong phân tích chính với thời gian đang hiện.
- Thời gian dưới 5 giây được tính là 5, trên 600 giây tính là 600. Không loại ca nào. Số ca bị cắt được báo cáo.
- Thước đo chính: tỷ lệ C/B từ mô hình `log(thời gian) ~ kiểu + người + ca`, CI 95% theo phân phối t.
- Chiều của mỗi người: tỷ lệ C/B của trung bình nhân thời gian của người đó.

**Số quyết định đúng.** Tỷ lệ đúng của C trừ tỷ lệ đúng của B, gộp mọi người và mọi ca. Báo kèm ước lượng có hiệu chỉnh theo người và ca.

**Tỷ lệ phát hiện sai.**
- Đơn vị là phát hiện của SLM được hiện trong hồ sơ C. Dòng "Không thấy" được báo riêng, không vào tỷ lệ này.
- Tỷ lệ này là chất lượng của "SLM + bộ lọc", không phải của riêng SLM. Báo cáo phải để số 39/88 phát hiện bị ẩn ngay cạnh nó, cùng mẫu số theo câu và theo lượt chấm. Với 3 người, mẫu số theo câu có thể nhỏ hơn 49.
- Bốn hồ sơ C (0004, 0018, 0033, 0035) không có phát hiện được giữ lại. Chúng vẫn ở trong phân tích thời gian và độ chính xác.
- "Không kiểm được" không phải sai. Một phát hiện mà không ai kiểm được thì ra khỏi mẫu số, và số lượng được báo.
- Khi người chấm bất đồng, không có ai phân xử. Phát hiện đó đóng góp phần phiếu "sai" trên tổng phiếu đúng và sai.
- Báo thêm ba cách tính khác, không dùng để quyết định: phiếu sai trên mọi phiếu; coi "không kiểm được" là sai; sai nếu có ít nhất một người nói sai.

**Phụ, không dùng để quyết định:** κ từng cặp người (quyết định và phát hiện), số lần mở bằng chứng gốc, độ chắc chắn, kết quả riêng TP và FP. κ về quyết định so hai người có thể xem hai kiểu hồ sơ khác nhau. Trong cùng một cặp G1/G2 hoặc G3/G4 không có hồ sơ C chung, nên không có κ về phát hiện.

**Độ nhạy của thời gian, không dùng để quyết định:** không cắt ngưỡng; bỏ ca có gián đoạn hoặc bị cắt; bỏ 5 ca có bằng chứng giống nhau.

## 7. Quy tắc quyết định

Xét theo thứ tự, dùng ước lượng điểm. CI được báo cáo nhưng không đổi nhánh.

1. **Có hại** (`HARMFUL`) nếu có ít nhất một điều:
   - tỷ lệ đúng của C thấp hơn B từ 15 điểm phần trăm;
   - phát hiện sai > 20%;
   - C chậm hơn ≥ 20% (tỷ lệ ≥ 1,20) và đa số người chấm cùng chiều.
2. **Tín hiệu tốt** (`GOOD_SIGNAL`) nếu có đủ:
   - C nhanh hơn ≥ 20% (tỷ lệ ≤ 0,80) và đa số cùng chiều;
   - tỷ lệ đúng của C thấp hơn B không quá 5 điểm phần trăm;
   - phát hiện sai ≤ 10%.
3. **Không rõ** (`UNCLEAR`): mọi trường hợp còn lại, kể cả khi không tính được một thước đo chính.

"Đa số cùng chiều" là ít nhất 3/4 người, hoặc 3/3 khi có 3 người.

## 8. Dừng và chất lượng dữ liệu

- Sau 5 ngày kể từ khi bàn giao mà chưa đủ 3 người hoàn thành: ghi `NOT_RUN`, không rút kết luận.
- File nộp phải đủ 20 ca đúng thứ tự, đủ phần chấm phát hiện và đúng bản phiếu. File thiếu không được sửa tay; người chấm làm nốt trên phiếu.
- Phân tích chạy một lần và không ghi đè. Phiếu dựng khi chưa freeze là bản thử: file xuất ra mang `synthetic: true` và không dùng chung dữ liệu với phiếu thật. Dữ liệu giả lập cũng mang `synthetic: true`, kết quả ghi `SYNTHETIC`, và lệnh phân tích thật từ chối dữ liệu này.
- Sau freeze không đổi phiếu, cách chia, code phân tích hay tiêu chí.

## 9. Giới hạn

- Pilot. Theo mô phỏng của plan với 4 người: nếu C thật sự nhanh hơn 35%, khả năng thấy rõ khoảng 88–100%; nếu nhanh hơn 20% thì chỉ 37–69%. Về độ chính xác chỉ thấy được chênh lệch từ khoảng 20 điểm.
- Dữ liệu là bản ghi đặc trưng EMBER, không phải file PE thật, không có nội dung chuỗi.
- Tỷ lệ 50/50 không giống thực tế.
- Hồ sơ thuộc v4.3, không phải v5.2 đang là mặc định.
- Thành viên nhóm có thể thiên vị và có thể đoán hồ sơ nào do SLM viết, vì hai kiểu có phần đầu khác nhau.
- Năm TP gần như giống nhau: số ca TP thực sự khác nhau nhỏ hơn 10. Các ca không độc lập; CI có thể hẹp hơn thực tế.
- Tỷ lệ phát hiện sai chỉ nói về câu còn lại sau khi code đã loại câu phủ định, không phải mọi câu SLM viết. Người chấm là đánh giá của con người, không phải chân lý.
- HTML chạy phía người dùng: người chấm cố ý mở mã nguồn trang có thể xem trước nội dung, nhưng trong đó không có nhãn.

## 10. Phiếu cũ

Phiếu chấm người của 05C, 05D và 06B-J thuộc các bản Agent cũ. Trạng thái: `SUPERSEDED` bởi TASK 11H, không chấm nữa. Các file đó được giữ nguyên.
