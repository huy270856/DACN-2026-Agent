# TASK 11H: báo cáo đóng task

| | Trạng thái | Lý do |
|---|---|---|
| Engineering | `PASS` | Sửa verifier, bộ phiếu, protocol và code phân tích đã xong, đã review và freeze (`21325da`, `241ff79`). Regression lúc freeze: 1316 passed, 0 failed, 4 skipped |
| Research | `NOT_RUN` | Không có đủ dữ liệu dùng được của người chấm |

**Chưa có bằng chứng nào, theo chiều nào, về việc hồ sơ SLM có giúp người hay không.**

## 1. Vì sao dừng

Đã nhận 8 file kết quả, gồm hai lượt, mỗi lượt đủ bốn phiếu G1–G4. Cả 8 file hợp lệ về định dạng (`validate`: 0 lỗi), nhưng định dạng đúng không có nghĩa là dữ liệu dùng được.

Số liệu dưới đây tính từ phần 20 ca có bấm giờ, không dùng nhãn thật:

| Lượt | Phiếu | Trung vị (giây/ca) | Số ca dưới 5 giây | Số ca có mở bằng chứng gốc | Số lần tab bị ẩn |
|---|---|---:|---:|---:|---:|
| 1 | G1 | 8,2 | 0/20 | 19/20 | 26 |
| 1 | G2 | 2,5 | 18/20 | 0/20 | 9 |
| 1 | G3 | 1,9 | 20/20 | 0/20 | 9 |
| 1 | G4 | 1,8 | 20/20 | 0/20 | 5 |
| 2 | G4 | 2,0 | 20/20 | 0/20 | 10 |
| 2 | G3 | 1,6 | 20/20 | 0/20 | 7 |
| 2 | G2 | 1,7 | 20/20 | 0/20 | 8 |
| 2 | G1 | 2,0 | 19/20 | 1/20 | 13 |

Lý do không dùng làm đánh giá của người:

1. **Không đủ người độc lập.** Trong mỗi lượt, bốn phiếu có quyết định trùng nhau 19–20/20 ca. Độ chắc chắn trùng 19–20/20 ở lượt 1 và 20/20 ở lượt 2. Giữa hai lượt, quyết định chỉ trùng 15–16/20. Vì vậy nhiều nhất có hai bộ câu trả lời độc lập, trong khi protocol cần ba.
2. **Thời gian không phản ánh việc đọc hồ sơ.** Bảy file có trung vị 1,6–2,5 giây mỗi ca, và thời gian là thước đo chính.
3. **Trái thiết kế.** G2 là bản đảo B/C của G1, và G4 của G3. Nếu các phiếu trong một lượt đến từ cùng một nguồn, như mức trùng lặp cho thấy, thì nguồn đó đã thấy cả B và C của từng ca.
4. **Người chấm không đủ chuyên môn.** Theo Owner, họ là sinh viên và không đọc được các hồ sơ này.

Nguồn gốc của các câu trả lời không được xác lập. Báo cáo này không kết luận về điều đó.

## 2. Quyết định và chỗ khác protocol

- Theo session Planner, Owner đồng ý dừng ngày 2026-12-05, trước hạn 5 ngày (2026-12-09). Protocol chỉ định nghĩa `NOT_RUN` khi hết hạn, nên đây là dừng sớm.
- Protocol không có tiêu chí loại file vì trả lời quá nhanh hoặc trùng nhau. Việc không dùng 8 file được quyết định sau khi nhận file, dựa trên chất lượng dữ liệu. Lúc đó chưa mở nhãn, nên không biết kết quả nghiêng về phía nào.
- `analyze` không được chạy trên 8 file. Không có số liệu nào về độ chính xác hay tỷ lệ C/B, và quy tắc quyết định ở mục 7 của protocol không được áp dụng.
- Thiết kế sản phẩm đi theo nhánh "Không rõ" của plan **vì thiếu dữ liệu, không phải vì đã đo ra "Không rõ"**: màn hình dùng bằng chứng và tóm tắt của code; hồ sơ SLM nằm ở mục thu gọn và ghi rõ là bản nháp.
- PROTOCOL, FREEZE và phiếu giữ nguyên.

## 3. Phần vẫn có giá trị

- **Sửa verifier (`absence-rules-v1.1`).** Câu "không thấy" nêu tên DLL có trong bảng import giờ bị loại. Áp lại lên trace TASK 08: 6/22 câu từng được chấp nhận ở seed 42 và 11/13 ở seed 7 là sai. v5.2 dùng chung bản sửa. Đây là kiểm chứng tất định, không cần người chấm.
- **Bộ lọc câu phủ định.** Trong 20 hồ sơ SLM, 39/88 phát hiện bị ẩn và bốn hồ sơ không còn phát hiện nào. Con số này chỉ nói bao nhiêu câu vi phạm quy tắc viết, không nói câu nào đúng hay sai.
- **Bộ phiếu tái dùng được:** giao diện offline, chia ca cân bằng, kiểm file nộp, code phân tích có test trên dữ liệu `SYNTHETIC`.

## 4. Giới hạn

- Nội dung phiếu dùng thuật ngữ PE và tiếng Anh. `sample_0005` và `sample_0036` còn nhắc tên nội bộ như `FEATURE_RECORD_REPLAY`. Phiếu này không hợp với người dùng phổ thông.
- Nếu làm lại, cần người đọc được hồ sơ PE, một bài kiểm năng lực ngắn trước phần bấm giờ, và tiêu chí chất lượng khóa trước (thời gian tối thiểu, mức trùng giữa các phiếu).
- Phần chấm lời giải thích của SLM bằng người vẫn `NOT_RUN`. Không dùng LLM để thay.

## 5. File đã nhận

Tám file nằm ngoài repo tại `D:\dacn_task11h\ket_qua`, không sửa và không commit. Chia lượt theo thời điểm làm bài.

| Lượt | File | SHA-256 |
|---|---|---|
| 1 | `task11h_G1_hoan_thanh.json` | `c241a7c7196e6176a59c074a45cc130b3d67c467df0d1ac92f27b01d274632cb` |
| 1 | `task11h_G2_hoan_thanh.json` | `693dd3b83de500be79ebd44d44cf31fe4b1595dc2f0ed5cfb18320b437c70bc5` |
| 1 | `task11h_G3_hoan_thanh.json` | `e23052e4f13395cfeba4c9e1abcb630a4cd0f196fa2c5e36b956c4ebb7fb4664` |
| 1 | `task11h_G4_hoan_thanh.json` | `d44ce2240368728a071e798be0c80d06626238f7aed81f9f60627562bec1915d` |
| 2 | `task11h_G1_hoan_thanh4.json` | `3073bd6a3b51632557c4666730671ff621e3359839148277dac34bee0c1f8a19` |
| 2 | `task11h_G2_hoan_thanh3.json` | `c3ee7e49fdd75e6ecf1f84b24fffe6b5dbde6dd938334bc30b3ce50ae3427817` |
| 2 | `task11h_G3_hoan_thanh2.json` | `fd53238112dd9030579495f1886ebb453057daf9238f37c755e4dd173489af81` |
| 2 | `task11h_G4_hoan_thanh1.json` | `3f46dfbf9d1caced1680ce2e3428aef5db5e6e072f56bbc6bd6d006c79b9c5f2` |
