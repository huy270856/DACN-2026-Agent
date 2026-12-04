# 11C-R: kết quả

Ngày 2026-12-04. Loại bằng chứng dự kiến: `BEHAVIOR_REPLAY`. Số liệu: `results/gate.json`. Protocol và code freeze ở commit `3ba4578`, trước khi tải vector.

## Kết luận
**`INSUFFICIENT_DATA`.** Tập test chỉ có 18 báo nhầm, dưới mức 30 đã chốt trước. Phép kiểm tra dừng ở bước `gate`, theo protocol.

Không tải báo cáo giả lập, không huấn luyện, không có AUC. **Câu hỏi "dữ liệu giả lập có giúp tách cảnh báo đúng và báo nhầm không" vẫn chưa được trả lời, theo cả hai chiều.** Không đổi ngưỡng detector hay cách chia tập để có thêm mẫu.

## Số đếm
Detector đã khóa, ngưỡng 0,8321860386013389, chạy trên vector đặc trưng có sẵn của bộ Quo Vadis (không có PE).

| | Train (tháng 1/2022) | Test (tháng 4/2022) |
|---|---|---|
| File lành tính | 24.415 | 7.940 |
| **Báo nhầm** | **154** (0,63%) | **18** (0,23%) |
| File malware | 50.287 | 8.953 |
| Cảnh báo đúng, trước khi cắt còn 5.000 | 42.712 (84,9%) | 6.767 (75,6%) |
| Đã loại: trùng dữ liệu huấn luyện detector | 1 | 0 |
| Đã loại: trùng train của Quo Vadis | – | 446 |

Dev tính lại các số đếm báo nhầm và cảnh báo đúng bằng script riêng, kết quả trùng.

Các tỷ lệ trên chỉ để mô tả. Chúng không phải đánh giá detector: vector do tác giả khác trích xuất, không rõ phiên bản LIEF, và nhãn theo khai báo của bộ dữ liệu.

## Trạng thái
| Phần | Trạng thái |
|---|---|
| Engineering | **PARTIAL.** Bước tải vector và `gate` chạy trên dữ liệu thật. Bước `reports` và `run` mới thử trên dữ liệu tự tạo. Test: 9 passed, 0 failed, 0 skipped |
| Nghiên cứu | **INSUFFICIENT_DATA.** Không có kết luận |

Muốn trả lời câu hỏi này cần một nguồn có nhiều báo nhầm hơn, với protocol mới. Kết quả 1A của Cổng 1 không bị ảnh hưởng.
