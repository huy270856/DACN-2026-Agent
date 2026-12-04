# PROTOCOL 11C-R: dữ liệu giả lập phát lại có giúp tách cảnh báo đúng và báo nhầm không?

**FROZEN khi `FREEZE.json` đã commit.** Soạn ngày 2026-12-04, trước khi tải vector, tính điểm hay huấn luyện. Phép kiểm tra riêng theo mục 10 của plan TASK 11C. Nó không ảnh hưởng quyết định của Cổng 1 (1A FAIL, đã khóa).

## 1. Phạm vi
- Loại bằng chứng: **`BEHAVIOR_REPLAY`**. Dữ liệu là báo cáo của bộ **giả lập** Speakeasy do tác giả Quo Vadis tạo từ trước. Không phải quan sát file chạy thật, không phải phân tích động của hệ thống này.
- Không LLM, không PE, không chạy Speakeasy. Script chỉ tải `.npy`, `.txt`, `.log` và `.json`.
- Được nói: "báo cáo giả lập ghi nhận API X". Không được nói: "hệ thống có phân tích động", "file đã làm X", hay "không có X nên file không làm X".

**Câu hỏi:** trong các file detector cảnh báo, dữ liệu giả lập có giúp tách cảnh báo đúng và báo nhầm tốt hơn điểm detector không?

## 2. Dữ liệu
| Bộ (Hugging Face, `dtrizna/`) | Revision ghim | Dùng gì |
|---|---|---|
| `quovadis-ember` | `a1e41df1676638677b7264ffd0ce9e74e1ba15d1` | Vector EMBER 2.381 chiều, danh sách SHA-256 |
| `quovadis-speakeasy` | `fc2e98fac0b4d43a5557ccab70c877af6cce9f4d` | Báo cáo JSON của các cảnh báo được chọn |

- Giấy phép Apache-2.0. Mỗi file được kiểm hash theo revision ghim. Dữ liệu ở `D:\dacn_task11c_r`, không vào Git.
- Train là tập tháng 1/2022, test là tập tháng 4/2022. Nhãn là của bộ dữ liệu: `benign` so với 7 họ malware. Thư mục `report_windows_syswow64` không có vector nên không dùng.
- Ghép vector với báo cáo bằng SHA-256. Dòng của file trích xuất hỏng (vector 0) bị loại theo chỉ số trong `hashes.txt`.

## 3. Chọn cảnh báo (bước `gate`)
1. Loại SHA-256 có nhãn mâu thuẫn và bản trùng. Loại file nằm trong 600.000 file EMBER đã dùng để huấn luyện hoặc chọn ngưỡng detector. Loại khỏi test mọi file có trong train. Báo số lượng từng loại.
2. Tính điểm bằng detector đã khóa (`5db192ec1bda…`). Cảnh báo là điểm ≥ 0,8321860386013389. Không đổi ngưỡng.
3. Giữ mọi báo nhầm. Giữ tối đa 5.000 cảnh báo đúng mỗi tập, lấy theo SHA-256 nhỏ nhất, để giới hạn lượng tải.
4. **Dưới 30 báo nhầm ở train hoặc test: `INSUFFICIENT_DATA`, dừng.** Không tải báo cáo, không huấn luyện, không kết luận.

## 4. Arm
Cả ba là hồi quy logistic L2, chuẩn hóa đặc trưng, `class_weight='balanced'`. C chọn trong {0,01; 0,1; 1} bằng AUC của 5-fold trên train, riêng từng arm.

| Arm | Đặc trưng |
|---|---|
| R0 | Logit của điểm detector |
| R1 | R0 + kích thước báo cáo, số entry point, số lời gọi API, số API khác nhau, số lỗi, cờ không có API nào, và loại lỗi |
| R2 | R1 + có hay không có từng tên API |

Loại lỗi và tên API chỉ được lấy từ train, khi xuất hiện trong ít nhất 1% báo cáo. R1 có mặt để bắt lối tắt: báo cáo ngắn hoặc lỗi giả lập có thể tự nó tách được nhãn.

## 5. Chỉ số và quyết định
- Chỉ số chính: AUC trên test, đo **một lần**. Chênh lệch ghép cặp, CI 95% bằng bootstrap 10.000 lần theo file, lấy lại trong từng lớp, seed 42.
- Chỉ để mô tả, không dùng để quyết định: AUC trên test của điểm detector gốc, không qua R0.
- **PASS:** R2 hơn **cả** R0 và R1, cận dưới CI lớn hơn 0.
- **FAIL:** mọi trường hợp còn lại. Dừng với bộ này.
- **BLOCKED:** thiếu hoặc không đọc được hơn 5% báo cáo của một lớp ở train hoặc test. Dưới mức đó, các file này bị loại và được đếm.
- Nếu sau khi loại còn dưới 30 báo nhầm: `INSUFFICIENT_DATA`.

PASS không tự mở thí nghiệm SLM. Muốn vậy phải có protocol mới và Owner duyệt. Không đổi đặc trưng, lưới C, ngưỡng hay cách chọn mẫu sau khi freeze.

Lỗi hạ tầng (mạng) được chạy lại. Lỗi code trước khi có `results/result.json` thì dừng, ghi phụ lục và review lại; lỗi sau đó thì báo cáo cả kết quả gốc.

## 6. Giới hạn công bố trước
- Planner đã xem 55 báo cáo lành tính và kích thước file malware của tập test trước khi viết plan. Dev đã xem README, danh sách file kèm kích thước của tập test, và cấu trúc của `example-ransomware.json`. Chưa tính điểm hay huấn luyện gì.
- Vector EMBER do tác giả khác trích xuất, không rõ phiên bản LIEF. Điểm detector trên chúng có thể lệch so với pipeline của repo.
- File lành tính và malware được thu thập từ nguồn khác nhau. Mô hình có thể học nguồn thay vì hành vi; R1 chỉ bắt được một phần.
- Nhãn và SHA-256 theo khai báo của bộ dữ liệu, không kiểm được vì không có PE.
- Chỉ có PE 32-bit, năm 2022. AUC ở đây không phải tỷ lệ bắt malware ngoài thực tế.
- Bootstrap coi các file là độc lập, trong khi file cùng họ giống nhau. CI có thể hẹp hơn thực tế.

## 7. Các bước
`replay.py freeze --final` → commit → `vectors` → `gate` → (nếu CONTINUE) `reports` → `run`.
