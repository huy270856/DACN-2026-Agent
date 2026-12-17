# TASK 24 — Protocol đo trước khi mở giới hạn kích thước file (task24-v1)

Chốt ngày 2026-12-17, **trước khi có bất kỳ điểm detector nào trên mẫu**. Không sửa file này sau khi đã có kết quả; nếu phải đổi thì viết `PROTOCOL_v2.md`.

Loại bằng chứng: **DEV, đo trên host (FEATURE thật từ file PE lành, RAW_PE_E2E qua đường quét nhanh của sản phẩm)**. Đây không phải đánh giá xác nhận độc lập.

## 1. Quy tắc quyết định (Planner giao, chốt trước khi đo)

- File ≤ 8 MiB: không đổi gì (cùng model EMBER2024, ngưỡng 0.6343, cùng đặc trưng).
- Đo dải 8–32 MiB trước, rồi áp dụng:
  - FPR trên file lành ≤ 3% **và** cận trên Wilson 95% ≤ 6%, **và** RAM/thời gian đạt → mở tới 32 MiB.
  - Nếu không, xét riêng dải 8–16 MiB với cùng quy tắc → mở tới 16 MiB.
  - Nếu vẫn không đạt → giữ 8 MiB và báo kết quả âm.
- RAM/thời gian đạt = 0 lần analyzer bị OOM hoặc quá giờ ở mức giới hạn hiện tại (640 MiB RAM cho analyzer, ngân sách D6 hiện tại). Hoặc nâng giới hạn chỉ đúng mức đã đo và có lý do. Báo p95 thời gian quét.
- "Xem sâu" (Ghidra): đo 5 file lành 10–32 MiB. Chỉ mở cùng mức nếu cả 5 file trả `status = OK` và `partial = false` trong hạn 225 giây của adapter (D6 240 giây) và trong giới hạn 6 GiB. Nếu có một file TIMEOUT, hết hạn mềm (`partial`) hoặc lỗi, thì "Xem sâu" giữ 8 MiB (hằng số riêng).

## 2. Mẫu file lành

- **Nguồn (chỉ đọc, không chạy):** `C:\Program Files`, `C:\Program Files (x86)`, `%LOCALAPPDATA%\Programs` (ứng dụng Electron), `%USERPROFILE%\Downloads`, và trên D: các thư mục game/ứng dụng `D:\game`, `D:\steam`, `D:\hsr`, `D:\WeGameApps`, `D:\Program Files (x86)`, `D:\download`, `D:\lagofast`, `D:\tum tum tum la`. Không lấy từ `D:\datasets`, `D:\dacn_*`, `D:\workspace` hay repo.
- **Lọc:** `.exe`/`.dll`, 8 MiB < kích thước ≤ 32 MiB, có header `MZ` và `PE\0\0`.
- **Publisher:** lấy CompanyName trong VersionInfo, chuẩn hóa (bỏ (r), ®, dấu câu, inc/ltd/llc/gmbh/corp…). Nếu trống thì dùng thư mục ứng dụng (root + thư mục con cấp 1).
- **Thứ tự trong một publisher:** theo sha256 của đường dẫn (không phụ thuộc nội dung). File trùng SHA-256 nội dung thì bỏ qua và lấy file kế tiếp.
- **Giới hạn publisher:** K = số lớn nhất thỏa K ≤ 0,15 × Σ min(nₚ, K). Sau đó hạ K từng bước cho tới khi mọi publisher ≤ 15% mẫu **sau khi đã bỏ file trùng**. Bước hạ này được thêm trước khi chấm điểm: lần chọn đầu cho 16,8%.
- **Kết quả chọn mẫu:** 2478 ứng viên, 65 publisher, K = 35 (ban đầu 41), **n = 238** (144 file 8–16 MiB, 94 file 16–32 MiB), publisher lớn nhất chiếm 14,7%.
  - `sample.json` sha256 `7c16d69108110a9cc0f56afee51ca2b7927bc9a331387cb286532d054a753177`.
  - `candidates_raw.json` sha256 `e6b00ecf27339fef52d444b03bcc063eb91234f06bf62d8482a7281e772f47f7`.
  - Cả hai chỉ nằm trong `.tmp/task24` (gitignored), không commit, không gửi ra ngoài.
- **Nhãn:** "lành" là **giả định** (phần mềm đã cài hoặc bộ cài người dùng tự tải trên máy Owner). Nhãn chưa được kiểm chứng độc lập; file trong Downloads/`D:\download` có mức tin cậy thấp hơn.

## 3. Cách đo

- **Bản build đo:** mọi hằng số kích thước của đường quét nhanh nâng lên 32 MiB (selection, cổng v4.3/v5, adapter cấu trúc/imports, extractor EMBER2024, legacy). Giới hạn RAM 640 MiB, ngân sách thời gian D6, model, ngưỡng và đặc trưng **không đổi**. Kết quả ghi git HEAD và sha256 của `git diff` lúc đo.
- **Quét:** `evaluation/task24/measure.py scan` gọi `dacn.commands.scan_one(config, path, fast=True)`, đúng đường quét nhanh của sản phẩm (Node B → D1–D9 detector → T0), trên một home tạm trong `%TEMP%`.
  - Mỗi file ghi: trạng thái, raw score và ngưỡng của bản dự đoán đã commit, thời gian, `t0_missing`, và RAM đỉnh của từng Job D6 (PeakJobMemoryUsed) kèm tên adapter.
- **Chỉ số:**
  - FPR = số file có raw score ≥ 0.6343 / số file chấm được. Tính cho cả dải, cho 8–16 và cho 16–32, kèm Wilson 95%.
  - File không chấm được (trích đặc trưng lỗi, từ chối…) liệt kê riêng. Chúng không được tính là "lành đúng".
  - RAM/thời gian: số Job chạm giới hạn RAM hoặc quá giờ (outcome MEMORY_LIMIT/TIMEOUT trong `t0_missing` hoặc lỗi detector), RAM đỉnh lớn nhất theo adapter, p50/p95/max thời gian mỗi file.
- **Malware (chỉ dữ liệu đã có):** lấy điểm EMBER2024 đã lưu của TASK 14 run_001 (`D:\dacn_task14\in\safe_export_001.zip`, phải khớp `input_sha256` `3c15a675…` trong `run_001/results.json`). Tính TPR ở ngưỡng 0.6343 cho malware PRIMARY cỡ 8–16, 16–32 và > 8 MiB, ghi cả n đã lên kế hoạch và n chấm được. Nhãn **DEV/post-hoc**. Nếu không có file thì ghi NOT_RUN. Không lấy mẫu mới.
- **"Xem sâu":** gọi thật `code_view_adapter.run()` (chỉ nâng `MAX_PE_BYTES`) trên 5 file của mẫu gần 10/14/18/24/30 MiB nhất (chọn tất định theo khoảng cách rồi theo SHA). Ghi status, partial, thời gian và RAM đỉnh.

## 4. Dừng và báo cáo

- Mỗi file chỉ chạy một lần. Không chạy lại riêng các file lỗi để cải thiện số. Một lần chạy bị ngắt (máy, OOM) có thể tiếp tục từ file chưa chạy; ghi lại sự cố.
- Báo cáo trong `evaluation/task24/REPORT.md`, tách Engineering và Research completion, ghi đủ mẫu số.
