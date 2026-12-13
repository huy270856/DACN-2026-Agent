# TASK 16 — Kiểm thử trên VM (Owner tự báo, 2026-12-13)

**Loại bằng chứng:** Owner tự chạy và tự báo kết quả qua Planner. Không có log thô hay ảnh chụp màn hình trong repo. Chỉ có **n = 10 file**, nên đây là **demo**, không dùng để ước lượng TPR hay FPR.

Môi trường: VM offline, Windows Defender **tắt**, bản `59d5134`, detector mặc định EMBER2024 (`threshold-2024-v2` = 0,6343).

| Bước | Kết quả Owner báo | Trạng thái |
|---|---|---|
| `scan --dir … --fast` trên 10 mẫu malware 2025, chọn ngẫu nhiên, mỗi file < 8 MB | 10/10 bị detector gắn nhãn malicious, kết quả `MANUAL_REVIEW` | PASS (demo) |
| Cách ly qua dashboard (Owner bấm Yes trên hộp thoại Windows) | File biến mất khỏi chỗ cũ | PASS |
| Khôi phục | File xuất hiện lại | PASS |

## Lưu ý vận hành

- Ở lần chạy trước, khi Defender còn **bật**, 5 file ra `TARGET_IDENTITY_UNAVAILABLE`, vì Defender khóa hoặc xóa file trong lúc DACN đọc. Đây không phải lỗi: DACN không chấm một file mà nó không xác định được danh tính. Khi demo trên malware thật, phải tắt antivirus khác hoặc loại thư mục mẫu khỏi phạm vi quét của nó, nếu không một phần file sẽ không được phân tích.

## Lỗi Owner báo: lần quét bằng CLI không hiện trên dashboard

Owner chạy `--home .\dacn_data scan --dir … --fast` và `--home .\dacn_data dashboard`.

**Tái hiện trên host, file lành tính (PING.EXE, whoami.exe, hostname.exe):**
- Quét bằng `--home ./dacn_data` (đường dẫn tương đối) rồi mới mở dashboard cùng cwd: API `/api/v1/files` trả đủ 2/2 file, source `CLI`, mode `FAST`.
- Dashboard đang chạy rồi mới quét thêm bằng CLI: API trả 3/3. Trang danh sách tự tải lại mỗi 5 giây (`webui/js/pages/files.js`).
- Giao diện chỉ lọc theo trạng thái và từ khóa, không lọc theo nguồn CLI hay dashboard.
- Kết luận: **không tái hiện được** khi hai lệnh chạy cùng một thư mục làm việc.

**Giả thuyết, chưa xác minh:** `.\dacn_data` được hiểu theo thư mục làm việc lúc gõ lệnh. Nếu lệnh quét và lệnh dashboard chạy ở hai thư mục khác nhau, hoặc dashboard mở bằng `start.cmd` (cái này chuyển về thư mục repo và dùng `<repo>\dacn_data`), thì hai bên đọc ghi hai home khác nhau. Cần Owner cho biết lệnh và thư mục chính xác.

**Lỗi phụ phát hiện khi tái hiện:** `scan --dir .\samples` (thư mục dạng tương đối) bị từ chối với `LOCAL_ABSOLUTE_TARGET_REQUIRED`, nhưng CLI in traceback Python thay vì một thông báo dễ hiểu. Đây là lỗi trình bày, chỉ ghi lại.
