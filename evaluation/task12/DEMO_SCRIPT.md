# Kịch bản demo TASK 12 (khoảng 5 phút)

**Chuẩn bị (trước buổi demo, không chiếu):**
- Mở 3 cửa sổ PowerShell tại thư mục dự án.
- Chọn một thư mục lab trống, ví dụ `D:\demo\lab`, và một thư mục home, ví dụ `D:\demo\home`.
- Cửa sổ 1: `ollama serve` (AI chạy trên máy này, không gọi ra ngoài).
- Chuẩn bị sẵn một file lành tính để thả vào, ví dụ bản sao `C:\Windows\System32\notepad.exe`.

Ở mỗi bước, phần **[THẬT]** là chạy thật trên máy, **[MOCK]** là mô phỏng, **[PHÁT LẠI]** là đọc lại bản ghi đã lưu.

| Thời gian | Làm gì | Nói gì |
|---|---|---|
| 0:00–0:30 | Giới thiệu | "Hệ thống kiểm tra file .exe mà không bao giờ chạy file. Nó chỉ đọc file. Chặn file trong demo là mô phỏng." |
| 0:30–1:15 | **[THẬT]** Cửa sổ 2: `python -m dacn --home D:\demo\home watch --fast --dir D:\demo\lab --lab-root D:\demo\lab --duration 300`. Chép file vào `D:\demo\lab`. | "Hệ thống thấy file mới và quét nhanh, khoảng 6 giây. Bước này chưa dùng AI." |
| 1:15–2:00 | **[THẬT]** Cửa sổ 3: `python -m dacn --home D:\demo\home dashboard --demo-replay`, mở `http://127.0.0.1:8765/`. Bấm vào file. | "Kết quả là 'Chưa thấy cảnh báo'. Hệ thống không nói file an toàn. Dưới đây là các dấu hiệu, viết bằng tiếng Việt, và phần mềm bình thường có hay gặp không." |
| 2:00–3:15 | **[THẬT]** Bấm "Nhờ AI điều tra". Chờ khoảng 1 phút. Mở "AI đã điều tra thế nào". | "AI là Qwen chạy trên máy này. Nó chỉ đọc lại bằng chứng, rồi hệ thống kiểm bài của nó. AI có thể sai, nên đây là bản nháp. Nhận xét tiếng Anh của AI được gói trong mục đóng." |
| 3:15–4:15 | **[MOCK]** Chép lệnh trong ô "Chặn file", dán vào cửa sổ 2 (sau khi watch dừng). Chạy `prevention approve --request <mã> --confirm <mã> --mode mock`, rồi `prevention rollback --request <mã> --confirm <mã>`. Mở trang "Nhật ký". | "Chặn phải có người duyệt riêng. Trong demo, việc chặn và hoàn tác chỉ được ghi lại; Windows không bị thay đổi gì." |
| 4:15–5:00 | **[PHÁT LẠI]** Bấm `ca-minh-hoa-task08.bin`. | "Đây là ca minh họa phát lại từ bản ghi TASK 08, không phải file thật trên máy này. Bộ phát hiện báo giống mã độc, nên trạng thái là 'Cần chú ý'. Ca này không có nút điều tra hay chặn. Chúng em không chạy mẫu mã độc thật vì chưa được cấp mẫu." |

**Câu hỏi thường gặp:**
- "Chưa thấy cảnh báo có nghĩa là an toàn không?" Không. Chỉ là bộ phát hiện không thấy file giống mã độc.
- "Điểm số có phải xác suất không?" Không. Đó là điểm thô của LightGBM, so với một ngưỡng đã khóa.
- "Dấu hiệu có phải lý do của LightGBM không?" Không. Dấu hiệu do bộ luật riêng tìm ra, để người dùng hiểu file.
