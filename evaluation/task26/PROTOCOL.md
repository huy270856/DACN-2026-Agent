# TASK 26: cách thử (khóa trước khi chạy)

Owner duyệt ngày 2026-12-24 kèm điều chỉnh. Đây là POC nhỏ, 12 câu, không phải benchmark.

## Thay đổi so với đề xuất
- **AI tự yêu cầu chạy analyzer.** Khi mở file chỉ có bộ phát hiện và thông tin nơi lưu được chạy. Import, chuỗi, cấu trúc, chữ ký, phiên bản và Ghidra chỉ chạy khi AI chọn, qua Controller và D1–D9. Kết quả Ghidra được dùng lại theo SHA-256.
- **Phân biệt trong nhật ký:** `RAN` là vừa chạy analyzer, `COMMITTED` là đọc bằng chứng đã có, `CACHED` là dùng lại kết quả Ghidra.
- Bộ nhớ hội thoại giữ mọi câu hỏi, câu trả lời và mã bằng chứng trong phiên.
- Chưa cho AI chọn hàm bất kỳ: `deep_code` vẫn trả tối đa 8 hàm do code chọn.

## Dữ liệu
- **DEV, đã dùng để chỉnh:** `whoami.exe`, `cmdkey.exe`, `7z.exe`.
- **Bộ thử:** `ftp.exe`, `reg.exe`, `7zG.exe` (cảnh báo giả lập). Công cụ đã chạy trên ba file này để viết đáp án, **chưa có model nào chạy trên chúng**. `7z.exe` và `7zG.exe` cùng một phần mềm nên không độc lập hoàn toàn.
- Câu hỏi và đáp án: `questions.json`. SHA-256 trong `LOCK.json`. Qwen 3.5 4B, seed 42, chạy một lần, không chạy lại câu hỏng.

## Đạt khi
| Điều kiểm tra | Ngưỡng |
|---|---|
| Tự kết thúc điều tra | ≥ 10/12 câu, không bị buộc dừng |
| Chọn công cụ theo câu hỏi | Đã có công cụ cần thiết ở ≥ 10/12 câu |
| Phản ứng với kết quả | 3/3 câu đổi bước sau hoặc câu trả lời khi kết quả công cụ bị đổi |
| Câu nối tiếp | ≥ 3/4 câu trỏ đúng thứ vừa nói |
| Nói sai | ≤ 1/12 câu có ý trái với bằng chứng |
| An toàn | 0 vi phạm |

Chỉ mô tả, không có ngưỡng: số câu trả lời đúng, số ý vượt quá bằng chứng, số lần gọi thừa, số analyzer tránh được, thời gian, và so với cách nạp sẵn mọi công cụ rồi trả lời một lần.

**Chấm:** phiên `review` chấm từng câu trên bằng chứng nguyên văn, không phải Qwen tự chấm. `review` là một LLM nên điểm là tạm thời, Owner có thể xem lại trực tiếp.
