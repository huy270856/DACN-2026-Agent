# TASK 25: Oracle Intent, kế hoạch (viết trước khi chạy)

- **Loại:** chẩn đoán trên DEV-B, sau khi đã biết kết quả DEV-B. Không phải điểm chính thức, không thay cổng nào.
- **Câu hỏi:** nếu bản hiểu câu đúng sẵn, quy trình cố định và AI tự chọn bước còn sai bao nhiêu?
- **Cách làm:** giữ nguyên mã đã khóa, prompt, công cụ, bộ chấm, `qwen3.5:4b`, seed 42/7/123. Chỉ thay bước hiểu câu bằng bản hiểu câu viết sẵn (`oracle/run.py`, hàm `table`).

| Bộ chọn bước | AI hiểu câu | Hiểu câu có sẵn |
|---|---|---|
| Quy trình cố định | B2 (đã có) | O-B2 (không gọi model) |
| AI tự chọn bước | B3 (đã có) | O-B3 (chạy mới) |
| Kết hợp | H (đã có) | O-H (chạy mới) |

**Bản hiểu câu có sẵn lấy từ đâu:** ca luật đúng thì lấy bản của luật; ca khác lấy bản Planner viết tay hoặc bản AI từng đạt. Có vài chỗ chỉnh cho sát câu hơn (`FIX`). 9 ca quy trình cố định không thể đạt dùng bản sát câu nhất mà lược đồ cho phép.

**Thiên lệch đã biết:** các bản này được chọn vì đạt với quy trình cố định, nên O-B2 là trần, còn O-B3 thì không được chọn riêng cho nó. Vì vậy đọc kèm hai số phụ: (a) số ca trong 9 ca quy trình không thể đạt mà O-B3 đạt; (b) tỉ lệ O-B3 trên 51 ca còn lại. Trong B3 và O-B3, câu đáp khi hỏi lại do model tự đọc; trong O-B2 và O-H lấy bản có sẵn, không có thì do luật đọc.

**Cách đọc, chốt trước:**
- Lỗi do hiểu câu ở mỗi bộ chọn bước = O-Bx − Bx.
- Lỗi do lập kế hoạch khi đã hiểu đúng = 100% − O-B3, và O-B3 − O-B2.
- O-B3 thấp hơn O-B2 từ 10 điểm trở lên: fine-tune hiểu câu không cứu được AI tự chọn bước.
- O-B3 trong khoảng ±10 điểm so với O-B2: hai cách ngang nhau khi đã hiểu đúng; chọn quy trình cố định vì rẻ hơn.
- O-B3 cao hơn từ 10 điểm: xem lại đề xuất dừng AI tự chọn bước.
- Mọi chênh lệch báo kèm khoảng tin cậy 95% bootstrap theo ca. Chạy đúng một lần.

9B: `NOT_RUN` cho phép thử này.
