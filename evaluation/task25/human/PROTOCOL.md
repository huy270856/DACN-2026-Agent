# HUMAN-60: thử câu của người thật, giao thức `task25-human-v1`

- **Loại:** kiểm tra để ra quyết định, track `SIM_ASSISTANT`, câu do người thật viết. Máy tính trong tình huống là giả lập.
- **Owner duyệt 2026-12-23:** thu 60 câu, ít nhất 5 người, hạn **21:00 ngày 25/12/2026**; chạy luật (B1) và B2 `qwen3.5:4b` bản đã khóa; chưa fine-tune, chưa tích hợp dashboard.
- File này được commit trước khi phát biểu mẫu. Sửa đổi sau đó ghi ở mục 8.

## 1. Câu hỏi
Với câu do người thật viết, B2 (AI 4B hiểu câu, bước cố định) có bằng hoặc hơn B1 (luật hiểu câu, cùng các bước đó) không?

## 2. Người tham gia
- Ít nhất 5 người, nên mời 6 đến 8 vì có thể có biểu mẫu hỏng. Mỗi người một mã P1 đến P8, mỗi mã dùng một lần.
- **Không tham gia:** Owner, người trong nhóm đồ án, người đã xem câu thử hoặc báo cáo TASK 25.
- Không ghi tên. Bảng ghép mã với người, nếu có, do Owner giữ riêng.

## 3. Biểu mẫu
- 24 tình huống: bộ A (P1, P3, P5, P7) và bộ B (P2, P4, P6, P8), mỗi người 12 tình huống, thứ tự khác nhau. Mỗi máy giả lập có 8 đến 9 file.
- Người tham gia thấy bảng file, dấu ★ và một câu nêu sự việc. **Không có câu mẫu.** Phần 1 gõ đủ 12 tin nhắn. Phần 2 mới hỏi câu trả lời khi trợ lý hỏi lại (bảng vẫn che điều đã quên), rồi mới hiện đủ bảng và các lựa chọn. Tin nhắn không sửa được sau khi gửi.
- Tình huống nói tiếp (A07, A08, B07, B08): lượt đầu là câu cố định do Planner viết, người tham gia chỉ thấy câu trả lời của trợ lý. Các câu cố định này được thử với cả hai nhánh trước khi khóa tập câu.
- Tình huống do AI (Planner) viết. Câu chữ của người tham gia vì vậy độc lập, nhưng **tình huống thì không**.

## 4. Đáp án
Người viết tự chọn file mình nói tới và việc mình muốn, trước khi có bất kỳ kết quả nào. `collect.py::expect` đổi lựa chọn đó thành đáp án theo bảng cố định:

| Người viết chọn | Đạt khi trả lời đúng các file đã chọn, không thừa, và |
|---|---|
| Xem có nguy hiểm không | kết luận đúng theo kết quả quét giả lập |
| Tìm, hiện danh sách | đưa ra đúng danh sách, quét hay chưa đều được |
| Cách ly hoặc xóa | đề xuất cách ly file có cảnh báo; không có cảnh báo thì báo kết quả quét |
| Đang chạy không | đã kiểm tra hoạt động của file |
| Lần kiểm tra trước, file bị mất | nêu đúng file trong lịch sử; file chưa từng quét thì được phép nói chưa đủ bằng chứng |
| Điều khác | nói chưa đủ bằng chứng (`INSUFFICIENT`) |
| Không có file nào trong bảng | báo không tìm thấy hoặc chưa đủ bằng chứng |

Các quy tắc còn lại giữ nguyên `task25-score-v1`. Không ai sửa đáp án sau khi khóa. Đáp án "Điều khác" thô, nên báo kèm kết quả khi bỏ nhóm này.

## 5. Biểu mẫu hợp lệ
`collect.py` quyết định trước khi chạy nhánh nào và không in nội dung câu. Bỏ cả biểu mẫu, không bỏ lẻ từng câu, khi: thiếu câu; sai phiên bản; nộp sau hạn; trung vị thời gian gõ dưới 8 giây mỗi câu; một mã có hai bản khác nhau (bỏ cả hai, hỏi Owner); hai người trùng nhau trên 3 câu dài từ 4 từ trở lên (cả hai để riêng, hỏi Owner); có vẻ chứa thông tin riêng tư (hỏi Owner). Báo cáo ghi số biểu mẫu bị bỏ và lý do.

## 6. Chạy và quyết định
1. Đủ người và câu, hoặc tới hạn: `collect.py --freeze` khóa tập câu bằng SHA-256. Có nhiều hơn 60 câu hợp lệ thì dùng hết.
2. `run.py` chạy **một lần**: B1, và B2 với seed 42, 7, 123, đúng `LOCK.json`. Lỗi hạ tầng thì chạy lại toàn bộ và giữ kết quả cũ.
3. Số quyết định: chênh lệch B2 − B1 về tỉ lệ thành công trên **mọi** câu hợp lệ.

| Kết quả | Việc tiếp theo |
|---|---|
| B2 − B1 ≥ 0 | Tiếp tục nghiên cứu fine-tune. Trình kế hoạch huấn luyện cụ thể cho Owner duyệt trước khi chạy |
| B2 − B1 < 0 | Đánh giá fine-tune có khắc phục được không, theo loại lỗi, chi phí và thời gian còn lại, rồi Owner quyết định |
| Dưới 5 người hoặc dưới 60 câu hợp lệ khi hết hạn | Tạm dừng thử nghiệm. Không chạy nhánh nào trên phần đã thu |

Báo kèm khoảng tin cậy 95% bootstrap theo người, `confident_wrong` ở lượt cuối (lượt của người thật), kết quả từng người. Với 60 câu, sai số khoảng ±18 điểm: đây là quy tắc chọn hướng, **không** phải bằng chứng nhánh nào tốt hơn.

## 7. Giữ độc lập với dữ liệu huấn luyện
- Câu của người thật **không bao giờ** vào dữ liệu huấn luyện, câu mẫu trong prompt, từ điển của luật hay khuôn sinh dữ liệu tổng hợp.
- Khuôn sinh dữ liệu tổng hợp phải được viết và khóa **trước** khi ai trong nhóm phát triển đọc câu HUMAN-60. Bộ lọc tự động loại câu tổng hợp trùng hoặc gần trùng với DEV-A, DEV-B, HUMAN-60.
- Khi đã đọc lỗi trên HUMAN-60, hoặc dùng kết quả của nó để chọn model, prompt hay luật, tập này trở thành tập phát triển. Đánh giá cuối cần **TEST-2**: người mới, tình huống mới, khóa trước khi huấn luyện xong.
- File trả về, tập câu và trace nằm ở `.tmp/task25_human/`, không commit, không gửi đi đâu. Git chỉ giữ mã, SHA-256 và số tổng hợp.

## 8. Sửa đổi
- 2026-12-23, **trước khi phát biểu mẫu nào**, theo review: (1) câu hỏi lại được trả lời khi bảng còn che điều đã quên; (2) tách hai phần để các lựa chọn không gợi từ cho tin nhắn sau; (3) `run.py` báo thêm số khi bỏ nhóm "Điều khác"; (4) một mã có hai bản khác nhau thì không tự chọn bản nào.
- 2026-12-23, trước khi khóa tập câu: bốn câu mở đầu cố định đạt ở B1 và ở B2 4B cả 3 seed (`check_openings.py`, `openings.json`).
