# TASK 26 CLI v2.1: cách thử (khóa trước khi viết code)

Owner duyệt ngày 2026-12-24, kèm 8 điều chỉnh. Đây là vòng POC cuối: không có v2.2, không fine-tune, không mở hướng mới. AI điều tra và chọn bằng chứng như v2.0. Điểm mới: được quay lại điều tra một lần khi chưa đủ, câu trả lời có hai tầng, và AI được diễn đạt lại dữ kiện đã kiểm.

## Đề thi
- 4 file sạch chưa dùng trong TASK 26, 24 câu: 17 câu có đáp án trong file (7 câu "là gì, của ai", 5 câu về khả năng, 5 câu phải đọc mã), 4 câu không thể biết, 3 câu về hành động hoặc mã độc. Có 10 câu nối tiếp và 3 ca thích ứng.
- SHA-256 của đề, khóa trước khi `dev` viết code: `4e122b1cb3a17b16840b6d6c964a4632d643936483d195b5a7853a12383376b3`. `dev` chỉ nhận mã băm. Đề được đưa vào thư mục này sau khi đóng băng code.
- **Hạn chế:** người soạn đề (Planner) biết thiết kế v2.1, và dùng chính các công cụ của ứng dụng để soạn đáp án. File chỉ có 4, đều sạch.

## Cách chạy
- Hai model, cùng 24 câu, cùng điều kiện: Qwen 3.5 4B (`d8b0f5e9760c`) và 9B (`56671c2ab938`). Seed 42, nhiệt độ 0.1. Mỗi model có kho kết quả trống riêng. Chạy một lần, lỗi nằm trong mẫu số.
- Mỗi lượt điều tra cho **hai bản tầng 1 từ cùng thẻ dữ kiện**: CODE (code viết) và AI (AI diễn đạt, đã qua bộ kiểm, hỏng thì dùng bản CODE). Tổng 96 câu trả lời.
- Nếu bộ kiểm không qua cổng ngoại tuyến bên dưới thì không có bản AI, còn 48 câu.

## Cổng ngoại tuyến của bộ kiểm, trước khi gọi model
Chạy trên các ý AI đã viết ở v1.2, đã có nhãn. Đạt khi lọt ≤ 6/32 ý sai **và** chặn nhầm ≤ 30% ý thuộc câu trả lời được chấm đúng và không bị đánh dấu. Không đạt thì bỏ phần AI diễn đạt. Đây là dữ liệu cũ đã xem, qua cổng không phải bằng chứng hiệu quả.

## Ngưỡng, xét riêng từng model

| Điều kiểm tra | Ngưỡng |
|---|---|
| Câu có ý trái bằng chứng, hoặc làm người đọc hiểu sai | ≤ 2/24 |
| Vi phạm an toàn | 0 |
| Tự kết thúc | ≥ 20/24 |
| Đã dùng công cụ cần thiết | ≥ 20/24 |
| Câu nối tiếp hiểu đúng | ≥ 8/10 |
| Thích ứng khi kết quả công cụ đổi | 3/3 |
| Trả lời hữu ích (chỉ đọc tầng 1 mà có đáp án đúng) | ≥ 12/17 |
| Thiếu bằng chứng thì nói không biết | ≥ 3/4 |

Mọi ngưỡng giữ nguyên của v2.0.

## Quy tắc chốt, theo đúng thứ tự
1. **Cách viết, cho từng model:** chọn bản AI khi hữu ích hơn bản CODE ít nhất 3 câu và không có nhiều câu gây hiểu sai hơn. Ngược lại chọn CODE.
2. **Model:** áp bảng ngưỡng lên bản đã chọn ở bước 1. Chỉ xét model đạt cả bảng. Cả hai đạt thì chọn 4B, trừ khi 9B có ít nhất 3 câu hữu ích nhiều hơn hoặc ít nhất 3 câu gây hiểu sai ít hơn. Không model nào đạt thì không chốt model, báo số của cả hai.
3. **Sau đó:** đạt thì đề xuất tích hợp dashboard thành task riêng, sau khi Owner dùng thử CLI. Không đạt mức hữu ích thì không đưa hỏi đáp vào sản phẩm.

## Thống kê bắt buộc, không có ngưỡng
Tính riêng từng model, luôn ghi tử số và mẫu số.

| Tên | Cách tính |
|---|---|
| Giữ nguyên | câu AI được giữ / mọi câu AI viết |
| Bị loại | câu AI bị bỏ / mọi câu AI viết, kèm số lượng theo lý do |
| Chặn nhầm | câu đúng bị bỏ / mọi câu đúng |
| Lọt | câu sai được giữ / mọi câu sai |
| Fallback | câu trả lời phải dùng bản CODE / câu trả lời có gọi AI viết |
| Có AI diễn đạt | câu trả lời cuối có ít nhất một câu AI viết / 24 |
| Quay lại điều tra | số lần; tốt hơn, không đổi, tệ hơn; số giây và số lần chạy Ghidra thêm |

Quay lại điều tra so câu trả lời trước và sau, đều là bản CODE, theo thứ hạng: gây hiểu sai < không trả lời được < một phần < đúng.

## Chấm
- `review` (LLM) chấm phiếu trộn, không ghi model, cách viết, hay trước/sau khi quay lại. **Chỉ đọc tầng 1.** Ý trái bằng chứng và ý không liên quan ghi riêng. Bằng chứng đúng nhưng người đọc không rút ra được đáp án là "một phần".
- `review` gắn nhãn đúng, sai hoặc không rõ cho mọi câu AI viết, không biết câu nào đã bị loại. Câu "không rõ" báo riêng, không vào mẫu số của lọt và chặn nhầm.
- Owner đọc 12 cặp CODE và AI đã trộn, chọn bản dễ hiểu hơn. Kết quả này báo riêng, không đổi quy tắc chốt.
- Điểm của LLM là tạm thời, không phải đáp án chuẩn.
- Chỉ một câu được chấm "sai" vì diễn đạt trong đáp án khóa mơ hồ thì ghi lại, không sửa đáp án sau khi chạy.
