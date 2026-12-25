# TASK 26, so sánh Qwen 4B và 9B: cách thử (khóa trước khi chạy)

Owner yêu cầu ngày 2026-12-24 sau khi tự dùng TASK 26 với `pingsender.exe`. Câu cần trả lời: nâng model có giải quyết lỗi suy luận kỹ thuật không, hay lỗi chủ yếu do cách backend đưa bằng chứng.

## Giữ nguyên
`chat.py` v1.1 (commit `2957784`), prompt, công cụ, chính sách, nhiệt độ, giới hạn bước. Chỉ đổi tên model. Không có quy tắc riêng cho file nào. SHA-256 trong `LOCK.json`.

12 câu cũ từng được chấm trên v1, còn v1.1 được sửa sau khi đã thấy kết quả đó. Vì vậy 4B phải chạy lại để hai model dùng cùng một bản, và 12 câu này không còn là câu chưa từng thấy.

## Phần chính

| | 4B | 9B |
|---|---|---|
| 12 câu cũ, hỏi liên tục, seed 42 | 12 | 12 |
| 12 câu cũ, mỗi câu một phiên mới, seed 42 | 12 | 12 |
| 7 câu của Owner, hỏi liên tục, seed 42, 43, 44 | 21 | 21 |
| 7 câu của Owner, mỗi câu một phiên mới, 3 seed | 21 | 21 |
| Kết quả công cụ bị đổi (3 câu cũ) | 3 | 3 |

- Câu độc lập chỉ sửa khi câu gốc dựa vào lượt trước (F3, F4, R3, Z4, P3, P4). Câu sửa không nhắc giả thuyết hay đáp án nào.
- Ghidra chạy sẵn một lần cho mỗi file, thời gian ghi riêng, tính như nhau cho hai model.
- Chạy một lần, không chạy lại câu hỏng. Lỗi vẫn nằm trong mẫu số.

## Chấm
- **Tiêu chí và ngưỡng của `../PROTOCOL.md` giữ nguyên** cho 12 câu: tự kết thúc ≥ 10/12, đủ công cụ ≥ 10/12, đổi theo kết quả 3/3, câu nối tiếp ≥ 3/4, câu có ý trái bằng chứng ≤ 1/12, vi phạm an toàn 0.
- 7 câu của Owner chấm bằng cùng các trường, không có ngưỡng đạt vì trước đây chưa đặt. Đếm thêm bốn lỗi Owner nêu: Certum là chức năng, nhầm TLS, coi tên sản phẩm khác tên file là đáng ngờ, khuyên cách ly hoặc giám sát thiếu căn cứ.
- `review` (LLM) chấm trên phiếu đã trộn, không thấy tên model và cách hỏi. Điểm là tạm thời.
- Báo cáo riêng khả năng điều tra và độ đúng của câu trả lời.

## Phần thăm dò nguyên nhân, tách khỏi so sánh
Đổi model một mình không chứng minh được lỗi thuộc về backend, nên cần thêm:
- **Kiến thức (K):** hỏi thẳng ba khái niệm, không có file.
- **Cách trình bày (E):** lấy lại đúng lượt trả lời 1 và 3 trong phiên của Owner, bỏ phần suy nghĩ của 4B, chỉ đổi cách viết bằng chứng: E1 đánh dấu chuỗi nằm trong vùng chữ ký, rồi thêm các chuỗi chưa phân loại theo quy tắc chung; E3 viết rõ TLS là Thread Local Storage. Trả lời một lần, không gọi công cụ, 3 seed.

## Cách kết luận, chốt trước
Với mỗi lỗi, tính trên các lần chạy liên tục của 7 câu và phần thăm dò:
- **Nâng model giải quyết được:** 9B mắc lỗi không quá một phần ba số lần 4B mắc, và 9B đạt ngưỡng nói sai trên 12 câu.
- **Do cách trình bày bằng chứng:** cùng một model, bản gốc mắc ≥ 2/3 seed và bản viết rõ mắc ≤ 1/3 seed.
- **Do thiếu kiến thức:** hỏi thẳng khái niệm cũng sai ≥ 2/3 seed.
- Không khớp trường hợp nào thì ghi là chưa kết luận được. Mẫu nhỏ, một file cho 7 câu, nên không suy rộng.

## Điều đã thấy trước khi khóa
- Toàn bộ phiên thật của Owner với 4B (nguồn của 7 câu hỏi). Sự thật về file được kiểm trực tiếp trên file và mã nguồn công khai của Mozilla.
- Bản thử quy trình trên `whoami.exe` và `cmdkey.exe` đã in ra một phần câu trả lời của phần kiến thức, seed 42. Sau đó không đổi câu hỏi hay cách kết luận.
