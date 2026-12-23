# TASK 25: kết quả Oracle Intent (4B)

- **Loại:** chẩn đoán trên DEV-B, sau khi đã biết kết quả. Kế hoạch và cách đọc khóa trước ở `PLAN.md` (`363541c`). Chạy một lần, 360 lượt ca mới, runtime khớp LOCK trước và sau. Không thay điểm chính thức.
- **Số liệu:** `python oracle/analyze.py`, trace ở `runs/oracle_4b/`.

## Kết quả

| Tỉ lệ thành công, 60 ca (%) | AI hiểu câu | Hiểu câu có sẵn | Chênh do hiểu câu |
|---|---|---|---|
| Quy trình cố định (B2) | 45,0 | **85,0** | +40,0 [28,3; 52,2] |
| AI tự chọn bước (B3) | 46,1 | **52,8** | +6,7 [−2,8; 16,1] |
| Kết hợp (H) | 44,4 | **82,8** | +38,3 [26,7; 50,6] |

Luật (B1) trên cùng tập: 53,3%.

| Khi đã hiểu đúng | Quy trình cố định | AI tự chọn bước | Kết hợp |
|---|---|---|---|
| Nhóm đơn giản (6 ca) | 100 | 61,1 | 100 |
| Nhóm ngôn ngữ (30 ca) | 83,3 | 62,2 | 84,4 |
| Nhóm lập kế hoạch (24 ca) | 83,3 | 38,9 | 76,4 |
| Sai mà chắc, mọi lượt | 11,1 | 21,8 | 10,2 |
| Lượt bị buộc dừng | 0 | 25,0 | 4,6 |

- AI tự chọn bước trừ quy trình cố định, khi cả hai cùng hiểu đúng: **−32,2 điểm [−45,0; −19,4]**. Theo cách đọc đã khóa: **fine-tune hiểu câu không cứu được AI tự chọn bước**, trong phạm vi model 4B, vòng lặp và prompt hiện tại. Phép thử không nói gì về việc fine-tune chính bước chọn. Mức −32,2 có phần thiên lệch, xem mục dưới.
- Phần kết hợp không hơn quy trình cố định: −2,2 [−7,2; 2,2].

## Kiểm tra thiên lệch đã nêu trong kế hoạch
Bản hiểu câu được chọn vì đạt với quy trình cố định, nên 85% là trần. Hai số phụ:
- 9 ca quy trình cố định không thể đạt: AI tự chọn bước đạt 8/27 lần (S03-02 2/3, S04-03 3/3, S09-06 3/3). Có ích ở vài ca, nhưng ít.
- 51 ca còn lại: AI tự chọn bước đạt 56,9%, quy trình cố định 100% (theo cách chọn).

**Bản hiểu câu có sẵn làm hại AI tự chọn bước ở vài ca** (review phát hiện). Ví dụ S01-03: cờ `previous=true` vô hại với quy trình cố định nhưng khiến AI đi tìm lại file đang mở; dùng bản tự hiểu thì nó đạt 3/3. Vì vậy 61,1% ở nhóm đơn giản **không** phải bằng chứng riêng cho kết luận (với bản tự hiểu nó đạt 83,3%).

Phép tính rộng tay, không phụ thuộc bản có sẵn: coi là đạt nếu AI tự chọn bước đạt với **một trong hai** bản hiểu câu, theo từng seed. Kết quả là 61,1%, vẫn kém quy trình cố định **−23,9 điểm [−36,7; −11,7]**, quá mốc 10 điểm đã khóa.

## AI tự chọn bước sai ở đâu khi đã hiểu đúng
85/180 lần chạy trượt:
- 46 lần thiếu file cần tìm, 19 lần thừa file, 16 lần đủ file nhưng kết luận sai, 4 lần chỉ sai vì hỏi quá một câu.
- 46 lần bị buộc dừng vì lặp hoặc hết bước.
- 40 lần có tự thêm điều kiện tìm mà bản hiểu câu không có (ở nhóm đạt: 15/95). Ví dụ: chép cả câu nói làm tên file (S02-01), dùng mã nội bộ "F1" làm tên file (S01-03, do bản hiểu câu có sẵn gây ra), tìm đúng loại file người dùng đã loại ra (S03-03).

Các nhóm trên chồng nhau, và "có tự thêm" không chứng minh đó là nguyên nhân của từng lần trượt.

## Ý nghĩa
1. Lỗi của AI ở quy trình cố định là lỗi **hiểu câu**. Đây là chỗ duy nhất fine-tune có cơ hội giúp, với trần khoảng 85%.
2. AI tự chọn bước có **lỗi lập kế hoạch riêng**, còn nguyên khi đã hiểu đúng. Giữ đề xuất dừng hướng này.
3. Hiểu đúng hoàn toàn thì sai mà chắc vẫn là 11,1% (8/72 lượt), **hơi trên** ngưỡng 10% của G6. Muốn vào sản phẩm còn phải sửa quy trình, không chỉ fine-tune.

## Trạng thái
- Engineering: PASS cho phép thử này.
- Research: PARTIAL. 60 ca do AI viết, bản hiểu câu có sẵn do Planner và luật viết; 9B `NOT_RUN`.
