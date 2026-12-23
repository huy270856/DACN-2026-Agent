# TASK 25, bước 0: còn chỗ cho AI chọn chiến lược không?

- **Mã:** `task25-strategy-v1`. Commit trước khi viết tình huống và trước khi tính.
- **Loại:** tính trên giấy bằng code tất định. Không gọi model, không đụng file thật, không sửa code sản phẩm.
- **Không trả lời:** Qwen làm được bao nhiêu. Chỉ tính **mức tối đa** một người chọn hoàn hảo có thể đạt.

## 1. Câu hỏi
Khi AI chọn chiến lược và code thực hiện, một người chọn lý tưởng hơn luật bao nhiêu? Phần hơn đó đến từ việc đọc nghĩa, hay chỉ vì luật viết chưa đủ tốt?

## 2. Tình huống
48 tình huống mới, gồm 24 **cặp song sinh**: cùng câu nói, cùng bản hiểu câu, khác máy hoặc khác câu trả lời khi hỏi lại, nên cách làm đúng khác nhau. Cặp song sinh buộc người chọn phải nhìn kết quả, không thể đoán từ câu nói.

| Nhóm | Số cặp | Nội dung |
|---|---|---|
| STRAIGHT | 4 | Việc thẳng, luật phải làm được |
| ADAPT | 7 | Kết quả giữa chừng buộc đổi hướng |
| CONTEXT | 5 | Hoàn cảnh người dùng kể quyết định bằng chứng cần xem |
| OPEN | 5 | Yêu cầu chưa có mẫu trong luật (`goal=OTHER`) |
| STOP | 3 | Đúng là dừng, hoặc nói chưa đủ bằng chứng |

Số cặp mỗi nhóm khóa ở đây. Không dùng câu của DEV-B hay của người thật.

## 3. Mô phỏng (`env.py`)
- Bản hiểu câu cho sẵn, giống nhau cho mọi bên.
- Chiến lược: FIND, RELAX_TIME, RELAX_NAME, RELAX_PLACE, HISTORY, SCAN, ACTIVITY, DEEP, RELATED, ASK (một lần).
- Quyết định kết thúc: ANSWER, PROPOSE (chỉ với file đã thấy cảnh báo), NOT_FOUND, INSUFFICIENT.
- Đích là một vai trò (cả nhóm, file bị cảnh báo, mới nhất, đang chạy, tự khởi động, không chữ ký) hoặc một file đang thấy. Code điền mọi tham số khác.
- Ngân sách chính: **6** chiến lược. Báo thêm 3, 4, 5.
- **Đạt** khi: kiểu kết thúc đúng, đúng tập file, và đã xem đủ bằng chứng bắt buộc. Xem thêm bằng chứng không bị trừ điểm.
- **Sai mà chắc:** kết thúc bằng ANSWER, PROPOSE hoặc NOT_FOUND nhưng không đạt.

## 4. Các bên

| Ký hiệu | Là gì |
|---|---|
| FIXED | Một chuỗi duy nhất: tìm, quét, trả lời |
| RULE | Luật theo trạng thái (`env.rule`), viết hết sức có thể, **khóa trước khi viết tình huống** |
| RANDOM | Chọn ngẫu nhiên trong danh sách hợp lệ |
| RULE* | Luật tốt nhất có thể nếu chỉ dùng dữ kiện có cấu trúc (loại yêu cầu, có hay không, bao nhiêu). Tìm bằng vét cạn trên chính bộ này, nên là **trần của luật** |
| PLAN* | Kế hoạch tốt nhất chọn từ câu nói, không được nhìn kết quả |
| BEST | Người chọn lý tưởng, thấy câu nói và mọi kết quả đã hiện, không thấy trước tương lai |

BEST vẫn lạc quan vì được chọn trên chính bộ này. Nó là trần, không phải dự báo cho AI.

## 5. Cách đọc, khóa trước
1. BEST − RULE **dưới 10 điểm**: bộ này không còn chỗ cho AI. Dừng, không làm bước 1.
2. BEST − RULE từ 10 điểm, nhưng BEST − RULE* dưới 10: chỗ trống chủ yếu lấp được bằng luật tốt hơn. Việc nên làm trước là sửa luật.
3. Cả hai từ 10 điểm: có chỗ cho một bên đọc được nghĩa. Đề nghị Owner duyệt bước 1.
4. Báo kèm số khi **bỏ nhóm OPEN**, vì nhóm này về bản chất bất lợi cho luật.

Mốc 10 điểm hỏi "bài đo có phân biệt được không". Nó **không** đòi Agent phải thắng luật mới có giá trị.

## 6. Quy trình chống tự lừa
- Sau khi viết tình huống, chỉ được tính BEST để tìm ca **không thể đạt** do viết sai, sửa, rồi khóa SHA-256. Mọi lần sửa ghi vào `RESULT.md`.
- Sau khi khóa mới tính các bên còn lại. Không sửa luật, tình huống hay cách chấm sau đó.
- Session review soát tình huống sau khi có kết quả. Lỗi nặng thì làm bản mới bên cạnh, giữ bản cũ.
- Hạn chế: một người (Planner) viết cả luật lẫn tình huống.
