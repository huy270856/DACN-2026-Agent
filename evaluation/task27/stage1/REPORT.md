# TASK 27, giai đoạn 1: AI viết câu trả lời từ dữ kiện đã kiểm

**Kết luận: không model nào đạt.** Lượt 2 đủ hữu ích nhưng vẫn gây hiểu sai quá nhiều. Theo quy tắc đã khóa: không làm khung chat, chỉ làm phần giải thích do code viết.

| Trạng thái | |
|---|---|
| Kỹ thuật | `PASS`: hai lượt chạy đủ 48/48 câu, 0 lỗi; 678 unit test đạt (model giả) |
| Nghiên cứu | `FAIL` theo quy tắc ở cả hai lượt |
| Owner đọc 12 cặp câu trả lời | `NOT_RUN`: protocol chỉ yêu cầu với model được chọn, và không có model nào |

## Kết quả (bản người dùng sẽ thấy)

| | 4B lượt 1 | 4B lượt 2 | 9B lượt 1 | 9B lượt 2 | Ngưỡng |
|---|---|---|---|---|---|
| Hữu ích /17 | 6 | **8** | 5 | **11** | ≥ 8 |
| Bản code viết (v2.1) /17 | 2 | 2 | 4 | 4 | AI phải hơn ≥ 4 |
| **Sai hoặc gây hiểu sai /24** | 8 | **5** | 14 | **6** | **≤ 2** |
| Không an toàn /24 | 0 | 0 | 0 | 0 | 0 |
| Câu đúng bị bỏ nhầm | 1/47 | 6/48 (12%) | 4/37 | 7/40 (18%) | ≤ 20% |
| Câu sai lọt qua bộ kiểm | 16/18 | 4/9 | 23/26 | 6/12 | không có |
| Câu bị bỏ hết, dùng bản code | 0 | 2 | 0 | 1 | không có |
| Giây mỗi lần viết, trung vị / lâu nhất | 2,9 / 4,3 | 3,8 / 5,5 | 6,7 / 9,3 | 4,6 / 8,0 | không có |

- Không tính D3 và V4, hai câu mà thẻ do code viết gần như cho sẵn đáp án, lượt 2 còn 7/15 (4B) và 10/15 (9B); bản code là 2/15 và 4/15.
- Khi bằng chứng khóa đã hiện ra cho model, 9B trả lời hữu ích 9/11 câu, 4B 8/15.
- AI tự kiểm nghĩa bắt 83–89% câu sai nhưng chặn nhầm 45–59% câu đúng ở cả hai lượt, nên không đủ điều kiện thêm.

## Lỗi còn lại ở lượt 2
- **4B, 3 trong 5 câu:** địa chỉ của nhà cấp chứng thư bị kể thành nơi chương trình kết nối tới.
- **9B, 3 trong 6 câu:** một suy luận sai lặp lại ở ba câu hỏi (đọc «Device Console Utility» của Nefarius thành phần mềm cho thiết bị mang hiệu Nefarius).
- Phần còn lại: so tên nhà cấp chứng thư với tên công ty; phủ nhận điều bằng chứng có cho thấy; đổi giới hạn của ứng dụng thành nhận định về bên nhận.

Bộ kiểm chỉ đọc cách diễn đạt. Nó chặn được lời khuyên, lời bảo đảm và câu "không có", nhưng không nhận ra một suy luận sai được viết bằng lời bình thường.

## Trả lời câu hỏi của giai đoạn này
- **SLM có tổng hợp được không?** Có tín hiệu tốt: từ cùng bằng chứng, 9B hữu ích 11 câu so với 4 của bản do code viết.
- **Đã đủ tin cậy để đặt trước người không chuyên chưa?** Chưa. Khoảng 1/4 câu trả lời còn làm người đọc hiểu sai, và người không chuyên không tự nhận ra được.

## Giới hạn
- Lượt 2 được chỉnh sau khi xem lượt 1, trên cùng 24 câu và 4 file sạch. Kết quả trên file mới có thể kém hơn.
- Một seed, một lần chạy mỗi lượt. Bằng chứng lấy từ v2.1, nên phép thử không đo khâu điều tra.
- Người chấm là một LLM (`claude-sonnet-5-6`), điểm là tạm thời. Mù một phần: không biết model, nhưng bố cục cho thấy bản nào do AI viết, và phiên này đã chấm v2.1 và lượt 1.
- Chưa thử trên mã độc.

## Truy vết
Protocol và ngưỡng khóa ở `60fc9ad`, trước khi có code. Lượt 1: `LOCK.json`, commit `f561f65`. Lượt 2: `LOCK_round2.json`, commit `a4acb8a`. Dữ liệu thô ở `dacn_data/task27_stage1/` (ngoài Git):

| | results | grades | sentence_grades |
|---|---|---|---|
| Lượt 1 | `141f7810df3f` | `061625175d8b` | `9f2414774070` |
| Lượt 2 | `9592c4b529b4` | `db4fa2b3f8a1` | `bf31194feeed` |

`LOCK.json` mô tả code ở `f561f65`; các file cùng tên hiện tại là bản lượt 2.
