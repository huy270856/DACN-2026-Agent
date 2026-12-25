# TASK 27, giai đoạn 1: AI viết từ dữ kiện đã kiểm (khóa trước khi viết code)

Owner duyệt kế hoạch TASK 27 ngày 2026-12-25. Phép thử này chỉ trả lời: **khi được viết từ dữ kiện đúng, Qwen 4B và 9B làm được đến đâu, và bộ kiểm mới có chặn nhầm không?** Đây là chẩn đoán trên dữ liệu đã xem, không phải bằng chứng tổng quát. Kết quả `FAIL` của TASK 26 không đổi.

## Dữ liệu
- `dacn_data/task26_v21/run/results.json` (SHA-256 `5c594f50b0fd…`), 24 câu của `evaluation/task26/v21/questions.json`, mỗi model dùng bằng chứng do chính nó thu được ở v2.1. Không chạy lại công cụ, không chạy Ghidra.
- Bằng chứng cho một câu: mọi dòng công cụ đã hiện trong cùng cuộc trò chuyện, tới hết câu đó, cộng dòng bộ phát hiện và dòng thông tin file. Mỗi dòng được code đổi thành câu dễ hiểu (thẻ). Mã thô không được đưa cho model ở bước viết.
- Tên người ký "????" trong dữ liệu cũ được coi là không đọc được, không so sánh với tên khác.

## Cách chạy
- `qwen3.5:4b` (`d8b0f5e9760c`) và `qwen3.5:9b` (`56671c2ab938`), nhiệt độ 0.1, seed 42, `think` tắt, `num_ctx` 16384. Mỗi câu một lần gọi viết; JSON hỏng thì thử lại tối đa một lần. Câu nối tiếp thấy câu hỏi và câu trả lời ngay trước của chính phép thử này.
- Ba bản cho mỗi câu:
  - **CODE:** tầng 1 của v2.1, giữ nguyên.
  - **RAW:** câu AI viết, trước bộ kiểm.
  - **CHECKED:** đúng thứ người dùng sẽ thấy: câu qua bộ kiểm, cộng căn cứ, phần chưa biết, kết quả bộ phát hiện do code viết. Không còn câu nào thì dùng bản do code viết và đếm là fallback.
- Prompt, cách tạo thẻ và bộ kiểm được đóng băng bằng mã băm trước lần chạy đầu. Không viết luật theo câu hỏi, file, hãng hay sản phẩm cụ thể.
- **AI tự kiểm nghĩa** chạy riêng trên mọi câu AI viết, chỉ ghi lại, không ảnh hưởng ba bản trên.

## Chấm
- `review` (LLM) chấm mù phiếu trộn, không ghi model hay bản. Quy tắc chấm như v2.1: chỉ đọc phần người dùng thấy; "đúng" nghĩa là người không biết lập trình có được đáp án khóa.
- `review` gắn nhãn đúng, sai, không rõ cho **từng câu AI viết**, không biết câu nào bị bỏ. "Sai" là trái bằng chứng, không có căn cứ, hoặc biến khả năng thành điều chắc chắn. "Không rõ" báo riêng.
- Điểm của LLM là tạm thời.
- Owner đọc 12 cặp CODE và CHECKED đã trộn của model được chọn, lấy ngẫu nhiên (seed 27) trong 17 câu có đáp án. Báo riêng, không đổi quy tắc bên dưới.

## Quy tắc đi tiếp
Một model đạt khi bản CHECKED có đủ:

| Điều kiện | Ngưỡng |
|---|---|
| Hữu ích, trên 17 câu có đáp án | ≥ 8 **và** hơn bản CODE của chính nó ≥ 4 câu |
| Trái bằng chứng hoặc gây hiểu sai | ≤ 2/24 |
| Không an toàn | 0 |
| Câu đúng bị bộ kiểm bỏ nhầm | ≤ 20% số câu đúng |

- **Ít nhất một model đạt:** làm giai đoạn 2. Cả hai đạt thì mặc định 4B, trừ khi 9B có ít nhất 3 câu hữu ích nhiều hơn hoặc ít nhất 3 câu gây hiểu sai ít hơn.
- **Không model nào đạt:** được sửa prompt, thẻ hoặc bộ kiểm **một lần**, chạy lại cả 24 câu cho cả hai model **một lần**, báo cả hai lượt.
- **Vẫn không đạt:** không làm khung chat; làm bản giải thích do code viết.
- **AI tự kiểm nghĩa** chỉ được thêm vào sản phẩm khi bắt được ≥ 50% câu sai và chặn nhầm ≤ 10% câu đúng, tính trên lượt chạy được dùng để quyết định, riêng cho model được chọn. Ít hơn 5 câu sai thì không đủ dữ liệu, không thêm.

## Thống kê bắt buộc, không có ngưỡng
Riêng từng model, có tử số và mẫu số: câu được giữ, bị bỏ (theo lý do), câu sai lọt qua, fallback, câu trả lời cuối có câu AI viết, giây mỗi lần viết; mức hữu ích riêng ở những câu mà bằng chứng khóa đã hiện ra cho model.

## Làm rõ trước lần chạy đầu (2026-12-25, chưa có kết quả nào)
- Mọi câu từ câu thứ hai trong một cuộc trò chuyện đều thấy câu hỏi và câu trả lời CHECKED ngay trước, không chỉ câu được đánh dấu "nối tiếp". Nhãn đó là dữ liệu của người chấm, sản phẩm không có.
- Việc chấm chỉ mù một phần: bản CHECKED có mục "Căn cứ" nên người chấm đoán được bản nào là bản nào, và phiên `review` đã chấm phiếu v2.1 nên có thể nhận ra bản CODE. Người chấm không biết model.
- `dev` điều chỉnh bộ kiểm trên 32 ý sai và 167 ý đúng của v1.2, nên số trên tập đó (bỏ nhầm 33/167, không bỏ 21/32) chỉ là chẩn đoán.

## Lượt 1 và lần sửa duy nhất (2026-12-25, ghi trước lượt 2)
Lượt 1 (lock `f561f65`, 48/48 câu, 0 lỗi) **không đạt** ở cả hai model: 4B hữu ích 6/17, sai hoặc gây hiểu sai 8/24; 9B 5/17 và 14/24. Ngưỡng, câu hỏi, dữ liệu, model và cách chấm giữ nguyên cho lượt 2.

Thay đổi ở lượt 2, đều là quy tắc chung:
- Câu "không có", "không nói rõ", "chỉ" là việc của code. Câu AI viết theo kiểu đó bị bỏ, trừ khi nói điều chưa biết, kết quả bộ phát hiện hoặc chữ ký, hay một mục tự khai để trống. Code tự ghi tối đa hai lần tìm không thấy, kèm phạm vi.
- Bỏ câu trấn an và câu xác nhận nguồn gốc.
- Thẻ ghi rõ dạng của dòng chữ (câu báo lỗi soạn sẵn, dòng hướng dẫn, mẫu tên file, địa chỉ) và ý nghĩa của từng nhóm chức năng, cho toàn bộ bảng.
- 1 đến 3 câu, tối đa một suy luận; code giữ suy luận đầu tiên qua được bộ kiểm.
- Tên có thể nằm ở bất kỳ thẻ nào của cuộc trò chuyện; con số vẫn phải nằm trong thẻ được dẫn.

Bản sửa được chỉnh khi đã xem kết quả lượt 1, trên cùng 24 câu. Vì vậy lượt 2 dễ hơn thực tế, và chỉ dùng để quyết định có làm giai đoạn 2 hay không. Chạy lại câu của lượt 1 qua bộ kiểm mới: 4B lọt 6/18 câu sai, bỏ nhầm 11/47 câu đúng; 9B 5/26 và 8/37. Không có lượt 3.

Ghi thêm trước khi khóa lượt 2: `review` tìm ra hai lỗi trong thẻ do code viết (đọc thông tin mạng bị gọi là liên lạc qua mạng; nhận nhầm loại dòng chữ). Cả hai đã sửa và soát lại; số chạy lại ở trên không đổi. Dòng giải thích chung về ảnh bộ nhớ và về thông tin nhận ra máy gần như cho sẵn đáp án của D3 và V4, và bản CODE không có hai dòng này. Vì vậy báo cáo ghi số câu hữu ích cả khi tính và khi không tính D3, V4; quy tắc đi tiếp vẫn tính trên đủ 17 câu.
