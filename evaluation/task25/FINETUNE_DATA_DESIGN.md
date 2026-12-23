# TASK 25: thiết kế dữ liệu tổng hợp cho fine-tune hiểu câu (bản nháp nghiên cứu)

- **Trạng thái:** thiết kế trên giấy, viết trước khi có câu HUMAN-60 nào. Chưa sinh dữ liệu, chưa huấn luyện. Kế hoạch huấn luyện chỉ được trình sau khi có kết quả HUMAN-60.
- **Phạm vi:** `qwen3.5:4b`, chỉ bước hiểu câu (một câu vào, bản ghi `U` ra). Không huấn luyện gọi công cụ hay chuỗi bước.

## 1. Sinh nhãn trước, câu sau
1. Code chọn ngẫu nhiên một bản `U` hợp lệ và một máy giả lập, cân bằng theo loại lỗi đã thấy: thời gian, tên file, loại file, thư mục, phủ định, tham chiếu, ý định, số nhiều.
2. Câu được dựng từ `U`, nên nhãn có trước câu và không phải đoán lại.
3. Hai nguồn câu, ghi nhãn nguồn riêng:
   - **Khuôn câu** ghép bằng code: rẻ, nhãn chắc, ít đa dạng.
   - **Viết lại bằng model cục bộ** (`qwen3.5:9b` đã cài): đa dạng hơn, nhãn có thể lệch.
4. Code làm nhiễu: bỏ dấu, viết tắt, lỗi gõ, bỏ dấu câu, đảo thứ tự vế.
5. Kiểm nhãn: mỗi trường phải có chữ làm chứng trong câu. Lấy mẫu 100 câu cho người đọc soát; lệch nhãn quá 5% thì không dùng nguồn đó.

## 2. Câu dễ nhầm, bắt buộc có
- Từ thường không phải tên file: "đó", "lạ", "phần mềm", "file bạn gửi".
- Tên phần mềm giống loại file, ví dụ tên có chữ "pdf" hay "ảnh".
- Từ chỉ ngày đi với **mọi** ngày trong tuần và giờ khác nhau, để không học mẹo từ một mốc thời gian.
- Phủ định thư mục, loại, tên; câu không có điều kiện nào.

## 3. Chống lộ đề và thiên lệch
- Chia train/validation theo **khuôn và từ vựng**, không chia ngẫu nhiên từng câu.
- Loại câu có 5 từ liên tiếp trùng, hoặc độ giống từ 0,8 trở lên sau khi bỏ dấu, so với DEV-A, DEV-B, HUMAN-60 và sau này TEST-2. Bộ lọc chạy tự động và chỉ báo số câu bị loại.
- Tên file và trang web giả không trùng tên trong các tập đánh giá.
- Khuôn và danh sách từ phải được khóa (commit) trước khi người viết khuôn đọc câu HUMAN-60. Muốn sửa khuôn theo lỗi của HUMAN-60 thì được, nhưng khi đó HUMAN-60 là tập phát triển.

## 4. So sánh công bằng
- Đánh giá cuối trên TEST-2: người mới, tình huống mới.
- So với: B2 4B chưa fine-tune, B1 hiện tại, và B1 **đã được cải thiện** với cùng dữ liệu và công sức. Bỏ dòng cuối thì không kết luận được là cần AI.
- Theo dõi riêng `confident_wrong`: TASK 23 cho thấy fine-tune có thể tăng tỉ lệ bắt nhưng cũng tăng báo nhầm.

## 5. Điều chưa biết
- Câu tổng hợp có giúp với câu của người thật không: `NOT_RUN`.
- Cần bao nhiêu câu: dự kiến thử vài mức trong kế hoạch huấn luyện, chưa có căn cứ để chọn một con số.
- Thời gian huấn luyện: `NOT_MEASURED` cho bài toán này.
