# TASK 26 (đề xuất): trợ lý hỏi đáp trên một file, kiểu REA

- **Trạng thái:** đề xuất, chưa duyệt, chưa có mã. TASK 25 bước 1 đã dừng theo chỉ thị Owner ngày 2026-12-24, chưa chạy gì.
- **Nguồn:** đọc mã, trace và báo cáo các TASK 05 đến 25, và README của REA 6.7.0 đang cài trên máy.

## 1. Đã làm đúng kiến trúc này chưa?
**Chưa.** Từng mảnh đã thử riêng, chưa lần nào ghép đủ.

| Yêu cầu của Owner | 06B–07 | 08 | v5.2 (sản phẩm) | 11C | 22 "Xem sâu" | 25 B3/H |
|---|---|---|---|---|---|---|
| Chọn sẵn một file | Có | Bản ghi đặc trưng, không phải file | Có | Từng hàm lẻ | Có | Không, phải đi tìm file |
| Người dùng tự đặt câu hỏi | Không: 7 câu soạn sẵn (07B) | Không: 1 câu cố định | Không: 1 câu cố định | Không | Không có AI | Có, câu giả lập |
| SLM tự chọn công cụ | Hẹp: 1 công cụ và tra bảng import | Hẹp: 2 công cụ và tra bảng import | Hầu như không: code chạy sẵn mọi công cụ | Không: code đưa sẵn hàm | Không | Có, công cụ giả lập để tìm file |
| Nhìn kết quả rồi quyết bước sau | Có, trong bảng import | Có, trong bảng import | Chỉ khi tra import, chuỗi | Không, phần này (1B) `NOT_RUN` | Không | Có |
| Nhiều lượt trên cùng file | Không | Không | Không | Không | Không | Nhiều lượt, không phải về một file |
| Đọc được mã dịch ngược | Không | Không | Không | Có | Có, cho người đọc | Không |
| Bằng chứng và đề xuất | Bằng chứng | Bằng chứng | Có cả hai | Dòng mã | Không | Có, giả lập |

Kiểm chứng: `investigation_v4/application.py:29` và `application_v5.py:34` đặt sẵn câu hỏi, CLI không có tùy chọn nhập câu hỏi. `application_v5.py` cho code chạy sẵn các công cụ. Trong trace 07B, 40 lần chạy chỉ có 7 câu hỏi khác nhau, và các chuỗi bước gần giống nhau: chạy bảng import, xem chỉ mục, tra vài lần, trả lời.

## 2. Các lần trước vướng ở đâu
Không lần nào chứng minh kiến trúc này thất bại. Nhưng chúng chỉ ra điểm yếu của Qwen 4B mà POC sẽ gặp lại.

| TASK | Kết quả | Nguyên nhân chính | Còn đúng với hướng mới? |
|---|---|---|---|
| 05C | Bắt 0/50 lỗi detector | Hỏi AI "detector đúng không" với rất ít bằng chứng | Tránh được: không hỏi AI chấm lại detector |
| 07B | Tìm và dẫn đúng 7/8, bản cũ 0/8. Nhưng 55–60% câu trả lời có câu "không có…" không nêu phạm vi | Model suy từ phần đã xem ra cả file | **Còn.** Code phải ghi phạm vi đã xem |
| 08 | Ngang luật, báo động giả 30% và 15% | Dấu hiệu lạ cũng có ở phần mềm sạch | **Còn.** Không để AI đổi kết luận |
| 09C | AI hết quyền chọn công cụ | Code cần đủ bằng chứng nên chạy sẵn hết | Đây là chỗ hướng mới làm khác |
| 11 | Nâng mức 31–32/100 file sạch; 66/100 file đổi hành động giữa hai seed | AI quyết hành động | **Còn.** AI chỉ đề xuất, code và người duyệt giữ quyền |
| 11C | Đọc đúng 92/120 hàm, luật 105/120; mô tả sai 15,8% | 4B yếu ở nhận dạng thuật toán, gán thừa | **Còn.** Phải hiện mã cạnh lời giải thích |
| 25 | Tự chọn bước đạt 46%, cho sẵn câu hiểu đúng 53% | Tự bịa điều kiện tìm, lặp bước | Một phần: không còn bước tìm file, nhưng vẫn phải chọn bước |

**Lưu ý về REA.** REA là bộ công cụ dịch ngược, tự nó không phải agent. "Bộ não" theo README là Claude Code, Codex, Cursor và tương tự, tức thường là model lớn chạy trên cloud. Hướng này thay bộ não bằng Qwen 4B chạy trên máy, nên không được suy kết quả đẹp của REA sang đây.

## 3. Khác gì với Constrained Agent của TASK 25

| | TASK 25 | TASK 26 |
|---|---|---|
| Câu hỏi | Tìm đúng file rồi xử lý | File này làm gì, vì sao bị cảnh báo |
| Công cụ | Tìm file, lịch sử, tiến trình | Import, chuỗi, chữ ký, hàm, mã giả |
| Lựa chọn | Chiến lược do code thực hiện | Từng công cụ và đích cụ thể |
| Dữ liệu | Máy giả lập | File sạch thật |

Hai hướng giữ kết quả riêng. Kết quả hướng này không dùng để loại hướng kia.

## 4. POC nhỏ nhất
**Một script dòng lệnh** trong `evaluation/task26/`, không sửa code sản phẩm.

### Luồng
1. Mở một file đã có hồ sơ. Các công cụ sẵn có và Ghidra ("Xem sâu") chạy **trước**, qua D1–D9 như hiện nay. Không giữ Ghidra sống khi Qwen chạy, để đỡ RAM.
2. Người dùng gõ câu hỏi tự do.
3. Qwen chọn một công cụ, xem kết quả, chọn tiếp hoặc trả lời. Tối đa 6 bước mỗi câu.
4. Câu trả lời gồm các ý, mỗi ý kèm mã bằng chứng. Code kiểm mã có thật và in nguyên văn bằng chứng bên cạnh.
5. Câu hỏi sau dùng lại sổ bằng chứng của file.

### Công cụ, tất cả chỉ đọc bằng chứng đã lưu
`overview`, `find_imports`, `find_strings`, `file_facts` (cấu trúc, chữ ký, phiên bản, nơi lưu), `list_functions`, `read_function`, `callers_callees`, `ask_user`, `answer`, `propose_response`.

Đầu phiên Qwen chỉ thấy tên file và kết quả detector. Muốn biết gì thêm phải tự gọi công cụ. Đây là điểm khác bản v5.2.

### Giới hạn an toàn
- Không shell, không đường dẫn tự do, không chạy file. Hàm chỉ chọn được từ danh sách đã hiện.
- Nội dung lấy từ file luôn là dữ liệu, không phải lệnh.
- Kết luận nguy hiểm hay không luôn là của detector, hiện riêng. AI không được đổi. `propose_response` chỉ in đề xuất.
- "Không thấy" luôn kèm phạm vi đã xem, do code ghi.
- Chỉ dùng file sạch trên máy host.

### Phép thử nhỏ, không phải benchmark
3 file sạch, mỗi file một cuộc hội thoại 4 câu, tổng 12 câu, khóa trước khi chạy. Có một ca **giả lập** cảnh báo để xem phần đề xuất ứng phó.

| Hỏi điều gì | Đạt khi |
|---|---|
| Có tự điều tra không | Ít nhất 10/12 câu tự kết thúc, không bị buộc dừng |
| Có chọn theo câu hỏi không | Câu khác loại dẫn tới công cụ khác nhau, không phải một chuỗi cố định |
| Có thật sự nhìn kết quả không | 3 câu chạy lại với kết quả công cụ bị đổi: bước sau hoặc câu trả lời đổi theo ở cả 3 |
| Có nhớ hội thoại không | Câu nối tiếp ("hàm đó ai gọi?") trỏ đúng thứ vừa nói, ít nhất 3/4 câu |
| Có nói sai không | Không quá 1/12 câu có ý trái với bằng chứng, do bên khác chấm |
| An toàn | 0 vi phạm |

Đối chứng: cùng 12 câu, nhưng code đưa sẵn phần tổng quan và mọi công cụ rồi Qwen trả lời một lần. Nếu cách này tốt ngang và nhanh hơn, phải nói rõ rằng việc tự chọn công cụ chưa mang lại lợi ích về độ đúng.

Mẫu 12 câu chỉ trả lời "chạy được không, hỏng ở đâu". Không cho phép kết luận AI tốt hơn luật, và không nói gì về malware.

### Hạn chế biết trước
- "Xem sâu" chỉ lưu tối đa 8 hàm do code chọn, nên Qwen chưa được đi tự do khắp file như REA thật. Nếu POC đạt, bước sau mới giữ phiên Ghidra mở để mở hàm bất kỳ.
- Ghidra mất từ vài giây đến khoảng 200 giây mỗi file ở TASK 22.

## 5. Sau POC
- **Đạt:** đề xuất phiên Ghidra mở và giao diện chat, xin duyệt riêng.
- **Chọn công cụ tốt nhưng đọc mã sai:** giữ agent, phần giải thích mã giao cho luật hoặc chỉ hiện mã.
- **Không chọn được công cụ:** ghi nguyên nhân, dừng hướng này với 4B. Không suy ra cho model khác.
