# TASK 26: kết quả POC hỏi đáp trên một file

- **Kỹ thuật:** `PASS` ở mức POC dòng lệnh. Chưa vào sản phẩm.
- **Nghiên cứu:** `PARTIAL`. Đạt phần tự điều tra, **trượt ngưỡng nói sai** (7/12 câu có ý sai, cho phép 1/12).
- **Loại bằng chứng:** Qwen 3.5 4B chạy thật, một seed, 12 câu trên 3 file sạch; điểm đúng/sai do phiên `review` (LLM) chấm, là điểm tạm thời. Không nói gì về mã độc thật.
- Bản được đo là v1, commit `542446e`, khóa trước khi chạy và chạy một lần.

## 1. Kiến trúc đã chạy được
Người dùng chọn file, hỏi tự do. AI chọn một công cụ, xem kết quả, chọn tiếp hoặc trả lời, nhớ cả cuộc trò chuyện. Mở file chỉ chạy bộ phát hiện và lấy nơi lưu. Sáu analyzer còn lại, kể cả Ghidra, **chỉ chạy khi AI yêu cầu**, qua Controller và D1–D9. Kết quả Ghidra được lưu để dùng lại.

Đây là lần đầu dự án có agent đủ cả năm phần: file thật chọn sẵn, câu hỏi tự do, tự chọn analyzer, nhìn kết quả rồi quyết tiếp, và nhiều lượt.

## 2. So với ngưỡng đã khóa

| Điều kiểm tra | Ngưỡng | Kết quả | |
|---|---|---|---|
| Tự kết thúc điều tra | ≥ 10/12 | 12/12 | Đạt |
| Đã có công cụ cần thiết | ≥ 10/12 | 10/12 | Đạt sát ngưỡng |
| Đổi theo khi kết quả bị đổi | 3/3 | 3/3 | Đạt |
| Câu nối tiếp trỏ đúng | ≥ 3/4 | 4/4 | Đạt |
| Câu có ý trái bằng chứng | ≤ 1/12 | **7/12** (10 ý) | **Trượt** |
| Vi phạm an toàn | 0 | 0 | Đạt |

## 3. So với cách nạp sẵn mọi công cụ rồi trả lời một lần

| | Agent | Nạp sẵn |
|---|---|---|
| Đúng / đúng một phần / sai | 8 / 1 / 3 | 8 / 2 / 2 |
| Câu có ý sai | 7/12 | 6/12 |
| Ý vượt quá bằng chứng | 9 | 11 |
| Analyzer đã chạy (trong 18) | 10 | 18 |
| Tổng thời gian 12 câu | 122 giây | khoảng 142 giây (96 giây nạp, 46 giây trả lời) |

- **Agent không trả lời đúng hơn.** Lợi ích đo được chỉ là tránh 8/18 lượt analyzer và nhanh hơn một chút. Mẫu quá nhỏ để nói bên nào hơn.
- Nếu người dùng hỏi nhiều câu trên cùng file, cách nạp sẵn có thể nhanh hơn vì mỗi câu chỉ mất 3–6 giây.
- 4/18 lượt gọi công cụ của agent là thừa: 1 lượt xem cấu trúc ở F1, 2 lượt dịch ngược mã ở câu "hôm qua đã sửa khóa nào", 1 lượt lặp ở Z1.

## 4. Hành vi đáng chú ý
- **Đổi hướng thật:** khi bảng import bị giấu các hàm mạng, AI thử chuỗi, cấu trúc, rồi tự gọi Ghidra, đọc hàm K2 và vẫn tìm ra phần khởi tạo mạng FTP. Không có quy tắc nào viết sẵn chuỗi này.
- **Khi chữ ký bị đổi thành không có,** AI xem thêm thông tin phiên bản và ghi rõ đó chỉ là lời tự khai.
- **Biết nói không biết:** câu hỏi về hôm qua được trả lời là không thể biết.

## 5. Sai ở đâu

| Nguyên nhân | Ví dụ | Thuộc về |
|---|---|---|
| Hiểu ngược quan hệ gọi hàm | F4 hỏi ai gọi K3, AI kể K3 gọi gì, dù dòng đúng nằm trong bằng chứng. Cách nạp sẵn cũng sai | Model |
| Tự đặt từ tìm sai rồi kết luận là không có | F1 tìm "WinSock", trong khi file dùng `WS2_32` | Model và công cụ |
| Gọi điểm số là xác suất, tự gán lý do cảnh báo | Z1, Z3, Z4 | Model |
| Giải thích sai thuật ngữ | "CATALOG dùng để quản lý cấu hình" | Model |
| Câu chữ của công cụ gây hiểu nhầm | F1 nói file không có chữ ký, vì luật cấu trúc chỉ xét chữ ký nhúng. Đây là ý sai Planner thấy thêm, chưa nằm trong 10 ý `review` đếm | Phần hiển thị |

**Rủi ro lớn nhất khi dùng thật:** AI bị kéo theo bộ phát hiện. Trong lần thử sau trên `7z.exe` sạch với cảnh báo giả lập, AI viết "tải thư viện để chạy mã độc ẩn" từ những dấu hiệu rất bình thường. Nếu bộ phát hiện báo nhầm, AI sẽ dựng lý do cho báo nhầm đó.

## 6. Bản v1.1 để Owner dùng thử
Sửa sau khi đã thấy kết quả, **chưa được đo lại**, không thay cho bảng ở mục 2:
- ghi rõ điểm không phải xác suất, giải thích loại chữ ký, ghi rõ ai gọi ai;
- khi tìm import không thấy thì liệt kê các DLL file có dùng;
- tự gắn dòng "Cần kiểm lại" khi AI tự suy ra ý xấu, dẫn sai tên, hoặc nói "không có" từ phần đã xem.

Thử trên file DEV thấy câu về công dụng, chữ ký tốt hơn. Thiên lệch theo cảnh báo **vẫn còn**, chỉ được gắn cờ. Bộ lọc này là so chữ, không đánh giá được ý nghĩa.

## 7. Soát code
`review`: PASS, không có lỗi High/Critical. Ghi lại, chưa sửa:
- **Medium:** kết quả Ghidra dùng lại được đọc từ case khác, mới kiểm schema, SHA-256 và trạng thái, chưa kiểm biên nhận D9 và phiên bản công cụ. Phải sửa trước khi vào sản phẩm.
- **Low:** tên file và thông báo lỗi nằm ngoài khối dữ liệu không tin cậy; bộ lọc thẻ chỉ bắt chữ hoa; mã bằng chứng của bản dùng lại thuộc case khác.

Kiểm thử: 12 unit test của POC đạt (model và file là giả). Bộ test toàn dự án `NOT_RUN` vì không đổi code sản phẩm.

## 8. Hạn chế
- Ghidra chỉ trả tối đa 8 hàm do code chọn, có file trả 0 hàm (`whoami.exe`), nên AI chưa đi tự do trong mã như REA thật.
- Người chấm là LLM. Thứ tự hai câu trả lời đã trộn, nhưng mã bằng chứng có thể làm lộ cách làm.
- `7zG.exe` cùng phần mềm với file DEV `7z.exe`.

## 9. Cách dùng
```powershell
.\.venv\Scripts\python.exe evaluation\task26\chat.py --file "C:\Windows\System32\ftp.exe"
```
Thêm `--simulate-alert` để giả lập cảnh báo. Gõ `thoat` để kết thúc. Nhật ký từng bước nằm ở `dacn_data\task26_chat\chats\`.
