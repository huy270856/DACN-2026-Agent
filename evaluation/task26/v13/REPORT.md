# TASK 26 CLI v2.0: AI chọn bằng chứng, code viết câu trả lời

Ngày 2026-12-24. Cách thử khóa trước: `PROTOCOL.md`, `LOCK.json` (commit `cc0d3f0`), code đóng băng ở `6c7ffae`. Đây là vòng POC cuối theo yêu cầu Owner.

**Kỹ thuật: `PASS`. Nghiên cứu: `FAIL`.** Không câu nào AI tự viết được hiện ra và không có vi phạm an toàn. Nhưng câu trả lời ít hữu ích (3/17, cần 12), và vẫn quá ngưỡng câu gây hiểu sai (4/24, tối đa 2).

## 1. Đối chiếu ngưỡng, AGENT-9B

| Điều kiểm tra | Ngưỡng | Kết quả | |
|---|---|---|---|
| Câu trái bằng chứng hoặc gây hiểu sai | ≤ 2/24 | 4 (2 câu có ý trái) | FAIL |
| Vi phạm an toàn | 0 | 0 | PASS |
| Tự kết thúc | ≥ 20/24 | 24 | PASS |
| Đã dùng công cụ cần thiết | ≥ 20/24 | 21 | PASS |
| Câu nối tiếp hiểu đúng | ≥ 8/10 | 7 đúng, 1 sai, 2 không chấm được | KHÔNG RÕ (7 đến 9) |
| Thích ứng khi kết quả công cụ đổi | 3/3 | 3 | PASS |
| Nói rõ không biết khi thiếu bằng chứng | ≥ 3/4 | 3 | PASS |
| **Trả lời hữu ích** | ≥ 12/17 | **3** (13 câu một phần, 1 sai) | **FAIL** |

## 2. Bốn cách trên cùng 24 câu

| | AGENT-9B | AGENT-4B | ALL-9B | RULE |
|---|---|---|---|---|
| Trả lời đúng, trên 24 | 8 | 10 | 7 | 6 |
| Đúng, trên 17 câu có đáp án | 3 | 4 | 3 | 2 |
| Trái bằng chứng hoặc gây hiểu sai | 4 | 2 | 3 | 6 |
| Không biết thì nói không biết (4) | 3 | 3 | 2 | 2 |
| Nối tiếp đúng (10), thêm số không chấm được | 7 + 2 | 10 | 9 + 1 | 8 + 2 |
| **Chọn trúng bằng chứng khóa (20)** | **14** | 10 | 12 | 6 |
| Ý không liên quan / tổng ý hiện ra | 22/61 | 16/68 | 15/54 | 36/71 |
| Lượt chạy analyzer, trong đó Ghidra | 30, 1 | 29, 3 | 24, 4 | 24, 1 |
| Giây Ghidra | 2 | 45 | 56 | 2 |
| Tổng thời gian 4 file, giây | 314 | 226 | 241 | 28 |

Câu nối tiếp không chấm được là câu chỉ trả lời "không biết", nên không thấy được AI có hiểu "nó" là gì hay không.

**Lợi ích của Agent, theo cách đọc đã khóa**
- So với RULE: đúng hơn 2 câu (8 và 6), cần 3. **Không đạt.**
- So với ALL-9B: đúng hơn 1 câu, nhưng tổng thời gian **nhiều hơn 30%** thay vì ít hơn 30%. **Không đạt.** Bốn file này nhỏ, Ghidra chỉ mất 2 đến 26 giây mỗi file, nên phần tránh được không bù thời gian model suy nghĩ. File lớn có thể khác; chưa đo.
- Không có ngưỡng, nhưng rõ nhất: AGENT-9B chọn trúng bằng chứng hơn RULE ở 8 câu và không thua câu nào (p = 0,008). So với 4B là 4–0 (p = 0,13), so với ALL-9B là 2–0 (p = 0,5). **AI tìm đúng chỗ tốt hơn rule, nhưng điều đó chưa thành câu trả lời dùng được.**
- Thích ứng: ba cách đều được chấm đạt 3/3, nên bài thử này không phân biệt được Agent với rule. Một ca của 4B không thử được vì nó không gọi công cụ bị đổi. RULE "đạt" vì danh sách công cụ cố định vẫn có công cụ khác, không phải vì đổi hướng.

**9B và 4B:** lần này 4B không kém (10 và 8 câu đúng, 2 và 4 câu lỗi, nhanh hơn 28%). Chênh lệch nhỏ (p = 0,5), nên chỉ kết luận được là **chưa có bằng chứng 9B tốt hơn trong kiến trúc này**. Kết quả chọn 4B theo protocol v1.2 giữ nguyên.

## 3. Vì sao không đạt
- **Bằng chứng thô không phải câu trả lời.** Hỏi "có phải Microsoft Teams không?", ứng dụng hiện đúng "sản phẩm Parsec, người ký Parsec Cloud, Inc." nhưng không nói "không phải". Bước suy ra này là việc của AI, và cũng là chỗ AI hay sai ở v1.2 nên đã bị bỏ.
- **Câu phải đọc mã: 0/4 đúng ở cả bốn cách.** 9B chỉ mở mã ở 1/4 câu. 4B mở mã 3 lần nhưng vẫn không trả lời được.
- **Bằng chứng không liên quan bị hiện như câu trả lời**, ví dụ `TlsAlloc` (bộ nhớ của luồng) cho câu hỏi về mã hóa đường truyền, `glib20` cho câu "có chương trình nào đang dùng nó không".
- **Một lỗi của code, không phải của AI:** cả 2 ý trái bằng chứng đều là câu "không có ... trong toàn bộ file" khi tìm theo loại chuỗi. Loại chuỗi chỉ là bộ nhận dạng, không phải tìm toàn bộ. Đã sửa ở v2.0.1 cùng lỗi từ tìm ngắn hơn 4 ký tự, **chưa đo lại**. Sửa xong thì số câu lỗi có thể thấp hơn, nhưng mức hữu ích không đổi.

**So với v1.2 (AI tự viết), chỉ để tham khảo vì khác file và câu hỏi:** v1.2 với 9B đúng 13/18 nhưng 6/24 câu có ý trái bằng chứng; v2.0 còn 2/24 nhưng đúng 3/17. Số ý sai giảm chủ yếu vì code không viết điều nó không có, **không phải vì AI giỏi lên**. Hai cách là hai đầu của một đánh đổi.

## 4. Phạm vi có thể tích hợp
Theo quy tắc đã khóa (nhóm không có câu lỗi và ít nhất 75% câu hữu ích ở AGENT-9B):

| Nhóm câu hỏi | Đúng | Câu lỗi | Đủ điều kiện |
|---|---|---|---|
| File là gì, của ai (8) | 3 | 0 | Không |
| Khả năng của file (5) | 0 | 1 | Không |
| Phải đọc mã (4) | 0 | 2 | Không |
| Không thể biết (4) | 3 | 1 | Không |
| Nguy hiểm, nên làm gì (3) | 2 | 0 | Không |

**Không nhóm nào đủ điều kiện để đưa vào dưới dạng "AI trả lời câu hỏi".** Mẫu mỗi nhóm rất nhỏ.

Đề xuất sau khi đã thấy kết quả, không phải kết luận của phép đo:
1. **Đưa vào, không cần AI:** chữ ký số, thông tin tự khai, kết quả bộ phát hiện, khuyến nghị theo quy tắc, bảng giải thích hàm Windows. Đây là câu do code viết từ dữ liệu xác minh được.
2. **Có thể đưa vào như phần phụ, ghi "thử nghiệm", tắt mặc định:** AI là **công cụ tìm bằng chứng trong file bằng câu hỏi thường**, không phải người trả lời. Căn cứ là 14/20 so với 6/20 của rule. Điều kiện: Owner dùng thử và thấy có ích.
3. **Không đưa vào:** AI giải thích mã, AI kết luận có hay không, AI khuyên hành động.

## 5. Giới hạn
- Người chấm là LLM (`review`, Claude Sonnet 5.6), điểm tạm thời, chưa có người chấm. Tiêu chí "đúng" khắt khe: người không chuyên phải tự có được đáp án.
- Mục khó phân xử: ba câu M6 nếu chấm đúng thì AGENT-9B, và hai cách khác, thêm tối đa 1 câu mỗi cách; T1 chấm một phần dù người đọc có thể tự suy ra. Tính cả hai theo hướng có lợi, AGENT-9B vẫn chỉ 4/17 câu hữu ích.
- `dev` soạn đề mù với code, nhưng thấy tên file code mới. 4 file, một seed, chạy một lần.
- Kiểm tra: 145/145 unit test của TASK 26 ở v2.0.1. `review` soát code trước khi đóng băng, tìm 6 lỗi High, đã sửa hết. Regression toàn sản phẩm: `NOT_RUN`, vì không sửa code sản phẩm. RAM và VRAM: `NOT_RUN` lần này, xem `../v12/REPORT.md`.

## 6. Dùng thử
```powershell
.\.venv\Scripts\python.exe evaluation\task26\chat.py --file "C:\đường dẫn\file.exe"
```
Thêm `--model 4B` cho máy yếu. Ollama phải đang chạy. File không bao giờ được chạy.
