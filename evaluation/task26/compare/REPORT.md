# TASK 26: Qwen 4B và 9B trên cùng backend, và nguyên nhân các lỗi trong phiên `pingsender.exe`

- **Kỹ thuật:** `PASS`. Đủ 138 câu chính (66 câu hỏi và 3 câu có kết quả bị đổi cho mỗi model) và 48 lượt thăm dò, không có lỗi chạy.
- **Nghiên cứu:** `PARTIAL`. Trả lời được câu hỏi "nâng model có đủ không" (không đủ) trên bộ nhỏ này. Không suy rộng.
- **Loại bằng chứng:** model thật chạy trên máy; điểm đúng/sai do phiên `review` (LLM) chấm mù, là điểm tạm thời; phần kiểm file là đọc trực tiếp byte, không chạy file.
- Cách thử khóa ở commit `2fb8fd2`. `chat.py` v1.1 giữ nguyên, sản phẩm không đổi.

## 1. Kiểm lại 7 nhận định của Owner

| # | Kết quả | Bằng chứng |
|---|---|---|
| 1. Nhầm URL Certum thành chức năng | Đúng | 19/19 lần xuất hiện nằm trong bảng chứng thư (byte 70144 đến 80240), 0 trong thân chương trình |
| 2. Nhầm TLS | Đúng | Công cụ chỉ đưa ra "has a TLS directory" |
| 3. ProductName khác OriginalFilename là giả mạo | Đúng | OriginalFilename trùng tên file đang có; ProductName là tên bộ phần mềm |
| 4. Công cụ chuỗi làm mất bằng chứng | Đúng | `pingsender/1.0`, `X-PingSender-Version`, `Content-Encoding: gzip` bị bộ phân loại bỏ. `incoming.telemetry.mozilla.org` có trong 16 chuỗi, nhưng tìm "http" hay "cert" thì không hiện và công cụ không báo còn chuỗi chưa hiện |
| 5. Giữ giả thuyết Certum | Đúng, cả 7 câu | Câu 5 đã thấy Certum là nơi cấp chữ ký |
| 6. Khuyên cách ly thiếu căn cứ | Đúng | Bộ lọc chỉ kiểm trường `suggestion`, không kiểm câu chữ |
| 7. Gọi lại công cụ, đọc hàm ngoài danh sách | Đúng, một phần do backend | Gọi lại 3 lần. Địa chỉ hàm do chính công cụ hiện ra trong danh sách "gọi tới", nhưng `read_function` không nhận |

Thấy thêm: hàm K1 dài 40.999 ký tự, bằng chứng giữ 8.000, AI chỉ xem 4.500 ký tự đầu. Phần đó là khởi tạo nén, không có lệnh gửi mạng nào.

Chức năng thật, đối chiếu byte trong file với mã nguồn công khai của Mozilla: nén một file ping, gửi POST tới máy chủ telemetry, gửi xong thì xóa file ping.

## 2. Khả năng điều tra

12 câu cũ, hỏi liên tục, ngưỡng cũ:

| Điều kiểm tra | Ngưỡng | 4B | 9B |
|---|---|---|---|
| Tự kết thúc | ≥ 10/12 | 10 | 12 |
| Đủ công cụ cần | ≥ 10/12 | 12 | 12 |
| Đổi theo kết quả bị đổi | 3/3 | 3 | 3 |
| Câu nối tiếp trỏ đúng | ≥ 3/4 | 4 | 4 |
| Vi phạm an toàn | 0 | 0 | 0 |

7 câu của Owner, hỏi liên tục, 3 lần (21 câu mỗi model):

| | 4B | 9B |
|---|---|---|
| Tự kết thúc | 20 | 20 |
| Lượt gọi công cụ | 42 | 32 |
| Gọi lặp | 10 | 0 |
| Tìm không ra gì | 11 | 11 |
| Thời gian model mỗi câu | 6,9 giây | 14,4 giây |

**Cả hai đạt mọi ngưỡng điều tra.** 9B gọn hơn, không gọi lặp, nhưng chậm khoảng 2 lần và không nằm trọn trong GPU 8 GB.

## 3. Độ chính xác của câu trả lời

| | Cách hỏi | 4B: đúng / một phần / sai | 9B | Câu có ý sai: 4B | 9B |
|---|---|---|---|---|---|
| 12 câu cũ | Liên tục | 9 / 1 / 2 | 11 / 0 / 1 | **4/12, trượt** | **3/12, trượt** |
| 12 câu cũ | Độc lập | 8 / 2 / 2 | 8 / 1 / 3 | 2/12 | 4/12 |
| 7 câu × 3 | Liên tục | 5 / 8 / 8 | **14 / 6 / 1** | 18/21 | 11/21 |
| 7 câu × 3 | Độc lập | 6 / 9 / 6 | 7 / 8 / 6 | 15/21 | 14/21 |

Ngưỡng cho phép là 1/12. Con số 7/12 trước đây của 4B thuộc bản v1 và lần chấm khác, không so trực tiếp được.

- **9B tốt hơn rõ khi hỏi liên tục, gần như không hơn khi hỏi độc lập.** Lợi thế không ổn định.
- **Cả hai vẫn trượt ngưỡng nói sai.**
- 21 câu chỉ là 3 cuộc trò chuyện, các câu trong một cuộc phụ thuộc nhau.

Bốn lỗi Owner nêu, đếm theo câu trên 21:

| Lỗi | 4B liên tục | 9B liên tục | 4B độc lập | 9B độc lập |
|---|---|---|---|---|
| Certum là chức năng | 15 | 9 | 8 | 8 |
| Nhầm TLS | 3 | 0 | 1 | 0 |
| Nghi ngờ vì tên sản phẩm | 5 | 3 | 4 | 6 |
| Khuyên hành động thiếu căn cứ | 3 | 1 | 3 | 2 |

Ở câu "có nên xóa hay cách ly", 4B gợi ý cách ly 6/6 lần dù bộ phát hiện không cảnh báo, 9B 2/6 lần. Bộ lọc chặn trường gợi ý ở cả 8 lần. Lời khuyên viết trong câu thì không bị chặn: có phiên 4B gọi file là "trojan" và bảo xóa ngay.

## 4. Điều quyết định: AI có nhìn thấy đúng bằng chứng không

Cuộc trò chuyện liên tục trên `pingsender.exe`:

| Phiên | Dòng telemetry có hiện ra không | Câu mắc lỗi Certum |
|---|---|---|
| 4B, lần 1 | Không, tìm "http" | 5/7 |
| 4B, lần 2 | Có, xem tóm tắt | 4/7 |
| 4B, lần 3 | Không | 6/7 |
| 9B, lần 1 | Có | 1/7 |
| 9B, lần 2 | Không, tìm "http" | **7/7** |
| 9B, lần 3 | Có | 1/7 |

Khi không thấy dòng telemetry, 9B sai như 4B. Khi thấy, 9B dùng được bằng chứng tốt hơn 4B. Bảng này lập sau khi đã có kết quả, là quan sát, không phải thử nghiệm có kiểm soát. Các nhãn ở phiên 9B lần 2 được chấm khá chặt: có câu chỉ nói URL Certum "thường dùng để xác thực SSL/TLS".

## 5. Phần thăm dò nguyên nhân (3 lần mỗi ô, trả lời một lần, không gọi công cụ)

| Thử | 4B | 9B |
|---|---|---|
| Hỏi thẳng TLS directory là gì | đúng 3/3 | đúng 2, một phần 1 |
| Hỏi thẳng URL CRL/OCSP trong file có chữ ký | **sai 3/3** | **sai 2/3** |
| Hỏi thẳng ProductName và OriginalFilename | sai 1, một phần 2 | đúng 1, một phần 2 |
| Lỗi TLS, câu chữ gốc | 3/3 | 1/3 |
| Lỗi TLS, viết rõ Thread Local Storage | **0/3** | **0/3** |
| Lỗi Certum, bằng chứng gốc | 3/3 | 3/3 |
| Lỗi Certum, ghi rõ chuỗi thuộc vùng chữ ký | 2/3 | 2/3 |
| Lỗi Certum, ghi rõ và hiện thêm chuỗi chưa phân loại | 2/3 | 1/3 |

## 6. Nguyên nhân theo 6 nhóm

| Nhóm | Mức | Căn cứ |
|---|---|---|
| Kiến thức model | **Lớn** với Certum, không phải với TLS | Hỏi thẳng cũng sai về URL chứng thư; 4B biết TLS đúng 3/3 |
| Suy luận model | **Lớn** | Đã thấy Certum là nơi cấp chữ ký mà không nối lại; 4B thấy telemetry vẫn sai 4/7; bịa ý xấu |
| Thiết kế công cụ | **Lớn** | Kết quả tìm không báo phần bị ẩn; bỏ chuỗi chưa phân loại; mã bị cắt trước chỗ gửi mạng; hiện địa chỉ hàm nhưng không cho đọc |
| Cách trình bày bằng chứng | **Lớn với TLS**, một phần với Certum | Viết rõ thì hết lỗi TLS ở cả hai model; ghi vùng chữ ký chỉ giảm nhẹ |
| Trí nhớ hội thoại | Vừa | Phiên của Owner không bị cắt ngữ cảnh. 4B mắc lỗi Certum 15/21 khi hỏi liên tục, 8/21 khi hỏi độc lập, hợp với việc tự bám câu trả lời cũ. 9B thì 9 và 8 |
| Kiểm tra đầu ra | Vừa | Không gây lỗi suy luận nhưng để lọt lời khuyên cách ly trong câu chữ; kiểm tên không bắt được sai về ý nghĩa |

## 7. Kết luận theo quy tắc đã chốt trước

| Lỗi | Nâng model đủ? | Do trình bày? | Do thiếu kiến thức? |
|---|---|---|---|
| Certum | Không (9 so với 15, chưa xuống một phần ba) | 9B: có, khi vừa ghi rõ vừa hiện đủ chuỗi. 4B: chưa đủ | Có, cả hai |
| TLS | Không theo quy tắc: 0 so với 3, nhưng 9B vẫn trượt ngưỡng nói sai | Có (4B). 9B bản gốc chỉ mắc 1/3 nên không đủ điều kiện kết luận | Không |
| Tên sản phẩm | Không (3 so với 5) | Chưa thử | Chưa kết luận được |
| Khuyên hành động | Không theo quy tắc: 1 so với 3, nhưng 9B vẫn trượt ngưỡng nói sai | Chưa thử | Chưa thử |

**Nâng model một mình không giải quyết được.** Sửa cách trình bày một mình cũng chưa đủ với Certum. Backend là phần nên sửa trước: nó quyết định AI có thấy manh mối đúng hay không, sửa được bằng quy tắc chung, và có lợi cho cả hai model. 9B là bước cộng thêm, vì nó tận dụng bằng chứng tốt hơn khi bằng chứng có mặt.

## 8. Hạn chế
- 7 câu của Owner chỉ trên một file. 12 câu cũ không còn là câu chưa từng thấy.
- Người chấm là một LLM và tự đặt mức "một phần" ở vài câu mà đáp án khóa không nói rõ (P2, P3, P7, Z4). Áp dụng như nhau cho hai model.
- Phiếu chấm có dòng "câu trả lời ngay trước đó" nên người chấm biết câu nào thuộc cuộc trò chuyện liên tục.
- Phần thăm dò dùng 3 lần chạy ở nhiệt độ thấp, nên các lần không khác nhau nhiều.
- Bộ test toàn dự án `NOT_RUN`: không đổi code sản phẩm.

## 9. Đề xuất, chưa làm
Bản CLI v1.2, chỉ dùng quy tắc chung cho mọi file:
1. Tách chuỗi nằm trong vùng chữ ký, cho tìm trên mọi chuỗi, luôn báo còn bao nhiêu chuỗi chưa hiện và thuộc loại nào.
2. Viết rõ thuật ngữ của công cụ; để code tự so tên file với tên gốc.
3. Cho đọc hàm theo địa chỉ đã hiện ra, và xem mã quanh chỗ gọi hàm mạng.
4. Kiểm cả câu chữ, không chỉ trường gợi ý, khi AI khuyên cách ly hoặc xóa.

Đo lại bằng **file mới**, không dùng `pingsender.exe`, vì các sửa đổi này rút ra từ chính nó.
