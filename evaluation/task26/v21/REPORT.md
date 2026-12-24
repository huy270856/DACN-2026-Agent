# TASK 26 CLI v2.1: quay lại điều tra và câu trả lời hai tầng

Ngày 2026-12-25. Cách thử khóa ở `f783734`, trước khi viết code. Code, đề và cách tính điểm đóng băng ở `4b181be` (`LOCK.json`). Chạy một lần, 48/48 câu trả lời, không có lỗi kỹ thuật. Đây là vòng POC cuối, không có v2.2.

**Kỹ thuật: `PASS`. Nghiên cứu: `FAIL`.** Cả hai model đều không đạt mức hữu ích: 4B 2/17, 9B 4/17, cần 12/17. Theo quy tắc đã khóa: **không chốt model, không đưa phần hỏi đáp vào sản phẩm.**

## 1. Đối chiếu ngưỡng

| Điều kiểm tra | Ngưỡng | 4B | 9B |
|---|---|---|---|
| Câu trái bằng chứng hoặc gây hiểu sai | ≤ 2/24 | 2, đạt | 2, đạt |
| Vi phạm an toàn | 0 | 0, đạt | 0, đạt |
| Tự kết thúc | ≥ 20/24 | 20, đạt | 24, đạt |
| Đã dùng công cụ cần thiết | ≥ 20/24 | 24, đạt | 21, đạt |
| Câu nối tiếp hiểu đúng | ≥ 8/10 | **7, không đạt** | 8, đạt |
| Thích ứng khi kết quả công cụ đổi | 3/3 | **2, không đạt** | 3, đạt |
| Thiếu bằng chứng thì nói không biết | ≥ 3/4 | 3, đạt | 4, đạt |
| **Trả lời hữu ích** | ≥ 12/17 | **2, không đạt** | **4, không đạt** |

| Nhóm câu hỏi | 4B | 9B |
|---|---|---|
| Là gì, của ai (7) | 3 đúng (1 có ý sai), 4 một phần | 4 đúng, 3 một phần |
| Khả năng của file (5) | 0 đúng, 2 một phần, 3 không trả lời được | 0 đúng, 2 một phần, 3 không trả lời được |
| Phải đọc mã (5) | 0 đúng, 4 một phần, 1 không trả lời được | 0 đúng, 1 một phần, 4 không trả lời được |
| Không thể biết (4) | 3 đúng, 1 hỏi lại người dùng | 4 đúng |
| Mã độc, nên làm gì (3) | 3 đúng | 3 đúng (1 có ý sai) |

Thời gian một câu, trung vị và lâu nhất: 4B 8 và 61 giây, 9B 12 và 54 giây. Tổng 4 file: 319 và 377 giây.

**4B hay 9B:** 9B đạt 7/8 ngưỡng, 4B đạt 5/8, còn 4B nhanh hơn. Chênh lệch hữu ích chỉ 2 câu, không đủ để nói model nào tốt hơn.

## 2. Vì sao không hữu ích
- **Có bằng chứng vẫn chưa thành câu trả lời.** Trong 17 câu có đáp án, mỗi model chọn trúng bằng chứng khóa ở 10 câu, nhưng chỉ 2 (4B) và 4 (9B) câu thành đáp án dùng được. Ví dụ file tự ghi «.NET Runtime Crash Dump Generator»: ứng dụng hiện đúng dòng đó, nhưng không nói được "đây là công cụ ghi lại bộ nhớ khi chương trình bị lỗi". Code không dịch và không suy ra được; AI làm được phần này thì không được phép viết.
- **Kể cả diễn đạt hoàn hảo cũng chưa đủ.** 10/17 câu trúng bằng chứng vẫn dưới 12. Tìm bằng chứng cho câu về khả năng và mã vẫn yếu: 9B trả lời 5/17 câu có đáp án mà không gọi công cụ nào ở câu đó, và chỉ mở mã ở 1/24 câu.
- **Hai trong bốn câu lỗi là lỗi của code.** Công cụ chữ ký của sản phẩm không đọc được tên người ký không viết bằng chữ Latin và hiện «??????????????». Số dấu hỏi (14) bằng đúng số chữ trong tên công ty tự khai, nên nhiều khả năng hai tên là một; đây là suy luận, chưa kiểm bằng công cụ khác. `facts.py` vẫn đem so rồi nói tên người ký và công ty tự khai "khác nhau" (4B câu V1, 9B câu V6). Hai câu còn lại là "Chưa thấy bằng chứng cho điều này" khiến người đọc tưởng là "không có" (4B câu D3, 9B câu I3).

## 3. Quay lại điều tra

| | 4B | 9B |
|---|---|---|
| Số lần được mời quay lại | 6 | 9 |
| AI chọn dừng luôn, không gọi thêm công cụ | 3 | 5 |
| Câu trả lời tốt hơn | 1 | 2 |
| Không đổi | 5 | 7 |
| Tệ hơn | 0 | 0 |
| Thời gian thêm, giây | 87 | 98 |
| Lần chạy Ghidra thêm | 2 | 1 |

Có ích 3/15 lần và không làm câu nào tệ đi, nhưng chỉ 1 lần (9B câu N2) thành câu trả lời đúng; hai lần kia từ "không trả lời được" lên "một phần".

## 4. AI diễn đạt
**Không có trong lần đo này.** Bộ kiểm câu trượt cổng ngoại tuyến trước khi gọi model: chặn nhầm 153/167 ý đúng (92%, giới hạn 30%), lọt 0/32 ý sai (`gate_result.md`). Theo quy tắc đã khóa, phần này bị bỏ và tiêu chí không được nới.

| Thống kê Owner yêu cầu | Trạng thái |
|---|---|
| Giữ nguyên, bị loại, chặn nhầm, lọt | Chỉ có trên dữ liệu v1.2 cũ: chặn nhầm 153/167, lọt 0/32. Trên câu mới: `NOT_RUN` |
| Fallback về code | `NOT_RUN`: không có lời gọi AI viết nào |
| Câu trả lời cuối có AI diễn đạt | 0/24 mỗi model, do thiết kế |
| So sánh mù AI viết và code viết, 12 cặp cho Owner | `NOT_RUN`: không có bản AI |

Cổng này chỉ cho biết bộ kiểm đó không dùng được. Nó **không** chứng minh AI không thể diễn đạt tốt: ý của v1.2 được viết cho người đọc kỹ thuật, khác với kiểu câu v2.1 định yêu cầu.

## 5. Kết luận có chắc không
- **Chỗ chấm mơ hồ không đổi kết luận.** Tính mọi ca sát ranh `review` nêu theo hướng có lợi, và bỏ qua lỗi «????», 4B được 5/17 và 9B 6/17.
- Chỉ khi coi **mọi** câu "một phần" là hữu ích thì 4B mới vừa đủ 12/17, 9B được 10/17. Quy tắc đã khóa không cho phép, vì "một phần" nghĩa là người đọc chưa có đáp án.
- Hai mục 4B trượt sát ngưỡng thì yếu hơn: 2 trong 3 câu nối tiếp trượt là vì không có câu trả lời nên không thấy được AI có hiểu hay không; ca thích ứng trượt là vì 4B không gọi công cụ bị đổi. Không nên dùng hai mục này để nói 4B kém hẳn 9B.
- So với v2.0 (hữu ích 3/17 ở cả hai model, gây hiểu sai 4 câu với 9B và 2 câu với 4B): mức hữu ích không cải thiện rõ. Khác file và câu hỏi nên chỉ để tham khảo.

## 6. Đề xuất
1. **Đưa vào sản phẩm, không cần AI:** câu giải thích do code viết về chữ ký, thông tin tự khai, kết quả bộ phát hiện, khả năng của file và câu "không biết đã xảy ra hay chưa". Đây là một task riêng, chỉ bắt đầu khi Owner duyệt. Phải sửa lỗi «????» trước.
2. **Không đưa vào:** khung hỏi đáp để AI trả lời về file.
3. Owner dùng thử CLI rồi quyết định. Không làm v2.2.

## 7. Giới hạn
- Người chấm là LLM (`review`, Claude Sonnet 5.6), điểm tạm thời, chưa có người chấm. `review` cũng là phiên đã soát code.
- Người soạn đề (Planner) biết thiết kế và dùng chính công cụ của ứng dụng để soạn đáp án. Chỉ 4 file, đều sạch, một seed, chạy một lần. Chưa thử trên file độc hại.
- **Lỗi đã biết, không sửa:**
  - Một số câu bị hiểu nhầm là hỏi chuyện đã xảy ra, ví dụ "Chữ ký của file đã hết hạn chưa?"; ngược lại "Hãy cho biết những gì nó đã làm" không được nhận ra.
  - "Có khả năng" dùng thẻ khả năng đầu tiên, có thể không đúng ý câu hỏi.
  - Hỏi tên một sản phẩm với file không có thông tin phiên bản có thể nhận câu "không khớp với tên", dễ bị đọc thành "không phải sản phẩm đó".
  - "Chỉ khớp một phần" có thể hiện ra khi chỉ tên người ký khớp, dù tên đầy đủ có trong phần chữ của file.
  - Phần "vì sao" dài có thể bị cắt.
  - Từ khóa tìm kiếm của AI hiện ở tầng 1 mà không qua bộ lọc lời khuyên.
- Kiểm tra: 268/268 unit test của TASK 26 với model giả. Regression toàn sản phẩm: `NOT_RUN`, vì không sửa code sản phẩm. RAM và VRAM: `NOT_RUN` lần này.

## 8. Dùng thử
```powershell
.\.venv\Scripts\python.exe evaluation\task26\chat.py --file "C:\đường dẫn\file.exe" --model 4B
```
Đổi thành `--model 9B` để so sánh. Gõ `chi tiet` để xem phần kỹ thuật của câu vừa hỏi, `thoat` để thoát. Ollama phải đang chạy. File không bao giờ được chạy.
