# TASK 27: kết quả

| | Trạng thái |
|---|---|
| Nghiên cứu: AI viết câu trả lời từ dữ kiện đã kiểm | `FAIL` ở cả hai lượt (`stage1/REPORT.md`) |
| Khung chat trong dashboard | Không làm, theo quy tắc đã khóa |
| Kỹ thuật: sửa tên người ký, thẻ "Giải thích dễ hiểu về file này" | `PASS` |
| Owner dùng thử thẻ | `PENDING` |

## Đã đưa vào sản phẩm
- **Tên người ký** đọc bằng UTF-8, không còn «????». Xem T17 trong `docs/CHALLENGES_TECHNICAL.md`.
- **Thẻ "Giải thích dễ hiểu về file này"** ở đầu trang chi tiết (`dacn/web/explain_file.py`): file tự khai là gì, ai ký, bộ phát hiện nói gì, file có thể làm gì, điều chưa biết. Do code viết từ bằng chứng của lần quét; không dùng AI, không chạy thêm công cụ, không ghi gì.
- Chữ ký hợp lệ chỉ còn nằm trong thẻ. Chữ ký hỏng hoặc không có chữ ký vẫn hiện cảnh báo trong "Dấu hiệu".
- Nút "Nhờ AI điều tra" và chế độ quét "Có AI" giữ nguyên. AI cũ giờ nhìn thấy tên người ký thật.

## Đã kiểm
- `python -m pytest -q tests`: 1566 đạt, 0 lỗi, 5 bỏ qua. Trong lúc chạy, một câu chữ trên thẻ được đổi; 151 test liên quan được chạy lại trên bản cuối và đều đạt.
- Trình duyệt thật (`dev`): 3 file sạch và một ca chữ ký hỏng dựng sẵn, khi dashboard không kết nối được Ollama.
- Điểm và nhãn của bộ phát hiện trên 3 file đó giống hệt trước khi sửa.
- `review`: PASS, không có High. Câu chữ đổi sau cùng là theo góp ý của `review`; Planner đối chiếu mã băm, ngoài câu đó không có gì khác bản đã soát.

## Chưa kiểm và giới hạn
- Trang của file bị cảnh báo, đã cách ly, quá lớn hoặc không phải PE chỉ được kiểm bằng test, chưa mở trên trình duyệt.
- Bộ lọc lời tự khen trong file dựa vào câu chữ. Cách viết lạ vẫn có thể hiện ra, nhưng luôn nằm trong ngoặc kép và kèm "có thể sai".
- Thẻ không có trong báo cáo tải về và trong ca demo phát lại.
- Chạy `python -m pytest` ở gốc repo, không ghi `tests`, bị lỗi thu thập: `evaluation/task27/stage1/score.py` trùng tên với module của TASK 25, và có hai file `tests_final.txt` không phải UTF-8 chưa được theo dõi trong Git. Dùng `python -m pytest -q tests`.
