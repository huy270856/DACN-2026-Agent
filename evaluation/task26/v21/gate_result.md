# Cổng ngoại tuyến của bộ kiểm câu (bước 5): KHÔNG ĐẠT

Ngày 2026-12-24. Không gọi model. Dữ liệu: các ý AI đã viết ở v1.2, đã có nhãn, trong `dacn_data/task26_v12/`.

| | Kết quả lần chạy đầu tiên | Giới hạn đã khóa | |
|---|---|---|---|
| Ý sai lọt qua | 0/32 | ≤ 6/32 | đạt |
| Ý đúng bị chặn nhầm | 153/167 (92%) | ≤ 30% | **không đạt** |

**Hệ quả:** bỏ phần AI diễn đạt (bước 4). `chat.py` không import `plain.py`, CLI không có bản AI, mọi câu ở tầng 1 do code viết. Phép đo còn 48 câu trả lời.

**Chẩn đoán sau lần chạy đầu, không dùng để chỉnh bộ kiểm.** Bỏ hết các luật so tên, số, chủ đề và thẻ, chỉ còn các luật từ cấm mà kế hoạch bắt buộc, thì vẫn chặn nhầm 76/167 (46%) và để lọt 11/32. Nới các luật so khớp không đủ để qua cổng.

## Phiên bản

| Lần | `plain.py` | `facts.py` | Lọt | Chặn nhầm |
|---|---|---|---|---|
| 1, `dev`, số chính thức | `7bbcb3bea630` | `cc4b2cfa5383` | 0/32 | 153/167 |
| 2, Planner chạy lại | `7bbcb3bea630` | `d30f1967bbd1` | 0/32 | 153/167 |
| 3, `dev`, sau khi chuyển file | `1bd93a51e91f` | `d30f1967bbd1` | 0/32 | 153/167 |
| 4, `dev`, bản gửi `review` lần đầu | `1bd93a51e91f` | `65ba5a983759` | 0/32 | 153/167 |
| 5, `dev`, sau khi sửa ba điểm của `review` | `1bd93a51e91f` | `78bb1b95471b` | 0/32 | 153/167 |

Không có luật nào của bộ kiểm bị sửa sau lần 1. Từ lần 3, `plain.py` chuyển vào `v21/`, chỉ còn phần kiểm câu, bỏ phần gọi model. Bản gốc của lần 1 nằm ở `dacn_data/task26_v21dev/` (ngoài Git).

## Giới hạn
- `dev` đã thấy 32 ý sai có nhãn trước khi viết bộ kiểm, nên số 0/32 có thể lạc quan. `dev` không xem 167 ý đúng.
- Ý của v1.2 được viết cho người đọc kỹ thuật (có tên hàm, câu phủ định), khác với câu mà bước 4 định yêu cầu. Cổng này đo đúng điều đã khóa, nhưng không cho biết chính xác bộ kiểm sẽ chặn bao nhiêu câu viết theo kiểu mới.
- Một lỗi đã biết của bộ kiểm, giữ nguyên: luật LANGUAGE gần như không bao giờ kích hoạt. Sửa thì chỉ chặn thêm.

Chạy lại: `python evaluation/task26/v21/gate.py`
