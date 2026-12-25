# Kiểm chứng độc lập kết quả 4B trên DEV-B

Dùng khi viết `REPORT.md`. Không có điểm nào ở đây thay điểm chính thức.

## Tính lại (`recompute.py`)
- Dựng lại kết cục từ `audit`, không import `score.py` hay `sim.py`: 660 dòng, 0 lệch với bộ chấm.
- Với lượt `forced_end`, script lấy `status` và `files` từ bản ghi lượt. Review tự dựng lại cả 94 lượt đó từ `audit`: 0 lệch.
- Giới hạn: cả hai cách đều tin `audit` do `sim.py` ghi.

## Nhãn lỗi
- Review gán nhãn mù 30/296 dòng trượt: khớp 26/30 (87%, Cohen kappa 0,83).
- 3 trong 4 chỗ lệch là ở B3, nơi một trace thường có nhiều nguyên nhân. Người gán cả hai bên đều là session AI.

## Trần của quy trình cố định (`ceiling.py`, chẩn đoán sau khi đã thấy kết quả)
- 9/60 ca **không có bản hiểu câu trung thực nào** giúp quy trình đạt: S03-01, S03-02, S03-05, S04-03, S05-03, S08-01, S08-05, S08-06, S09-06.
- "Trung thực" nghĩa là không thêm điều người dùng không nói. Review dò ngẫu nhiên: S05-03 và S08-06 không có bản nào đạt; vài ca còn lại chỉ đạt khi thêm thông tin người dùng không nói.
- Bản hiểu câu viết tay chỉ áp cho câu mở lượt. Câu đáp khi hỏi lại vẫn do `b1.py` phân tích.

## Lỗi có phần do code
- Bộ lọc trích dẫn (mục 12.9) có thể **đảo ngược** phần loại trừ. Ở B-S03-03 và B-S03-06, model trích "file ảnh, file Word" thay vì "file ảnh với file Word", nên code xóa phần loại trừ nhưng giữ loại file bị loại. Một số nhãn `UNDERSTAND_NEGATION` vì vậy là lỗi của cả model lẫn code. Quá ít để đổi kết quả G2.

## Thăm dò (`fallback.py`)
- "Luật trước, SLM khi luật bí" chọn sau khi đã thấy DEV-B: B2 dự phòng cho 58,3% so với 53,3% (chênh 5,0; khoảng tin cậy 95% từ 0,0 đến 11,7). Chỉ là giả thuyết, cần câu mới để kiểm.
- Ở 21/28 ca luật sai, luật không có dấu hiệu "bí" nào để biết mà gọi SLM.

# Kiểm chứng độc lập kết quả 9B trên DEV-B (chạy sau khi 4B trượt)

- `recompute.py` với `dev_b_4b` đổi thành `dev_b_9b`: 660 dòng (120 dòng luật và nút, 540 dòng 9B), 0 trùng, 0 lệch với bộ chấm. Các điểm cổng khớp; khoảng tin cậy lệch tối đa khoảng 1 điểm do khác seed bootstrap.
- `fallback.py` trên 9B: "luật trước, SLM khi luật bí" với B2 cho 56,7% so với 53,3% (chênh 3,3; khoảng tin cậy 95% từ -3,3 đến 10,0). Với 4B là +5,0 [0,0; 11,7]. Giả thuyết này **không** mạnh lên khi đổi sang model lớn hơn.
- S04 (quên tên hoặc nơi lưu) là nhóm duy nhất mà cả 6 lượt SLM (3 nhánh × 2 model) đều hơn luật: từ 22,2 đến 55,6 điểm, trong khi luật được 0/6 ca. Nhóm chỉ có 6 ca và được chọn ra sau khi thấy kết quả, nên đây là mô tả, không phải kết luận.
- H so với B1 ở PLAN: 4B +7,0, 9B +9,7 [-6,9; 27,8]. Chưa chắc chắn, và kèm giảm ở ngoài PLAN (9B -21,3 [-38,9; -3,7]).
