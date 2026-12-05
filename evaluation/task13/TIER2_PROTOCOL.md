# TASK 13A Bậc 2, điều kiện 4: so sánh FNR theo kích thước file (đăng ký trước)

File này được commit TRƯỚC khi chạy. Đây là chẩn đoán DEV trên chính dữ liệu đã dùng để báo cáo detector (EMBER2018 test), không phải đánh giá độc lập. Kết quả không tự cho phép nâng giới hạn 8 MiB; Bậc 2 không được implement nếu chưa có quyết định riêng của Owner.

## Tiêu chí (chép nguyên từ Owner duyệt, không đổi sau khi thấy kết quả)

- Dữ liệu: EMBER2018 test, dạng feature record (track `FEATURE_RECORD_REPLAY`). Model và ngưỡng đã khóa theo manifest. Chỉ dùng bản ghi có nhãn (`label` 0 hoặc 1); bản ghi `label = -1` bị bỏ và được đếm riêng.
- Kích thước file lấy từ trường `general.size` của bản ghi EMBER (kích thước file gốc, tính bằng byte).
- Hai nhóm, với 1 MiB = 1024·1024 byte:
  - nhóm ≤ 8 MiB: `size` ≤ 8 388 608, nên file đúng 8 MiB thuộc nhóm này (khớp cổng sản phẩm: file đúng 8 MiB vẫn được phân tích);
  - nhóm 8–32 MiB: 8 388 608 < `size` ≤ 33 554 432.
  - Mẫu độc hại lớn hơn 32 MiB, thiếu `size`, hoặc bị `feature_record` từ chối không thuộc nhóm nào; mỗi loại được đếm riêng.
- FNR của một nhóm = số mẫu độc hại có raw score < ngưỡng, chia cho tổng số mẫu độc hại của nhóm. Chỉ dùng mẫu độc hại.
- Đạt (PASS) khi cận trên 95 % Wilson (z = 1,96, hai phía) của FNR(8–32 MiB) ≤ FNR(≤ 8 MiB) + 2 điểm phần trăm. Vế phải dùng ước lượng điểm.
- Cần ít nhất 300 mẫu độc hại trong nhóm 8–32 MiB; thiếu thì kết quả là `INSUFFICIENT_DATA`, không xét tiêu chí.
- Chỉ chạy MỘT lần. Không thử ngưỡng khác, nhóm khác hay tập con khác. Mọi kết quả (PASS, FAIL hay INSUFFICIENT_DATA) đều được giữ nguyên.

## Cách chạy

- Script: `evaluation/task13/tier2_fnr.py`. Mỗi bản ghi đi đúng các bước của `record_predict_adapter.py`: `stage_bytes`, `parse_bytes`, `process_raw_record`, rồi `booster.predict` trên một dòng.
- Kết quả: `evaluation/task13/tier2_fnr_result.json`, ghi đủ mẫu số và các số bị loại. Script từ chối chạy nếu file kết quả đã tồn tại.

## Định danh (trước khi chạy)

| Thành phần | SHA-256 |
|---|---|
| Model `model_lightgbm.txt` (khớp manifest) | 5db192ec1bda850d0e1873af705b57d05aad414aa35e8520c8315ece1c509609 |
| Ngưỡng khóa (`primary_threshold`) | 0.8321860386013389 |
| Dataset `D:/datasets/ember2018-v2/test_features.jsonl` | 8225d87aa4d2ec1c65583dc415c9058a126be9dc0e9292f59b779106f0da6ac9 |
| Script `tier2_fnr.py` (bản commit cùng file này, đuôi dòng LF) | cb7b5b33835af4d16d3a1d61d8b5729c62dc806abd60eea386287dc7357bea33 |
