# TASK 13 — báo cáo (đang làm)

## 13A-2. `absence-rules-v1.2`

Engineering: xong, đang chờ review lần 2. Research: không áp dụng. Đây là sửa verifier, không có đánh giá mới.

Nguyên nhân gốc: `_in_scope` của v1.1 chỉ coi claim là tên module khi claim kết thúc bằng `.dll` hoặc trùng nguyên tên đã khai báo. Các dạng `kernel32`, `x.exe`, `dll\API` vì vậy bị xét như tên API, và có thể được chấp nhận trong phạm vi một DLL khác.

Quy tắc v1.2, xem thêm docs/CONTRACTS.md:
- Tên có đuôi module được so nguyên tên.
- Tên không đuôi trùng gốc tên của module đã khai báo thì bị bác.
- Claim phải khớp ngữ pháp allowlist: API hoặc tiền tố API, có thể có một `*` ở cuối; tên module; `module` + `! \ ::` + API; hoặc `module.API`. Dạng qualified cần phạm vi phủ đúng module đó. Mọi chuỗi khác là `UNPARSEABLE`. Riêng dạng `x*`: v1.1 so `startswith("x*")` nên không bao giờ khớp, và claim luôn được chấp nhận. Đây là lỗi thật. Ở v1.2, `*` được bỏ đi rồi kiểm như tiền tố. Trong dữ liệu TASK 11 có 0 claim chứa `*`.
- Bảng bị cắt thì loại `TABLE_TRUNCATED`.

Mỗi phần tên (module hoặc API) phải có ít nhất một chữ cái hoặc chữ số; vì vậy `---` và `__` là `UNPARSEABLE` (review Low của 3c905ad).

Giới hạn đã biết, cố ý không sửa (Planner duyệt): tên module có ký tự ngoài `[a-z0-9_-.]`, ví dụ `libstdc++-6.dll`, bị loại `UNPARSEABLE`. Loại nhầm là hướng an toàn (fail-closed), và tên module như vậy rất hiếm.

Lệch so với câu "hành vi với tên API thuần không đổi": khi bảng import bị cắt, tên API thuần cũng bị loại. Planner đã chấp nhận điểm này vì nó chặt hơn (fail-closed). Như vậy câu đó chỉ đúng khi bảng import đầy đủ.

Test: tests/test_task13a_absence.py. Mọi case trong nhóm "đổi kết quả" đều fail trên version trước đó: v1.1 cho đợt đầu, 88a625d cho đợt sửa sau review. Các case đối chứng được tách riêng và có ghi rõ.

Chẩn đoán DEV (chỉ đọc trace `D:\dacn_task11\runs`; trace không bị sửa và TASK 11 không được chấm lại chính thức):

| Artifact | Báo cáo có kiểm absence | Claim có cấu trúc | Chấm lại được | v1.1 tái hiện trace | Chấp nhận v1.1 → v1.2 | Claim đổi kết quả so với v1.1 |
|---|---|---|---|---|---|---|
| `absence_v12_diag.json` (88a625d) | 259 | 61 | 31 | 31/31 | 11 → 10 | 3 |
| `absence_v12_diag_r2.json` (sau review) | 259 | 61 | 31 | 31/31 | 11 → 10 | 6 |
| `absence_v12_diag_r3.json` (ngữ pháp allowlist) | 259 | 61 | 31 | 31/31 | 11 → 10 | 6 (giống r2) |

- Chỉ 1 claim đổi từ chấp nhận sang loại: `kernel32.dll\CreateRemoteThread` ở E1-042 seed 7, phạm vi VCRUNTIME140.dll. Các claim đổi còn lại chỉ đổi lý do loại, từ OUT_OF_SCOPE sang UNPARSEABLE; cả hai version đều loại.
- 30 claim không chấm lại được, vì chúng bị loại trước bước xét phạm vi (UNKNOWN_SCOPE_REF, SCOPE_NOT_EXHAUSTED). v1.2 không đổi các claim này.
- Số liệu này khác con số 220 claim / 262 báo cáo / 12 chấp nhận ghi trong plan. Con số 220 có lẽ gộp cả 198 câu absence dạng văn tự do, mà v1.2 không chấm.

## 13A-1 Bậc 1b và 1c. Đọc có giới hạn và trạng thái cho file trên 8 MiB

Engineering: xong, đang chờ review. Research: không áp dụng. Không giới hạn nào được tăng; Agent vẫn chỉ điều tra file tối đa 8 MiB.

Bậc 1b:
- `pe_extractor.extract_from_file(path, max_bytes=...)` kiểm kích thước bằng `fstat` rồi chỉ đọc tối đa `max_bytes + 1` byte. File lớn hơn giới hạn nhận trạng thái `TOO_LARGE` và không được phân tích.
- `d5_adapter` truyền giới hạn 8 MiB, nên detector trong sản phẩm không còn đọc cả file vào RAM. Các script research vẫn giữ mặc định cũ.
- `dacn/application.py::investigate_real` (đường legacy) có thêm cổng 8 MiB, đặt sau Node B và trước detector.

Bậc 1c:
- `prepare_t0` chạy Node B trước, kiểm format trước (file không phải PE giữ đúng kết quả "chỉ nhận PE", review Low), rồi xét cổng 8 MiB dựa trên kích thước Node B ghi lại. Nếu không có kích thước thì coi là quá lớn (fail-closed).
- File ≤ 8 MiB đi tiếp đúng như cũ. Test biên: file đúng 8 MiB vẫn qua cổng.
- File > 8 MiB nhận kết quả `NOT_ANALYZED_TOO_LARGE`, không có lỗi, không có hành động đề xuất, không tạo yêu cầu chặn.
- `--fast` dùng `triage-policy-v1.1`. Luồng v5.2 chỉ ghi scan record.
- Dashboard thêm trạng thái "Chưa phân tích: file lớn hơn 8 MiB" (badge xám viền đứt, kèm chip lọc). Nút AI bị khóa, kèm câu lý do Owner đã duyệt; nếu vẫn gửi yêu cầu thì API trả 409 `FILE_TOO_LARGE`.

Thay đổi hành vi so với TASK 12:
- Trước đây file > 8 MiB thành `SCAN_ERROR`, không có case. Nay file có case và SHA-256.
- Lệnh `investigate --case-id` trên một case lớn cũng bị từ chối theo cùng cổng này.

Test: tests/test_task13a_large.py (10 test). Hai test cũ trong tests/test_task12_fast.py và tests/test_task12_web.py được cập nhật theo version `v1.1` và khóa `counts` mới.
