# TASK 13 — báo cáo (đang làm)

## 13A-2. `absence-rules-v1.2`

Engineering: xong, đang chờ review lần 2. Research: không áp dụng. Đây là sửa verifier, không có đánh giá mới.

Nguyên nhân gốc: `_in_scope` của v1.1 chỉ coi claim là tên module khi claim kết thúc bằng `.dll` hoặc trùng nguyên tên đã khai báo. Các dạng `kernel32`, `x.exe`, `dll\API` vì vậy bị xét như tên API, và có thể được chấp nhận trong phạm vi một DLL khác.

Quy tắc v1.2, xem thêm docs/CONTRACTS.md:
- Tên có đuôi module được so nguyên tên.
- Tên không đuôi trùng gốc tên của module đã khai báo thì bị bác.
- Dạng qualified (`\ / ! ::`, và `module.API`) cần phạm vi phủ đúng module đó. Dạng mơ hồ bị loại `UNPARSEABLE`.
- Bảng bị cắt thì loại `TABLE_TRUNCATED`.

Lệch so với câu "hành vi với tên API thuần không đổi": khi bảng import bị cắt, tên API thuần cũng bị loại. Planner đã chấp nhận điểm này vì nó chặt hơn (fail-closed). Như vậy câu đó chỉ đúng khi bảng import đầy đủ.

Test: tests/test_task13a_absence.py. Mọi case trong nhóm "đổi kết quả" đều fail trên version trước đó: v1.1 cho đợt đầu, 88a625d cho đợt sửa sau review. Các case đối chứng được tách riêng và có ghi rõ.

Chẩn đoán DEV (chỉ đọc trace `D:\dacn_task11\runs`; trace không bị sửa và TASK 11 không được chấm lại chính thức):

| Artifact | Báo cáo có kiểm absence | Claim có cấu trúc | Chấm lại được | v1.1 tái hiện trace | Chấp nhận v1.1 → v1.2 | Claim đổi kết quả so với v1.1 |
|---|---|---|---|---|---|---|
| `absence_v12_diag.json` (88a625d) | 259 | 61 | 31 | 31/31 | 11 → 10 | 3 |
| `absence_v12_diag_r2.json` (sau review) | 259 | 61 | 31 | 31/31 | 11 → 10 | 6 |

- Chỉ 1 claim đổi từ chấp nhận sang loại: `kernel32.dll\CreateRemoteThread` ở E1-042 seed 7, phạm vi VCRUNTIME140.dll. Các claim đổi còn lại chỉ đổi lý do loại, từ OUT_OF_SCOPE sang UNPARSEABLE; cả hai version đều loại.
- 30 claim không chấm lại được, vì chúng bị loại trước bước xét phạm vi (UNKNOWN_SCOPE_REF, SCOPE_NOT_EXHAUSTED). v1.2 không đổi các claim này.
- Số liệu này khác con số 220 claim / 262 báo cáo / 12 chấp nhận ghi trong plan. Con số 220 có lẽ gộp cả 198 câu absence dạng văn tự do, mà v1.2 không chấm.
