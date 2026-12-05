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

## 13A-1 Bậc 1a: giới hạn RAM trong D6 (`execution-control-v1.1`)

Engineering: xong, đang chờ review. Research: không áp dụng; mọi số đo là DEV.

Bước 1: xác minh nguyên nhân phần cố định khoảng 1,1 GiB.
- Đặt `OPENBLAS_NUM_THREADS`, `OMP_NUM_THREADS`, `MKL_NUM_THREADS` = 1 trong `clean_environment`. Đây là chỗ duy nhất dựng môi trường cho mọi adapter, nên biến có hiệu lực trước khi thư viện native nạp và không ảnh hưởng tiến trình cha.
- Đỉnh RAM cả Job, max trên 25 file:

| Công cụ | Trước (`ram_measure.json`) | Sau (`ram_measure_v11.json`, giới hạn đang bật) |
|---|---|---|
| detector | 1147 MiB | 182 MiB |
| structure | 1147 MiB | 182 MiB |
| imports | 117 MiB | 117 MiB |
| evidence | 94 MiB | 95 MiB |

- Kết luận: phần cố định đến từ vùng đệm của thread pool native.
- Điều kiện giữ thiết lập đã đạt (`threads_equivalence.py` → `threads_equivalence.json`, verdict `IDENTICAL`):
  - detector: stdout giống hệt từng byte trên 19/19 file DEV;
  - structure: giống hệt trên 19/19 file DEV;
  - FEATURE_RECORD_REPLAY: 1000/1000 bản ghi EMBER test (mỗi dòng thứ 200), raw score giống hệt so bằng `float.hex`. Model và ngưỡng khóa theo manifest. 30 bản ghi đầu còn chạy qua `record_predict_adapter.py` thật ở cả hai môi trường, giống hệt từng byte.
  - Biến chưa xác định: chưa tách xem biến nào trong ba biến gây ra mức giảm.

Bước 2–3:
- `JOB_OBJECT_LIMIT_JOB_MEMORY` = 640 MiB, tức 2 × 303 MiB (đỉnh trên bộ ca xấu nhất) làm tròn lên bội số của 128 MiB. Bản đầu của 1a đặt 384 MiB, chỉ dựa trên file thường; mức này đã được sửa sau review M1, xem bên dưới.
- Completion port được gắn trước khi tiến trình nào vào Job. D6 kiểm port trong vòng chờ và một lần nữa lúc dọn: nếu đã chạm giới hạn thì dừng cả Job và ghi `FAILED`/`MEMORY_LIMIT`.
- `prepare_t0` nay ghi mã lỗi của tool vào `error` (trước đây là `None` với tool chạy xong nhưng FAILED). Dashboard có câu riêng: "Hệ thống chưa quét xong file này vì bước kiểm tra cần nhiều bộ nhớ hơn mức cho phép."

Bước 4, test (`tests/test_task13a_memory.py`, 6 test). 5 test fail trên c7c1bb6 (chạy trong worktree tạm); test đối chứng pass ở cả hai.
- Tiến trình cháu ngốn RAM, bắt `MemoryError` rồi ngủ: cả cây (tool, con, cháu) bị dừng trong vài giây, không còn tiến trình mồ côi.
- Tiến trình chính ngốn RAM nhưng vẫn thoát mã 0: vẫn ra `FAILED`/`MEMORY_LIMIT`.
- Đối chứng: cấp phát 50 MiB dưới giới hạn vẫn SUCCESS.
- Job có cờ JOB_MEMORY và không có cờ breakaway; môi trường analyzer có 3 biến luồng.
- End-to-end với detector thật và giới hạn 100 MiB: kết quả `DETECTOR_FAILED`, dashboard "Lỗi quét", không có evidence detector trong case.
- Analyzer thật trên 19 file DEV và 6 file bất thường, giới hạn đang bật: mọi lần chạy SUCCESS (`ram_measure_v11.json`).

Thời gian: sau khi cố định số luồng, detector và structure nhanh hơn, không chậm đi (bảng ở mục "Thời gian detector và structure" bên dưới).

Ghi nhận từ review 1a (PASS, không chặn):
- M1: mức 384 MiB được đặt theo file System32 thường (đỉnh 182 MiB). Trên file 8 MiB nhiều chuỗi, đỉnh lên tới 303 MiB, tức 79 % giới hạn, nên biên không phải 2 lần. **Đã sửa:**
  - đo lại trên bộ ca xấu nhất ≤ 8 MiB (`ram_measure.py --worst`), đặt giới hạn tạm 4 GiB, ra `ram_measure_worst.json`; bộ này gồm cả 25 file cũ;
  - đặt lại mức là 640 MiB;
  - chạy lại ở mức 640 MiB, ra `ram_measure_worst_640.json`: mọi kết quả trùng với lần chạy 4 GiB, không có lần nào `MEMORY_LIMIT`.

  Bộ ca xấu nhất, tự tạo từ notepad.exe và chỉ cho phân tích, không bao giờ chạy. Số trong ngoặc là đỉnh RAM cả Job lớn nhất trong các tool chạy trên file đó:
  - 4 file đệm đến 8 MiB nhiều chuỗi: chuỗi ngắn "abcde\0" (303 MiB), URL (263 MiB), ASCII ngẫu nhiên (252 MiB), một chuỗi dài (252 MiB);
  - file entropy cao 8 MiB và file khai `SizeOfImage` vượt EOF: có sẵn từ bộ cũ;
  - `NumberOfSections` = 65535: LIEF chỉ đọc 1000 section đầu, đó là mức tối đa parser cho phép (273 MiB);
  - bảng import 100 DLL × 1000 hàm = 100 000 import: LIEF đọc đủ, detector 163 MiB. `imports_table_adapter` từ chối do vượt ngân sách số mục, ra FAILED, đúng thiết kế fail-closed;
  - resource lồng sâu 3000 tầng: LIEF đọc được (134 MiB). Ở 20 000 tầng, LIEF làm tiến trình detector crash. Kết quả là FAILED (fail-closed, "Lỗi quét") ở 103 MiB, không liên quan giới hạn RAM.

  | Công cụ | Đỉnh lớn nhất (MiB), giới hạn 4 GiB |
  |---|---|
  | detector | 303 |
  | structure | 303 |
  | imports | 208 |
  | evidence | 189 |
- L1: Windows không bảo đảm thông báo qua completion port sẽ tới. **Đã sửa một phần:** khi tool thoát mã khác 0, D6 đọc `PeakJobMemoryUsed`; nếu đỉnh nằm trong khoảng 8 MiB dưới giới hạn thì vẫn ghi `MEMORY_LIMIT`. Có test giả lập mất thông báo, và test đối chứng cho lỗi thường vẫn ra `PROVIDER_FAILED`. Hạn chế còn lại: nếu mất thông báo, tool nuốt lỗi rồi thoát mã 0, và đỉnh còn xa giới hạn, D6 có thể ghi SUCCESS.

**Mức 640 MiB là TẠM.** Mới đo trên một máy (16 CPU logic, Python gốc, không có venv). Ở 13B phải đo lại trên máy sạch và trong venv thật trước khi coi là cố định. *(Cập nhật 2026-12-06: đã đo lại ở 13B; Owner duyệt 640 MiB là mức chính thức, xem `docs/CONTRACTS.md`.)*

## Thời gian detector và structure trước và sau khi cố định số luồng = 1 (19 file DEV, DEV)

Số liệu lấy từ `ram_measure.json` (trước) và `ram_measure_v11.json` (sau, giới hạn RAM đang bật). Mỗi file chạy 1 lần, thời gian tính cả lần khởi động D6.

| Công cụ | Trước: trung vị / max | Sau: trung vị / max |
|---|---|---|
| detector | 1,88 / 2,20 s | 1,33 / 1,69 s |
| structure | 1,62 / 1,98 s | 1,19 / 1,52 s |

Sau khi cố định số luồng, cả hai công cụ nhanh hơn. Thời gian tối đa còn rất xa timeout (detector 120 s, structure 30 s).

## Bậc 2, điều kiện 4: FNR theo kích thước (đăng ký trước, chạy một lần)

- Protocol và script được commit ở 3e76725 TRƯỚC khi chạy. Kết quả ở `tier2_fnr_result.json`.
- Đây là chẩn đoán DEV, track FEATURE_RECORD_REPLAY, chạy trên EMBER2018 test, tức chính dữ liệu đã dùng để báo cáo detector.

| Nhóm | Mẫu độc hại | Bỏ sót (FN) | FNR | Cận trên 95 % Wilson |
|---|---|---|---|---|
| ≤ 8 MiB | 99 794 | 8 214 | 8,23 % | 8,40 % |
| 8–32 MiB | 200 | 73 | 36,5 % | 43,4 % |

- Tổng có 200 000 bản ghi có nhãn (100 000 độc hại). Không bỏ bản ghi nào vì thiếu kích thước hay bị từ chối. Có 6 mẫu độc hại > 32 MiB, không thuộc nhóm nào.
- **Kết luận chính thức theo protocol: `INSUFFICIENT_DATA`.** Nhóm 8–32 MiB chỉ có 200 mẫu độc hại, dưới mức tối thiểu 300 nên tiêu chí không được xét.
- Mô tả, không phải kết luận theo protocol: trên 200 mẫu này, FNR ở nhóm 8–32 MiB cao hơn nhóm ≤ 8 MiB khoảng 4 lần. Dữ liệu hiện có không ủng hộ việc nâng giới hạn 8 MiB.

**Bậc 2: NOT_PURSUED** (Planner, 2026-12-05, theo plan đã duyệt).
- Lý do: điều kiện 4 ra INSUFFICIENT_DATA (200 < 300 mẫu độc hại), mà thiếu một điều kiện thì dừng ở Bậc 1.
- Điều kiện 2 và 3 không đo nữa. Không có kiểm định nào thêm.
- Giới hạn 8 MiB giữ nguyên.
