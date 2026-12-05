# TASK 13A-1 Bậc 1a: đề xuất giới hạn RAM trong D6 (CHƯA implement, chờ Owner duyệt)

Engineering: chỉ có đo và đề xuất, chưa sửa code D6. Research: không áp dụng.

## Đã đo gì

Script `evaluation/task13/ram_measure.py` cho ra `ram_measure.json`. Mỗi lần chạy tool, script hỏi Job Object của D6 ngay trước khi dọn Job:
- `PeakJobMemoryUsed`: đỉnh của cả nhóm tiến trình;
- `PeakProcessMemoryUsed`: đỉnh của tiến trình lớn nhất;
- tổng số tiến trình từng có trong Job.

Đây là con số mà `JOB_OBJECT_LIMIT_JOB_MEMORY` sẽ áp vào (bộ nhớ committed, private).

Dữ liệu: DEV, mỗi file chạy 1 lần, tuần tự, qua đường `fast_triage` (Node B, detector, 5 công cụ T0). File chỉ được đọc, không bao giờ chạy.
- 19 file PE lành tính trong System32, từ 1 KiB đến 8 MiB, rải theo kích thước và gồm 4 file lớn nhất ≤ 8 MiB.
- 6 file bất thường tự tạo từ một file lành tính, để trong thư mục tạm, không commit: đệm overlay số 0 đến 8 MiB; đệm overlay ngẫu nhiên đến 8 MiB; cắt còn một nửa; chỉ còn header; `SizeOfImage` vượt xa EOF; "MZ" + 8 MiB ngẫu nhiên. File cuối bị Node B ghi là PE MALFORMED nên không công cụ nào chạy.

Máy đo: Windows 11, 16 CPU logic, 32 GiB RAM, Python 3.12 (python gốc, máy này không có `.venv`).

| Công cụ (adapter) | Số lần chạy | Đỉnh cả Job: trung vị / p90 / max (MiB) | Số tiến trình trong Job | Thời gian max |
|---|---|---|---|---|
| detector (`d5_adapter.py`) | 24 | 1097 / 1144 / 1147 | 3 | 2,3 s |
| structure (`structure_adapter.py`) | 24 | 1060 / 1144 / 1147 | 3 | 2,0 s |
| imports (`imports_table_adapter.py`) | 24 | 30 / 114 / 117 | 3 | 0,3 s |
| evidence (strings, signature, version, location) | 96 | 87 / 87 / 94 | 3–4 | 1,2 s |

Nhận xét:
- Với detector và structure, khoảng 1,06–1,10 GiB là phần cố định, có cả với file 1 KiB. Phần tăng theo nội dung file chỉ khoảng 50 MiB ở 8 MiB.
- Nguyên nhân của phần cố định CHƯA được xác minh. Giả thuyết: bộ nhớ commit lúc nạp thư viện native (LightGBM/numpy với vùng đệm theo số luồng, hoặc LIEF). Nếu giả thuyết đúng, con số này sẽ thay đổi theo số CPU của máy.
- File bất thường ≤ 8 MiB không vượt file lành tính lớn nhất (max 1147 MiB).
- Mọi lần chạy đều SUCCESS. Không có timeout và không có lỗi.

## Tiến trình con và Job (đã kiểm)

- Trong lúc chạy, Job được hỏi danh sách PID liên tục (JobObjectBasicProcessIdList). Mỗi lần chạy tool, Job chứa: tiến trình gated worker (`python.exe`), tiến trình adapter (`python.exe`) và `conhost.exe`. Công cụ chữ ký có thêm `powershell.exe`. Mọi tiến trình con đều nằm trong Job.
- Cờ `JOB_OBJECT_LIMIT_BREAKAWAY_OK` và `SILENT_BREAKAWAY_OK` đều bằng 0 ở mọi lần chạy. Code `WindowsJob` chỉ đặt `KILL_ON_JOB_CLOSE`.
- Launcher venv không bao giờ chạy trong D6: cả worker (`execution_control.py`) lẫn lệnh adapter (`dacn/investigation.py`) đều dùng `sys._base_executable`. Mình CHƯA chạy thử dưới một venv thật, vì máy này không có `.venv`. Cần chạy lại phép đo này dưới venv trước khi bật giới hạn.

## Đề xuất

1. Bật `JOB_OBJECT_LIMIT_JOB_MEMORY` (cờ 0x200) trên `WindowsJob` có sẵn, mức chung **2048 MiB** cho mọi công cụ. Mức này bằng khoảng 1,8 lần đỉnh lớn nhất đã đo (1147 MiB), tức còn khoảng 900 MiB biên cho máy nhiều CPU hơn và cho phần tăng theo nội dung file.
   - Phương án chặt hơn để Owner chọn: chia theo công cụ, detector và structure 2048 MiB, còn imports và evidence 512 MiB (khoảng 4–5 lần đỉnh đã đo). Chặt hơn nhưng phải truyền giới hạn qua ExecutionControl, tức đổi chữ ký hàm trong D6.
   - Không đề xuất thêm giới hạn riêng từng tiến trình (`PROCESS_MEMORY`). Giới hạn cả Job đã bao trùm, vì một tiến trình không thể vượt tổng của Job.
2. Khi vượt giới hạn, Windows làm cho lệnh cấp phát thất bại; Windows không kill tiến trình. Adapter sẽ thoát với mã khác 0, nên D6 ghi FAILED/`PROVIDER_FAILED` và D7 không commit gì. Đề xuất ghi lý do riêng `MEMORY_LIMIT` khi đỉnh của Job chạm giới hạn (đọc `PeakJobMemoryUsed` lúc dọn Job), để người đọc phân biệt được với lỗi khác.
3. Đổi hành vi D6 nên cần version: ví dụ `execution-control-v1.1`, ghi vào docs/CONTRACTS.md. Schema tool và D4 không đổi.

## Cách test (khi được duyệt)

- Tool giả chạy trong Job tạo một tiến trình con và cấp phát quá giới hạn. Kết quả phải là: cả cây tiến trình kết thúc, `active_count() == 0` sau khi dọn, D6 ghi FAILED với lý do `MEMORY_LIMIT`, Node C không có evidence mới.
- Tool giả cấp phát dưới giới hạn vẫn SUCCESS (kiểm không chặn nhầm).
- Chạy lại `ram_measure.py` với giới hạn đã bật trên cùng 25 file: mọi lần chạy SUCCESS và kết quả giống hệt lần không giới hạn (so SHA của output).
- Chạy lại dưới `.venv` thật, và nếu có thể trên một máy ít CPU và một máy nhiều CPU hơn.
- Full suite.

## Rủi ro

- Phần cố định khoảng 1,1 GiB phụ thuộc máy và chưa rõ nguyên nhân. Trên máy nhiều CPU hơn, mức 2048 MiB có thể làm detector hỏng hàng loạt. Cách giảm rủi ro là đo lại trên máy đích trước khi bật; mọi lỗi đều fail-closed (FAILED, không commit).
- Thất bại cấp phát trong code native (LIEF, LightGBM) có thể làm tiến trình crash thay vì báo lỗi gọn. Kết quả vẫn là FAILED, nhưng thông báo lỗi kém rõ.
- Giới hạn bộ nhớ không phải sandbox. Không được mô tả nó là cô lập.
- Mẫu đo nhỏ (25 file, 1 lần, toàn file lành tính hoặc tự tạo). Malware raw PE vẫn BLOCKED, nên chưa đo được file độc thật.
