# Contract sản phẩm (freeze TASK 10, 2026-12-01)

Kể từ TASK 10, mỗi luồng sản phẩm chỉ có **một** contract mặc định. Code của các contract cũ được giữ nguyên để tái lập kết quả cũ, không xóa.

| Luồng | Contract sản phẩm | Lệnh |
|---|---|---|
| Quét / giám sát / điều tra tự động | `investigation-v5.2` (`V52_CONFIG = investigation-v5.2-config-4`, action-policy-v2.1) | `scan`, `watch`, `investigate --agent-mode v5` |
| Quét nhanh, opt-in (TASK 12, Owner duyệt 2026-12-05) | `triage-policy-v1` sau T0 (TASK 13A-1: `triage-policy-v1.1`), chưa gọi Agent; không dùng scan cache, không tự tạo yêu cầu chặn | `scan --fast`, `watch --fast` |
| Hỏi đáp về một case | `investigation-v4.3` (query có chỉ mục + final hai bước) | `investigate --agent-mode v4.3` |

`triage-policy-v1` không thay `action-policy-v2.1`; mặc định của `scan` và `watch` vẫn là v5.2. Scan record có thêm `scan_mode` và `policy`; record không có `scan_mode` là của luồng v5.2.

Mode **legacy** (chỉ opt-in, in cảnh báo `dacn warning: ... LEGACY` ra stderr khi chạy Agent): `v1`, `multistep`, `multistep-repair`. `--no-agent` không chạy SLM nên không cảnh báo.

Mặc định `investigate`: xem `dacn/cli.py` (`--agent-mode`). Thay đổi contract phải có version mới, lý do và Owner duyệt (CLAUDE.md §5).

Cache kết quả `scan` (TASK 10) có khóa gồm SHA-256 target, model, rules/policy và contract; đổi một thành phần là cache cũ không còn khớp.

Rules `pe-structure-rules-v1.3` (RAW_PE): thời điểm phân tích không nằm trong fact; chỉ khôi phục được từ timestamp lần chạy tool ở D-layer (D1–D9).

Rules `pe-structure-rules-v1.4` (RAW_PE, TASK 15B, Planner duyệt 2026-12-12; nay là bản RAW_PE đang dùng): giống v1.3 nhưng không còn sinh fact `STR_EMBEDDED_MZ`. Lý do: đặc trưng EMBER `strings.MZ` đếm cặp byte "MZ" ở bất kỳ đâu trong file, nên khớp ngẫu nhiên khoảng 1 lần mỗi 64 KiB. Vì vậy nó không phải bằng chứng có PE nhúng. Ví dụ: `C:\Windows\System32\notepad.exe` có 7 lần, chỉ offset 0 là PE header thật. Enum `rules_version` trong schema `pe-structure-input/output-v1` được mở rộng theo kiểu thêm vào, không đổi trường nào. Khóa cache `scan` gồm version rules nên cache v1.3 tự hết hiệu lực. Kết quả đóng băng (TASK 08–13, gồm RULES arm của TASK 11) giữ v1–v1.3, không chấm lại.

Detector sản phẩm EMBER2024 (TASK 16, Owner duyệt 2026-12-13):
- **Model:** model chính thức `EMBER2024_PE.model` (sha `42520278…f419f99`, ngoài Git, khai trong `research/ember2024_detector/artifacts/model_manifest.json`). Không train lại.
- **Đặc trưng:** EMBER feature version 3 (2568 chiều), lấy từ `features.py` và `pefile_warnings.txt` chính thức của thrember ở revision `0ef753e8`. Hai file được vendor nguyên văn (Apache-2.0); mỗi lần nạp đều kiểm SHA-256, và D5 pin cả hai.
- **Contract:** thêm `static-prediction-v2` và `pe-predict-input-v2`, kiểu thêm vào. Payload v2 có `detector: "ember2024"`; extractor ghi `parser` (pefile) thay cho `lief_version`. Tool id giữ nguyên `static.pe_malware_predict`, tool version `0.2.0`, provider `dacn_lightgbm_ember2024`. D7 chỉ nhận cặp v1/v1 hoặc v2/v2. Case cũ mang v1 vẫn đọc được.
- **Chọn detector:** mặc định `ember2024`. `--detector ember2018` hoặc `DACN_DETECTOR=ember2018` chuyển về detector 2018, không xóa gì. Luồng `FEATURE_RECORD_REPLAY` luôn dùng 2018, vì bản ghi là của EMBER2018.
- **Ngưỡng:** khóa trong manifest. Thiếu ngưỡng hoặc ngưỡng không hợp lệ thì detector không chạy (fail closed). Khóa cache `scan` (`scan-cache-v3`) gồm tên detector, sha model và ngưỡng.
  - **`threshold-2024-v2` = 0.6343001279734934 (mặc định, Owner chọn 2026-12-13)**, mốc FPR 1% trên phần benign của tập test PE chính thức EMBER2024. Nguồn: HF `joyce8/EMBER2024` revision `3d23efef`, gồm Win32/Win64/Dot_Net. Đã khử trùng theo sha256, vì JSONL chính thức liệt kê mỗi file hai lần, chỉ khác trường capa `caps`. Còn 269.940 benign và 270.000 malware. Script `evaluation/task16/threshold_v2.py`, kết quả ở `evaluation/task16/threshold_v2_results.json`.
    - Mốc 1%: test TPR 0,967, FP 2699/269.940 (Win32 0,73%, Win64 1,06%, **.NET 2,47%**). run_001 (DEV): TPR 0,910, **FP 5/134**.
    - Mốc 0,1% (không chọn, ghi để đối chiếu): ngưỡng 0,95575, test TPR 0,885, FP 269/269.940. run_001 (DEV): TPR 0,734, FP 0/134.
    - **Báo nhầm kỳ vọng khoảng 1% file sạch, riêng .NET khoảng 2,5%.** Báo cáo và UI phải ghi rõ điều này. Chưa có bằng chứng Agent lọc được báo nhầm (TASK 05C: Agent bắt 0/50 lỗi của detector), nên không được nói vậy.
  - Lịch sử: `threshold-2024-dev-v1` = 0.9, status DEV, chọn trên chính run_001 của TASK 14 (0 FP/134, TPR 0,803). Đã bị thay ngày 2026-12-13.
- **Giới hạn:** score thô, không phải xác suất. Theo tác giả, model là baseline chưa tinh chỉnh. Luật cấu trúc vẫn dùng LIEF như trước; chỉ detector đổi parser.

Receipt `response-audit-live-v1` và engine `prevention-live-v1` (TASK 15C, Planner duyệt phương án B ngày 2026-12-12):
- **Nội dung:** đây là bản ghi audit của một lần cách ly file (`QUARANTINE_FILE`) hoặc khôi phục (`RESTORE_FILE`) đã làm thật trên Windows, sau khi D8 duyệt.
- **Lý do cần version mới:** case sinh ra từ `scan`/`scan --fast` ở trạng thái `READY_FOR_INVESTIGATION`, còn `_response` kiểu cũ chỉ nhận `AWAITING_APPROVAL`/`INVESTIGATING`. Receipt là audit của thao tác đã xong nên đi qua đường receipt có chữ ký (`_response_receipt`) và **không đổi lifecycle**. Node C chỉ lưu, không thực hiện gì trên OS và không cấp quyền OS.
- **Thay đổi ở Node C:** chỉ thêm version vào `RECEIPT_AUDIT_VERSIONS` và rẽ nhánh validator. Các version v2, v3 và lab-v1 giữ nguyên hành vi.
- **Validator** nằm trong `response/prevention/receipt.py`, không phụ thuộc `response/control`. Nó kiểm:
  - `approval_event` là event `d0-v1` APPROVED do `record_decision` tạo, với `authenticated_subject` lấy từ OS authenticator;
  - event khớp `case_id`, `action_id` và `approved_at_revision`;
  - `action_digest_sha256` bằng digest của `approved_action`, và `approved_action` khớp action, case, revision, `target_ref` của receipt;
  - `target_sha256` bằng SHA-256 Node B đã xác minh;
  - status phải khớp action, hoặc là `MANUAL_CHECK_REQUIRED`;
  - có danh sách tiến trình đã dừng (pid, name, create_time, kết quả), đường dẫn gốc, đường dẫn cách ly và thời điểm.
- **Ghi vào Node C:** bắt buộc có proof HMAC của D8, ký qua `ResponseAuditSigner.historical_receipt_envelope`. Payload không có proof bị từ chối. Trùng `receipt_id`/`action_id` thì không append thêm (`_receipt_duplicate`). Ngoài ra Node C kiểm case, target (`same_target_ref`) và `approved_at_revision ≤ revision`.
- **Thay đổi ở D8:** `orchestrator/trust.py::historical_receipt_envelope` chỉ thêm nhánh chọn validator theo version.
- **Mở khóa live:** chế độ cách ly thật do Owner duyệt ngày 2026-12-12 (TASK 15). Chỉ áp dụng cho `QUARANTINE_FILE`/`RESTORE_FILE`.
- **Người xác nhận** (review 15C M1):
  - Trên dashboard, approve và restore phải qua một hộp thoại native của Windows (`MessageBoxTimeoutW`, nút mặc định là No). Hộp ghi hành động, đường dẫn, tiến trình và mã xác nhận. Không trả lời trong 60 s thì coi là No, không có tác động, ghi journal `native_confirm`.
  - Trên CLI, người dùng gõ mã xác nhận.
- **Giới hạn đã biết:**
  - `LocalOsAuthenticator` chỉ biết tài khoản OS đang chạy, không xác thực lại người dùng.
  - Trên máy một người dùng, người yêu cầu và người duyệt trùng nhau.
  - Một script chạy cùng tài khoản vẫn gọi được CLI, và có thể tự động hóa hộp thoại vì cùng user không có ranh giới UIPI.
  - Nếu dashboard chạy với quyền elevated, thao tác cũng chạy với quyền đó.
  - `icacls /remove:d *S-1-1-0` khi khôi phục gỡ mọi ACE deny Everyone trên file, kể cả ACE đã có từ trước khi cách ly.
  - File có hard link bị từ chối (`HARDLINKED_TARGET`), vì ACE deny nằm trên chính file object nên sẽ áp lên mọi link. Đường dẫn ADS (`file:stream`) cũng bị từ chối.
- Lệnh `--mode live` chỉ áp dụng cho request `QUARANTINE`. Chặn chạy NTFS kiểu `BLOCK_FILE_EXECUTION` với `--mode live` vẫn bị tắt như trước.

Dashboard (TASK 12): API `dashboard-api-v1`, xem [`DASHBOARD_API_V1.md`](DASHBOARD_API_V1.md). Lớp này chỉ hiển thị, không phải contract điều tra.

Verifier `absence-rules-v1.2` (TASK 13A-2, 2026-12-05) thay `absence-rules-v1.1`. Tên module có đuôi (`.dll`, `.exe`, `.sys`, `.drv`, `.ocx`, `.cpl`) được so nguyên tên. Tên không đuôi trùng gốc tên của bất kỳ module đã khai báo nào thì bị bác (CONTRADICTED); còn lại phải qua cả cách hiểu là module lẫn cách hiểu là API như v1.1. Claim phải khớp một ngữ pháp cho phép (allowlist): tên hoặc tiền tố API (`[a-z0-9_@?$]`, có thể có đúng một `*` ở cuối, coi là dấu tiền tố); tên module có hoặc không có đuôi; `module!API`, `module\API`, `module::API`, hoặc `module.API` khi phần trước dấu chấm cuối là module đã khai báo hoặc DLL vừa truy vấn. Dạng qualified cần phạm vi phủ đúng module đó. Dấu chấm ở cuối bị bỏ. Mọi chuỗi khác là `UNPARSEABLE`, không bao giờ được chấp nhận. Bảng import bị cắt thì loại mọi claim module, mọi claim qualified và cả tên trơn (`TABLE_TRUNCATED`), vì tên trơn không tách được với gốc tên module. Vì vậy "tên API thuần giữ hành vi v1.1" chỉ đúng khi bảng import đầy đủ (Planner duyệt 2026-12-05). Contract v5.2 và v4.3 không đổi. Version này nằm trong khóa scan cache, nên cache cũ tự hết hiệu lực. Trace đã đóng băng không chấm lại.

Giới hạn 8 MiB (TASK 13A-1, Bậc 1b/1c, 2026-12-05):
- Detector đọc file có giới hạn. `d5_adapter` từ chối file trên 8 MiB trước khi đọc vào bộ nhớ.
- Đường legacy `investigate --no-agent`/`v1` có thêm cổng 8 MiB.
- Kiểm format (do Node B xác định) trước, kích thước sau. File không phải PE, dù lớn, vẫn nhận kết quả "chỉ nhận PE" như file nhỏ.
- File PE trên 8 MiB vẫn qua Node B, nên vẫn có case và SHA-256, nhưng không chạy analyzer và Agent. Kết quả có trạng thái `NOT_ANALYZED_TOO_LARGE`, dashboard hiện "Chưa phân tích: file lớn hơn 8 MiB". Trạng thái này không bao giờ là lỗi quét, cũng không bao giờ là "Chưa thấy cảnh báo".
- `--fast` dùng `triage-policy-v1.1`: thêm đúng trạng thái này, ba trạng thái cũ giữ nguyên. Luồng v5.2 chỉ ghi scan record.
- Contract v5.2 và v4.3 không đổi. Không giới hạn nào được tăng.

## 13A-1 Bậc 1a. `execution-control-v1.1` (D6, 2026-12-05, Owner duyệt)

- Mỗi lần D6 chạy một tool, cả nhóm tiến trình (gated worker, adapter, conhost và mọi tiến trình con, cháu) nằm trong một Job có `JOB_OBJECT_LIMIT_JOB_MEMORY` = **640 MiB**. Không cấp quyền breakaway.
- Khi chạm giới hạn: Windows làm lệnh cấp phát thất bại và báo qua completion port của Job. D6 dừng cả cây tiến trình và ghi receipt `FAILED`, lỗi `MEMORY_LIMIT` (wire: `memory_limit`), kể cả khi tool vẫn thoát mã 0. Không có evidence nào được commit.
- Nếu detector bị dừng vì RAM, file hiện "Lỗi quét" kèm câu dễ hiểu, không bao giờ là "Chưa thấy cảnh báo".
- Môi trường analyzer (`clean_environment`) thêm `OPENBLAS_NUM_THREADS`, `OMP_NUM_THREADS`, `MKL_NUM_THREADS` = 1.
  - Đỉnh RAM của detector giảm từ 1147 xuống 182 MiB.
  - Raw score giống hệt từng bit trên 19 file DEV và 1000 bản ghi EMBER (`evaluation/task13/threads_equivalence.json`).
- Mức 640 MiB bằng 2 lần đỉnh lớn nhất đo được (303 MiB, trên bộ ca xấu nhất ≤ 8 MiB), làm tròn lên bội số của 128 MiB. Trước review là 384 MiB, khi đó chỉ dựa trên file System32 thường (182 MiB). Lịch sử: 384 MiB (bản đầu của 1a), rồi 640 MiB, ban đầu là mức TẠM vì mới đo trên một máy DEV và chưa đo trong venv. Ở 13B đã đo lại trong venv: đỉnh 303 MiB trên host, 303,9 MiB trên máy ảo sạch chỉ có CPU (`evaluation/task13/VM_INSTALL.md`). **640 MiB nay là mức chính thức (Owner duyệt 2026-12-06).**
- Schema tool, D4 và D7 không đổi.
- Không chỉ dựa vào thông báo của completion port, vì Windows không bảo đảm thông báo sẽ tới. Khi tool thoát mã khác 0 mà `PeakJobMemoryUsed` đã nằm trong khoảng 8 MiB dưới giới hạn, D6 vẫn ghi `MEMORY_LIMIT`.
- Còn lại một hạn chế: nếu mất thông báo, tool nuốt lỗi cấp phát rồi thoát mã 0, và đỉnh bộ nhớ còn xa giới hạn (một lần cấp phát lớn bị từ chối), D6 có thể ghi SUCCESS.
- Interpreter (TASK 13B, Owner duyệt 2026-12-05, vẫn là `execution-control-v1.1` vì chưa phát hành):
  - Adapter chạy bằng `adapter_interpreter()`, tức `sys.executable` của tiến trình `dacn`. Trong venv, đó là `.venv\Scripts\python.exe`. Luôn có `-I`.
  - Venv được nhận qua `pyvenv.cfg`, không qua biến môi trường, nên `-I` vẫn chặn mọi biến `PYTHON*`. Không dùng `PYTHONPATH`, không có breakaway.
  - Gated worker vẫn là Python gốc (chỉ dùng stdlib). Lý do: launcher của venv sẽ sinh tiến trình con trước khi worker kịp được đưa vào Job. Adapter, gồm launcher venv và Python thật nó khởi chạy, được worker sinh ra từ bên trong Job, nên mọi tiến trình đều thuộc Job và chịu chung giới hạn RAM.
  - Trước thay đổi này adapter chạy bằng `sys._base_executable`, nên không thấy thư viện trong venv (CHALLENGES_TECHNICAL T10).
  - Score detector giống hệt từng bit giữa Python gốc và python của venv: 19/19 file DEV, 1000/1000 bản ghi EMBER; structure giống hệt 19/19 (`evaluation/task13/venv_equivalence.json`).
  - Pin (review 13B(c) M1): trong venv, D5 pin SHA-256 của launcher venv, của Python gốc mà launcher khởi chạy, và của `pyvenv.cfg` (`interpreter_pins()`). Lệch thì từ chối chạy với `PROVIDER_MISMATCH` (fail-closed). Ngoài venv thì chỉ pin interpreter, như trước.
  - Giới hạn đã biết, như trước v1.1: `python3xx.dll`, stdlib và site-packages không được pin; file `.pth` vẫn chạy dưới `-I`.
