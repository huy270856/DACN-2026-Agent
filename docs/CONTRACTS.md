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

Kho cách ly `prevention-live-v2`, xóa vĩnh viễn và hạn giữ `quarantine-retention-v1` (TASK 20, Owner duyệt ngày 2026-12-15):
- **Lý do cần version mới:** ở v1, file cách ly nằm nguyên byte trong `<home>/quarantine/<action_id>.quarantined`, chỉ được đổi tên và chặn Execute, và không có cách nào xóa.
- **Mã hóa khi lưu (v2):** file vào kho dưới dạng đã mã hóa: header `DACNQV2\n`, rồi các byte XOR với keystream SHAKE-256(key ‖ số thứ tự chunk). Key là 32 byte ngẫu nhiên, riêng cho từng file, nằm trong JSON metadata của file đó (và trong intent, để key được lưu bền trước khi mã hóa byte nào). Vì vậy file trong kho không còn là PE chạy được hay quét được. **Mục tiêu là vô hiệu hóa, không phải giữ bí mật:** key nằm ngay cạnh file, ai đọc được kho thì giải mã được.
- **Thứ tự khi cách ly:**
  1. Mở file gốc một lần, với quyền đọc và xóa; tiến trình khác chỉ được đọc (share mode).
  2. Mã hóa vào file tạm, rồi fsync.
  3. Giải mã lại để kiểm SHA-256 với digest Node B đã xác minh.
  4. Đổi tên file tạm thành `<action_id>.quarantined`.
  5. Xóa file gốc qua chính handle đã đọc (disposition delete, POSIX semantics).
  6. Đặt ACE deny Execute lên file trong kho.

  Lỗi xảy ra trước bước 5 thì bản trong kho bị xóa và file gốc ở nguyên chỗ cũ, ghi intent `FAILED_MOVE`. Trường `move` của metadata là `ENCODE_VERIFY_DELETE`.
- **Khôi phục (v2):** giải mã vào file tạm trong kho, kiểm SHA-256, rồi đổi tên về đường dẫn gốc. Không bao giờ ghi đè: nếu đã có file ở đó thì báo `ORIGINAL_PATH_OCCUPIED`. Cuối cùng mới xóa bản mã hóa. Bản giải mã là file mới, nên không mang ACE deny nào và không cần `icacls /remove:d`. Khôi phục vẫn phải qua D8 và hộp thoại native như trước.
- **Item v1:** vẫn đọc, khôi phục theo đúng đường v1 (rename + `icacls /remove:d`) và xóa vĩnh viễn được.
- **Xóa vĩnh viễn (`PURGED`):**
  - Xóa byte trong kho, file tạm nếu còn, và key ở cả metadata lẫn intent. Metadata vẫn giữ lại làm biên nhận: sha256, đường dẫn gốc, `quarantined_at`, `deleted_at`, `deleted_by`.
  - Request chuyển sang `PURGED` và journal có một dòng `op: purge`.
  - Thao tác lấy request lock và case lock. Nếu đang khôi phục thì bị từ chối (`REQUEST_BUSY`).
  - Không cần D8 hay hộp thoại native, vì xóa bản cách ly làm giảm rủi ro. Dashboard chỉ hỏi lại bằng modal.
  - Sau `PURGED`, chức năng xóa kết quả quét của TASK 18 không còn chặn case đó.
- **Không ghi receipt vào Node C cho thao tác xóa:** `response-audit-live-v1` bắt buộc có approval event của D8, mà thao tác xóa (bằng tay hay do hạn giữ) không có. Muốn ghi thì phải thêm một contract receipt mới, tức là đổi Node C. Vì vậy biên nhận là journal cộng với metadata trong kho. Ngoài ra, receipt RESTORE của item v2 vẫn ghi `engine_version` là `prevention-live-v1` (hằng số của contract receipt, không đổi); format thật của kho nằm trong trường `version` của metadata.
- **Hạn giữ (`<home>/mvp/quarantine_retention.json`, `quarantine-retention-v1`):**
  - Mặc định 30 ngày, đặt được từ 1 đến 365. Server kiểm lại cả ở API (400) và ở `mvp.set_retention`.
  - Tuổi file tính từ `quarantined_at` trong metadata của kho, không bao giờ dùng mtime. Nếu thiếu timestamp hoặc timestamp ở tương lai thì bỏ qua và báo `MISSING_TIMESTAMP` / `FUTURE_TIMESTAMP`.
  - Chỉ xóa item mà request ghi `QUARANTINED_VERIFIED` và `verify()` lúc đó cũng xác nhận.
  - Nếu file cài đặt hỏng thì không tự xóa gì cả, để file hỏng không thể làm hạn giữ ngắn lại.
  - Việc tự xóa chạy khi dashboard/launcher khởi động và mỗi giờ khi dashboard còn chạy. **Không có service chạy nền:** dashboard đóng thì không có gì bị xóa.
  - Mỗi lần tự xóa được ghi journal giống hệt xóa bằng tay, với requester `retention-policy`.
- **Giới hạn đã biết:**
  - File khôi phục từ v2 là file mới, nên mất ACL riêng và timestamp gốc.
  - File gốc có thuộc tính khác thường mà disposition delete không xóa được thì không cách ly được: file gốc vẫn ở chỗ cũ, kết quả là `MANUAL_CHECK_REQUIRED` như với lỗi move ở v1.

Dashboard (TASK 12): API `dashboard-api-v1`, xem [`DASHBOARD_API_V1.md`](DASHBOARD_API_V1.md). Lớp này chỉ hiển thị, không phải contract điều tra.

Verifier `absence-rules-v1.2` (TASK 13A-2, 2026-12-05) thay `absence-rules-v1.1`. Tên module có đuôi (`.dll`, `.exe`, `.sys`, `.drv`, `.ocx`, `.cpl`) được so nguyên tên. Tên không đuôi trùng gốc tên của bất kỳ module đã khai báo nào thì bị bác (CONTRADICTED); còn lại phải qua cả cách hiểu là module lẫn cách hiểu là API như v1.1. Claim phải khớp một ngữ pháp cho phép (allowlist): tên hoặc tiền tố API (`[a-z0-9_@?$]`, có thể có đúng một `*` ở cuối, coi là dấu tiền tố); tên module có hoặc không có đuôi; `module!API`, `module\API`, `module::API`, hoặc `module.API` khi phần trước dấu chấm cuối là module đã khai báo hoặc DLL vừa truy vấn. Dạng qualified cần phạm vi phủ đúng module đó. Dấu chấm ở cuối bị bỏ. Mọi chuỗi khác là `UNPARSEABLE`, không bao giờ được chấp nhận. Bảng import bị cắt thì loại mọi claim module, mọi claim qualified và cả tên trơn (`TABLE_TRUNCATED`), vì tên trơn không tách được với gốc tên module. Vì vậy "tên API thuần giữ hành vi v1.1" chỉ đúng khi bảng import đầy đủ (Planner duyệt 2026-12-05). Contract v5.2 và v4.3 không đổi. Version này nằm trong khóa scan cache, nên cache cũ tự hết hiệu lực. Trace đã đóng băng không chấm lại.

Giới hạn 8 MiB (TASK 13A-1, Bậc 1b/1c, 2026-12-05):
- Detector đọc file có giới hạn. `d5_adapter` từ chối file trên 8 MiB trước khi đọc vào bộ nhớ.
- Đường legacy `investigate --no-agent`/`v1` có thêm cổng 8 MiB.
- Kiểm format (do Node B xác định) trước, kích thước sau. File không phải PE, dù lớn, vẫn nhận kết quả "chỉ nhận PE" như file nhỏ.
- File PE trên 8 MiB vẫn qua Node B, nên vẫn có case và SHA-256, nhưng không chạy analyzer và Agent. Kết quả có trạng thái `NOT_ANALYZED_TOO_LARGE`, dashboard hiện "Chưa phân tích: file lớn hơn 8 MiB". Trạng thái này không bao giờ là lỗi quét, cũng không bao giờ là "Chưa thấy cảnh báo".
- `--fast` dùng `triage-policy-v1.1`: thêm đúng trạng thái này, ba trạng thái cũ giữ nguyên. Luồng v5.2 chỉ ghi scan record.
- Contract v5.2 và v4.3 không đổi. Không giới hạn nào được tăng.

Giới hạn phân tích 16 MiB với EMBER2024 (TASK 24, protocol `task24-v1`, đo ngày 2026-12-17; số liệu trong `evaluation/task24/REPORT.md`):
- Giới hạn nay đi theo detector: `dacn.investigation.analysis_limit_bytes()`. EMBER2024 (mặc định) là 16 MiB. EMBER2018 vẫn là 8 MiB vì chưa được đo trên file lớn hơn.
- Các cổng v5/`--fast`, v4.3 và legacy dùng giới hạn đó; mỗi cổng có trần riêng 16 MiB.
- Các hằng số cùng đổi lên 16 MiB: extractor EMBER2024, adapter cấu trúc, adapter imports, picker của dashboard, cổng AI trong web API. Model, ngưỡng 0.6343 (`threshold-2024-v2`), đặc trưng, RAM 640 MiB và ngân sách D6 không đổi.
- Vì sao 16 MiB mà không phải 32 MiB: ở 16–32 MiB, detector chạm giới hạn RAM 640 MiB với 9/94 file lành, nên không đạt quy tắc RAM. Dải 8–16 MiB đạt cả quy tắc FPR lẫn RAM/thời gian.
- File phân tích được mà lớn hơn 8 MiB có thêm ghi chú trên dashboard: "File lớn hơn 8 MiB: bộ phát hiện mới được đo riêng trên ít file cỡ này…".
- "Xem sâu" và bộ cách ly (`response/control`: broker, case_io, Preflight.cs) vẫn giữ 8 MiB riêng của chúng. File 8–16 MiB bị cảnh báo thì yêu cầu cách ly sẽ bị preflight từ chối (fail-closed).
- Trạng thái `NOT_ANALYZED_TOO_LARGE` và `triage-policy-v1.1` giữ nguyên ý nghĩa; chỉ ngưỡng đổi.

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

## TASK 22A. `static.code_view_rea` 0.1.0, `isolated-scratch-v1`, `containment-v1` (Owner duyệt ngày 2026-12-15)

"Xem sâu" là công cụ cho **người đọc**. AI không đọc mã và không kết luận từ mã trong task này (bài học TASK 11C).

- **Tool:** `static.code_view_rea` 0.1.0, provider `dacn_code_view_rea`. Chạy qua D1–D9 như mọi analyzer: D4 cho phép, D5 khóa và hash file đích (gắn SHA-256 và revision), D6 chạy, D7 kiểm, D9 ghi vào Node C. Facet `static.code_view_rea`, `trust_level` = `UNTRUSTED_CONTENT`.
- **Hợp đồng:**
  - `code-view-input-v1`: chỉ có `select_version` = `code-select-v1` và `chain_version` = `code-chain-rules-v1`, cả hai là hằng số. Model không đưa được lệnh, đường dẫn hay địa chỉ.
  - `code-view-output-v1`: tối đa 8 hàm, mỗi hàm có địa chỉ, tên, API, chuỗi, mã giả cắt ở 8000 ký tự, và tối đa 24 chuỗi hành vi.
  - `code-view-output-v2` (TASK 22E, tool 0.2.0, 2026-12-17): giống v1 và thêm `code_sections` (bắt buộc, số nguyên hoặc null). Đây là số section có cờ CNT_CODE hoặc MEM_EXECUTE, do adapter (trusted) đọc từ header của bản đã stage và đã khớp SHA. Giá trị 0 nghĩa là file không có mã máy, ví dụ DLL chỉ chứa tài nguyên; null nghĩa là không đọc được bảng section. Lý do: trang "Xem sâu" cần phân biệt "không có mã để đọc" với "có mã nhưng không có hàm đáng chú ý". Bản ghi v1 cũ vẫn hợp lệ theo schema v1 và vẫn hiển thị (không có câu "không chứa mã máy").
- **Hiệu ứng mới `isolated-scratch-v1`:** thêm trường tùy chọn `writes_isolated_scratch` vào `effects` d0-v1. Thay đổi này chỉ bổ sung, các spec cũ vẫn hợp lệ.
  - D4 từ chối (`scratch_write_not_allowlisted`) trừ khi identity của tool có trong cả `tool_allowlist` và `PolicyConfig.scratch_write_tools`. Mặc định danh sách này rỗng.
  - Tool phải khai `cleanup_required`, nếu không D4 từ chối (`scratch_cleanup_undeclared`).
  - `writes_filesystem`, tức ghi ở bất kỳ chỗ nào khác, vẫn bị cấm như trước.
  - D5 xóa `<run>/scratch` sau mỗi lần chạy: link/junction chỉ bị xóa link, không đi theo; đường dẫn dài dùng tiền tố `\\?\`. Nếu xóa không được, receipt ghi `scratch_dir` là `CLEANUP_INCOMPLETE` và executor tự cách ly.
  - Riêng tool loại này có giới hạn RAM của Job là 6 GiB. Các analyzer khác giữ 640 MiB.
- **`containment-v1` là kiểm soát tiến trình, KHÔNG phải sandbox cấp OS:**
  - rea (Node) và Ghidra (Java) chạy bằng token SAFER NORMALUSER hạ xuống Low integrity. Windows chặn chúng ghi vào chỗ có nhãn Medium.
  - Cả cây tiến trình nằm trong Job Object lồng trong Job của D6: kill-on-close, giới hạn RAM, hạn chót 225 giây trong adapter và 240 giây ở D6, giới hạn output 256 KiB.
  - HOME, APPDATA và TEMP trỏ vào scratch.
  - **Không chặn mạng.** Muốn chặn cần luật tường lửa (quyền admin) hoặc AppContainer. Đây là giới hạn đã ghi nhận.
  - Scratch **không** phải chỗ duy nhất tiến trình Low ghi được: các chỗ có nhãn Low như `%USERPROFILE%\AppData\LocalLow` vẫn ghi được. Job không giới hạn số tiến trình, nên nếu rea/Ghidra bị chiếm quyền thì chúng có thể chạy chương trình khác mà chúng đọc được. Đây là giới hạn đã ghi nhận, nên KHÔNG gọi đây là sandbox.
  - Tiến trình con chỉ kế thừa ba đầu pipe stdio của nó (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
  - Tiến trình Low vẫn đọc được phần lớn ổ đĩa.
- **Danh sách lệnh REA được phép:** inspect, function, decompile, xrefs, search, trace, inspect-managed-members, inspect-managed-native-boundaries, inspect-pe-resources, ánh xạ sang tên tool MCP cố định.
  - Mọi tên chứa gdb, rizin, debug, frida, capture, observe, attach, launch, spawn, process, run_, execute, inject, emulat, browser, mitm hoặc pwn bị từ chối trước khi xét danh sách được phép.
  - Trusted code đặt mọi tham số.
- **`code-select-v1`:** chọn tối đa 8 hàm, xếp theo số dấu hiệu (API nhạy cảm được gọi cộng chuỗi nhạy cảm được tham chiếu), rồi theo số nhóm, rồi theo địa chỉ.
  - Danh mục API mở rộng từ `IMP_DYNAMIC_RESOLVE` của `structure_rules.py`.
  - Với .NET dùng `inspect-managed-*`: lời gọi, `ldstr` và P/Invoke. Không có mã giả.
- **`code-chain-rules-v1`:** 8 quy tắc cố định, xét trong cùng hàm hoặc qua hàm được gọi trực tiếp (một cấp). Đây là phát hiện từ mã, không phải kết luận về file.
- **Cài đặt:** công cụ nằm ngoài Git.
  - `investigation_v4/rea_tools_manifest.json` giữ SHA-256 tree digest của rea, Ghidra và JDK, cùng SHA-256 của `node.exe`.
  - `python -m dacn.install_rea` kiểm toàn bộ rồi ghi `rea_tools.local.json` (gitignored).
  - Lúc chạy, D5 hash lại các file đầu vào. Phần còn lại của cây chỉ được kiểm lúc cài (giới hạn đã biết).
  - Thiếu hoặc lệch thì trạng thái là `NOT_AVAILABLE` và tool không chạy.
- **Khi nào chạy:** chỉ khi người dùng bấm "Xem sâu", với file tối đa 8 MiB. Không chạy trong quét nhanh. Hiện cũng không tự chạy trong quét AI vì mỗi file sẽ tốn thêm khoảng 1 đến 4 phút.
  - Bị từ chối khi AI đang điều tra file đó hoặc file có yêu cầu chờ duyệt, vì lần xem sâu tăng revision của case.
  - Mỗi lúc chỉ xem sâu một file.
