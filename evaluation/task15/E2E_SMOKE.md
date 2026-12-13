# TASK 15A/15B — Ổn định working tree và chạy thử E2E thật trên host

Ngày chạy: 2026-12-12 (giờ máy +07). Nhánh `feat/task15-product-e2e` tách từ `90bf847`, mang theo working tree dở. **Chưa commit.**

- **Engineering:** 15A PASS; 15B PASS cho mọi bước chạy được trên host. Bước có AI thật lúc đầu bị **BLOCKED** vì Ollama không chạy; ngày 2026-12-13 đã chạy lại với Qwen thật và **PASS** (mục 7).
- **Research:** NOT_RUN. Đây là smoke test sản phẩm trên một file lành tính, không phải đánh giá detector hay Agent.

## 1. Môi trường

- Host Windows 11, `.venv` Python 3.12.10, LightGBM 4.5.0, LIEF 0.15.1.
- File thử: `C:\Windows\System32\notepad.exe`, SHA-256 `2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f`. File chỉ được đọc, không chạy.
- Mỗi bước dùng một home tạm mới, nằm ngoài repo, trong scratchpad của session.
- Ollama đã cài (`%LOCALAPPDATA%\Programs\Ollama`) nhưng **không chạy**: `curl http://127.0.0.1:11434/api/tags` trả "connection refused". Theo chỉ thị, tôi không tự start Ollama, không pull model, không giả kết quả.
- Trình duyệt dùng Playwright (MCP) điều khiển dashboard thật trên loopback.
- Hộp chọn file/thư mục native (tkinter) được điều khiển bằng Win32 `WM_SETTEXT` + `BM_CLICK`, script test để ngoài repo. Lần đầu gõ phím bằng SendKeys thì bộ gõ tiếng Việt của máy biến đường dẫn thành `SSystem32\notepad.ễ`. Đó là lỗi của cách tự động hóa, không phải lỗi sản phẩm.

## 2. Bảng E2E

| # | Bước | Lệnh / thao tác | Kết quả thật | PASS/FAIL | Lỗi |
|---|---|---|---|---|---|
| 1 | Kiểm môi trường (các bước kiểm của `setup.cmd`) | `load_model_manifest()`; `python -I -c "import jsonschema, numpy, lightgbm, lief"`; `pip check`; probe `ollama_state()` | Manifest OK; import OK; "No broken requirements"; in đúng cảnh báo `Ollama chua san sang; model cau hinh: qwen3.5:4b (van co the quet --fast)` | PASS | Không chạy lại phần `venv`/`pip install` của `setup.cmd` để khỏi đổi môi trường đang dùng. Phần `unittest` thay bằng full suite (mục 4) |
| 2 | `scan --fast` | `python -m dacn --home <tmp> scan --fast --file C:\Windows\System32\notepad.exe` | rc 0, 6.3 s, `FAST_T0`, `COMPLETED`, `benign`, `NO_ALERT`, `MONITOR`, `t0_missing=[]` ([e2e_raw/01](e2e_raw/01_scan_fast_stdout.json)) | PASS | — |
| 3 | `scan` đầy đủ có Agent | `python -m dacn --home <tmp> scan --file ...notepad.exe` | Ollama tắt, nên rc 0 với `INVESTIGATION_INCOMPLETE` / `MANUAL_REVIEW`. Báo cáo ghi rõ `Ollama inference failed: ... WinError 10061`, blocking `no_valid_final, j_group_not_judged`. Detector vẫn `benign`, raw score 0.002958 < threshold 0.8322 ([e2e_raw/02](e2e_raw/02_scan_full_report.md)) | **BLOCKED** (inference thật); hành vi fail-closed PASS | E-03 (trình bày) |
| 4a | Dashboard: chọn file | `dacn dashboard --port 0`, bấm "Chọn file", chọn notepad.exe trong hộp thoại native | Hiện "Đã chọn: C:/Windows/System32/notepad.exe" | PASS | — |
| 4b | Dashboard: quét | Chế độ "Quét nhanh", bấm "Bắt đầu quét" | "Đang quét", sau đó "Đã xử lý xong · 1/1 file; lỗi 0" | PASS | — |
| 4c | Dashboard: danh sách | Trang "Danh sách" | 1 dòng notepad.exe, "Chưa thấy cảnh báo", AI "Chưa" | PASS | — |
| 4d | Dashboard: chi tiết | Mở dòng notepad.exe | Kết luận, 5 dấu hiệu, khối chặn LAB/MOCK, nút "Nhờ AI điều tra" | PASS | E-05, E-06 (trình bày) |
| 4e | Dashboard: AI điều tra | Bấm "Nhờ AI điều tra" | HTTP 503, giao diện ghi "AI trên máy chưa chạy. Hãy chạy Ollama (lệnh: ollama serve) rồi thử lại." | **BLOCKED** (Ollama tắt); thông báo lỗi PASS | — |
| 4f | Dashboard: quét đầy đủ có AI khi Ollama tắt | Chọn file, chế độ "Quét đầy đủ — có AI", bắt đầu quét | Job nhận rồi chạy. Kết quả "Đã xử lý, có file lỗi"; chi tiết hiện "Cần chú ý", "Điều tra thất bại", và nguyên nhân WinError 10061 nằm trong "AI đã điều tra thế nào" | PASS (fail-closed) | E-04 (trình bày) |
| 4g | Dashboard: báo cáo HTML | "Tải báo cáo" (`/api/v1/files/<id>/report`) | Tải được file HTML 5.7 KB, không có `<script>`, đủ kết luận, dấu hiệu, SHA, raw score và ngưỡng | PASS | E-06 |
| 4h | Dashboard: nhật ký | Trang "Nhật ký" | Có các lần quét và dòng "Điều tra · Thất bại · AI điều tra thất bại (Lỗi kết nối hoặc phản hồi từ Ollama): ..." | PASS | — |
| 5a | `watch` CLI | `python -m dacn --home <tmp> watch --dir <tmp>\watch_dir --fast --duration 45`; sau 6 s copy notepad.exe thành `dropped_notepad.exe` | 3 sự kiện gộp thành 1 job; job `COMPLETED`, scan `COMPLETED`, `errors 0`, tự dừng sau 45 s ([e2e_raw/05](e2e_raw/05_watch_cli_stdout.txt)) | PASS | — |
| 5b | `watch` trên dashboard | "Chọn thư mục", "Theo dõi thư mục này", copy file `dash_dropped.exe` vào thư mục, rồi "Dừng theo dõi" | Khoảng 3 s sau đã có job "dash_dropped.exe · Đã xử lý xong 1/1"; bấm dừng thì trạng thái "Đã dừng theo dõi" | PASS | — |

Sau cùng tôi đóng trình duyệt và dừng tiến trình dashboard đã khởi động. Các file Playwright tự tạo trong repo (`.playwright-mcp/`) đã chuyển ra scratchpad và xóa khỏi repo.

## 3. Phân loại lỗi

Tiêu chí:
- **HỎNG DEMO:** demo không đi tiếp được.
- **SAI KẾT QUẢ/AN TOÀN:** kết luận sai, hoặc vi phạm bất biến an toàn.
- **TRÌNH BÀY:** chỉ ghi lại, không sửa.

| ID | Mô tả | Loại | Trạng thái |
|---|---|---|---|
| E-01 | Ollama không chạy trên host, nên không có lượt AI thật nào | Môi trường, không phải lỗi code | RESOLVED 2026-12-13: Owner bật Ollama; bước 3 và 4e chạy lại PASS (mục 7) |
| E-03 | `scan` đầy đủ khi AI lỗi: stdout CLI có `"error": null`, rc 0, nguyên nhân chỉ nằm trong file báo cáo | TRÌNH BÀY | Ghi lại. Trạng thái `INVESTIGATION_INCOMPLETE` + `MANUAL_REVIEW` vẫn đúng (fail-closed) |
| E-04 | Dashboard nhận "Quét đầy đủ — có AI" khi Ollama tắt. File lành bị gắn "Cần chú ý" chỉ vì AI không chạy | **SAI KẾT QUẢ** (Planner xếp lại) | **FIXED**, xem §6 (chặn nhận job) và §6.3 (hiển thị) |
| E-05 | notepad.exe (Microsoft ký) có dấu hiệu "chứa thêm chương trình khác (Đáng để ý)" | **SAI KẾT QUẢ** (nguyên nhân gốc: rule `STR_EMBEDDED_MZ`) | **FIXED** bằng `pe-structure-rules-v1.4`, xem §6 |
| E-06 | Bảng kỹ thuật có luật `GEN_NO_SIGNATURE {"has_signature": false}` cạnh "Chữ ký VALID". notepad.exe ký qua catalog nên không có chữ ký nhúng | TRÌNH BÀY | Ghi lại. Danh sách dấu hiệu cho người dùng không hiện mục này; không ảnh hưởng kết luận |

Lượt đầu tôi xếp E-04/E-05 vào TRÌNH BÀY và không sửa code. Planner xếp lại cả hai là **SAI KẾT QUẢ**, và review phát hiện thêm lỗi reader (§6.3). Vì vậy **15B CÓ sửa code**, xem §6. Không có lỗi HỎNG DEMO nào trong các bước đã chạy.

## 4. Backlog audit (BUG-07/08/10/11, đợt 4 = BUG-09) xét theo cùng tiêu chí

Định nghĩa lấy từ kế hoạch audit gốc của Codex (2026-12-07). Repo không có báo cáo audit gốc nên tôi kiểm qua source và E2E.

| Mục | Nội dung | Kiểm | Loại | Quyết định |
|---|---|---|---|---|
| BUG-07 | Watch pipeline, dedup, độ ổn định file | E2E 5a/5b: event gộp đúng (3 sự kiện → 1 job), không lỗi, dừng sạch | Không HỎNG DEMO trên host; chưa thấy SAI KẾT QUẢ | Giữ backlog |
| BUG-08 | Tái sử dụng T0 evidence | FAST không dùng cache. FULL chỉ dùng cache khi có `--use-cache`, khóa theo target SHA/model/rules/contract (`critical_bug_audit` mục 4) | Không phải 2 loại đầu | Giữ backlog |
| BUG-09 (đợt 4) | `--max-iters` bị bỏ qua | **Xác nhận:** `agent_config()` gán `max_iterations`, nhưng `investigation_v4/` (v4.3/v5) không đọc trường này. Workflow v5.2 có số bước cố định theo contract | Không HỎNG DEMO, không đổi kết luận (dùng ngân sách đã đóng băng) | Ghi lại, không sửa: sửa là đổi ngân sách contract v5.2, bị cấm. Đề xuất sau: cảnh báo khi người dùng truyền `--max-iters` với v5 |
| BUG-10 | Approval/rollback đồng thời | Thuộc luồng chặn MOCK/LAB. Không có trong demo 15B | Để 15C (live quarantine) xử lý cùng thiết kế approval một lần | Chuyển 15C |
| BUG-11 | Context budget và protocol điều tra | Ngân sách inference/context đóng băng (v5.2) | Nghiên cứu, không phải 2 loại đầu | Giữ backlog |

## 5. Test

Python 3.12.10 hệ thống với pytest 9.2.0, vì `.venv` không có pytest. Có `--ignore` 2 file log UTF-16 `tests_final.txt` của Codex.

- **Targeted audit/web:**
  - lệnh: `tests/test_critical_bug_audit.py tests/test_audit_batch1.py tests/test_audit_batch2.py tests/test_audit_batch3.py tests/test_task12_web.py tests/test_task12_fast.py tests/test_task12d_web.py tests/test_task13_ai_jobs.py`;
  - kết quả: **164 passed, 0 failed, 0 skipped**.
  - Gồm `test_dashboard_get_writes_nothing` và import guard web, là 2 test từng fail ở đợt 3.
- **Full suite:**
  - kết quả: **1946 passed, 3 failed, 6 skipped, 101 subtests passed**, 497 s ([full_suite_15A.txt](full_suite_15A.txt));
  - 3 failed là lỗi đã biết: `ember2024_poc/tests/test_harness.py::test_malformed_never_admitted` ×3, do thiếu `pefile`;
  - 6 skipped không tính là pass.
- **Chạy lại sau sửa:** bảng ở trên là lượt đầu, trước khi 15B sửa code. Kết quả sau sửa ở §6, log full suite cuối ở §6.2. Đã chạy lại E2E `scan --fast` thật sau E-05 (§6).

Bảng phân loại 24 file và quyết định đợt 3: [WORKTREE_15A.md](WORKTREE_15A.md).

## 6. Sửa lỗi theo quyết định Planner (2026-12-12), chưa commit

Planner xếp lại E-04 và E-05 sang **SAI KẾT QUẢ**. E-03, E-06 vẫn ở TRÌNH BÀY. BOM đầu `docs/CHALLENGES_TECHNICAL.md` đã được bỏ; T12 và T13 giữ nguyên.

- **E-04 — FIXED.**
  - Sửa ở `dacn/web/api.py::user_command`: job `scan`/`watch_start` mode FULL gọi `_require_ollama()` trước khi vào hàng đợi.
  - Khi Ollama chưa sẵn sàng, trả 503 `OLLAMA_OFFLINE` hoặc `OLLAMA_MODEL_MISSING`, kèm hướng dẫn, giống nút "Nhờ AI điều tra". Quét nhanh (FAST) không đổi.
  - Không đổi policy v5.2, triage Node C hay CLI.
  - Test `tests/test_task15_e2e_fixes.py`: trên code cũ 2 failed / 2 passed; sau sửa 4 passed.
- **E-05 — FIXED: `pe-structure-rules-v1.4`.**
  - Nguyên nhân gốc: EMBER `strings.MZ` đếm cặp byte "MZ" ở bất kỳ đâu trong file. notepad.exe có 7 lần, nhưng chỉ offset 0 là PE header thật.
  - Thay đổi:
    - v1.4 không sinh fact `STR_EMBEDDED_MZ`;
    - RAW_PE, `structure_tool` và khóa scan cache (`dacn/mvp.py`) pin v1.4;
    - enum schema `pe-structure-input/output-v1` thêm v1.4 (chỉ thêm vào);
    - ghi lý do vào `docs/CONTRACTS.md` và `docs/CHANGELOG.md`.
  - v1–v1.3 và kết quả đóng băng giữ nguyên.
  - Test:
    - v1.4 không còn fact;
    - v1.3 vẫn có fact;
    - các rule khác của v1.4 giống hệt v1.3;
    - pin và khóa cache dùng v1.4;
    - schema chấp nhận v1.4.
  - Cập nhật 2 test cũ có pin version: `tests/task10/test_rules_v13.py::test_raw_pe_uses_v13_until_task15_then_v14`, `tests/test_task09a_cli.py:32`.
  - E2E thật sau sửa: `scan --fast` notepad.exe trả rc 0, `NO_ALERT`; case ghi `pe-structure-rules-v1.4` và không còn `STR_EMBEDDED_MZ` ([e2e_raw/06](e2e_raw/06_scan_fast_after_fix.json)).
  - Các nơi khác dùng rule này:
    - `dacn/web/explain_vi.py` còn câu chữ để hiển thị case cũ;
    - `STRONG_V12` chỉ là thông tin, sản phẩm không dùng;
    - `evaluation/task11/arms.py` (RULES arm đóng băng của TASK 11) có dùng rule này để gắn nhãn nhóm STRINGS. Đó là kết quả đóng băng nên không chấm lại.
  - Rule này không tham gia verifier, action policy hay triage của sản phẩm.
- **Full suite sau sửa** ([full_suite_15B_fixes.txt](full_suite_15B_fixes.txt)):
  - lượt chạy: 1954 passed, 4 failed, 6 skipped;
  - 1 trong 4 lỗi là `test_task09a_cli` còn pin v1.3; đã cập nhật, và nhóm targeted liên quan chạy lại được 193 passed;
  - suy ra trạng thái cuối: 1955 passed, 3 failed (đã biết, thiếu `pefile`), 6 skipped.
- **AI live:** đã chạy ngày 2026-12-13, PASS (mục 7).

### 6.1 Ghi chú cho người đọc TASK 11 (không sửa `evaluation/task11`)
RULES arm của TASK 11 (`evaluation/task11/arms.py`) gắn nhãn nhóm STRINGS là SUSPICIOUS dựa trên `STR_EMBEDDED_MZ`. Rules v1.4 xác định rule này không đáng tin: cặp byte "MZ" xuất hiện ngẫu nhiên khoảng 1 lần mỗi 64 KiB, nên rule bật trên phần lớn file lành lớn hơn khoảng 100 KiB. Kết quả TASK 11 giữ nguyên vì đã đóng băng. Tuy vậy, khi đọc phần so sánh AGENT và RULES, cần biết nhãn STRINGS=SUSPICIOUS của RULES có thể đến từ rule này. Tôi chưa đo mức ảnh hưởng: chưa chấm lại và chưa chạy lại gì.

### 6.2 Full suite cuối (log thật)
Log đầy đủ của lượt cuối: [full_suite_15B.txt](full_suite_15B.txt), SHA-256 `c2121d64394b83f84bb6d06d75fa3c4f5707df9458614bb9fe5d9f1f6dcdbece`. Lượt này chạy sau mọi sửa ở §6 và §6.3.

Kết quả: **1961 passed, 3 failed, 6 skipped, 101 subtests passed**, 460 s. 3 failed là lỗi đã biết: `ember2024_poc` test_harness ×3, do thiếu `pefile`.

Ghi chú về các lượt trước, giữ lại cho đủ:
- Lượt có `test_task13_lab.py::test_same_request_concurrent_start_is_one_node_c_transition` fail. Test này flaky, có từ trước: `response/control/lab.py` (vùng cấm) đọc file đúng lúc file đang bị `os.replace`. Lượt cuối nó pass. Không sửa.
- Lượt có `task06b/test_repair.py::test_shared_timeout_does_not_execute` fail. Nguyên nhân do chính sửa reader ở §6.3: bản đầu gọi `time.monotonic()` mỗi lần đọc, mà test patch clock với số lần gọi cố định. Đã sửa: chỉ đọc clock sau khi gặp lỗi.

### 6.3 Sửa thêm sau review (2026-12-12)
- **Reader chịu được writer đồng thời — FIXED, HỎNG DEMO.**
  - Lỗi: `case_manager.read_json` (helper đọc chung của dashboard, job và watch) không retry. Trên Windows, `open()` đúng lúc writer `os.replace` ném `PermissionError` errno 13. CRT không gán `winerror` cho lỗi này.
  - Sửa: retry có hạn 1 s cho đúng trường hợp đó (winerror 5/32/33, hoặc errno 13 không có winerror). Lỗi khác ném ngay như cũ. Cách làm giống phía writer.
  - Test `tests/test_task15_read_sharing.py`, trên code cũ 2 failed (reader hỏng sau 2–137 lần đọc); sau sửa pass 6/6 lượt. Test gồm:
    - 1 thread `write_atomic` liên tục, 1 thread đọc trong 4 s;
    - retry có giới hạn, còn lỗi khác (FileNotFoundError) không retry.
  - Chưa sửa: request và journal của prevention trong `dacn/mvp.py` đọc bằng `Path.read_text`. File của nó không ghi bằng `write_atomic`/`os.replace` lên cùng tên trong luồng demo, nên tôi chưa tái hiện được. Đánh giá lại ở 15C.
- **E-04b (review Low) — FIXED ở tầng hiển thị.**
  - Trường hợp: job FULL đã chạy khi AI không chạy được, ví dụ watch FULL rồi Ollama tắt giữa chừng. Khi đó file lành, detector `benign`, `INVESTIGATION_INCOMPLETE`, `MANUAL_REVIEW`, và báo cáo mới nhất có `failure_kind` OLLAMA hoặc TIMEOUT.
  - Sửa: danh sách và chi tiết ghi "AI chưa chạy được — bộ phát hiện: không cảnh báo", kèm headline hướng dẫn bật Ollama.
  - Status vẫn là ATTENTION (fail-closed; bộ lọc "Cần chú ý" vẫn đếm file này). Không đổi policy v5.2 hay Node C.
  - Nếu AI có chạy nhưng output bị loại (VALIDATION), hoặc detector `malicious`, thì vẫn ghi "Cần chú ý".
  - Test trong `tests/test_task15_e2e_fixes.py`: trên code cũ 2 failed.
  - Giới hạn: output JSON của CLI và trang Nhật ký không đổi chữ.
- **Giới hạn ghi lại, không sửa:**
  - Nếu client gửi lại một idempotency key cũ cho job FULL khi Ollama đang tắt, kết quả là 503 chứ không phải job cũ. Kiểm Ollama chạy trước khi tra idempotency.
  - `scan` FULL trên CLI (hunk đợt 2 trong `dacn/cli.py`) giờ dừng với lỗi "Invalid agent configuration" nếu cấu hình AI trong biến môi trường không hợp lệ (ví dụ `DACN_OLLAMA_HOST` có port ngoài 1–65535, hoặc giá trị bị `AgentConfig.from_env` từ chối). Trước đây biến này bị bỏ qua. `scan --fast` không bị ảnh hưởng.
  - `WorkStore.read` vẫn có thể tạo `-shm`/`-wal`, đã ghi ở T12 trong `docs/CHALLENGES_TECHNICAL.md`.
- **3 lỗi Low từ review bổ sung, chỉ ghi lại, không sửa:**
  - Reader retry không phân biệt được errno 13 do ACL thật với sharing violation, vì CRT không gán `winerror`. File bị chặn quyền thật sẽ chờ thêm tối đa 1 s rồi mới báo lỗi như cũ.
  - `classify_failure` khớp chuỗi tự do. Text do model viết, đi vào `final_validation_error`/`validation_error`, có thể làm đổi cách phân loại. Hậu quả chỉ là câu chữ hiển thị, không đổi policy.
    - Ngoài ra, "empty content" và `SHARED_BUDGET_EXHAUSTED_AFTER_INFERENCE` hiện thành "AI chưa chạy được" dù AI đã chạy.
  - E-04b lấy `failure_kind` từ report mới nhất của case, không phải từ report của chính lần quét đó.


## 7. Hai bước AI live (2026-12-13), **inference Qwen thật**

Ollama chạy trên `127.0.0.1:11434`, model `qwen3.5:4b`; Planner kiểm trước khi chạy. Mỗi bước dùng một home tạm mới.

Loại bằng chứng: real Qwen inference trên 1 file lành tính (`C:\Windows\System32\notepad.exe`). Đây là smoke test chứng minh demo chạy được, **không phải** đánh giá chất lượng của Agent.

| # | Bước | Kết quả | Trạng thái |
|---|---|---|---|
| 3 (chạy lại) | `python -m dacn --home <tmp> scan --file C:\Windows\System32\notepad.exe` | rc 0, 88 s, `FULL_V5`, `COMPLETED`, detector `benign`, Agent đề xuất `MONITOR`, policy cho ra `MONITOR`. Mọi turn và mọi lượt J đều ghi `reported_model = qwen3.5:4b`, `failure = None`. Token: prompt 38 134, output 2 961. Không có cờ blocking; 1 cờ advisory `free_text_absence_rejected` ([e2e_raw/07 stdout](e2e_raw/07_scan_full_ai_stdout.json), [report](e2e_raw/07_scan_full_ai_report.md)) | **PASS** |
| 4e (chạy lại) | Dashboard: chạy `scan --fast` trước, rồi bấm "Nhờ AI điều tra" trên trang chi tiết (thao tác qua Playwright) | Hiện "AI đang chờ lượt", sau đó chạy; xong sau 62 s. Trang chi tiết ghi "AI đã điều tra thêm sau lần quét, nhưng có điểm cần xem lại. Đề xuất: Chỉ cần theo dõi"; mục "AI đã điều tra thế nào" có các bước. "Tải báo cáo" trả HTTP 200, 8 106 byte. Report ghi `qwen3.5:4b`, `failure = None`, prompt 19 264 token ([e2e_raw/08 report](e2e_raw/08_dashboard_ai_report.md), [HTML](e2e_raw/08_dashboard_report.html)) | **PASS** |

**Quan sát** (TRÌNH BÀY / nghiên cứu, không phải lỗi demo, không sửa): ở cả hai lượt, Agent tự gán `detector_relation = CONFLICTS`, tức nói bằng chứng mâu thuẫn với nhãn benign.
- Lượt dashboard dẫn F1 (section tên lạ `fothk`) và F2 (không có chữ ký nhúng; notepad được ký qua catalog).
- Trong khi đó cả 5 nhóm J đều `COMMON_IN_BENIGN`, nên `investigation_state` là `FINISHED_FLAGGED`.
- Policy vẫn cho ra `MONITOR`, không hạ hay nâng hành động. Đây là hành vi của model 4B, đúng loại lỗi đã ghi ở TASK 11.
- Trên dashboard, thanh trạng thái đầu trang vẫn ghi "AI đang điều tra một file" thêm vài giây sau khi job đã xong; đây là độ trễ polling, thuộc loại TRÌNH BÀY.
