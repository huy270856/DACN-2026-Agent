# Khó khăn kỹ thuật lớn — DACN-2026-Agent

Chỉ ghi khó khăn kỹ thuật **lớn**: làm hỏng run, mất dữ liệu, chặn tiến độ hoặc tốn nhiều giờ. Không ghi bug nhỏ hay nit.
Mỗi mục: Task · Vấn đề · Nguyên nhân · Cách xử lý · Bài học.

---

## T1. Ollama desktop tự cập nhật làm sập run và gây drift version
- **Task:** 07A, 07B
- **Vấn đề:** app desktop có bản cập nhật 0.40.18 đang chờ, đã làm crash run live hai lần, có nguy cơ QWEN_DRIFT.
- **Cách xử lý:** chạy `ollama serve` headless trong cửa sổ PowerShell riêng của Owner; run live không chạy dưới dạng process con của session Claude. Script run kiểm version 0.40.16 và digest model trước khi chạy.
- **Bài học:** không mở app Ollama desktop trong lúc đang có đợt eval.
- **07C v4.3:** Ollama không truy cập được lúc 09:52, và guard `validate_freeze` dừng trước case đầu tiên của s7. Không mất trace; chạy lại START với cùng freeze thì resume sạch. Guard hoạt động đúng thiết kế.
- **TASK 11 (2026-12-03):** gọi `ollama ps` khi server chưa chạy đã tự mở app desktop, và app tự tải bản 0.40.19 về `%LOCALAPPDATA%/Ollama/updates_v2` (chưa cài, server vẫn 0.40.16). Harness TASK 11 dừng run nếu version hoặc digest đổi. Owner thoát app trước khi chạy; 11/11 run xong với `ollama serve` riêng, vẫn 0.40.16, không abort.
- **Trạng thái:** RESOLVED (có guard và resume).

## T2. Native thinking của Qwen bị runaway
- **Task:** 07A (V1)
- **Vấn đề:** 3/7 run bị cắt ở `num_predict` 12288, latency tăng khoảng 10 lần.
- **Cách xử lý:** giữ `think=False`. Thay vào đó, đặt trường `analysis` lên trước action trong JSON.
- **Bài học:** model 4B không tự kiểm soát được độ dài suy nghĩ.

## T3. Vòng eval quá dài
- **Task:** 07A, 07B
- **Vấn đề:** thời gian máy chạy S8 chỉ khoảng 48 phút, nhưng cả chuỗi freeze → review (3 vòng) → run → báo cáo kéo dài nhiều giờ.
- **Cách xử lý:** từ 07C, review chỉ chặn ở lỗi core (High/Critical); lỗi nhỏ ghi lại, không chặn.

## T4. Record dataset bị commit vào Git, phải viết lại lịch sử
- **Task:** 08
- **Vấn đề:** 44 feature record EMBER của cohort bị commit (S2). Review chặn (High, CLAUDE.md §3 và điều kiện a). Session dev không được phép chạy tag/reset vì classifier chặn, nên Owner phải tự viết lại lịch sử local.
- **Cách xử lý:** record chỉ còn được sinh vào runtime gitignored qua `cohort materialize`, có kiểm SHA so với manifest; có test kiểm Git không track record. Lịch sử branch được viết lại trước khi push.
- **Bài học:** dữ liệu dẫn xuất từ dataset được coi như sample-bearing; chỉ commit manifest và SHA.
- **Trạng thái:** RESOLVED.

## T5. Metric proxy bị artifact làm lệch kết luận so sánh với baseline
- **Task:** 07D
- **Vấn đề:** `task07d-metrics-v1` (đã freeze) tính mọi tên trong `mentioned_apis` của NOGROUND là "khẳng định có", trừ khi tên đó nằm trong một câu phủ định mà regex CamelCase bắt được. Các tên viết thường hoặc tên chung ("socket", "connect", "Service") mà câu trả lời nói là không có bị đếm thành bịa. Hệ quả: FAB(i) của NOGROUND bị thổi lên 6–7/17 và RA bị kéo xuống.
- **Cách xử lý:** v1 giữ nguyên làm kết quả chính, đúng theo PROTOCOL; không sửa sau khi đã thấy kết quả. Thêm phân tích độ nhạy S1, ghi rõ POST-HOC (`sensitivity.py`). Theo S1, NOGROUND có FAB(i) 0–1/17 và độ chính xác 14–15/20, ngang v4.3. REPORT ghi thẳng điều này.
- **Bài học:** mọi so khớp chuỗi tự do phải được kiểm tay trên vài ca của từng arm TRƯỚC khi freeze, nhất là với arm có schema khác.
- **Trạng thái:** PARTIAL (cần semantic/human grading để thay proxy).

## T6. `watch` bỏ file im lặng khi dừng và test debounce flaky
- **Task:** 10
- **Vấn đề:** khi dừng, `MonitoringPipeline.stop()` hủy timer debounce, `join(timeout=5)` cắt consumer đang chạy Agent (mỗi file khoảng 45 s), item còn trong hàng đợi biến mất mà không có metric. Cùng lỗi gốc làm `test_debounce_coalesce_and_dedup` fail 8/30 lần.
- **Nguyên nhân:** lỗi ở module, không phải ở test. Timer đã pop event khỏi `_pending_debounce` nhưng chưa enqueue; trong khoảng đó `flush()` thấy pending = 0 và unfinished = 0 nên trả về sớm, còn `stop()` bỏ luôn event đó.
- **Cách xử lý:** đếm callback in-flight; `stop()` flush (không hủy) debounce, xử lý hết hàng đợi hoặc đếm phần còn lại vào `pending_at_stop`, không cắt item đang chạy, trả metric. Sau sửa: flaky 0/30; stress 20 file System32 → 20/20 (drain) hoặc 6 + 14 `pending_at_stop` (drain-timeout 2 s), luôn đủ 20.
- **Trạng thái:** RESOLVED.

## T7. Run confirmatory hỏng ngay khi nạp dữ liệu vì DEV không có ca biên
- **Task:** 11C
- **Vấn đề:** run 1 dừng sau 0,2 giây, 0 output. Phải sửa code arm sau freeze, viết addendum, freeze và review lại.
- **Nguyên nhân:** một hàm TEST không decompile được nên `pseudocode` là null, còn code arm đọc nó như chuỗi. Dev đã biết hàm này từ lúc dựng corpus nhưng không báo tác giả arm. DEV không có ca nào như vậy, và preflight chỉ kiểm hash, schema và địa chỉ.
- **Cách xử lý:** giữ nguyên bằng chứng run 1 (HARNESS_ABORT), sửa hai chỗ, so lại trên DEV (kết quả arm tất định và 2.560 request không đổi), diễn tập nạp toàn bộ đầu vào TEST mà không gọi arm nào. Run 2 xong cả 4 arm, 0 lỗi.
- **Bài học:** trước freeze phải diễn tập bước nạp trên đúng dữ liệu confirmatory, không sinh output; mọi ca biên biết từ lúc dựng corpus phải có bản tương ứng trong test của arm.
- **Trạng thái:** RESOLVED.

## T8. Bộ kiểm chứng xác nhận "không thấy kernel32.dll" khi file có import DLL đó
- **Task:** 11H (lỗi có từ 07C)
- **Vấn đề:** 6/22 câu "không thấy" được chấp nhận ở TASK 08 seed 42 và 11/13 ở seed 7 là sai, nhưng hồ sơ ghi là đã kiểm. v5.2 dùng chung code này.
- **Nguyên nhân:** với truy vấn theo DLL hoặc theo tiền tố, `_in_scope` chỉ so câu của SLM với tên hàm, không so với tên DLL. Test cũ không có ca nào mà câu "không thấy" là tên DLL.
- **Cách xử lý:** `absence-rules-v1.1`: tên DLL có trong bảng là `CONTRADICTED`, tên DLL ngoài truy vấn là `OUT_OF_SCOPE`; tên API giữ quy tắc cũ. Phiên bản quy tắc vào khóa scan cache để kết quả cũ không được dùng lại. Trace đóng băng giữ nguyên.
- **Còn lại (nhỏ):** tên DLL viết thiếu đuôi `.dll`, ví dụ "msvcrt", vẫn được xử lý như tên hàm. Chưa thấy ca nào trong các trace đã quét.
- **Bài học:** nhãn "đã kiểm" phải có test cho mọi loại tên mà schema cho phép SLM điền, không chỉ loại mà truy vấn trả về.
- **Trạng thái:** RESOLVED.

## T9. Node B không thấy file bị ghi đè cùng kích thước trong lúc băm (Windows)
- **Task:** 12C (lỗi có từ Node B 1.2.0)
- **Vấn đề:** `test_04_mutation_during_hash_deterministic` thỉnh thoảng fail ở full suite, chạy riêng thì pass. Nếu file bị ghi đè cùng kích thước ngay sau khi băm, Node B vẫn ghi SHA-256 như file chưa đổi, trong khi analyzer có thể đọc nội dung khác.
- **Nguyên nhân:** Node B chỉ so `(dev, inode, size, mtime)` trước và sau khi băm (trên Windows không so ctime). NTFS chỉ cập nhật mtime theo nhịp đồng hồ hệ thống (đo được 0,5–1 ms trên máy DEV lúc có trình duyệt mở; mặc định Windows là 15,6 ms). Thử 2.000 lần ghi đè 4 byte liên tiếp: 1.902 lần stat giống hệt nhau. Băm 8 MB chỉ mất vài ms, nên test rơi vào cùng nhịp khi máy rảnh.
- **Cách xử lý:** Node B 1.2.1 mở file trên Windows bằng `CreateFileW` không có `FILE_SHARE_WRITE` (vẫn cho xóa/đổi tên, đã có kiểm identity). Tiến trình khác không mở được handle ghi mới trong lúc Node B đọc. Một vùng ánh xạ bộ nhớ có quyền ghi đã tạo từ trước vẫn có thể đổi nội dung; trường hợp này cần chương trình cố ý làm vậy và không xảy ra khi chép file thông thường. File đang bị ghi (ví dụ đang chép dở) trả `readable=UNAVAILABLE`, lý do `file_open_for_writing`, không có SHA-256. POSIX giữ nguyên `os.open` và kiểm stat. Test `test_04` trên Windows nay kiểm lần ghi bị từ chối và SHA-256 đúng với nội dung trên đĩa; thêm `test_04b`.
- **Bài học:** dấu thời gian file không phải bằng chứng nội dung không đổi; cần khóa ở mức hệ điều hành nếu muốn gắn hash với nội dung đã đọc.
- **Trạng thái:** RESOLVED trên Windows. POSIX vẫn chỉ dựa vào stat (không có khóa bắt buộc).

## T10. Analyzer chạy bằng Python gốc nên không thấy thư viện trong venv; lỗi bị che trên máy dev
- **Task:** 13B (lỗi có từ D6 ban đầu)
- **Vấn đề:**
  - Thử cài như người mới, bằng cách clone repo rồi chạy `setup.cmd`. Phát hiện D6 chạy mọi adapter bằng `sys._base_executable -I`, tức Python gốc chứ không phải python của venv.
  - Với `-I`, adapter không thấy thư viện cài trong venv. Trên một máy thật sự sạch, nơi `lightgbm`, `lief`, `numpy`, `jsonschema` chỉ có trong venv, mọi analyzer sẽ ra FAILED. Kết quả vẫn fail-closed, file hiện "Lỗi quét", nhưng sản phẩm không dùng được.
  - Lỗi bị che vì Python gốc trên máy dev đã cài sẵn các thư viện này. Version trùng với venv, nên kết quả TASK 11 và 12 không bị ảnh hưởng.
  - Cùng đợt cài này còn phát hiện: `requirements.txt` cũ chỉ có `psutil`, `setup.cmd` fail vì thiếu `jsonschema`, và không có bước cấp model.
- **Nguyên nhân:**
  - D6 cố ý tránh launcher venv, để không có tiến trình nào kịp sinh con trước khi vào Job.
  - Chưa từng có ai cài trên máy chỉ có venv.
- **Cách xử lý:**
  - Phần cài đặt đã sửa: `requirements.txt` đủ dependency runtime, ghim đúng version của Python gốc; `setup.cmd` báo lỗi rõ; `python -m dacn.install_model` chép model rồi kiểm SHA-256 với manifest, lệch thì từ chối.
  - `setup.cmd` tạm thời kiểm cả Python gốc và báo lỗi rõ nếu Python gốc thiếu thư viện.
  - D6 (Owner duyệt 2026-12-05): adapter chạy bằng python của venv, vẫn giữ `-I`, vẫn nằm trong Job; worker vẫn là Python gốc. Có test cho venv: thư viện chỉ có trong venv được thấy, launcher và tiến trình con đều trong Job, kill cả cây, giới hạn RAM, và `-I` chặn `PYTHON*`. Score giống hệt từng bit giữa Python gốc và venv.
- **Bài học:** phải thử cài trên môi trường không có sẵn dependency. Máy dev có thư viện cài toàn cục che được lỗi đóng gói.
- **Máy ảo sạch (2026-12-05, VirtualBox, chỉ CPU, `evaluation/task13/VM_INSTALL.md`):**
  - Analyzer trong venv chạy được; đỉnh RAM bằng host.
  - Self-test fail vì một test phụ thuộc thời gian (`test_08_process_exits_while_collecting`); đã sửa.
  - Agent hết giờ trên CPU và fail-closed; không nới timeout.
- **Trạng thái:** RESOLVED. Clone sạch trên host PASS; máy ảo sạch chỉ có CPU PASS ở lần 2 (`VM_INSTALL.md`). Agent trên máy ảo hết giờ và fail-closed; chưa thử máy ảo có GPU.

## T11. Broker riêng không thể dùng môi trường Python của ứng dụng làm trust boundary
- **Task:** 13, native control 2C.
- **Vấn đề:** broker cần private key/ledger và quyền Windows riêng, trong khi
  Python/venv và application code hiện tại do operator ghi được. Kiểm hash sau
  khi Python import stdlib là quá muộn. Import `orchestrator` còn kéo cả workflow,
  và D8/D9 cần `jsonschema`/dependencies; không thể bỏ validator để làm worker chạy.
- **Cách xử lý:** native host kiểm protected HKLM/CODE/runtime trước Process.Start;
  account `NT SERVICE\DACNControl` tách operator; DPAPI key trong DATA riêng. Build
  bundle byte-pin toàn host/runtime/app/vendor và installer yêu cầu independent
  manifest SHA từ artifact được review. Lazy package exports giữ API D8/D9;
  vendor/dependency phải được pin cùng bundle, không user-site/PYTHONPATH/.pth.
- **Bằng chứng hiện có:** actual native Framework compile, readonly pipe/preflight,
  pure ACL/authority deadline, synthetic native ledger và Node C/D9 tests. Host
  không có .NET SDK, dùng compiler Framework có sẵn; PowerShell script invocation
  bị execution policy, chỉ parse source. Không bypass policy hay cài service để thử.
- **Bài học:** code/config/unit tests không thay được kiểm chứng account, token,
  permissions và packaging trên môi trường Windows đích; tách build/source PASS
  khỏi live gate, giữ mọi interrupted intent để reconciliation, không tự replay.
- **Trạng thái:** PARTIAL — source và targeted tests đang hoàn thiện; protected
  install/credential UI/native effect/restore/reboot/recovery trên VM NOT_RUN.
- **Điều chỉnh ưu tiên của Owner:** nhánh service/CaseIO/token handoff hiện
  PARKED, giữ source và các diagnostic âm, không nhận toàn integration hiện
  tại là compile/runtime PASS. Không tiếp tục coi các tầng bảo vệ production
  này là điều kiện để bàn giao UI học thuật dùng được. M1 dùng normal-user
  jobs; lab helper cùng user sau M1 sẽ có contract/giới hạn riêng. T11 không
  được đóng RESOLVED vì các test boundary trước đó không chứng minh OS custody.
- **M2 native interop:** phát hiện Python 3.12/Node B dùng 64-bit NTFS serial
  (`st_dev`), còn BY_HANDLE_FILE_INFORMATION chỉ trả 32-bit volume serial. MOCK
  dùng `stat` nên che mismatch, đường native thật sẽ bị từ chối identity. Thêm
  additive `volume_serial_64` từ FileIdInfo trên cùng pinned handle, giữ nghĩa
  legacy volume_id32; LAB dùng full64 và kiểm lại sau pin. Test readonly native
  đối chiếu trực tiếp stat/file ID và high-bit mutation; không nhận unit này
  là bằng chứng effect/restore VM. Same-user lab không giải quyết key isolation.

## T12. Read-only dashboard và concurrent SQLite initialization làm hỏng commit/job
- **Task:** critical_bug_audit, 2026-12-09.
- **Vấn đề:** partial audit trước dùng NodeC writer lock cho GET, khiến GET đổi mtime thư mục và vi phạm read-only boundary. Bỏ lock mà không xử lý Windows sharing có thể làm `os.replace` của writer thất bại. Concurrent WorkStore còn gặp SQLITE_BUSY ngay khi đổi WAL dù có timeout.
- **Cách xử lý:** GET dùng validated atomic-generation snapshot, không tạo lock; NodeC writer retry sharing violation Windows có hạn 1 s, giữ generation cũ khi không thành công. Watch cold view đi qua static service reader, không constructor/recovery. WAL init retry chỉ BUSY/LOCKED tối đa 10 s; lỗi khác không bị che.
- **Bằng chứng:** `evaluation/critical_bug_audit/before_escalated.txt` 2 failed/48 passed; isolated baseline writer FAIL PermissionError; `targeted_snapshot_final.txt` 51 passed; integration lộ SQLITE_BUSY 1 failed/352 passed; `concurrency_after_retry.txt` 15 passed. Full regression cuối và independent Review xem báo cáo mới, không thay kết quả audit cũ.
- **Trạng thái:** RESOLVED trong phạm vi engineering — full cuối 1841 passed/0 failed/6 skipped, 101 subtests; independent Review PASS. Live Qwen/raw malware không nằm trong bằng chứng này. Không đổi security locks, research contract hoặc inference budgets.
- **Giới hạn còn lại (review TASK 15, 2026-12-12):** `WorkStore.read()` mở SQLite `mode=ro` trên DB WAL vẫn có thể tạo hoặc cập nhật file `-shm`/`-wal` cạnh DB. Vì vậy GET chưa thật sự "không ghi gì" ở mức filesystem; dữ liệu job và case không đổi. Không dùng `immutable=1`, vì khi đó SQLite bỏ qua WAL và có thể đọc thiếu job vừa commit. Ghi lại, không sửa.

## T13. Judge binding mơ hồ làm sai diễn giải chất lượng và cần tách lỗi protocol khỏi lỗi semantic
- **Task:** EMBER2024/local AI POC, 2026-12-10.
- **Vấn đề:** contract judge dùng zero-based claim index nhưng input không gán index rõ. Gemma 6/24 và Phi 24/24 sealed responses bị reject vì trả index 1; không thể suy đó là cùng số lỗi semantic. Review còn phát hiện scorer có thể lấy value từ response đã FAILED và cross-stage freeze chưa chung toàn experiment.
- **Cách xử lý:** sửa scorer giữ FAILED trong denominator, global execution seal và regression tests trước primary run. Giữ toàn bộ v1 raw/NO-GO. Một corrective DEV protocol dùng explicit claim IDs, per-request enum và exact-binding validator; fresh controlled anchor instances/keys được freeze trước inference, semantic rubric/models/token budgets giữ nguyên. Không repair verdict hay tune sealed set.
- **Bằng chứng:** 35 targeted tests PASS; v1 Gemma 14/24, Phi 0/24 strict score. Corrective 64 calls đều binding-valid, Gemma 21/24 nhưng critical FA 2/7, Phi 17/24 nên panel vẫn NO-GO. Không có primary semantic bulk ratings; không lấy agreement làm truth. Xem `evaluation/local_ai_poc/REPORT.md` và frozen runtime references.
- **Trạng thái:** RESOLVED về engineering binding/seal/accounting; semantic judge fitness NO-GO, expert human validation NOT_RUN. Không đổi production hoặc historical research artifacts; không suy corrective DEV thành independent confirmation.

## T14. Tập test chính thức EMBER2024 liệt kê mỗi file hai lần
- **Task:** 16, 2026-12-13.
- **Vấn đề:** JSONL của `Win32/Win64/Dot_Net_test.zip` (HF revision `3d23efef`) có 1.080.000 dòng, trong khi README ghi 540.000 file. Mỗi sha xuất hiện hai lần, cùng nhãn và cùng feature, chỉ khác trường capa `caps`. Lần chạy ngưỡng đầu tiên đếm đôi: mẫu số gấp đôi và khoảng tin cậy hẹp sai. Ngưỡng gần như không đổi vì các bản trùng đi thành cặp.
- **Cách xử lý:**
  - Script `task16-threshold-v2-script-v2` khử trùng theo sha256: giữ dòng đầu, và dừng nếu bản trùng khác nhãn hoặc khác feature. Số dòng trùng được ghi theo từng file.
  - Kết quả của v1 không được dùng.
- **Bằng chứng:** `evaluation/task16/threshold_v2_results.json` (`duplicate_rows` = 360.006 / 120.007 / 60.047; còn lại 539.940 file).
- **Trạng thái:** RESOLVED.

## T16. REA/Ghidra chậm và tốn RAM; giới hạn heap làm phân tích quá thời gian; Ghidra tạo đường dẫn dài hơn MAX_PATH
- **Task:** 22A, 2026-12-15.
- **Vấn đề:**
  - CLI của rea (mỗi lệnh một lần chạy) import lại file vào Ghidra mỗi lần, khoảng 3 phút mỗi lệnh. `--snapshot` không lưu chương trình đã phân tích.
  - Ở chế độ MCP, lần phân tích đầu tốn 168 giây cho notepad (360 KB). Peak RAM của cây Node + Java là 2,6 GiB, gấp bốn lần giới hạn 640 MiB của D6.
  - Ép heap Java xuống 2,5 GiB khiến Ghidra bị GC chặn: 224 giây, nên notepad TIMEOUT.
  - Ghidra viết file OSGi dưới scratch với đường dẫn hơn 260 ký tự. `os.unlink` không xóa được nên scratch bị bỏ lại.
- **Cách xử lý:**
  - Mỗi file dùng một phiên MCP: phân tích một lần, các truy vấn sau khoảng 0,1 giây mỗi lần.
  - Heap 4 GiB, giới hạn RAM riêng 6 GiB cho tool ghi scratch (đo trên máy DEV 32 GB).
  - Hàm xóa dùng đường dẫn `\\?\`. D5 xóa lại scratch sau mỗi lần chạy và ghi `CLEANUP_INCOMPLETE` nếu không xóa được.
  - Heap 4 GiB vẫn để notepad TIMEOUT: phân tích dao động từ 218 đến 247 giây tùy tải máy. Tắt 6 analyzer (tham số/kiểu, Function ID, PDB, RTTI, embedded media, calling convention) đưa xuống khoảng 152 giây, đánh đổi là kiểu tham số thô hơn và hàm thư viện giữ tên FUN_.
  - `analyze_function` trả về 4 MB mỗi hàm nên được thay bằng `procedure_pseudo_code`/`procedure_callees`/`procedure_callers` (khoảng 1 giây).
  - Thêm hạn chót mềm để trả kết quả `partial` thay vì TIMEOUT.
- **Bằng chứng:** `evaluation/task22/REPORT.md` (E2E, thời gian và RAM theo từng file), `tests/test_task22_code_view.py`.
- **Trạng thái:** PARTIAL.
  - Chưa có lần E2E nào chạy trọn notepad với bản sửa cuối, vì lần chạy lại bị Claude Code dừng khi máy thiếu RAM.
  - Máy ít RAM hơn chưa đo.
  - File lớn gần 8 MiB có thể chỉ cho kết quả `partial` hoặc TIMEOUT.
- **Cập nhật 22D (2026-12-17): "Xem sâu" hỏng với mọi file (DLL lẫn EXE), báo `provider_failed` sau chưa tới 1 giây.**
  - Đã chạy và thấy: stderr của adapter là `OSError: icacls could not label the scratch folder Low`. Chạy tay `icacls /setintegritylevel` trong `dacn_data\artifacts` bị từ chối (rc 5), còn trong `%TEMP%` thì chạy được. Gốc repo đang có ACE Modify tường minh (có nhóm `CodexSandboxUsers`). Token người dùng ở mức Medium nên không dùng được quyền Administrators F. Đổi nhãn bằng icacls cần WRITE_OWNER, mà quyền Modify không có.
  - Suy luận, chưa chứng minh: ACL đổi sau E2E TASK 22, nhiều khả năng do sandbox của Codex.
  - Cách sửa: tạo scratch với nhãn Low ngay trong security descriptor của `CreateDirectoryW` (`S:(ML;OICI;NW;;;LW)`, không kèm DACL nên DACL vẫn kế thừa như cũ). Cách này không cần WRITE_OWNER và không đổi ACL nào. containment-v1 giữ nguyên.
  - Giới hạn của rea (không vá): nếu đường dẫn thư mục tạm có một thành phần bắt đầu bằng dấu chấm (ví dụ `.tmp`), rea bỏ nó và tạo `rea-ghidra-*` ở thư mục cha "an toàn" gần nhất. Tiến trình Low không ghi được ở đó nên báo `execution_failure`. Vì vậy home của DACN không được nằm dưới thư mục có tên bắt đầu bằng dấu chấm.
  - Bằng chứng: `tests/test_task22d_code_view_fixes.py`, E2E dashboard 22D (trong báo cáo gửi coordinator).

## T17. Tên người ký không phải chữ Latin bị mất chữ, và lỗi này lọt tới tận kết quả nghiên cứu
- **Task:** 27, 2026-12-25.
- **Vấn đề:** công cụ chữ ký đọc đầu ra của PowerShell theo bảng mã của cửa sổ lệnh, nên tên tiếng Trung thành «????». Không có báo lỗi nào. Ở TASK 26 v2.1, code so «????» với tên công ty rồi viết rằng hai tên khác nhau, trong khi chúng trùng nhau. Đó là 2 trong 4 câu gây hiểu sai của lần đo đó.
- **Cách sửa:** PowerShell xuất UTF-8, giải mã chặt; không giải mã được thì ghi `NOT_CHECKED`. `static.signature` 0.1.1, rules `signature-v0.2`, `scan-cache-v4`. Hai schema `signature-*-v1` nhận cả v0.1 và v0.2 nên hồ sơ cũ vẫn mở được; tên không đọc được ở hồ sơ cũ được ghi rõ và không đem so.
- **Bài học:** dữ liệu hỏng phải được đánh dấu là không đọc được ngay tại công cụ. Kết quả TASK 26 giữ nguyên, không tính lại.
- **Bằng chứng:** `tests/test_task27_explain_card.py`, `tests/test_task09b_evidence_tools.py`.
- **Trạng thái:** RESOLVED.

## T18. Phần suy nghĩ của AI bị cắt ở 240 ký tự suốt nhiều vòng đo mà không ai báo
- **Task:** 28, 2026-12-25 (lỗi có từ TASK 26).
- **Vấn đề:** mẫu JSON của bước điều tra giới hạn mục `thought` ở 240 ký tự. Gần như mọi bước đều chạm giới hạn và dừng giữa câu, trước khi AI kịp nêu lý do chọn việc tiếp theo. JSON vẫn hợp lệ nên không có báo lỗi nào, và các báo cáo TASK 26, 27 không nhắc tới.
- **Bằng chứng:** `evaluation/task28/PLAN.md` mục 1.1 và E1. Bị cắt ở 150/155 bước của v2.1 và khoảng 95% bước ở mọi vòng TASK 26. Khi nới lên 1.500 ký tự, quyết định đầu tiên của 9B có gọi công cụ tăng từ 12 lên 14 trên 17 câu; 4B giữ nguyên 17. Chênh 2 câu, một seed, nên tác động đo được là nhỏ và không đủ để giải thích kết quả FAIL trước đó.
- **Cách sửa:** `step-v4` bỏ mục suy nghĩ tự do, thay bằng một câu ngắn "còn thiếu gì" (tối đa 300 ký tự). Nhật ký ghi `missing_cut` mỗi khi câu đó bị cắt.
- **Bài học:** giới hạn độ dài trong mẫu JSON cắt chữ mà không báo lỗi. Mọi mục có giới hạn phải được đếm số lần chạm giới hạn và số đó phải có trong báo cáo. Kết quả TASK 26 và 27 giữ nguyên, không tính lại.
- **Trạng thái:** RESOLVED về lỗi cắt chữ. Tác động lên chất lượng câu trả lời chưa đo riêng.
