# Báo cáo tổng kết DACN-2026-Agent (13C, Owner duyệt 2026-12-06)

Owner duyệt báo cáo này ngày 2026-12-06. Mọi số liệu dưới đây được chép từ artifact và báo cáo đã có, kèm đường dẫn nguồn; báo cáo này không tính thêm số mới. Đính chính TASK 13 cùng ngày: nhãn bằng chứng TASK 11 theo provenance là independent confirmatory trên cohort chỉ có file được giả định lành tính theo nguồn; không đổi số liệu hoặc frozen artifacts.

## 1. Tóm tắt cho người đọc không chuyên

**Dự án làm được gì.** Đây là một prototype nghiên cứu, kiểm tra file chương trình Windows (PE) mà không bao giờ chạy file:
- Hệ thống băm và định danh file, chạy một bộ phát hiện học máy (LightGBM) và sáu công cụ đọc file, rồi ghi mọi bằng chứng vào một hồ sơ (case).
- Người dùng xem kết quả trên dashboard chạy ngay trên máy, bằng tiếng Việt.
- Nếu muốn, người dùng nhờ một mô hình ngôn ngữ nhỏ chạy tại chỗ (Qwen 3.5 4B qua Ollama) đọc lại bằng chứng và viết nhận xét có trích dẫn.
- Việc chặn file luôn cần người duyệt, và trong sản phẩm hiện chỉ là mô phỏng.

**Điều đã biết chắc:**
- Bộ phát hiện chạy tốt trên dữ liệu chuẩn EMBER2018.
- Phần kỹ thuật (luồng quét, kiểm soát công cụ, dashboard, cài đặt) chạy được và có test.

**Điều đã thử và KHÔNG thành:** chưa có bằng chứng nào cho thấy mô hình ngôn ngữ 4B giúp phát hiện mã độc tốt hơn bộ phát hiện hay bộ luật viết tay.
- Mô hình không bắt được lỗi nào của bộ phát hiện (0/50 ca).
- Khi có thêm dữ kiện cấu trúc file, nó không hơn bộ luật.
- Trên file lành tính, nó làm tăng số file phải xem lại so với chỉ dùng bộ phát hiện (so với bộ luật thì giảm).

Vì vậy, trong sản phẩm, mô hình chỉ giữ vai trò đọc lại và viết nhận xét khi người dùng yêu cầu.

**Điều chưa biết:**
- Hệ thống chưa được thử trên file mã độc thật dạng PE, vì việc này vẫn `BLOCKED` theo quy định dữ liệu.
- Chưa có kết quả chấm của người.

## 2. ENGINEERING

**Trạng thái: PASS** (xem 2.4). Agent trên máy chỉ có CPU hết giờ và fail-closed.

### 2.1 Những gì đã có
- **Luồng quét.**
  - Node B băm và định danh file. Node C giữ hồ sơ. Lớp D1–D9 kiểm soát mọi lần chạy công cụ: allowlist mặc định từ chối, chạy trên bản copy đã khóa SHA-256, kiểm kết quả, commit.
  - `scan` và `watch` có chế độ `--fast` (chỉ detector và công cụ tĩnh) và chế độ đầy đủ (Agent v5.2 cùng `action-policy-v2.1`).
  - Nguồn: `docs/CONTRACTS.md`, `docs/ARCHITECTURE_TASK12.md`.
- **Dashboard local** (TASK 12): danh sách file, chi tiết file, nhật ký, và nút "Nhờ AI điều tra". Nguồn: `evaluation/task12/REPORT.md`.
- **TASK 13A:**
  - `absence-rules-v1.2` sửa lỗi chấp nhận sai câu "không thấy module".
  - Detector đọc file có giới hạn.
  - File trên 8 MiB có trạng thái riêng "Chưa phân tích: file lớn hơn 8 MiB", thay vì báo lỗi.
  - Giới hạn RAM cho cả nhóm tiến trình (`execution-control-v1.1`, 640 MiB; trạng thái của mức này ghi ở `docs/CONTRACTS.md`).
  - Nguồn: `evaluation/task13/REPORT.md`, `docs/CONTRACTS.md`.
- **TASK 13B:**
  - `requirements.txt` ghim đủ thư viện.
  - `setup.cmd` báo lỗi rõ.
  - `python -m dacn.install_model` kiểm SHA-256 của model với manifest.
  - Analyzer chạy bằng python của venv, vẫn trong Job và vẫn có `-I`. D5 pin SHA của launcher venv, của Python gốc và của `pyvenv.cfg`.
  - Đã cài được trên một máy ảo sạch.
  - Nguồn: `evaluation/task13/CLEAN_CLONE.md`, `evaluation/task13/VM_INSTALL.md`.

### 2.2 Bằng chứng (unit test và đo DEV)
- Full suite gần nhất: 1509 passed, 0 failed, 4 skipped (TASK 13B, commit 8b6f0bc). Đây là unit và integration test, không phải bằng chứng nghiên cứu.
- `scan --fast`: trung vị khoảng 6,3 s mỗi file, 6,6 s nếu tính cả khởi động CLI. Loại: DEV, 20 file lành tính System32, đo 1 lần. Nguồn: `evaluation/task12/fast_timing.json`.
- `scan` đầy đủ với Agent v5.2: p50/p95 = 41,1/56,8 s (seed 42) và 43,4/61,6 s (seed 7), trên 100 file lành tính, Qwen thật. Nguồn: `evaluation/task11/REPORT.md`.
- RAM đỉnh của cả Job (DEV):
  - 182 MiB trên file thường; 303 MiB trên bộ ca xấu nhất ≤ 8 MiB.
  - Cố định số luồng native = 1 làm giảm từ 1147 MiB, và score giống hệt từng bit trên 19 file DEV cùng 1000 bản ghi EMBER.
  - Nguồn: `evaluation/task13/REPORT.md`, `threads_equivalence.json`, `ram_measure_worst.json`.

### 2.3 Giới hạn đã biết
- **8 MiB.** Agent và các analyzer chỉ xử lý file tối đa 8 MiB. File lớn hơn chỉ được định danh (SHA-256). Không nâng giới hạn này, xem 3.3.
- **Không có sandbox.** Job Object, timeout và giới hạn output chỉ là kiểm soát tiến trình, không phải cô lập mức hệ điều hành. Không có phân tích động.
- **Prevention là MOCK.** Chặn thực thi trong sản phẩm là mô phỏng hoặc dry-run. NTFS thật chỉ chạy trong lab VM.
- **Mức RAM 640 MiB:** mức chính thức (Owner duyệt 2026-12-06; `docs/CONTRACTS.md`). Đỉnh đo được là 303 MiB trên host và 304 MiB trên máy ảo. Còn hạn chế: Windows không bảo đảm thông báo chạm giới hạn sẽ tới (xem `docs/CONTRACTS.md`).
- **Pin interpreter:** DLL của Python, thư viện chuẩn và site-packages không được pin SHA (file `.pth` vẫn chạy dưới `-I`). Nguồn: `docs/CONTRACTS.md`.
- **Agent trên máy không có GPU:** trên máy ảo 6 lõi chỉ có CPU, Agent hết giờ ở cả hai lần (97–105 s) và ra INVESTIGATION_INCOMPLETE, MANUAL_REVIEW. Không nới timeout. Chưa thử máy ảo có GPU. Nguồn: `evaluation/task13/VM_INSTALL.md`.
- **D8:** key nằm trong bộ nhớ; approval chưa ghi vào Node C; request và journal chưa ký; trên máy một người thì người yêu cầu và người duyệt là cùng một tài khoản. Nguồn: README.md (mục Giới hạn), `docs/ARCHITECTURE_TASK12.md`.
- **Agent:**
  - SLM 4B bám ràng buộc kém, và quyết định có thể khác nhau giữa các lần chạy. Độ lặp lại 3/5 file (DEV, n = 5), nguồn `evaluation/task10/PROTOCOL.md`.
  - Một trích dẫn hợp lệ không chứng minh câu viết là đúng.

### 2.4 TASK 13B: PASS trên máy ảo sạch chỉ có CPU
- Clone sạch trên host: `setup.cmd` PASS, `scan --fast` COMPLETED, mọi analyzer SUCCESS khi chạy trong venv. Score giống hệt từng bit giữa Python gốc và venv. Nguồn: `evaluation/task13/CLEAN_CLONE.md`, `venv_equivalence.json`.
- Máy ảo VirtualBox sạch (Windows 11, 6 CPU, 12 GiB, không GPU):
  - Lần 1: `setup.cmd` FAIL vì một self-test phụ thuộc thời gian; đã sửa test.
  - Lần 2, trên cùng máy ảo đã cài Python, Git và Ollama từ lần 1, nhưng clone và `.venv` mới: `setup.cmd` PASS, 130 test OK. Model sửa 1 byte bị từ chối. `scan --fast` cho 20/20 file lành tính ra benign. Dashboard chỉ nghe loopback.
  - RAM đỉnh 304 MiB, không chạm giới hạn.
  - Agent hết giờ, fail-closed.
- Nguồn: `evaluation/task13/VM_INSTALL.md`.

## 3. RESEARCH

**Trạng thái milestone Research: `PARTIAL`.** Mọi kết quả về Agent là DEV, trừ chỗ ghi khác. Chưa có đánh giá nào trên malware raw PE. Câu hỏi gửi giảng viên, "giá trị của SLM là tự động hóa/kiểm chứng được (a) hay phải hơn baseline (b)", vẫn đang chờ trả lời.

### 3.1 Bộ phát hiện (FEATURE_RECORD_REPLAY)
- EMBER2018 test, 200 000 bản ghi, ngưỡng chọn trên validation: precision 0,989, recall 0,917, AUC 0,993. Nguồn: `research/independent_static_ml/REPORT.md`.
- Điểm của LightGBM là raw score, không phải xác suất.
- Trên raw PE, mới thử với file lành tính: 35/35 file Microsoft có chữ ký đều chạy xong (TASK 05D). Tập này dễ cho detector. Nguồn: `evaluation/task05d/REPORT.md`.

### 3.2 Agent và SLM: các kết quả, giữ nguyên cả kết quả âm và null

| Task | Câu hỏi | Kết quả | Loại bằng chứng, track | Nguồn |
|---|---|---|---|---|
| 05C | Agent có bắt được lỗi của detector không? | **Không.** 0/50 ca detector sai (25 FP + 25 FN) bị Agent phát hiện; 100 % ca được Agent ghi là "nhất quán" | Qwen thật, DEV, FEATURE_RECORD_REPLAY, 120 bản ghi EMBER | `evaluation/task05c/REPORT.md` |
| 06B-J | Tool tự chủ có làm tăng giá trị điều tra không? | **INCONCLUSIVE, nghiêng về âm** | Qwen thật, confirmatory đã đăng ký trước, 20 PE lành tính × 3 arm = 60 báo cáo, chạy 1 lần. Track: RAW_PE (`evaluation/task06b_j/AUDIT.md`). LLM judge còn provisional; human grading PENDING | `evaluation/task06b_j/CONFIRMATORY_REPORT.md` |
| 07B | Query import có chỉ mục có giúp không? | M1b: V4 7/8, BASE 0/8 (cả hai seed). **Kết quả âm theo tiêu chí đăng ký trước:** câu "không thấy" không có scope tăng lên 12/20 và 11/20 (0,60 và 0,55), so với BASE 1/19 và 4/20 (0,05 và 0,20), nên hàng 1 của bảng quyết định ("lát cắt 1 có tác dụng") **KHÔNG ĐẠT** | Qwen thật, `DEV_EVALUATION_FRESH_COHORT`, RAW_PE_E2E, 20 PE lành tính × 2 seed | `evaluation/task07b/REPORT.md` |
| 07D | v4.3 so với baseline không grounding (NOGROUND) | Độ chính xác proxy: v4.3 15/20 và 17/20; BASE 7/20 và 9/20; V4 12/20 và 10/20; NOGROUND 13/20 và 14/20. So với NOGROUND cùng tool thì **không khác biệt rõ**, và v4.3 chậm hơn (40,7/39,2 s so với 15,5/18,6 s mỗi run). **Kết quả null:** grounding không làm giảm bịa API (v4.3 0/17, NOGROUND 0–1/17 theo S1) | Qwen thật, DEV_DIAGNOSTIC, metric tất định (proxy, không phải chấm ngữ nghĩa), cohort 07B/07C: 20 case × 2 seed (42, 7). Track: RAW_PE_E2E (`evaluation/task07d/PROTOCOL.md`) | `evaluation/task07d/REPORT.md` |
| 08 | Có fact cấu trúc PE thì Agent có hơn rule không? | **Âm:** AGENT bắt lỗi detector 6/20 và 4/20 (FN∪FP), RULES 3/20; báo động giả AGENT 6/20 và 3/20 (TP∪TN), RULES 5/20. Tiêu chí catch ≥ 0,30 không đạt ở s7, false_alarm ≤ 0,20 không đạt ở s42. AGENT ≈ RULES, chênh lệch nằm trong nhiễu | Qwen thật, DEV, FEATURE_RECORD_REPLAY, 40 run mỗi seed (20 FN∪FP, 20 TP∪TN), 2 seed | `evaluation/task08/REPORT.md` |
| 11 (E1) | Trên 100 file lành tính, cần xem lại bao nhiêu file? | Detector 0, rule 96, Agent 31/32 (hai seed); 66/100 file đổi hành động giữa hai seed. **AI làm tăng số file phải xem** | Qwen thật, INDEPENDENT_CONFIRMATORY, RAW_PE_E2E; 100 file giả định lành tính theo nguồn, chưa có nhãn độc lập | `evaluation/task11/REPORT.md`, `evaluation/task11/results/E1_AGENT_s42_attempt1.json` |
| 11 (E2) | Agent có nhạy với ngữ cảnh vị trí không? | **KHÔNG ĐẠT:** đối chứng bị nâng mức 9/10, trong khi ngưỡng là ≤ 1/10; có 1 ca đề xuất BLOCK trên file lành tính | Qwen thật, INDEPENDENT_CONFIRMATORY, RAW_PE_E2E; 10 cặp byte lành tính theo nguồn, một seed | `evaluation/task11/REPORT.md`, `evaluation/task11/results/E2_AGENT_s42_attempt1.json` |
| 11 (E3) | Agent có giúp phát hiện malware không? | **BLOCKED.** Theo quy tắc dự án (CLAUDE.md §4, Owner duyệt 2026-11-28), dùng binary SOREL cần xác nhận của giảng viên ghi trong `docs/MALWARE_DATA_AUTHORIZATION.md`; hiện chưa có xác nhận | — | `evaluation/task11/REPORT.md`, `evaluation/task10/PROTOCOL.md` §3 |
| 11 (W2) | Có giảm thời gian làm việc của người không? | **PENDING** (cần người thật) | — | `evaluation/task11/REPORT.md` |
| 11C cổng 1A | SLM đọc mã dịch ngược có hơn rule không? | **FAIL:** số hàm đúng hoàn toàn trên 120: rule 105, SLM 92 | Qwen thật, protocol đăng ký trước | `evaluation/task11c/REPORT.md` |
| 11C-R | Dữ liệu giả lập có tách được báo nhầm không? | **INSUFFICIENT_DATA:** test chỉ có 18 báo nhầm, dưới mức 30 đã chốt | Protocol đăng ký trước, dừng ở bước gate | `evaluation/task11c_r/REPORT.md` |
| 11H | Pilot chấm của người | **NOT_RUN:** file trả về không dùng được | — | `evaluation/task11h/REPORT.md` |

### 3.3 TASK 13, Bậc 2: có nên nâng giới hạn 8 MiB không?
- Protocol đăng ký trước (commit 3e76725) và chạy đúng một lần. Loại: chẩn đoán DEV, FEATURE_RECORD_REPLAY, trên EMBER test (chính dữ liệu đã dùng để báo cáo detector).
- **Kết luận theo protocol: `INSUFFICIENT_DATA`.** Nhóm 8–32 MiB chỉ có 200 mẫu độc hại, dưới mức tối thiểu 300. Bậc 2 đóng với trạng thái `NOT_PURSUED`, và giới hạn 8 MiB giữ nguyên.
- Mô tả, không phải kết luận theo protocol: FNR nhóm ≤ 8 MiB là 8,23 % (8 214/99 794), nhóm 8–32 MiB là 36,5 % (73/200).
- Nguồn: `evaluation/task13/TIER2_PROTOCOL.md`, `tier2_fnr_result.json`, `REPORT.md`.

### 3.4 Đánh giá của người và dữ liệu mã độc
- Chấm của người: **NOT_RUN** (11H), và W2 **PENDING**. Các điểm của LLM judge (06B-J) vẫn là provisional.
- Malware raw PE (E3, SOREL): **BLOCKED**. Đây là quy tắc dự án trong CLAUDE.md §4 (Owner duyệt 2026-11-28): binary SOREL chỉ được dùng sau khi Owner ghi xác nhận của giảng viên vào `docs/MALWARE_DATA_AUTHORIZATION.md`. Hiện chưa có xác nhận. Nguồn: `evaluation/task10/PROTOCOL.md` §3.

### 3.5 Kết luận nghiên cứu
- Với cấu hình và dữ liệu đã thử, SLM 4B không cộng thêm giá trị phát hiện so với detector hay rule.
- Giá trị còn lại là khả năng đọc lại bằng chứng và viết nhận xét có trích dẫn, có kiểm chứng tự động; giá trị này chưa được người dùng thật đánh giá.
- Muốn kết luận rộng hơn cần đánh giá độc lập: malware raw PE được phép dùng, và người chấm.
