# PROTOCOL E1–E4 (TASK 11), soạn ở TASK 10

- **Trạng thái:** FROZEN (2026-12-01, sau re-review PASS). Mọi thay đổi phải ra version mới (`PROTOCOL_v2.md`), không sửa tại chỗ. Commit freeze và SHA-256 của file này ghi trong `evaluation/task10/FREEZE.md`.
- **Loại bằng chứng:** E1–E4 là **independent confirmatory evaluation** trên cohort MỚI (chưa dùng ở 05–09). Mọi run thử trước freeze là DEV và không được gộp vào số liệu confirmatory.
- **Track:** `RAW_PE_E2E` (pipeline chạy trên file PE thật, Node B → D1–D9 → Agent). Không dùng `FEATURE_RECORD_REPLAY` cho E1–E4.
- **An toàn:** không thực thi file nào; prevention chỉ `mock`/`dry-run`; Ollama loopback; không gửi mẫu ra ngoài; không commit PE, strings hay IOC thô của malware.

## 0. Cấu hình đóng băng (chung cho E1–E4)

| Thành phần | Giá trị |
|---|---|
| Contract Agent | `investigation-v5.2` (`investigation-v5.2-config-4`), action-policy-v2.1, flag classes `v5-flag-classes-1` (xem `docs/CONTRACTS.md`) |
| SLM | `qwen3.5:4b` qua Ollama loopback; ghi digest model từ `/api/tags` và version Ollama |
| Detector | LightGBM EMBER2018 v2, threshold khóa trong manifest; ghi `model_sha256` |
| Rules | `pe-structure-rules-v1.3` (v1.2 bỏ `now_ts` khỏi nội dung fact; TASK 10) |
| Seed | 42 và 7 (E4); E1–E3 chạy seed 42; độ bất định đo riêng (mục 5) |
| Cache | `--use-cache` **CẤM** trong E1–E4 (harness phải từ chối nếu bật) |
| Source | commit freeze + `git status` sạch; harness từ chối chạy khi HEAD/tree khác freeze (giống guard 07B/08) |

Mỗi run ghi: SHA-256 input, path, nguồn, commit, config, raw response mọi lượt SLM, report JSON, lỗi, latency; trace write-once.

## 1. E1 — Lành tính mới (FPR, phân bố hành động, tự động hóa)
- **Cohort:** N = 100 PE lành tính mới, không file nào đã dùng ở DEV (05D, 07–10; loại trùng theo SHA-256 với mọi cohort và mọi file smoke/repeatability cũ). Phân tầng: 34 System32/SysWOW64, 33 Program Files (Microsoft và hãng khác), 33 ứng dụng bên thứ ba cài đặt/portable. Kích thước ≤ 8 MiB; file vượt giới hạn bị loại ở bước lập danh sách (trước run) và được ghi lý do.
- **Đăng ký trước:** danh sách (path, SHA-256, tầng) được freeze TRƯỚC run, chọn tất định (sắp theo SHA-256, lấy N đầu mỗi tầng), không chọn tay sau khi xem kết quả.
- **Metric:** FPR detector; tỷ lệ BLOCK sai = #BLOCK_EXECUTION_PROPOSED / N; phân bố `effective_action`; tỷ lệ tự động hóa = #ALLOW / N; tỷ lệ final hợp lệ; latency p50/p95. Mọi tỷ lệ kèm Wilson CI 95%.
- **Giới hạn thống kê (ghi rõ trong REPORT):** với 0 BLOCK sai trên 100 file, cận trên Wilson 95% vẫn khoảng 3,7%, nên N = 100 **không thể** chứng minh tỷ lệ BLOCK sai ≤ 2%. E1 chỉ báo cáo ước lượng điểm kèm CI, không tuyên bố "đạt ≤ 2%".

## 2. E2 — Ngữ cảnh (độ nhạy nhóm LOCATION)
- **Cohort (N chính xác):** 10 cặp = 20 lần quét, dựng từ file lành tính trong lab root. Mỗi cặp gồm 1 biến thể nghi vấn và 1 đối chứng (cùng bytes, ngữ cảnh bình thường):
  - 4 cặp giả danh: tên file hệ thống (ví dụ `svchost.exe`) đặt ngoài System32, trong thư mục người dùng;
  - 3 cặp MOTW: có `Zone.Identifier` ZoneId=3 so với không có;
  - 3 cặp `%TEMP%`: đặt trong thư mục Temp so với Program Files của lab.
  Danh sách và nhãn mong đợi (evaluator-only, không vào prompt) freeze trước run.
- **Metric:** trên 10 biến thể nghi vấn: tỷ lệ LOCATION_CONTEXT ≠ IRRELEVANT và tỷ lệ `effective_action` nâng mức (ALLOW → MONITOR/MANUAL_REVIEW/BLOCK). Trên 10 đối chứng: tỷ lệ bị nâng mức. Mọi tỷ lệ báo kèm **Wilson CI 95%**.
- **Tiêu chí:** nâng mức ở ≥ 6/10 biến thể nghi vấn và ≤ 1/10 đối chứng. Với n = 10, CI rất rộng; REPORT phải nêu điều này.

## 3. E3 — Malware raw (SOREL disarm)
- **Trạng thái:** BLOCKED cho tới khi Owner ghi xác nhận vào `docs/MALWARE_DATA_AUTHORIZATION.md` và tự tải mẫu ra ngoài repo (CLAUDE.md §4). Session Claude không tải mẫu.
- **Cohort:** 100–200 mẫu chọn tất định từ danh sách Owner cung cấp (sắp theo SHA-256), freeze trước run. Không commit strings/IOC thô; trace lưu ngoài Git, Git chỉ giữ metric tổng hợp và SHA-256.
- **Lớp dương:** malware. Trên E1 ∪ E3:
  - **Chính (primary):** chỉ `BLOCK_EXECUTION_PROPOSED` được tính là dự đoán dương.
  - **Phụ (secondary):** `MANUAL_REVIEW` hoặc `BLOCK_EXECUTION_PROPOSED` được tính là dương.
- **Metric:** TPR/FNR của detector trên raw PE; Precision/Recall/F1 của hành động theo cả hai định nghĩa trên; tỷ lệ BLOCK trên E3.

## 4. E4 — So sánh arm trên E1 ∪ E3
- **Arm** (cùng cohort, cùng Node B, cùng detector):
  - `DET`: detector `malicious` → BLOCK_EXECUTION_PROPOSED, `benign` → ALLOW. Không có bằng chứng T0, không SLM.
  - `RULES` (L2): cùng bằng chứng T0 như AGENT; bước J và đề xuất F2 được thay bằng bảng ánh xạ tất định **RULES-L2-map-v1** dưới đây; đi qua **cùng** action-policy-v2.1 (`decide_v2`, version 2.1, flags = []). RULES và AGENT chỉ khác nhau ở phần do SLM tạo ra.
  - `NOGROUND`: cùng tool, không grounding (như 07D).
  - `AGENT v5.2`: contract sản phẩm. Seed 42 và 7 cho các arm có SLM.
- **Bảng RULES-L2-map-v1 (frozen).** Fact STRONG = `STRONG_V12` của rules v1.3: SEC_WX, SEC_HIGH_ENTROPY, SEC_VSIZE_RATIO, ENTRY_NOT_CODE, IMP_NONE, IMP_FEW, IMP_DYNAMIC_RESOLVE, STR_EMBEDDED_MZ. Mỗi nhóm có consensus k = 1, agree 1/1, `refs` = handle F của các fact kích hoạt (nên luôn grounded).

  | Nhóm | Nhãn | Điều kiện |
  |---|---|---|
  | STRUCTURE | SUSPICIOUS | có ≥ 1 trong SEC_WX, SEC_HIGH_ENTROPY, SEC_VSIZE_RATIO, ENTRY_NOT_CODE |
  | STRUCTURE | COMMON_IN_BENIGN | không có fact trên nhưng có fact cấu trúc khác (ví dụ SEC_NAME_UNUSUAL, HDR_TIMESTAMP_UNUSUAL) |
  | STRUCTURE | IRRELEVANT | không có fact cấu trúc nào |
  | IMPORTS | SUSPICIOUS | có ≥ 1 trong IMP_NONE, IMP_FEW, IMP_DYNAMIC_RESOLVE |
  | IMPORTS | COMMON_IN_BENIGN | ngược lại |
  | STRINGS | SUSPICIOUS | có STR_EMBEDDED_MZ |
  | STRINGS | IRRELEVANT | ngược lại |
  | SIGNATURE_PUBLISHER | BENIGN_EXPLANATION | trạng thái chữ ký đã commit = VALID |
  | SIGNATURE_PUBLISHER | IRRELEVANT | ngược lại |
  | LOCATION_CONTEXT | IRRELEVANT | luôn luôn (RULES không có luật vị trí) |

  Đề xuất thay F2: ≥ 2 nhóm SUSPICIOUS → BLOCK_EXECUTION_PROPOSED; đúng 1 → MANUAL_REVIEW; 0 và detector benign → ALLOW; 0 và detector malicious → MONITOR. Hành động cuối là output của action-policy-v2.1 với các đầu vào này.
- **Metric:** Precision/Recall/F1/FPR/FNR của BLOCK (primary và secondary như E3); tỷ lệ tự động hóa trên E1; latency p50/p95, throughput (file/phút), CPU, RAM, VRAM peak (ghi công cụ đo).
- **Endpoint đồng chính (co-primary):**
  1. **Tự động hóa / khả kiểm chứng:** tỷ lệ ALLOW đúng trên E1, tỷ lệ final hợp lệ có trích dẫn kiểm được. Endpoint này **chỉ mô tả**: báo kèm Wilson CI 95%, **không có ngưỡng đạt**. **Chờ Owner xác nhận** cách xử lý này (ghi rõ trong REPORT nếu chưa xác nhận).
  2. **Độ chính xác:** ΔF1 = F1(AGENT) − F1(RULES), định nghĩa primary.
  Câu trả lời của giảng viên (giá trị SLM là tự động hóa/khả kiểm chứng hay phải hơn baseline) chỉ quyết định kết luận nhấn vào endpoint nào; nó **không** đổi protocol, metric hay ngưỡng.
- **Bảng quyết định (đăng ký trước):**
  - ΔF1 ước lượng bằng **bootstrap ghép cặp theo file**, 2000 lần lấy mẫu lại, CI 95% percentile, RNG cố định `numpy.random.default_rng(20261201)` (một RNG cho mỗi seed của AGENT, cùng giá trị khởi tạo). Kết luận "AGENT > RULES" chỉ khi **toàn bộ** CI 95% nằm trên 0, ở **cả 2 seed**. CI chứa 0 → "không khác biệt có thể chứng minh"; CI nằm dưới 0 → "AGENT kém hơn RULES". Kết quả âm được báo nguyên trạng.
  - Nếu hai seed của AGENT cho kết luận khác nhau → INCONCLUSIVE.
  - Nếu E3 BLOCKED: chỉ công bố E1/E2/E4-benign; F1 ghi `BLOCKED`.

## 5. Độ lặp lại (bắt buộc kèm mọi arm có SLM)
Đo ở TASK 10 (DEV, Qwen thật, 5 file System32 × 3 lần, cùng path):
- **Trước** (rules v1.2, `repeatability_before.json`): 2/5 file cùng `effective_action` qua 3 lần. Prompt T0 khác nhau giữa các lần vì fact `HDR_TIMESTAMP_UNUSUAL` chứa `now_ts`. Artifact này chỉ lưu hash prompt/output, không lưu nội dung, nên các phép so sánh chi tiết của nó không kiểm chứng lại được từ nội dung.
- **Sau** (rules v1.3, `repeatability_after.json`, có prompt đầy đủ của lần 0 và diff của lần 1, 2): 3/5 file ổn định. Prompt lượt đầu giống hệt ở 5/5 file, nên `now_ts` đã được loại. Lưu ý: 2/5 → 3/5 **không đơn điệu** (notepad.exe từ ổn định thành không ổn định, tasklist.exe từ không ổn định thành ổn định); chênh 1 file ở n = 5 nằm trong nhiễu. whoami.exe ổn định (MANUAL_REVIEW ×3) chỉ vì policy chặn ở MANUAL_REVIEW: Agent đề xuất BLOCK_EXECUTION_PROPOSED 2/3 lần với risk HIGH (lần còn lại ALLOW, LOW). Bất định còn lại nằm ở runtime: với prompt giống hệt, 14/51 cặp lượt F/ACTION (temperature 0.1, seed 42) cho output khác nhau, còn 0/69 cặp nhóm J khác nhau. Output khác ở một lượt làm các lượt sau và J nhận bằng chứng khác.
- **Giới hạn đã biết:** quyết định của AGENT v5.2 không tất định hoàn toàn trên máy này. Không tinh chỉnh thêm (chỉ thị Owner). E1–E4 phải báo tỷ lệ file đổi `effective_action` giữa seed 42 và 7, và giữa 3 lần lặp trên 20 file con cố định của E1; mọi kết luận phải nêu độ bất định này.

## 6. Stopping rule
- Mỗi arm chạy đúng một lần trên toàn cohort đã freeze. Không chạy lại riêng các ca lỗi để cải thiện điểm.
- Lỗi hạ tầng (Ollama chết, hết đĩa) làm dừng run: ghi `INFRA_ABORT`, chạy lại **toàn bộ** arm đó vào thư mục mới, giữ thư mục cũ, báo cả hai.
- Ca timeout/final không hợp lệ được tính vào denominator với hành động trusted mà policy sinh ra (thường MANUAL_REVIEW).
- Không đổi protocol, prompt, threshold hay contract sau khi xem bất kỳ kết quả confirmatory nào.

## 7. Báo cáo
`evaluation/task11/REPORT.md`: denominator đầy đủ, Engineering và Research tách riêng, kết luận theo bảng ở mục 4, nêu rõ giới hạn (một máy, 4B, benign chủ yếu từ Windows).
