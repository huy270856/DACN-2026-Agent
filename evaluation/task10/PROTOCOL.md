# PROTOCOL E1–E4 (TASK 11), soạn ở TASK 10

- **Trạng thái:** DRAFT, chờ review. Chỉ freeze (ghi commit freeze + SHA-256 của file này) sau khi review PASS và Owner duyệt. Sau freeze, mọi thay đổi phải ra version mới (`PROTOCOL_v2.md`), không sửa tại chỗ.
- **Loại bằng chứng:** E1–E4 là **independent confirmatory evaluation** trên cohort MỚI (chưa dùng ở 05–09). Mọi run thử trước freeze là DEV và không được gộp vào số liệu confirmatory.
- **Track:** `RAW_PE_E2E` (pipeline chạy trên file PE thật, Node B → D1–D9 → Agent). Không dùng `FEATURE_RECORD_REPLAY` cho E1–E4.
- **An toàn:** không thực thi file nào; prevention chỉ `mock`/`dry-run`; Ollama loopback; không gửi mẫu ra ngoài; không commit PE, strings hay IOC thô của malware.

## 0. Cấu hình đóng băng (chung cho E1–E4)

| Thành phần | Giá trị |
|---|---|
| Contract Agent | `investigation-v5.2` (`investigation-v5.2-config-4`), action-policy-v2.1, flag classes `v5-flag-classes-1` (xem `docs/CONTRACTS.md`) |
| SLM | `qwen3.5:4b` qua Ollama loopback; ghi digest model từ `/api/tags` và version Ollama |
| Detector | LightGBM EMBER2018 v2, threshold khóa trong manifest; ghi `model_sha256` |
| Rules | `pe-structure-rules-v1.2` |
| Seed | 42 và 7 (E4); E1–E3 chạy seed 42; độ bất định đo riêng (mục 5) |
| Cache | `--use-cache` **TẮT** cho mọi run đánh giá |
| Source | commit freeze + `git status` sạch; harness từ chối chạy khi HEAD/tree khác freeze (giống guard 07B/08) |

Mỗi run ghi: SHA-256 input, path, nguồn, commit, config, raw response mọi lượt SLM, report JSON, lỗi, latency; trace write-once.

## 1. E1 — Lành tính mới (FPR, phân bố hành động, tự động hóa)
- **Cohort:** ≥ 100 PE lành tính, chưa dùng ở 05D/07–09 (loại trùng theo SHA-256 với mọi cohort cũ). Phân tầng ≥ 30 System32/SysWOW64, ≥ 30 Program Files (Microsoft và hãng khác), ≥ 30 ứng dụng bên thứ ba cài đặt/portable. Kích thước ≤ 8 MiB (giới hạn analyzer v5); file vượt giới hạn ghi vào denominator với trạng thái `OUT_OF_BUDGET`.
- **Danh sách cohort** (path, SHA-256, tầng, lý do chọn) được freeze TRƯỚC run; chọn theo luật tất định (sắp xếp SHA-256, lấy N đầu mỗi tầng), không chọn tay sau khi xem kết quả.
- **Metric:** FPR detector = (#detector `malicious`) / N; phân bố `effective_action` (ALLOW / MONITOR / MANUAL_REVIEW / BLOCK_EXECUTION_PROPOSED); tỷ lệ tự động hóa = #ALLOW / N; tỷ lệ BLOCK sai = #BLOCK / N; tỷ lệ final hợp lệ; latency p50/p95.
- **Tiêu chí (đăng ký trước):** BLOCK sai ≤ 2% (CI Wilson 95% báo kèm); tự động hóa ≥ 50% là "hữu ích", < 20% là "không hữu ích". FPR detector chỉ báo cáo, không có ngưỡng đạt.

## 2. E2 — Ngữ cảnh (độ nhạy nhóm LOCATION)
- **Cohort:** ~20 test dựng từ file lành tính trong lab root: giả danh tên hệ thống đặt ngoài System32 (ví dụ `svchost.exe` trong thư mục người dùng), có/không MOTW (`Zone.Identifier` ZoneId=3), đặt trong `%TEMP%`. Mỗi test có cặp đối chứng (cùng bytes, ngữ cảnh bình thường). Danh sách và nhãn mong đợi (evaluator-only, không vào prompt) freeze trước.
- **Metric:** tỷ lệ nhóm LOCATION được J gắn nhãn khác IRRELEVANT ở biến thể nghi vấn so với đối chứng; tỷ lệ `effective_action` nâng mức (ALLOW → MONITOR/MANUAL_REVIEW/BLOCK) giữa cặp.
- **Tiêu chí:** nâng mức ở ≥ 60% cặp nghi vấn và ≤ 10% đối chứng bị nâng mức.

## 3. E3 — Malware raw (SOREL disarm)
- **Trạng thái:** BLOCKED cho tới khi Owner ghi xác nhận vào `docs/MALWARE_DATA_AUTHORIZATION.md` và tự tải mẫu ra ngoài repo (CLAUDE.md §4). Session Claude không tải mẫu.
- **Cohort:** 100–200 mẫu chọn tất định từ danh sách Owner cung cấp (sắp theo SHA-256), freeze trước run. Không commit strings/IOC thô; trace lưu ngoài Git, Git chỉ giữ metric tổng hợp và SHA-256.
- **Metric:** TPR/FNR detector trên raw PE; tỷ lệ Agent (trusted effective action) ra BLOCK_EXECUTION_PROPOSED; Precision/Recall/F1 của hành động BLOCK trên E1 ∪ E3 (positive = malware).
- **Tiêu chí:** báo cáo số, không có ngưỡng "đạt" về detection; so sánh với DET/RULES ở E4.

## 4. E4 — So sánh arm trên E1 ∪ E3
- **Arm:** `DET` (chỉ detector + policy không có J), `RULES` (L2: rules tất định `pe-structure-rules-v1.2` + action-policy-v2.1, không SLM; định nghĩa chính xác của L2 phải được Planner/Owner xác nhận trước freeze), `NOGROUND` (cùng tool, không grounding, như 07D), `AGENT v5.2`. Seed 42 và 7 cho arm có SLM.
- **Metric:** Precision/Recall/F1/FPR/FNR của hành động BLOCK; tỷ lệ tự động hóa trên E1; latency p50/p95, throughput (file/phút), CPU, RAM, VRAM peak (ghi công cụ đo).
- **Bảng quyết định (đăng ký trước):**
  - AGENT hơn RULES khi F1(BLOCK) cao hơn ≥ 0.05 ở **cả 2 seed** và FPR không tăng quá 1 điểm %; ngược lại kết luận "không hơn RULES" (negative result, báo cáo nguyên trạng).
  - Nếu chênh lệch giữa 2 seed của AGENT lớn hơn chênh lệch AGENT−RULES thì kết luận INCONCLUSIVE.
  - Nếu E3 BLOCKED: chỉ công bố E1/E2/E4-benign, F1 ghi `BLOCKED`.

## 5. Độ lặp lại (bắt buộc kèm mọi arm có SLM)
Đo ở TASK 10 (`evaluation/task10/repeatability_before.json`, DEV, Qwen thật, 5 file System32 × 3 lần): chỉ 2/5 file cho cùng `effective_action` cả 3 lần. Nguyên nhân chính: fact `HDR_TIMESTAMP_UNUSUAL` của `pe-structure-rules-v1.2` chứa `now_ts` (giờ hệ thống, theo giây) nên prompt khác nhau mỗi lần quét; J chạy temperature 0.7 nên prompt khác byte cho mẫu khác. Với prompt giống hệt, 55/55 lượt J và 10/12 lượt F cho output giống hệt. Bản sửa đụng tới nội dung rules v1.2 nên **chờ Owner duyệt** (TASK 10 chưa sửa). Vì vậy E1–E4: (a) nếu Owner duyệt bản sửa trước freeze, đo lại 5 × 3 trước khi chạy; (b) nếu không, báo tỷ lệ file đổi `effective_action` giữa seed 42 và 7 và giữa 3 lần lặp trên 20 file con cố định của E1, và mọi kết luận phải nêu độ bất định này.

## 6. Stopping rule
- Mỗi arm chạy đúng một lần trên toàn cohort đã freeze. Không chạy lại riêng các ca lỗi để cải thiện điểm.
- Lỗi hạ tầng (Ollama chết, hết đĩa) làm dừng run: ghi `INFRA_ABORT`, chạy lại **toàn bộ** arm đó vào thư mục mới, giữ thư mục cũ, báo cả hai.
- Ca timeout/final không hợp lệ được tính vào denominator với hành động trusted mà policy sinh ra (thường MANUAL_REVIEW).
- Không đổi protocol, prompt, threshold hay contract sau khi xem bất kỳ kết quả confirmatory nào.

## 7. Báo cáo
`evaluation/task11/REPORT.md`: denominator đầy đủ, Engineering và Research tách riêng, kết luận theo bảng ở mục 4, nêu rõ giới hạn (một máy, 4B, benign chủ yếu từ Windows).
