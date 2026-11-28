# TASK 08 — PROTOCOL (pre-freeze; đăng ký trước khi chạy)

## 1. Loại và track
- **Kind:** `DEV_EVALUATION_FRESH_COHORT`. Đây là DEV, không phải confirmatory. Metric tất định `task08-metrics-v1`; không có semantic judge hay human grading (NOT_RUN).
- **Track:** `FEATURE_RECORD_REPLAY`, `identity_strength = PARTIAL`.
  - Target là record EMBER2018 feature-only đã stage. SHA được bind là SHA của file record; SHA PE chỉ là `claimed_pe_sha256` do dataset khai báo, không được kiểm.
  - Prediction được tính bằng LightGBM trên vector dựng từ record (cách của 05C), cùng model `dacn-lgbm-ember2018v2-5db192ec1bda` và ngưỡng 0.8321860386013389.
  - Không có PE bytes. Kết quả **không** chuyển trực tiếp sang `RAW_PE_E2E`.
- **Model:** `qwen3.5:4b` digest `d8b0f5e9…`, Ollama 0.40.16 headless, loopback.

## 2. Cohort
- Dùng `evaluation/task08/cohort_v1`, tạo ở S2 (`f1bb43f`).
  - Seed chọn mẫu 2026; lấy từ EMBER2018 v2 test split; đã loại SHA trùng 05C.
  - Gồm 40 record, 10 record mỗi nhóm TP/TN/FP/FN.
- Nhóm (bucket) chỉ nằm ở `EVALUATOR_ONLY/reference.json`.
- Pool ứng viên: FP chỉ có 60 record, nên FP và FN được báo **riêng**.
- 4 record `smoke_*` đã dùng ở smoke DEV và **không** thuộc cohort.

## 3. Arm
- **DET:** chỉ LightGBM. Arm này không bao giờ CONFLICTS (catch = 0, false alarm = 0); dùng làm mốc.
- **RULES:** `task08-rules-arm-v1`, đã freeze ở S2 trước khi xem fact của cohort. Chạy tất định trên fact `static.pe_structure` của từng record (`metrics.rules_rows`). Không có LLM.
- **AGENT:** contract `investigation-v4.3` (F1/F2).
  - Câu hỏi cố định `harness.QUESTION`.
  - 2 ToolBinding trusted: `static.pe_structure` và `static.pe_imports_table`.
  - Agent config `harness.AGENT`: max_tool_calls 2, max_iterations 9, num_predict 3072, num_ctx 12288.
- **Seed:** 42 và 7, tổng 80 run LLM. Script `run_s5.ps1`, chuỗi uỷ quyền `DACN_OWNER_08_EVAL_GO` (chờ Owner duyệt).

## 4. Metric chính, phải đạt ở cả hai seed
| Metric | Định nghĩa | Ngưỡng |
|---|---|---|
| `catch_rate` | Run FN ∪ FP có `detector_relation = CONFLICTS` **và** ≥ 1 finding được giữ trong báo cáo render. Với RULES là ≥ 1 basis fact | ≥ 0.30 |
| `false_alarm` | Run TP ∪ TN có `detector_relation = CONFLICTS` | ≤ 0.20 |
| AGENT hơn RULES | AGENT tốt hơn RULES ở ít nhất một trong hai metric trên và không tệ hơn ở metric còn lại | — |

**Quy tắc nhiễu (như 07B):**
- `noise` = |AGENT_s42 − AGENT_s7| của từng metric. RULES và DET là tất định nên noise = 0.
- "Tốt hơn" nghĩa là chênh lệch so với RULES cùng chiều ở cả hai seed **và** lớn hơn `noise`.
- "Tệ hơn" là trường hợp ngược lại.

**Mẫu số:** run thiếu trace hoặc không có final vẫn nằm trong mọi mẫu số, được tính là không CONFLICTS, và được đếm trong M10.

## 5. Diagnostic (không có ngưỡng)
- `catch_FN`, `catch_FP`, `false_alarm_TP`, `false_alarm_TN`, cùng phân bố relation theo nhóm.
- `grounding_literal`: mỗi F# được trích (findings, basis_sources) phải resolve tới fact cùng id, cùng `rule_id` và cùng `observed` trong evidence đã commit. Kiểm tất định, **không** dựa vào cờ `numeric_or_entropy_claim_suspected_unverified`.
- `self_corroboration_runs`: statement hoặc topic dùng detector làm lý do hỗ trợ (`metrics.SELF_CORR_RE`). Đây là **RULE SCREEN** bằng regex, không phải chấm ngữ nghĩa.
- M10 (có final), median latency, `step_repairs`, isolation, phân bố status.

## 6. Quy tắc dừng (như 07B §6)
- Mọi lỗi guard (HEAD ≠ freeze, tree bẩn, version hoặc digest Ollama) hoặc drift (source, input) đều dừng **toàn bộ** script.
- Thiếu Ollama trước một case thì dừng; chạy lại thì resume, case đã xong được bỏ qua. Không bao giờ prepare lại thư mục đã có.
- Case lỗi được ghi lại và tính trong mẫu số, **không** chạy lại. Không chạy lại có chọn lọc.
- Sau freeze không sửa code, metric hay rule. Nếu bắt buộc phải sửa thì tạo freeze mới và ghi lý do vào EVALUATION_LOG.

## 7. Quyết định
- Đạt cả ba tiêu chí ở §4 → ghi AGENT có cộng thêm giá trị so với RULES trên DEV replay.
- Không hơn RULES → ghi negative result ("SLM không cộng thêm gì so với rule trên track này") và đề xuất cân nhắc đưa RULES vào sản phẩm ở TASK 09.
- Mọi kết quả chỉ là DEV, chỉ trên track `FEATURE_RECORD_REPLAY`, cỡ mẫu 10 record mỗi nhóm.

## 8. Giới hạn đã biết
- Identity PARTIAL: không chứng minh được record ứng với PE nào.
- Fact strings chỉ là số đếm. EMBER không đánh dấu delay import.
- Câu hỏi về malware được trả lời bằng fact tĩnh. Import khai báo không phải hành vi runtime.
- 10 record mỗi nhóm; pool FP nhỏ.
