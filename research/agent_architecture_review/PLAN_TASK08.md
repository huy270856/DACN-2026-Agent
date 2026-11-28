# PLAN TASK 08: mở rộng tool điều tra và đánh giá trên malware (bản nháp)

Trạng thái: APPROVED (Owner, 2026-11-28). Contract sản phẩm cho 08/09 là **v4.3**. Đây là lựa chọn sản phẩm của Owner (khoảng 40 s/case chấp nhận được), KHÔNG đổi kết luận nghiên cứu của 07C (latency vẫn không đạt). Planner, 2026-11-28. Roadmap đã duyệt: 07 → **08** → 09 (CLI + quarantine) → 10.

## 0. Vì sao làm 08 bây giờ
- Mọi eval của TASK 07 chỉ chạy trên **file lành tính** và chỉ hỏi về **imports**, nên chưa nói được gì về khả năng phát hiện malware.
- Câu hỏi sản phẩm cốt lõi chưa được trả lời: **Agent có cộng thêm giá trị gì cho detector không, nhất là khi LightGBM sai (FP/FN)?** Ở 05C, Agent bắt được 0/50 lỗi.
- `D:\datasets\ember2018-v2\*.jsonl` đã có sẵn record benign và malicious. Mỗi record có `section` (name, size, vsize, entropy, props), `header`, `general` (has_signature, has_tls…), `strings` (chỉ thống kê: urls, paths, registry, MZ), `imports` theo DLL, `exports` và `datadirectories`. Track `FEATURE_RECORD_REPLAY` dùng được ngay mà không cần binary (CLAUDE.md §4, Owner duyệt 2026-11-28).
- `label` và `avclass` là **EVALUATOR_ONLY**, không được vào prompt.

## 1. Kiến trúc, áp dụng bài học A1/A5
SLM 4B **không** được nhận dữ liệu thô số lượng lớn rồi tự suy luận. Trusted code tính **fact** tất định; model chỉ chọn fact, trích dẫn và kết luận.

1. **Tool mới `static.pe_structure` 0.1.0**, cùng D0 schema, D4 allowlist và D7 validator. Tool trả về danh sách fact có handle `F1..Fn`, theo rule set có version `pe-structure-rules-v1`:
   - sections: W+X, entropy ≥ 7.2, tên rỗng hoặc lạ, vsize/size ≫ 1, entry nằm ngoài section code;
   - imports: số DLL/API rất ít (dấu hiệu packer), có cặp `LoadLibrary`/`GetProcAddress`;
   - header/general: TLS, không có chữ ký số, relocations bị strip, timestamp bất thường;
   - strings: số URL, registry, path, MZ nhúng;
   - exports và datadirectories cơ bản.

   Mỗi fact ghi `observed` (giá trị đo), `rule_id` và `kind = INDICATOR`. Fact là quan sát, **không phải** kết luận malicious (CLAUDE.md §6).
2. **Adapter hai nguồn, cùng một output schema:** `EMBER_RECORD` (replay) và `RAW_PE` (LIEF, read-only, không chạy file). Agent không phân biệt được hai nguồn; trace ghi rõ track. Strings ở v1 chỉ là thống kê, để hai nguồn ngang nhau.
3. **Imports query** (từ 07B) có thêm adapter cho định dạng imports của EMBER.
4. **Contract `investigation-v4.3`**, hoặc v4.4 nếu cần thêm trường `detector_relation`:
   - F1: findings có trích fact hoặc import;
   - F2: `detector_relation` (AGREES / CONFLICTS / NOT_INFORMATIVE), absence_claims, unresolved;
   - `detector_context` vẫn không thể trích (chống tự chứng thực).

## 2. Đánh giá (FEATURE_RECORD_REPLAY, DEV)
- **Cohort:** lấy từ EMBER2018 test, chia theo kết quả của LightGBM với ngưỡng khóa 0.83219: **TP / TN / FP / FN, mỗi nhóm 10 record**. Seed chọn mẫu cố định; manifest SHA. Không trùng 05C (kiểm SHA overlap).
- **Arm:**
  - `DET`: chỉ LightGBM, không cần chạy.
  - `RULES`: trusted heuristic trên fact, không có LLM. Đây là baseline để hỏi "SLM có hơn rule không".
  - `AGENT`: v4.3 với structure, imports và query.
- **Seed:** 2 (42, 7). Tổng 80 run LLM, khoảng 40–50 phút máy.
- **Metric chính:**
  - **Bắt lỗi detector:** tỷ lệ CONFLICTS ở FN và FP, kèm ≥ 1 finding được giữ.
  - **Báo động giả:** tỷ lệ CONFLICTS ở TP và TN.
  - **Grounding:** fact được trích có tồn tại và đúng giá trị.
  - Giữ M10 và latency.
- **Tiêu chí, đạt ở cả hai seed:**
  - AGENT bắt lỗi ≥ 30% ở FN∪FP;
  - báo động giả ≤ 20% ở TP∪TN;
  - AGENT phải hơn RULES ở ít nhất một trong hai chỉ số trên mà không thua ở chỉ số còn lại.
  - Nếu không hơn RULES → ghi negative result (SLM không cộng thêm gì so với rule) và cân nhắc đưa RULES vào sản phẩm ở TASK 09.

## 3. Bước làm
| Bước | Việc | Ai |
|---|---|---|
| S0 | Plan, commit | dev |
| S1 | `static.pe_structure`: rules v1, adapter EMBER/RAW, D0/D4/D7, test | dev |
| S2 | Cohort builder (EVALUATOR_ONLY), arm RULES, adapter imports EMBER | dev |
| S3 | Tích hợp Agent (projector fact handle, contract), smoke DEV 4 record ngoài cohort | dev |
| S4 | Freeze; review 1 vòng, chỉ lỗi core | review |
| S5 | Owner chạy 80 run | Owner |
| S6 | REPORT, CHALLENGES, commit local | dev |

Branch: `feat/task08-structure-tools`, tạo từ commit đóng TASK 07. Commit local, KHÔNG push.
Ngoài phạm vi: trích strings thật từ raw PE, disassembly, raw malicious (chờ SOREL), quarantine (TASK 09).
