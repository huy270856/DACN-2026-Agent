# TASK 08 — Tool cấu trúc PE và đánh giá Agent so với RULES trên feature record malware: kết quả

| Hạng mục | Giá trị |
|---|---|
| Loại | `DEV_EVALUATION_FRESH_COHORT`. Đây là DEV, **không** confirmatory. Metric tất định `task08-metrics-v1`; semantic grading và human grading: NOT_RUN |
| Track | `FEATURE_RECORD_REPLAY`, `identity_strength = PARTIAL`: record EMBER2018 feature-only, không có PE bytes; SHA PE chỉ là giá trị dataset khai báo |
| Model | `qwen3.5:4b` digest `d8b0f5e9…`, Ollama 0.40.16 headless, loopback |
| Freeze | `3e0ab2039d7e6f4b9a0fb7d9bda195ecfe4c5861` (review S1–S4 PASS sau khi sửa 1 lỗi High; lịch sử được viết lại để bỏ record khỏi Git) |
| Run | Owner chạy `run_s5.ps1`, ALL_DONE lúc 13:37:43. AGENT × seed 42/7 = 80/80 run có final; isolation 80/80 |
| Artifact | `results/frozen/AGENT_s{42,7}/`, `results/metrics_v1.json`, `PROTOCOL.md`, `EVALUATION_LOG.md` |
| Engineering completion | **PASS** |
| Research completion | **FAIL** (negative result): không tiêu chí nào trong 3 tiêu chí đăng ký trước đạt ở cả hai seed; AGENT **không** hơn RULES khi tính nhiễu |

## 1. Tóm tắt

- Agent 4B, khi có fact cấu trúc tất định, bắt được **6/20 và 4/20** lỗi của detector ở FN∪FP (30% và 20%).
  - Phần lớn là FN: 5/10 và 4/10.
  - FP gần như không bắt được: 1/10 và 0/10.
- Cái giá là báo động giả **6/20 và 3/20** ở TP∪TN (30% và 15%), tập trung ở TN: 5/10 và 3/10.
- RULES v1 (không LLM): catch 3/20 (15%, chỉ FN) và báo động giả 5/20 (25%, toàn bộ ở TN).
- Chênh lệch giữa AGENT và RULES **nằm trong nhiễu giữa hai seed** (catch noise 0.10, false alarm noise 0.15). Theo quy tắc đăng ký trước, AGENT không tốt hơn và cũng không tệ hơn RULES.
- **Kết luận theo PROTOCOL §7: negative result.** Trên track replay này, SLM không cộng thêm giá trị đo được so với rule tất định. Cả hai đều có tỷ lệ báo động giả cao ở file lành tính (TN).
- So với 05C (Agent bắt 0/50 lỗi khi không có tool), việc thêm fact cấu trúc làm Agent **có** phát CONFLICTS ở FN. Đó là thay đổi hành vi, nhưng chưa vượt được baseline rule.

## 2. Tiêu chí chính (PROTOCOL §4; phải đạt cả hai seed)

| Tiêu chí | Ngưỡng | AGENT s42 | AGENT s7 | RULES | Kết luận |
|---|---|---|---|---|---|
| `catch_rate` (FN∪FP, CONFLICTS và ≥ 1 finding được giữ) | ≥ 0.30 | 6/20 = 0.30 | 4/20 = 0.20 | 3/20 = 0.15 | **không đạt** (s7) |
| `false_alarm` (TP∪TN, CONFLICTS) | ≤ 0.20 | 6/20 = 0.30 | 3/20 = 0.15 | 5/20 = 0.25 | **không đạt** (s42) |
| AGENT hơn RULES (cùng chiều ở cả hai seed và lớn hơn nhiễu) | — | catch +0.15 / +0.05, nhiễu 0.10 | FA +0.05 (tệ hơn) / −0.10 (tốt hơn), nhiễu 0.15 | — | **không đạt** |

DET (chỉ detector) có catch 0/20 và false alarm 0/20, đúng theo định nghĩa.

## 3. Chi tiết theo nhóm (FP và FN báo riêng)

| Nhóm (n=10) | DET | RULES | AGENT s42 | AGENT s7 |
|---|---|---|---|---|
| FN: bắt được | 0 | 3 | 5 (6 CONFLICTS, 1 không có finding được giữ) | 4 (5 CONFLICTS) |
| FP: bắt được | 0 | 0 | 1 | 0 |
| TP: báo động giả | 0 | 0 | 1 | 0 |
| TN: báo động giả | 0 | 5 | 5 | 3 |

Phân bố relation của AGENT (AGREES / CONFLICTS / NOT_INFORMATIVE):

| Seed | TP | TN | FP | FN |
|---|---|---|---|---|
| s42 | 8/1/1 | 0/5/5 | 6/1/3 | 1/6/3 |
| s7 | 6/0/4 | 1/3/6 | 8/0/2 | 1/5/4 |

**Nhận xét (DIAGNOSTIC):**
- Fact cấu trúc giúp phát hiện FN: malware bị detector bỏ sót thường có dấu hiệu packer như entropy cao, section lạ hoặc ít import.
- Với FP, tức file lành tính bị detector báo malicious, fact cấu trúc không đủ để phản bác. Agent hầu như AGREES.
- Ở TN, cả RULES lẫn AGENT đều coi dấu hiệu cấu trúc là bằng chứng chống lại nhãn benign, trong khi phần mềm lành tính cũng thường có những dấu hiệu đó. Đây là nguồn báo động giả chính.
- AGENT trả NOT_INFORMATIVE khá nhiều (10 và 16 run trong 40). Đây là hành vi thận trọng, nhưng làm giảm catch.

## 4. Diagnostic khác

| Chỉ số | s42 | s7 |
|---|---|---|
| M10 (có final) | 40/40 | 40/40 |
| Median latency | 32.95 s | 32.63 s |
| `grounding_literal` (mọi F# được trích khớp id, rule_id và observed) | 40/40 run (329 trích dẫn F#) | 40/40 run (303) |
| `self_corroboration_runs` (RULE SCREEN regex, không phải chấm ngữ nghĩa) | 4/40 | 6/40 |
| Isolation (không leak nhãn/avclass, detector không trích được) | 40/40 | 40/40 |
| `step_repairs` F1 / F2 (số run) | 36 / 20 | 35 / 21 |
| FINISHED / FINISHED_FLAGGED | 4 / 36 | 3 / 37 |

Grounding 100% chỉ có nghĩa là handle F# trỏ đúng fact. Nó **không** chứng minh fact đó hỗ trợ kết luận (CLAUDE.md §6).

## 5. Vì sao FINISHED_FLAGGED cao (36/40, 37/40)

FLAGGED là cờ của verifier, **không phải lỗi run**. Báo cáo vẫn render, phần bị flag được loại hoặc ghi chú. Phân rã cờ theo nhóm (một run có thể mang nhiều cờ):

| Cờ | Ý nghĩa | s42 (TP/TN/FP/FN) | s7 (TP/TN/FP/FN) |
|---|---|---|---|
| `free_text_absence_rejected` | F1 còn câu phủ định sau repair → loại theo P1 | 32 (7/8/9/8) | 34 (9/7/8/10) |
| `absence_claims_rejected` | Claim vắng mặt ở F2 sai scope hoặc chưa exhausted, kể cả sau repair | 13 (2/5/2/4) | 14 (1/3/5/5) |
| `numeric_or_entropy_claim_suspected_unverified` | Rule screen thô có từ trước: bật cho mọi câu có số hoặc entropy (fact cấu trúc mang số) | 13 (6/2/2/3) | 12 (7/0/2/3) |
| `absence_claim_without_imports_source_suspected` | Absence không có nguồn imports | 1 (1/0/0/0) | 1 (1/0/0/0) |
| `absence_beyond_coverage_suspected` | Absence vượt phạm vi đã xem | 0 | 1 (0/0/0/1) |

FLAGGED phân bố đều ở cả bốn nhóm (9–10/10), nên không liên quan đến đúng/sai của detector. Nó phản ánh lại A5: model 4B vẫn viết câu phủ định trong F1 dù prompt cấm.

## 6. Giới hạn

- Identity PARTIAL: record không gắn được với một PE đã kiểm. Fact strings chỉ là số đếm; EMBER không đánh dấu delay import.
- n = 10 mỗi nhóm, 2 seed. Pool FP nhỏ (60). Một cohort duy nhất; chỉ DEV, không khái quát hóa được.
- Kết quả trên `FEATURE_RECORD_REPLAY` **không** chuyển trực tiếp sang `RAW_PE_E2E`. Raw malicious vẫn BLOCKED cho tới khi có xác nhận SOREL.
- RULES v1 nằm cùng commit với cohort (S2), nên thứ tự commit không chứng minh RULES freeze trước (xem EVALUATION_LOG).
- Không có semantic grading: catch chỉ đo relation CONFLICTS kèm ≥ 1 finding, không đo lý lẽ có đúng hay không.

## 7. Đề xuất (chưa làm, Owner quyết)

- Theo PROTOCOL §7: cân nhắc đưa RULES (tất định, nhanh, không LLM) vào sản phẩm ở TASK 09 làm lớp "dấu hiệu cấu trúc". Agent chỉ giữ vai trò giải thích và trích dẫn, không quyết định CONFLICTS.
- Nguồn báo động giả chính là dấu hiệu packer ở file lành tính. Nếu làm tiếp, cần thêm fact phản chứng (chữ ký, nhà phát hành, import phong phú) và một cohort mới chưa dùng.

## 8. Completion

- **Engineering: PASS.**
  - `static.pe_structure` (rules v1) cho cả hai nguồn; track replay theo phương án A, giữ nguyên D4/D5/D7/D9.
  - Cohort v1, chỉ manifest và SHA được track; record chỉ có trong runtime.
  - RULES v1, F-handle, harness, metric v1; review PASS; freeze trước run; 80/80 run write-once.
  - Regression 914 passed / 0 failed / 4 skipped tại freeze.
- **Research: FAIL (negative result, đăng ký trước).**
  - Không tiêu chí nào đạt ở cả hai seed.
  - AGENT không hơn RULES khi tính nhiễu. Agent bắt được một phần FN nhưng gần như không bắt được FP, và báo động giả cao ở TN.
