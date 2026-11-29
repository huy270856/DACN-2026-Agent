# TASK 08 — EVALUATION_LOG (append-only)

## 2026-11-28 — S0–S3 (dev)
- S0 `4518d88`: PLAN_TASK08 (APPROVED; contract sản phẩm v4.3).
- Kiến trúc replay: Owner/Planner chọn **phương án (A)**.
  - Record EMBER feature-only được stage trong `evaluation/task08/runtime/` (gitignored).
  - Node B nhận diện bằng magic là `EMBER_FEATURE_RECORD`, `pe_header = {is_pe: false}`, không có PE metadata giả.
  - D1–D9 bind SHA của file record; SHA PE chỉ là `claimed_pe_sha256` trong payload → `identity_strength = PARTIAL`.
  - Adapter do trusted backend chọn theo format facet (`source_format_of`); adapter RAW và adapter record từ chối định dạng của nhau.
  - Prediction ở replay dùng vector từ record (cách của 05C), có ghi trong `limitations` và `prediction_source`.
- S1 `a93fd2b`: `static.pe_structure` 0.1.0 (rules `pe-structure-rules-v1`, 17 rule), adapter RAW/record, D0 schemas, D4 allowlist opt-in, D7 validator; adapter imports-table và prediction cho record.
- S2 `f1bb43f`: cohort v1 (seed 2026, K=6000/nhãn, ngưỡng 0.83219, loại 5 SHA trùng 05C).
  - Pool: TP 5496 / TN 5937 / FP 60 / FN 502.
  - 10 record mỗi nhóm cho cohort, 1 record mỗi nhóm cho DEV smoke.
  - Arm RULES v1 được định nghĩa TRƯỚC khi xem fact của cohort.
- S3 `2ff3eac`: projector cấp handle F#, verifier resolve literal = `rule_id` + observed; harness replay có 2 ToolBinding trusted.
- Regression: 912 passed / 0 failed / 4 skipped (+85 subtests).

### Smoke DEV (Qwen thật, `results/dev_smoke_1`, seed 42; 4 record `smoke_*` NGOÀI cohort; n=4 nên không phải bằng chứng)
- 4/4 có final; isolation pass 4/4; score parity với reference 4/4; cả hai tool chạy ở 4/4; 0 lỗi hạ tầng.
- Latency 33–41 s.
- Relation của AGENT so với RULES (chỉ để chẩn đoán):
  - TP: AGREES / AGREES.
  - TN: **CONFLICTS** (báo động giả) / AGREES.
  - FN: **CONFLICTS** (bắt được lỗi) / CONFLICTS.
  - FP: AGREES (bỏ lỡ) / AGREES.
- Ghi nhận, không sửa (chỉ thị chỉ sửa CORE):
  - Cờ `numeric_or_entropy_claim_suspected_unverified` là rule screen thô có từ trước, bật ở 3/4 run vì fact structure mang số entropy. Metric grounding ở S4 phải kiểm literal F# riêng.
  - smoke_0001 có câu "consistent with detector" (ngôn ngữ tự chứng thực; detector_context vẫn không trích được).
- Không có lỗi chặn. Bước tiếp theo: S4 (PROTOCOL + metric + freeze), review 1 vòng.

## 2026-11-28 — S4 pre-freeze (PROTOCOL, metric, script)
- `PROTOCOL.md`, `metrics.py` (`task08-metrics-v1`), `run_s5.ps1` (chuỗi `DACN_OWNER_08_EVAL_GO`, chờ Owner duyệt).
- Chưa tính metric hay relation của RULES trên cohort, chưa xem fact cohort (chỉ kiểm số dòng = 40).
- Gửi một vòng review cho cả S1–S4 trước khi freeze.

## 2026-11-28 — Review S1–S4 (4518d88..c51eb9a): FAIL (1 High) → sửa
- **[High]** 44 record EMBER trong `cohort_v1/records/` đang bị track trong Git.
  - Đã `git rm --cached` và thêm vào `.gitignore`.
  - Record giờ chỉ được sinh vào `evaluation/task08/runtime/cohort_v1_records/` (gitignored) bằng `python -m evaluation.task08.cohort materialize` (stream jsonl, kiểm SHA so với `cohort_manifest.json`: 44/44 khớp).
  - Harness và metrics đọc qua `cohort.load_record` (fail-closed nếu thiếu hoặc lệch SHA). `run_s5.ps1` tự materialize nếu thiếu.
  - Có test kiểm Git không track record hay runtime.
  - Lịch sử commit `f1bb43f` VẪN chứa các record. Owner đã duyệt viết lại lịch sử local, nhưng lệnh tag/reset bị classifier auto mode của session dev chặn, nên Owner tự chạy (xem lệnh trong báo cáo cho Planner).
- **[Medium]** `rules_arm.py` v1 nằm CÙNG commit với cohort (S2), nên thứ tự commit KHÔNG chứng minh RULES được freeze trước cohort. Theo ghi nhận của dev: rule được viết trước khi tính bất kỳ relation hay fact nào trên cohort (lúc đó chỉ kiểm số dòng), nhưng điều này không kiểm chứng được qua Git.
- **[Low]** Comment trong `run_s5.ps1` đã sửa: chuỗi `DACN_OWNER_08_EVAL_GO` đã được Owner duyệt (2026-11-28, qua Planner).

## 2026-11-28 — Lịch sử được viết lại, re-review PASS, pre-run freeze
- Owner tự viết lại lịch sử local: HEAD `7736cd1` nằm trên `4518d88`, tree giống `b7d29f1`, không còn `cohort_v1/records` trong lịch sử branch. Tag backup local `backup/task08-pre-rewrite`, Owner sẽ xóa sau khi push.
- Re-review phần High (`7736cd1`): PASS.
- Chuỗi uỷ quyền live run S5 đã được Owner duyệt: `DACN_OWNER_08_EVAL_GO`.
- Commit này là **pre-run freeze**. Sau freeze không sửa code, metric hay rule (PROTOCOL §6). Owner chạy `run_s5.ps1 -FreezeCommit <SHA>` ngoài session.

## 2026-11-28 — S5 (Owner) và S6
- S5: Owner chạy `run_s5.ps1 -FreezeCommit 3e0ab20…`, ALL_DONE 13:37:43. 80/80 run có final, isolation 80/80. Planner đã kiểm HEAD và tree sạch.
- S6: `task08-metrics-v1` (không đổi sau freeze) → `results/metrics_v1.json`.
  - catch 0.30 / 0.20 (RULES 0.15); false alarm 0.30 / 0.15 (RULES 0.25).
  - AGENT không hơn RULES (nằm trong nhiễu).
  - grounding_literal 40/40 và 40/40; self-corroboration (rule screen) 4/40 và 6/40; median latency khoảng 33 s.
- **Theo PROTOCOL: negative result**, không tiêu chí nào đạt. Đã thêm A7 và T4. Kết quả ở `REPORT.md`.
