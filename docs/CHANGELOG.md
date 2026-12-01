# CHANGELOG: lịch sử các task

Mỗi mục tóm tắt trong 1–2 dòng. Chi tiết nằm trong REPORT của từng task và trong [`HISTORY.md`](HISTORY.md) (README cũ). Mọi kết quả Agent là DEV, trừ chỗ ghi khác.

## Tuần 2026-11-30 → 2026-12-06 (TASK 10)
- **10:** `watch` không còn bỏ file im lặng (xử lý hết hàng đợi khi dừng, hoặc báo `pending_at_stop`/`dropped_queue_full`, in metric); sửa race gây flaky `test_debounce_coalesce_and_dedup`; cache SHA-256 opt-in cho `scan` (`--use-cache`); freeze contract (v5.2 cho scan/watch, v4.3 cho hỏi đáp, `docs/CONTRACTS.md`), mode cũ in cảnh báo LEGACY. **Đổi mặc định:** `investigate` giờ chạy `--agent-mode v5` (investigation-v5.2) thay vì `v1`. Độ lặp lại quyết định (DEV, 5 file × 3 lần): 2/5 → 3/5 file ổn định sau `pe-structure-rules-v1.3` (bỏ `now_ts` khỏi fact, Owner duyệt); phần bất định còn lại do runtime (lượt F/ACTION khác output với prompt giống hệt), ghi là giới hạn đã biết.

## Tuần 2026-11-23 → 2026-11-29 (TASK 07 → 09D)
- **07:** v4.3 grounding, gồm query có chỉ mục, final hai bước, ledger, absence có scope và renderer. **08:** kết quả âm, Agent không hơn rule tất định.
- **07D:** v4.3 tốt hơn rõ so với BASE/v4.0. So với baseline không grounding có cùng tool thì độ chính xác không khác biệt rõ, và v4.3 chậm hơn khoảng 2.1–2.6×.
- **09D:** MVP end-to-end: watch → Agent v5.2 → D8 → prevention mock → rollback, kèm demo chạy thật.

## Theo task
- **TASK 04B (Agent MVP):**
  - Agent đầu tiên chạy E2E qua D1–D9 với analyzer MOCK.
  - PARTIAL ([recovery report](task04b/RECOVERY_REPORT.md)).
- **TASK 05A (static ML):**
  - Detector LightGBM độc lập trên EMBER2018 v2, threshold chọn trên validation.
  - Model và dataset đặt ngoài Git, có manifest SHA-256.
- **TASK 05B:** detector thật → Node C → Qwen → báo cáo điều tra bằng tiếng Việt (`investigate --file`).
- **TASK 05C:**
  - Eval có kiểm soát giữa Static-only và Static+Qwen trên 120 feature record EMBER.
  - Agent 4B bắt được 0/50 lỗi của detector.
- **TASK 05D:** E2E trên 35/35 PE lành tính thật (0 FP trên tập này), kèm UI chấm mù offline. Human grading vẫn PENDING.
- **TASK 06A:** assessment có cấu trúc v2.1 (claims có kind, text, nguồn), kiểm tính nhất quán.
- **TASK 06B / 06B-R / 06B-R2:**
  - Agent điều tra nhiều bước (contract v3.x).
  - Có bounded repair; hợp đồng v3.4.
- **TASK 06B-J:**
  - Đánh giá confirmatory đã đăng ký trước, kết quả INCONCLUSIVE nghiêng về âm.
  - LLM judge còn provisional; human grading PENDING.
- **TASK 07A:** ablation. Phân tích trước khi hành động giúp đọc import tốt hơn; thinking mode cho kết quả PARTIAL.
- **TASK 07B:** v4 có query import theo chỉ mục: M1b 7/8, so với BASE 0/8. Tuy vậy câu absence không có scope tăng lên.
- **TASK 07C:**
  - v4.1/v4.2 thêm ledger và final có cấu trúc.
  - v4.3 dùng final hai bước (F1 presence, F2 decision), và trở thành contract sản phẩm.
- **TASK 07D:** bảng so sánh các phiên bản v4.x với NOGROUND theo yêu cầu của giảng viên. Thêm phân tích độ nhạy S1, làm sau khi thấy kết quả, có nhãn rõ.
- **TASK 08:**
  - Thêm tool fact cấu trúc PE (F#) và track `FEATURE_RECORD_REPLAY`.
  - Kết quả âm: AGENT ≈ RULES, chênh lệch nằm trong nhiễu.
- **TASK 09A:** CLI `--agent-mode v4.3` cho RAW_PE, kèm rules cấu trúc v1.2.
- **TASK 09A.1 (commit mang nhãn [TASK 09B]):** 4 tool bằng chứng trusted là strings, Authenticode embedded+catalog, version info, vị trí/MOTW/NAME_MASQUERADE.
- **TASK 09A.2 (commit mang nhãn [TASK 09C]):**
  - Agent v5.0 → v5.1 → v5.2: phán đoán theo nhóm với k-vote; thêm nhãn COMMON_IN_BENIGN.
  - Tầng T0/T1 với `QUERY_STRINGS`.
  - `action-policy` v1 → v2.1: cờ BLOCKING/ADVISORY, hành động `BLOCK_EXECUTION_PROPOSED`.
- **TASK 09B (origin):** lab chặn thực thi bằng NTFS (chỉ trong VM), cùng prevention mock/dry-run có journal.
- **TASK 09C (origin):** module giám sát file và process.
- **TASK 09D:**
  - Branch tích hợp, luồng MVP `scan`/`watch`/`prevention`, D8 duyệt bằng confirm code.
  - Demo E2E chạy thật với prevention mock.
  - README viết lại.
