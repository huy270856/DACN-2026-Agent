# CHANGELOG: lịch sử các task

Mỗi mục tóm tắt trong 1–2 dòng. Chi tiết nằm trong REPORT của từng task và trong [`HISTORY.md`](HISTORY.md) (README cũ). Mọi kết quả Agent là DEV, trừ chỗ ghi khác.

## Tuần 2026-12-14 → 2026-12-26 (TASK 18 → 28)
- **18, 20:** xóa kết quả quét; kho cách ly mã hóa, xóa hẳn, tự xóa sau 30 ngày.
- **19:** bằng chứng capa/YARA cho Qwen 4B, STOP: bắt 38/60, báo nhầm 15/60 (nhánh `feat/task19-ai-evidence`).
- **22:** "Xem sâu", đọc mã tĩnh bằng REA/Ghidra qua D1–D9.
- **23:** fine-tune Qwen 4B, STOP: 312/339 và 38/457, LightGBM 311/339 và 5/457 (nhánh `feat/task23-finetune`).
- **24:** giới hạn phân tích 8 → 16 MiB với EMBER2024; Xem sâu, cách ly và EMBER2018 giữ 8 MiB.
- **25:** trợ lý hiểu câu lệnh tiếng Việt, SLM không hơn luật (45% so với 53%, máy giả lập).
- **26, 27:** hỏi đáp về một file, `FAIL` theo ngưỡng đã khóa; giữ lại thẻ giải thích do code viết và sửa tên người ký đọc sai bảng mã.
- **28:** trợ lý AI nghiên cứu trên dashboard, tắt mặc định. Kỹ thuật `PASS`, nghiên cứu `PARTIAL`.

## Tuần 2026-12-07 → 2026-12-13 (TASK 14 → 17)
- **TASK 14 – đo lại detector trên malware thật.** Thử model cũ (EMBER2018) trên 478 mẫu malware mới từ MalwareBazaar (xuất hiện từ 2025) và 135 file sạch. Ở ngưỡng đang dùng, model cũ chỉ bắt được 111/478 = 23,2%, dù không báo nhầm file sạch nào (0/135). Trên cùng tập, model EMBER2024 có AUC 0,987 so với 0,966 của model cũ; khi cùng cho phép báo nhầm ≤ 1%, EMBER2024 bắt được 83,7% so với 41,5%. Lý do: model 2018 được train trên dữ liệu cũ nên không nhận ra malware mới.
- **TASK 15 – cách ly file thật.** Dừng tiến trình đang chạy từ file, chuyển file vào thư mục cách ly và chặn chạy; khôi phục được. Luôn cần người gõ mã và bấm xác nhận của Windows. Đã thử cách ly và khôi phục trên VM.
- **TASK 16 – đổi detector sang EMBER2024.** Ngưỡng 0,6343 chọn tại mức báo nhầm 1% trên tập test chính thức của EMBER2024 (539.940 file), ở đó bắt được 96,7% malware. Trên 467 mẫu của TASK 14 (DEV), detector mới bắt 425/467 = 91,0%, báo nhầm 5/134 file sạch. Thử trên VM offline: 10/10 mẫu malware 2025 chọn ngẫu nhiên đều bị phát hiện.
- **TASK 17 – làm lại giao diện dashboard.** Thêm trang Tổng quan, gọn chữ, trang chi tiết có nút Cách ly; bỏ các khung chặn mô phỏng (MOCK/LAB_REAL) khỏi giao diện.
- **15B:** `pe-structure-rules-v1.4` bỏ fact `STR_EMBEDDED_MZ`: "MZ" xuất hiện ngẫu nhiên khoảng 1 lần mỗi 64 KiB, notepad.exe có 7 lần nhưng chỉ 1 là PE header thật. Dashboard từ chối nhận job quét/theo dõi có AI khi Ollama chưa sẵn sàng (503), để file lành không bị gắn "Cần chú ý" chỉ vì AI tắt; quét nhanh không đổi.

## Tuần 2026-11-30 → 2026-12-06 (TASK 10)
- **10:** `watch` không còn bỏ file im lặng (xử lý hết hàng đợi khi dừng, hoặc báo `pending_at_stop`/`dropped_queue_full`, in metric); sửa race gây flaky `test_debounce_coalesce_and_dedup`; cache SHA-256 opt-in cho `scan` (`--use-cache`); freeze contract (v5.2 cho scan/watch, v4.3 cho hỏi đáp, `docs/CONTRACTS.md`), mode cũ in cảnh báo LEGACY. **Đổi mặc định:** `investigate` giờ chạy `--agent-mode v5` (investigation-v5.2) thay vì `v1`. Độ lặp lại quyết định (DEV, 5 file × 3 lần): 2/5 → 3/5 file ổn định sau `pe-structure-rules-v1.3` (bỏ `now_ts` khỏi fact, Owner duyệt); phần bất định còn lại do runtime (lượt F/ACTION khác output với prompt giống hệt), ghi là giới hạn đã biết.

## Tuần 2026-11-23 → 2026-11-29 (TASK 07 → 09D)
- **07:** v4.3 grounding, gồm query có chỉ mục, final hai bước, ledger, absence có scope và renderer. **08:** kết quả âm, Agent không hơn rule tất định.
- **07D:** v4.3 tốt hơn rõ so với BASE/v4.0. So với baseline không grounding có cùng tool thì độ chính xác không khác biệt rõ, và v4.3 chậm hơn khoảng 2.1–2.6×.
- **09D:** MVP end-to-end: watch → Agent v5.2 → D8 → prevention mock → rollback, kèm demo chạy thật.

## Theo task
- **TASK 04B (Agent MVP) (commit: không có nhãn riêng):**
  - Agent đầu tiên chạy E2E qua D1–D9 với analyzer MOCK.
  - PARTIAL ([recovery report](task04b/RECOVERY_REPORT.md)).
- **TASK 05A (static ML) (commit b52b861):**
  - Detector LightGBM độc lập trên EMBER2018 v2, threshold chọn trên validation.
  - Model và dataset đặt ngoài Git, có manifest SHA-256.
- **TASK 05B (commit 8a712a2):** detector thật → Node C → Qwen → báo cáo điều tra bằng tiếng Việt (`investigate --file`).
- **TASK 05C (commit e522863; sửa ở bab7470, b94a84a):**
  - Eval có kiểm soát giữa Static-only và Static+Qwen trên 120 feature record EMBER.
  - Agent 4B bắt được 0/50 lỗi của detector.
- **TASK 05D (commit 2467c27; audit ba22e78):** E2E trên 35/35 PE lành tính thật (0 FP trên tập này), kèm UI chấm mù offline. Human grading vẫn PENDING.
- **TASK 06A (commit f913786; eb34ee4):** assessment có cấu trúc v2.1 (claims có kind, text, nguồn), kiểm tính nhất quán.
- **TASK 06B / 06B-R / 06B-R2 (commit bfdfd80, 9774428, c8f5c44):**
  - Agent điều tra nhiều bước (contract v3.x).
  - Có bounded repair; hợp đồng v3.4.
- **TASK 06B-J (commit e31ee31):**
  - Đánh giá confirmatory đã đăng ký trước, kết quả INCONCLUSIVE nghiêng về âm.
  - LLM judge còn provisional; human grading PENDING.
- **TASK 07A (commit 926f3a5):** ablation. Phân tích trước khi hành động giúp đọc import tốt hơn; thinking mode cho kết quả PARTIAL.
- **TASK 07B (commit ee5583b):** v4 có query import theo chỉ mục: M1b 7/8, so với BASE 0/8. Tuy vậy câu absence không có scope tăng lên (0,60/0,55 so với BASE 0,05/0,20), nên hàng 1 của bảng quyết định đăng ký trước KHÔNG ĐẠT.
- **TASK 07C (commit ba1e751; f884b24):**
  - v4.1/v4.2 thêm ledger và final có cấu trúc.
  - v4.3 dùng final hai bước (F1 presence, F2 decision), và trở thành contract sản phẩm.
- **TASK 07D (commit b22501c):** bảng so sánh các phiên bản v4.x với NOGROUND theo yêu cầu của giảng viên. Thêm phân tích độ nhạy S1, làm sau khi thấy kết quả, có nhãn rõ.
- **TASK 08 (commit d61ba32):**
  - Thêm tool fact cấu trúc PE (F#) và track `FEATURE_RECORD_REPLAY`.
  - Kết quả âm: AGENT ≈ RULES, chênh lệch nằm trong nhiễu.
- **TASK 09A (commit 247334e):** CLI `--agent-mode v4.3` cho RAW_PE, kèm rules cấu trúc v1.2.
- **TASK 09A.1 (commit mang nhãn [TASK 09B]) (commit 156ce10):** 4 tool bằng chứng trusted là strings, Authenticode embedded+catalog, version info, vị trí/MOTW/NAME_MASQUERADE.
- **TASK 09A.2 (commit f660e06, 8829699 mang nhãn [TASK 09A.2]; 1731015 mang nhãn [TASK 09C]):**
  - Agent v5.0 → v5.1 → v5.2: phán đoán theo nhóm với k-vote; thêm nhãn COMMON_IN_BENIGN.
  - Tầng T0/T1 với `QUERY_STRINGS`.
  - `action-policy` v1 → v2.1: cờ BLOCKING/ADVISORY, hành động `BLOCK_EXECUTION_PROPOSED`.
- **TASK 09B (origin) (commit 522d641):** lab chặn thực thi bằng NTFS (chỉ trong VM), cùng prevention mock/dry-run có journal.
- **TASK 09C (origin) (commit 45fe36b):** module giám sát file và process.
- **TASK 09D (commit f212712, 214ee57, 2bbd54a):**
  - Branch tích hợp, luồng MVP `scan`/`watch`/`prevention`, D8 duyệt bằng confirm code.
  - Demo E2E chạy thật với prevention mock.
  - README viết lại.
- **TASK 10 (commit d289fb8):** ổn định MVP. `investigate` mặc định chạy v5.2; `pe-structure-rules-v1.3`; protocol E1–E4 được freeze. Độ lặp lại quyết định 3/5 file (DEV, n = 5).
- **TASK 11 (commit ca18431; sửa chữ b1241df; đính chính nhãn ở TASK 13):** E1/E2/E4-benign, Qwen thật, INDEPENDENT_CONFIRMATORY theo protocol freeze và run manifests; E1 gồm 100 file giả định lành tính theo nguồn, không phải nhãn độc lập. AI làm tăng số file phải xem (31/32 so với detector 0); E2 KHÔNG ĐẠT; E3 BLOCKED; W2 PENDING. Không đổi frozen artifacts hoặc số liệu.
- **TASK 11C (commit 6e57651):** SLM đọc mã dịch ngược, cổng 1A FAIL (rule 105, SLM 92 trên 120).
- **TASK 11C-R (commit 1c22e86):** INSUFFICIENT_DATA (18 báo nhầm, dưới mức 30).
- **TASK 11H (commit 0a90588):** pilot chấm của người, NOT_RUN.
- **TASK 12A–12D (commit 819dc47, 332806a, bb36885, 788b3a9; README 334a01f):** `scan --fast` với `triage-policy-v1`, dashboard local tiếng Việt, `watch` chờ file chép xong, Node B 1.2.1.
- **TASK 13A (commit 88a625d … d39fa07):**
  - `absence-rules-v1.2`;
  - detector đọc có giới hạn, file > 8 MiB có trạng thái riêng (`triage-policy-v1.1`);
  - `execution-control-v1.1`: giới hạn RAM 640 MiB (trạng thái mức này ở `docs/CONTRACTS.md`), luồng native = 1;
  - Bậc 2: INSUFFICIENT_DATA, NOT_PURSUED, giới hạn 8 MiB giữ nguyên.
- **TASK 13B (commit 02c6cee … f91faf8, 52f746e):**
  - `requirements.txt` ghim đủ, `setup.cmd` báo lỗi rõ, `dacn.install_model` kiểm SHA-256.
  - Sửa D6: analyzer chạy bằng python của venv, vẫn trong Job; D5 pin cả Python gốc và `pyvenv.cfg`.
  - Cài trên máy ảo sạch chỉ có CPU: lần 1 FAIL (test phụ thuộc thời gian, đã sửa), lần 2 PASS; Agent hết giờ và fail-closed.
- **TASK 13C:** `docs/FINAL_REPORT.md` (chờ Owner duyệt) và README cuối.
