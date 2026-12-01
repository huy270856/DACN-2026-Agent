# Khó khăn kiến trúc lớn — DACN-2026-Agent

Chỉ ghi khó khăn **lớn** buộc phải đổi thiết kế, contract, luồng hoặc phân vai. Không ghi bug nhỏ, lỗi cú pháp hay nit review.
Mỗi mục: Task · Vấn đề · Bằng chứng · Quyết định/hướng xử lý · Trạng thái (OPEN / RESOLVED / PARTIAL).

---

## A1. SLM 4B ôm quá nhiều vai trò
- **Task:** 05C → 07B
- **Vấn đề:** Qwen3.5:4B vừa phải lập kế hoạch, chọn tool, phân trang import, tự kiểm nhãn detector và viết báo cáo trong một funnel cố định. Kết quả là model hoạt động kém: 05C bắt được 0/50 lỗi detector, và bảng điểm của chính model cho thấy năng lực planning thấp (DeepPlanning 17.6).
- **Bằng chứng:** `research/agent_architecture_review/REPORT.md`, `evaluation/task07a/REPORT.md`.
- **Quyết định:** chuyển các phần tất định sang trusted Python, gồm coverage, recommendation qua D2 mapping và ordinal resolve. Model chỉ còn ba việc: phân tích, chọn query, viết câu trả lời (contract `investigation-v4.0`).
- **Trạng thái:** PARTIAL. Ở 07B, M1b tăng từ 0/8 lên 7/8.

## A2. Contract xác minh nhãn gây tự chứng thực
- **Task:** 06A → 07A
- **Vấn đề:** để kết luận CONSISTENT, model bắt buộc phải trích một ID hỗ trợ, trong khi prediction của detector lại nằm trong danh sách có thể trích. Model vì thế bị đẩy về cấu trúc tự chứng thực (M5 khoảng 85–100%).
- **Quyết định:** chuyển sang contract hướng vào câu trả lời; đặt `detector_context` ở dạng không thể trích. Policy v4.0 hoãn sang 07C.
- **Trạng thái:** PARTIAL.

## A3. Phân trang offset mù, không có tín hiệu dẫn đường
- **Task:** 06B-J → 07B
- **Vấn đề:** model đọc import tuần tự theo offset 16/32, không biết entry liên quan nằm ở đâu, nên không với tới entry từ vị trí 48 trở đi.
- **Quyết định:** thêm tool `static.pe_imports_table` có chỉ mục DLL và `QUERY_IMPORTS`.
- **Trạng thái:** RESOLVED cho lát cắt 1. V4 7/8 so với V4_NOQ 3/8.

## A4. Khẳng định vắng mặt bị khái quát quá phạm vi đã xem
- **Task:** 07B
- **Vấn đề:** model chỉ hỏi query hẹp rồi kết luận "không có cả họ API", ví dụ nói không có process opening trong khi có `OpenProcess`. M4-UNSCOPED tăng lên 0.55–0.60.
- **Hướng xử lý:** sang 07C, bắt claim vắng mặt phải trích query/DLL đã phủ, hoặc trả coverage tất định ở lượt final.
- **07C:** ledger tất định + `absence_claims` (v4.1) chưa đủ: sau repair Qwen vẫn lặp absence rộng bằng free-text
  (smoke 2/2). Chuyển sang final có cấu trúc `investigation-v4.2` + trusted renderer loại statement phủ định (P1).
  Eval 40 run: M4_raw 0.05/0.10 (so 0.60/0.55 ở 07B, định dạng khác), nhưng M1b giảm 7/8 → 5/8, 4/8 vì model bỏ
  trống `findings` (7/7 run trượt có findings = [], 4/7 đã query trúng entry). `evaluation/task07c/REPORT.md`.
- **07C v4.3 (final hai bước):** M1b 7/8, 6/8, 20/20 run có câu trả lời, M4 render 0.10/0 (do `unresolved.topic`). Vẫn
  không đạt vì latency 1.65× ở s42. `evaluation/task07c/REPORT_V43.md`.
- **Trạng thái:** PARTIAL — absence chỉ được grounding nhờ trusted code (ledger, claim theo scope, renderer); model 4B
  vẫn viết phủ định. TASK 07 đã đóng theo time-box.

## A5. Ép cấu trúc absence làm model bỏ trống phát hiện có mặt
- **Task:** 07C
- **Vấn đề:** khi cho phép `findings` rỗng và nhấn mạnh absence, Qwen 4B chỉ điền `absence_claims` và bỏ trống
  phát hiện có mặt, kể cả khi đã thấy entry liên quan. Ngược lại, khi bắt `findings` ≥ 1 (smoke 3), model điền câu
  phủ định vào ô bắt buộc. Model không giữ được đồng thời hai ràng buộc.
- **Bằng chứng:** `evaluation/task07c/REPORT.md` §2b; smoke `results/dev_smoke_3`, `dev_smoke_4`.
- **Hướng xử lý (đề xuất, chưa làm):** nhắc tất định "đã xem các entry I…" ở lượt final và yêu cầu statement có mặt
  khi đã xem ≥ 1 entry; đo lại trên DEV trước.
- **07C v4.3:** tách F1 (presence) và F2 (quyết định + absence + unresolved) giúp M1b phục hồi về 7/8, 6/8, nhưng
  latency vượt ngân sách (1.65× ở s42) và F1 vẫn viết phủ định ở 15–16/20 run.
- **Trạng thái:** PARTIAL — nguyên nhân chất lượng đã xử lý bằng cách mỗi lần gọi một ràng buộc; còn mở chi phí latency.

## A6. Track FEATURE_RECORD_REPLAY không có PE, trong khi D1–D9 bind theo file
- **Task:** 08
- **Vấn đề:** mọi tool chạy qua D5 trên một FILE đã verify SHA. Record EMBER không có binary, SHA của PE chỉ là giá trị dataset khai báo; còn 05C thì bỏ qua D5 hoàn toàn.
- **Quyết định (Owner, phương án A):**
  - Stage record feature-only làm target FILE. Node B nhận diện bằng magic là `EMBER_FEATURE_RECORD`, không tạo PE metadata giả.
  - SHA được bind là SHA của file record; `claimed_pe_sha256` chỉ nằm trong payload; `identity_strength = PARTIAL`.
  - Adapter do trusted backend chọn theo format facet. D4/D5/D7/D9 và shared contract giữ nguyên.
- **Trạng thái:** RESOLVED cho S1–S3. Giới hạn identity được ghi trong mọi trace và sẽ có trong REPORT.

## A7. SLM 4B không hơn rule tất định trong việc phản bác detector
- **Task:** 08
- **Vấn đề:** khi có fact cấu trúc tất định (F#), Agent v4.3 bắt được một phần FN nhưng gần như không bắt được FP. Báo động giả ở TN là 30–50%, ngang hoặc cao hơn RULES v1 (không LLM). Chênh lệch với RULES nằm trong nhiễu giữa hai seed.
- **Bằng chứng:** `evaluation/task08/REPORT.md`: catch 0.30/0.20 so với RULES 0.15; false alarm 0.30/0.15 so với RULES 0.25.
- **Hướng xử lý (đề xuất, chưa làm):** đưa RULES tất định vào sản phẩm (TASK 09); Agent chỉ giải thích và trích dẫn, không tự quyết CONFLICTS. Bổ sung fact phản chứng cho file lành tính.
- **Trạng thái:** OPEN (negative result trên DEV `FEATURE_RECORD_REPLAY`).

## A8. Fact vị trí file (Node B) không lấy được từ bản staged của D5
- **Task:** 09B
- **Vấn đề:** D5 chỉ đưa cho adapter bản copy `target.bin` đã lock và verify SHA. Vị trí gốc, tên file và ADS Zone.Identifier (MOTW) bị mất trên bản copy, nên `context.file_location` không thể chạy theo mẫu các tool `static.*`.
- **Quyết định:** trusted backend lấy đường dẫn gốc từ `target_ref.observed.path` mà Node B đã commit, ghim vào command line lúc install (executor buộc mọi đối số tuyệt đối phải pinned, nên digest của file gốc cũng bị bind). Adapter tính lại SHA-256 của file gốc và fail-closed nếu khác target đã admit. Model không bao giờ cấp đường dẫn. `static.signature` vẫn chạy trên bản staged (đã kiểm chứng catalog lookup theo hash hoạt động trên bản copy).
- **Trạng thái:** RESOLVED cho 09B. Giới hạn: TOCTOU giữa lúc hash và lúc đọc ADS; MOTW là metadata có thể bị xoá hoặc giả.

## A9. v5 cần J trước F2, nhưng vòng v4.3 để Agent tự chọn tool
- **Task:** 09C
- **Vấn đề:** J (phán đoán theo nhóm) phải chạy trên evidence đầy đủ và đưa kết quả vào F2. Trong v4.3, Agent tự chọn chạy `pe_structure`/`pe_imports_table`, nên nếu Agent bỏ qua tool thì J không có dữ liệu; chen J vào giữa vòng lặp thì phải sửa sâu workflow v4.3.
- **Quyết định:** v5.0 là evidence-first. Trusted workflow chạy cả 6 analyzer (detector, structure, imports table, 4 tool 09B) qua D1–D9 với `requested_by=workflow` và tham số pinned; vòng v4.3 nhận `tools=()` nên Agent chỉ còn LIST_IMPORT_INDEX/QUERY_IMPORTS/ANSWER. J chạy trước vòng lặp. Workflow v4.3 chỉ thêm hook `f2_ext` (opt-in) để mở rộng F2 schema và đưa J đã đồng thuận vào context chỉ đọc. Guard chống rò ground truth (`"label":`) giữ nguyên; key J gửi F2 đổi thành `judgment`.
- **Trạng thái:** RESOLVED về engineering. Hệ quả: v5 không còn đo được khả năng Agent tự chọn tool.

## A10. Demo MVP không có ca nào Agent tự đề xuất chặn
- **Task:** 09A.2 / 09D
- **Vấn đề:** trên mọi fixture lành tính, kể cả bản svchost.exe giả có MOTW và NAME_MASQUERADE, Agent v5.1/v5.2 chỉ đề xuất MONITOR hoặc MANUAL_REVIEW. Luồng "Agent đề xuất BLOCK → người duyệt → chặn" vì vậy không thể minh hoạ bằng mẫu thật hiện có, và không được ép model.
- **Quyết định (Owner):** demo dùng luồng do NGƯỜI DÙNG yêu cầu (`prevention request`, requester=USER), vẫn đi qua D8. Luồng AGENT chỉ được kiểm bằng MOCK planner. Luồng AGENT trên mẫu thật chờ có mẫu SOREL đã disarm và có văn bản cho phép.
- **Trạng thái:** PARTIAL. Ngoài ra: rollback chưa có request D8 riêng, và file request/journal chưa được ký; phải xử lý cả hai trước khi bật live NTFS.

## A11. Quyết định của Agent không lặp lại vì đồng hồ hệ thống lọt vào prompt
- **Task:** 10
- **Vấn đề:** cùng file, cùng đường dẫn, quét 3 lần cho `effective_action` khác nhau ở 3/5 file System32 (ví dụ hostname.exe: ALLOW / MANUAL_REVIEW / MONITOR). Không thể đánh giá E1–E4 nếu một lần chạy đã không ổn định.
- **Nguyên nhân:** fact `HDR_TIMESTAMP_UNUSUAL` của `pe-structure-rules-v1.2` mang `now_ts` (giờ hệ thống tính theo giây). File Windows build tái lập có timestamp lạ nên dính fact này, làm prompt T0 và J khác byte mỗi lần quét. J chạy temperature 0.7 nên seed cố định không đủ. Với prompt giống hệt: 55/55 lượt J và 10/12 lượt F cho output giống hệt (Ollama gần như tất định theo seed).
- **Cách xử lý:** chưa sửa, vì sửa là đổi nội dung bằng chứng của rules v1.2 (contract), cần Owner duyệt. Đề xuất: bỏ `now_ts` khỏi payload hiển thị (giữ quyết định) hoặc làm tròn theo ngày, ra `pe-structure-rules-v1.3`, rồi đo lại 5 × 3. PROTOCOL E1–E4 bắt buộc báo độ bất định.
- **Trạng thái:** OPEN (chờ Owner).
