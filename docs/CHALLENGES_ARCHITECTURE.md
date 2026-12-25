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
- **TASK 13 tiếp quản:** 2A đã kiểm bằng MOCK durable SQLite/D9, restore có
  challenge riêng và receipt immutable/dedup. 2C1 có source native dedicated virtual
  account, DPAPI custody, protected runtime/IPC và Windows reauthentication; 2C2
  đang nối intent trước OS effect, per-file lease và signed native receipt v3.
  Đây chưa là bằng chứng live: deployment/auth/effect/restore/VM vẫn NOT_RUN;
  không đóng giới hạn key isolation chỉ vì compile hoặc unit tests PASS.
- **Owner điều chỉnh sau tiếp quản TASK 13:** service/CaseIO/token handoff được
  PARKED, bảo toàn source PARTIAL và không đưa vào UI release path. Ưu tiên M1
  quét/theo dõi/AI dùng chung; bước native tiếp theo là lab helper cùng user với
  xác nhận native, không tuyên bố Windows reauthentication hay key isolation.
  Chưa có bằng chứng block/restore thật ở milestone M1; A10 vẫn PARTIAL.

## A11. Quyết định của Agent không lặp lại giữa các lần quét
- **Task:** 10
- **Vấn đề:** cùng file, cùng đường dẫn, quét 3 lần cho `effective_action` khác nhau (trước sửa: chỉ 2/5 file System32 ổn định; ví dụ hostname.exe ra ALLOW / MANUAL_REVIEW / MONITOR). Không thể đánh giá E1–E4 nếu một lần chạy đã không ổn định.
- **Nguyên nhân 1 (đã sửa):** fact `HDR_TIMESTAMP_UNUSUAL` của `pe-structure-rules-v1.2` mang `now_ts` (giờ hệ thống theo giây), làm prompt T0 khác byte mỗi lần quét. Owner duyệt `pe-structure-rules-v1.3`: bỏ `now_ts` khỏi nội dung fact, giữ nguyên điều kiện kích hoạt; v1.2 giữ làm lịch sử.
- **Nguyên nhân 2 (giới hạn đã biết):** sau v1.3, prompt lượt đầu giống hệt ở 5/5 file nhưng chỉ 3/5 file ổn định. Theo `evaluation/task10/repeatability_after.json` (có prompt đầy đủ và diff), với prompt giống hệt thì 14/51 cặp lượt F/ACTION (temperature 0.1, seed cố định) vẫn cho output khác nhau, còn J thì 0/69. Đây là bất định của runtime Ollama, không phải của k-vote. Lưu ý: 2/5 → 3/5 **không đơn điệu** (notepad.exe từ ổn định thành không ổn định, tasklist.exe từ không ổn định thành ổn định); chênh 1 file ở n = 5 nằm trong nhiễu. whoami.exe ổn định (MANUAL_REVIEW ×3) chỉ vì policy chặn ở MANUAL_REVIEW: Agent đề xuất BLOCK_EXECUTION_PROPOSED 2/3 lần với risk HIGH (lần còn lại ALLOW, LOW). Không tinh chỉnh thêm, không đổi contract.
- **Ghi chú về số liệu cũ:** các con số chi tiết của lần đo trước (rút từ hash, không có nội dung prompt) đã được thay bằng số từ artifact sau sửa, vì artifact cũ không cho kiểm chứng nội dung.
- **Theo dõi tiếp (Owner, không sửa ở TASK 10):** khóa cache dùng tag model Ollama thay vì digest; `stop()` của watch có thể chặn lâu khi sink treo.
- **TASK 11 (confirmatory, cohort mới):** 66/100 file đổi `effective_action` giữa seed 42 và 7; 12/20 file đổi qua 3 lần chạy cùng seed 42 (NOGROUND: 67/100 và 5/20).
- **Trạng thái:** PARTIAL (nguyên nhân 1 RESOLVED; nguyên nhân 2 OPEN, được báo cáo như giới hạn ở PROTOCOL §5).

## A12. Baseline NOGROUND của 07D không dùng được cho đánh giá hành động
- **Task:** 11
- **Vấn đề:** `investigation-nog-1` là contract hỏi đáp, không có `proposed_action`, nên không tính được metric hành động của E4. Ngoài ra, v5.2 chỉ đưa chữ ký, version info và vị trí file cho model qua bước J; bỏ J thì baseline mất luôn phần bằng chứng T0 này và so sánh bị lệch.
- **Quyết định:** thêm `investigation-nog-2` (opt-in, v5.2 không đổi): final của nog-1 + `risk_assessment` + `proposed_action`, và các item T0 đó được đưa thẳng vào context.
- **Giới hạn:** arm này khác AGENT ở cả grounding, J, verifier lẫn policy, nên không tách được riêng tác dụng của grounding.
- **Trạng thái:** RESOLVED (đã chạy confirmatory ở TASK 11; giới hạn trên vẫn còn).

## A13. Kiến trúc hiện tại không cho SLM bớt việc trên file lành tính mà detector đã đúng
- **Task:** 11
- **Vấn đề:** policy chỉ giữ ALLOW khi detector báo benign và không có nhóm SUSPICIOUS, nên với file mà detector cho là lành tính, AGENT chỉ có thể giữ nguyên hoặc nâng mức. Trên 100 file lành tính mới, detector báo nhầm 0 file, còn AGENT đưa thêm 31–32 file vào diện người phải xem. E2 cũng không đạt: đối chứng bị nâng mức 9/10, gần bằng biến thể nghi vấn (10/10).
- **Bằng chứng:** `evaluation/task11/REPORT.md` mục 5 và 7. So với RULES thì số ca phải xem giảm (96 xuống 31–32), nhưng RULES rất ồn trên file lành tính.
- **Hướng xử lý:** chưa quyết; không tinh chỉnh trên cohort đánh giá. Chờ Owner và Planner quyết vai trò của SLM, cùng dữ liệu W2 và E3.
- **Trạng thái:** OPEN (negative result, confirmatory trên file lành tính).

## A14. SLM 4B đọc mã dịch ngược kém hơn luật tất định
- **Task:** 11C, Cổng 1A
- **Vấn đề:** hướng dự kiến là để SLM đọc từng hàm do Ghidra dịch ngược và nêu hành vi. Trên 120 hàm TEST, SLM có mã đúng 92, luật đúng 105 (chênh −10,8 điểm, CI −18,8 đến −2,5). SLM gán nhãn thừa ở 15,8% số hàm (seed xấu hơn; seed kia 15,0%), vượt mức 10% đã chốt trước.
- **Bằng chứng:** `evaluation/task11c/REPORT.md`. SLM hơn capa (+32,5 điểm) và hơn chính nó khi không có mã (+45,0 điểm), nhưng không hơn luật.
- **Quyết định:** theo protocol, dừng hướng Ghidra với SLM. Không chạy 1B (SLM tự chọn hàm), không tích hợp vào D1–D9. Không tinh chỉnh trên TEST.
- **Giới hạn:** tập nhãn đóng, mã lành tính không bị làm rối, một model 4B. Chưa đo việc giải thích tự do hay giá trị với người dùng.
- **Trạng thái:** OPEN (negative result, confirmatory). Vai trò của SLM chờ Owner và Planner quyết, cùng A13.

## A15. Thiếu báo nhầm để đo bằng chứng bổ sung có giúp lọc cảnh báo hay không
- **Task:** 11, 11C-R
- **Vấn đề:** giá trị của bằng chứng thêm nằm ở việc tách báo nhầm khỏi cảnh báo đúng, nhưng detector ít báo nhầm trên các nguồn hiện có: 0/100 file ở TASK 11 và 18/7.940 file test Quo Vadis. Mức tối thiểu đã chốt là 30.
- **Bằng chứng:** `evaluation/task11c_r/REPORT.md`, `evaluation/task11/REPORT.md`.
- **Quyết định:** dừng 11C-R ở `INSUFFICIENT_DATA`, không đổi ngưỡng hay cách chia tập. Cổng 2 cũng cần nguồn báo nhầm này.
- **Trạng thái:** OPEN.

## A16. Không đo được giá trị của hồ sơ SLM với người vì người chấm không đọc được hồ sơ
- **Task:** 11H
- **Vấn đề:** thử nghiệm cần người có chuyên môn PE, nhưng người chấm thực tế là sinh viên không đủ chuyên môn. Phiếu không có bước kiểm năng lực đọc hồ sơ, và protocol không có tiêu chí chất lượng cho câu trả lời quá nhanh hoặc trùng nhau. Nội dung kỹ thuật bằng tiếng Anh cũng không hợp với người dùng phổ thông của sản phẩm.
- **Bằng chứng:** `evaluation/task11h/REPORT.md`. 8 file nhận về có nhiều nhất 2 bộ câu trả lời độc lập (cần 3); 7 file có trung vị 1,6–2,5 giây mỗi ca.
- **Quyết định:** đóng ở `NOT_RUN`, không mở nhãn, không phân tích. TASK 12 đi theo nhánh "Không rõ" vì thiếu dữ liệu: màn hình chính dùng bằng chứng và tóm tắt của code, hồ sơ SLM ở mục thu gọn.
- **Bài học:** kiểm người chấm có đọc được hồ sơ hay không trước khi dựng thử nghiệm; khóa tiêu chí chất lượng dữ liệu trong protocol; viết cho người dùng phổ thông trước, chi tiết kỹ thuật để sau.
- **Trạng thái:** OPEN (chưa có bằng chứng theo chiều nào).

## A17. Case từ `scan` không cho ghi nhật ký phản ứng kiểu cũ vào Node C
- **Task:** 15C
- **Vấn đề:** cách ly file thật cần để lại nhật ký trong Node C. Nhưng case sinh từ `scan`/`scan --fast` ở trạng thái `READY_FOR_INVESTIGATION`, còn `_response` kiểu cũ chỉ nhận `AWAITING_APPROVAL`/`INVESTIGATING`. Nếu ép chuyển sang `INVESTIGATING` thì sẽ tạo ra một cuộc điều tra không có thật.
- **Bằng chứng:** `evaluation/task15/LIVE_DESIGN.md` §2; 3 case thật của E2E 15B.
- **Quyết định:** dùng envelope mới `response-audit-live-v1`, đi qua đường receipt có chữ ký D8 giống lab-v1. Receipt là audit của thao tác đã xong và không đổi lifecycle. Validator nằm ở `response/prevention`. Các version cũ giữ nguyên.
- **Bài học:** tách "ghi lại việc đã làm" (audit) khỏi "xin quyền làm" (approval); lifecycle của case không nên chặn audit.
- **Trạng thái:** RESOLVED (E2E live CLI và dashboard có receipt trong Node C, `evaluation/task15/LIVE_E2E.md`).

## A18. Detector EMBER2018 không phát hiện được malware mới, nhưng không có ngưỡng chính thức cho model thay thế
- **Task:** 16
- **Vấn đề:** ở ngưỡng đã khóa, detector EMBER2018 chỉ bắt được 22,6% malware 2025 (TASK 14 run_001), nên cần đổi sang model chính thức EMBER2024. Có hai trở ngại:
  - Feature v3 (2568 chiều, pefile) không hợp với contract `static-prediction-v1`, vốn cố định 2381 chiều và LIEF.
  - Model card, mã nguồn và paper của EMBER2024 đều không công bố điểm cắt. Nếu lấy ngưỡng trên run_001 thì vừa vòng tròn (chọn và đo trên cùng dữ liệu), vừa chỉ có 134 benign.
- **Bằng chứng:** `evaluation/task14_detector_eval/run_001/`, `evaluation/task16/REPORT.md`, `threshold_v2_results.json`.
- **Quyết định:**
  - Thêm contract `static-prediction-v2`/`pe-predict-input-v2` (D7 chỉ nhận cặp cùng version). Giữ detector 2018 làm tùy chọn, mặc định là 2024.
  - Vendor đúng `features.py` của thrember, có pin SHA, thay vì cài cả gói.
  - Ngưỡng làm hai bước, Owner duyệt: dùng tạm DEV 0.9 (chọn trên run_001), sau đó khóa `threshold-2024-v2` = 0,6343, mốc FPR 1% trên 269.940 benign của tập test chính thức.
- **Bài học:**
  - Một model "chính thức" chưa phải một detector dùng được: điểm cắt là quyết định của sản phẩm, phải chọn trên dữ liệu độc lập với dữ liệu dùng để báo kết quả.
  - Tỷ lệ báo nhầm kỳ vọng (khoảng 1%, riêng .NET khoảng 2,5%) phải hiện cho người dùng, không được giấu sau Agent.
- **Trạng thái:** RESOLVED về engineering. Phần research vẫn là PARTIAL: FPR trên file thực tế của người dùng chưa đo (run_001 DEV có 5/134).

## A20. Công cụ đọc mã phải ghi file, trong khi D4 cấm mọi tool ghi lên host
- **Task:** 22A, 2026-12-15.
- **Vấn đề:** Ghidra/rea cần ghi project, config và thư mục tạm. D4 cũ coi `writes_filesystem` là cần VM và từ chối. Nếu khai báo là read-only thì sai sự thật; nếu bật `writes_filesystem` thì mở quá rộng.
- **Quyết định:**
  - Thêm lớp hiệu ứng có version `isolated-scratch-v1` (`writes_isolated_scratch`). Mặc định vẫn từ chối: tool phải có trong `scratch_write_tools` và phải khai `cleanup_required`.
  - D5 xóa scratch và nâng giới hạn RAM riêng cho loại tool này.
  - Tiến trình chạy ở Low integrity nên Windows chặn ghi ra ngoài scratch. Đây là kiểm soát tiến trình, KHÔNG phải sandbox cấp OS, và mạng không bị chặn.
  - AI không đọc mã. Chọn hàm và chuỗi hành vi là quy tắc tất định, phù hợp với kết quả TASK 11C.
- **Trạng thái:** RESOLVED về hợp đồng. Chặn mạng của tiến trình con vẫn OPEN, cần tường lửa hoặc AppContainer.

## A21. SLM không hơn luật ở việc hiểu câu và chọn bước cho trợ lý sự cố
- **Task:** 25, 2026-12-23.
- **Vấn đề:** hướng dự kiến là để SLM hiểu tiếng Việt và tự chọn công cụ, code giữ quyền kiểm soát. Trên 60 ca giả lập, SLM hiểu câu kém luật ở nhóm ngôn ngữ (4B −18,9 điểm [−36,7; −1,1]; 9B −14,4 [−33,3; 3,3]), và để SLM tự chọn bước không hơn quy trình cố định ở nhóm cần lập kế hoạch (−13,9 điểm với cả hai model). Đổi sang model lớn hơn không đổi kết quả cổng.
- **Bằng chứng:** `evaluation/task25/REPORT.md`, hai file phân tích trong `evaluation/task25/runs/`.
- **Đề xuất, chờ Owner quyết:** không đưa AI vào trợ lý, đi theo hướng luật (B1). B1 cũng chưa đạt ngưỡng sản phẩm (53,3% thành công, 29,2% sai mà chắc).
- **Bài học:**
  - Khóa hành động bằng code giữ được an toàn (0 vi phạm) nhưng không làm câu trả lời đúng hơn.
  - Quy trình cố định cũng có trần: ở 9/60 ca, không bản hiểu câu mở lượt trung thực nào giúp nó đạt. Cần đo trần này trước khi quy lỗi cho model.
- **Giới hạn:** câu do AI viết, dữ liệu giả lập, chưa có người dùng thật.
- **Trạng thái:** OPEN (negative result trên DEV).

## A22. Agent tự điều tra được một file, nhưng câu trả lời vẫn hay có ý sai
- **Task:** 26, 2026-12-24.
- **Vấn đề:** lần đầu ghép đủ file thật chọn sẵn, câu hỏi tự do, AI tự yêu cầu chạy analyzer và nhiều lượt. Phần điều tra đạt (12/12 câu tự kết thúc, 3/3 lần đổi hướng khi kết quả bị đổi). Phần viết câu trả lời trượt: 7/12 câu có ý trái bằng chứng, và khi có cảnh báo thì AI tự dựng lý do buộc tội một file sạch.
- **Bằng chứng:** `evaluation/task26/REPORT.md` (12 câu, 3 file sạch, một seed, LLM chấm).
- **Cách xử lý hiện tại:** code in nguyên văn bằng chứng cạnh từng ý, gắn cờ tên không khớp, câu "không có" và câu buộc tội; kết luận chỉ thuộc về bộ phát hiện. Cờ chỉ cảnh báo người đọc, không làm câu trả lời đúng hơn.
- **Bài học:** biết chọn công cụ và biết diễn giải kết quả là hai năng lực khác nhau. Câu chữ của công cụ cũng gây sai, nên phải viết cho model đọc.
- **Bổ sung 2026-12-24, so sánh 4B và 9B trên cùng backend** (`evaluation/task26/compare/REPORT.md`): nâng model không đủ. Hỏi liên tục, 9B còn 3/12 câu có ý sai (4B 4/12), vẫn trượt ngưỡng. Trên file Owner thử, khi công cụ tìm chuỗi không hiện manh mối đúng thì 9B sai 7/7 câu, khi có hiện thì 1/7. Kết quả tìm kiếm phải luôn báo phần bị ẩn, và dữ liệu phải ghi rõ nằm ở vùng nào của file.
- **Bổ sung 2026-12-24, CLI v1.2 trên 6 file mới** (`evaluation/task26/v12/REPORT.md`): ghi rõ vùng chuỗi, tìm trên mọi chuỗi và cho đọc hàm theo địa chỉ xóa được bốn lỗi đã biết trên file Owner thử, nhưng trên file mới vẫn 8/24 (4B) và 6/24 (9B) câu có ý trái bằng chứng, ngưỡng 2/24, không giảm so với v1.1. 4B còn tự ghép sai chuỗi khi đọc mã. Việc tính toán được (giải mã hằng số, so tên) phải để code làm; bộ lọc lời khuyên theo câu chữ chặn nhầm cả 6 lần nó chặn, và bản sửa đầu tiên lại để lọt lệnh thật, nên mặc định phải là chặn.
- **Bổ sung 2026-12-24, CLI v2.0 chia vai** (`evaluation/task26/v13/REPORT.md`): AI chỉ điều tra và chọn bằng chứng, code viết mọi câu hiện ra. Ý trái bằng chứng còn 2/24 câu, cả hai do lỗi code, nhưng chỉ 3/17 câu có đáp án được trả lời hữu ích (ngưỡng 12). Bước suy từ bằng chứng ra đáp án là phần SLM 4B/9B làm sai và cũng là phần người dùng cần; bỏ nó thì an toàn mà không đủ dùng. AI chọn trúng bằng chứng hơn rule (14 và 6 trên 20 câu). Bài học thêm: chống câu sai phải đo kèm mức hữu ích, và câu do code viết cũng có thể sai (6 lỗi High được review tìm trước khi đo).
- **Bổ sung 2026-12-25, CLI v2.1, vòng cuối** (`evaluation/task26/v21/REPORT.md`): thêm một lần quay lại điều tra và câu trả lời hai tầng do code viết. An toàn và số câu gây hiểu sai đạt ngưỡng ở cả hai model (0 và 2/24), nhưng hữu ích chỉ 2/17 (4B) và 4/17 (9B), cần 12. Mỗi model chọn trúng bằng chứng ở 10/17 câu, nên cả khâu tìm lẫn khâu diễn đạt đều thiếu. Quay lại điều tra giúp 3/15 lần. Cho AI diễn đạt lại bị bỏ trước khi đo vì bộ kiểm câu chặn nhầm 92% ý đúng. Quyết định theo quy tắc đã khóa: không đưa hỏi đáp vào sản phẩm, chỉ đề xuất phần giải thích do code viết. Bài học thêm: code cũng phải biết khi nào dữ liệu không đọc được; so tên người ký hiện thành «????» đã tạo ra 2 trong 4 câu lỗi.
- **Bổ sung 2026-12-25, TASK 27 giai đoạn 1** (`evaluation/task27/stage1/REPORT.md`): cho AI viết từ dữ kiện đã đổi thành câu dễ hiểu, code kiểm từng câu, viết căn cứ và phần chưa biết. Sau một lần sửa, hữu ích tăng lên 8/17 (4B) và 11/17 (9B), so với 2 và 4 của bản code viết, nhưng còn 5/24 và 6/24 câu gây hiểu sai, ngưỡng 2. Giao câu "không có" cho code là thay đổi có tác dụng rõ nhất. Bài học: bộ kiểm theo cách diễn đạt chặn được lời khuyên và lời bảo đảm, không chặn được suy luận sai viết bằng lời bình thường; cho chính model tự kiểm thì chặn nhầm 45–59% câu đúng.
- **Trạng thái:** PARTIAL (hỏi đáp bằng AI không vào sản phẩm sau hai lần đo ở TASK 26 và TASK 27; thay bằng phần giải thích do code viết).

## A23. AI phải viết câu trả lời trước khi được nói mình còn thiếu gì, nên không bao giờ xin công cụ
- **Task:** 28, 2026-12-25.
- **Vấn đề:** ở TASK 27, mẫu JSON bắt AI viết câu trả lời trước, mục "còn thiếu công cụ nào" nằm cuối, và ở giai đoạn 1 không có đoạn code nào dùng mục đó. AI vì vậy dừng sớm và trả lời bằng những gì đang có. Lỗi nằm ở thứ tự của mẫu, nhưng nhìn từ ngoài thì giống như AI không biết điều tra.
- **Bằng chứng:** `evaluation/task28/PLAN.md` mục 1.2 và E2. Phát lại 24 câu đã lưu, seed 42: viết trước thì 9B xin công cụ 0/24 câu; hỏi còn thiếu gì trước rồi mới viết thì 17/24. 4B vẫn 0/24 dù ghi là còn thiếu ở 21/24 câu. Bản mới đổi ba thứ cùng lúc (thứ tự, lời nói rõ công cụ sẽ được chạy, mô tả công cụ) nên chưa tách được phần đóng góp của từng thứ. Đây là chẩn đoán DEV trên câu hỏi đã xem nhiều lần.
- **Cách xử lý:** tách bước điều tra khỏi bước viết. Mỗi bước điều tra ghi theo thứ tự: thẻ nào nói về câu hỏi, còn thiếu gì, đủ chưa, rồi mới chọn việc (`step-v4`). AI nói còn thiếu mà vẫn muốn trả lời thì code hỏi lại một lần; chọn công cụ nào vẫn do AI.
- **Bài học:**
  - Model nhỏ viết theo thứ tự của mẫu. Điều cần quyết định trước phải nằm trước.
  - Sửa xong lại sinh lỗi ngược: bị buộc ghi điều còn thiếu, AI nghĩ ra điều thiếu dù thẻ trước mặt đã đủ, rồi chạy công cụ chậm không cần thiết. Vì vậy có thêm mục chỉ ra thẻ đã có, và công cụ chậm không được là lần xem đầu tiên.
  - Xin nhiều công cụ hơn không phải bằng chứng câu trả lời tốt hơn.
- **Trạng thái:** PARTIAL. Vòng lặp đã chạy với 9B; chất lượng câu trả lời chưa được đánh giá độc lập.
