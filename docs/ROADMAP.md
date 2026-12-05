# ROADMAP: DACN-2026-Agent, từ TASK 10 tới khi hoàn thành

Phiên bản 2026-11-29 (Planner). Bản này lập ra từ đợt audit [`docs/audit/PROJECT_AUDIT_2026-11-29.md`](audit/PROJECT_AUDIT_2026-11-29.md). Mọi task đều phải tuân thủ CLAUDE.md:
- không chạy file nghi vấn;
- không mở khóa live prevention nếu Owner chưa sửa §4;
- không dùng LLM ngoài;
- SLM ≤ 4B.

## Milestone và điểm dừng
| Milestone | Điều kiện đạt (đo được) | Task |
|---|---|---|
| **MVP Complete** | Có `scan`/`watch`/`prevention`, D8, rollback (đã xong ở 09D; prevention chỉ ở chế độ **MOCK/dry-run**, live NTFS chỉ chạy trong lab VM). Thêm: (1) watch không bỏ sót file mà không báo; (2) suite test xanh ổn định 3 lần liên tiếp; (3) mỗi contract sản phẩm chỉ còn 1 bản mặc định (investigate mặc định v5.2, v4.3 là opt-in, v5.2 cho scan) | TASK 10 |
| **Research Complete** | Đủ 4 thí nghiệm bắt buộc E1–E4 (xem audit §5), đăng ký trước, cohort mới. Có Precision/Recall/F1/FPR/FNR cho detector và cho đề xuất hành động. Có so sánh AGENT với RULES và NOGROUND. Có human grading thử (≥ 30 báo cáo, 2 người chấm, có κ). Báo cáo trung thực dù kết quả âm | TASK 11, TASK 13 |
| **Presentation Ready** | Dashboard local chỉ đọc chạy với dữ liệu thật. README có ảnh hoặc GIF thật. Kịch bản trình diễn khoảng 5 phút gồm 1 file lành tính, 1 file giả danh và 1 mẫu SOREL (nếu E3 đã có), ghi rõ phần nào là mock | TASK 12 |
| **Full Project Complete** | Đạt cả ba milestone trên. Có báo cáo tổng kết cuối, CHANGELOG, đóng gói chạy được trên một máy Windows sạch theo hướng dẫn | TASK 13 |
| Optional Extensions | Chỉ làm khi còn thời gian **sau** Full Complete | O1–O4 |

**Điểm dừng:** khi đạt Full Project Complete thì dừng phát triển tính năng. Mọi ý tưởng mới ghi vào mục Optional, không mở thêm task core.

---

## TASK 10: Ổn định MVP và chuẩn bị đánh giá
- **Mục tiêu:** sửa các nợ kỹ thuật ảnh hưởng tới tính đúng của đánh giá và demo, và freeze contract sản phẩm.
- **Lý do:** audit tìm thấy:
  - `watch` có thể bỏ file mà không báo (hủy debounce khi dừng, bỏ phần tử khi hàng đợi đầy, `join` có timeout);
  - test monitoring `test_debounce_coalesce_and_dedup` bị flaky (fail 2/8 khi chạy riêng). Một test flaky khác của 09c đã được sửa ở 09D;
  - quyết định không lặp lại: cùng file, cùng đường dẫn, 2 lần `scan` liên tiếp cho hành động khác nhau ở 2/2 file;
  - có 11 contract cùng tồn tại;
  - `investigate` vẫn mặc định chạy mode `v1` cũ.
  Nếu đánh giá trên nền này thì số liệu throughput và độ phủ sẽ sai.
- **Phạm vi:**
  1. `watch`:
     - khi dừng thì xử lý hết hàng đợi, hoặc báo rõ số file bị bỏ (`dropped_queue_full`, `pending_at_stop`);
     - consumer không bị cắt giữa chừng;
     - in metric khi kết thúc.
  2. Tìm nguyên nhân test flaky của 09c, xác định lỗi nằm ở module hay ở test, và sửa.
  2b. Tìm nguyên nhân quyết định không lặp lại (id ngẫu nhiên trong context, temperature, k). Đo độ lặp lại trước và sau khi sửa, ví dụ 5 file × 3 lần. Mục tiêu là cùng input thì cùng hành động, hoặc báo rõ độ bất định. Chưa đổi contract nếu Owner chưa duyệt.
  3. Freeze contract:
     - tài liệu hóa v4.3 và v5.2 là contract sản phẩm;
     - các mode cũ (`v1`, `multistep`, `multistep-repair`) chuyển thành opt-in kèm cảnh báo "legacy";
     - đổi mặc định của `investigate` (cần Owner duyệt).
     - Không xóa code.
  4. Cache theo SHA-256 cho `scan` (chỉ đọc, có version, invalidate khi đổi model, rules hoặc contract). Giảm thời gian khi quét lại.
  5. Viết sẵn protocol E1–E4: cohort, metric, tiêu chí, stopping rule.
- **Dependencies:** không.
- **Deliverables:** code, test, `evaluation/task10/PROTOCOL.md`.
- **Acceptance:**
  - suite xanh 3 lần liên tiếp;
  - test mới cho drop/pending;
  - thả 20 file vào `watch` thì 20/20 được xử lý, hoặc được báo đúng số bị bỏ;
  - metrics 07D/08 IDENTICAL.
- **Test/Eval:** unit, stress `watch` với file lành tính.
- **Chuyển tiếp:** protocol E1–E4 được freeze và review PASS.
- **Rủi ro / dự phòng:** cache làm sai kết quả khi version đổi. Phòng bằng khóa cache gồm SHA, model, rules và contract, kèm test.

## TASK 11: Đánh giá bắt buộc E1–E4 (Research)
- **Mục tiêu:** trả lời bằng số liệu câu hỏi "SLM có giúp ích không" trên dữ liệu thật.
- **Lý do:**
  - Agent chưa từng được chứng minh hơn baseline không dùng LLM;
  - chưa có malware raw PE nào;
  - chưa có human grading;
  - chưa có số đo throughput, CPU, RAM.
- **Phạm vi:**
  - **E1:** ≥ 100 PE lành tính mới, nhiều nguồn (System32, Program Files, ứng dụng bên thứ ba). Đo FPR của detector, phân bố hành động và tỷ lệ tự động hóa (ALLOW không cần người).
  - **E2:** khoảng 20 bài test ngữ cảnh dựng từ file lành tính (giả danh, MOTW, Temp). Đo độ nhạy của nhóm LOCATION.
  - **E3:** 100–200 mẫu SOREL đã disarm. Đo TPR/FNR của detector trên raw PE, tỷ lệ Agent đề xuất BLOCK, Precision/Recall/F1 của hành động BLOCK.
  - **E4:** arm DET, RULES (L2), NOGROUND, AGENT v5.2 trên E1 ∪ E3, 2 seed, kèm latency, throughput, CPU, RAM, VRAM.
- **Dependencies:**
  - TASK 10;
  - Owner chuẩn bị SOREL: đọc Terms, viết `docs/MALWARE_DATA_AUTHORIZATION.md`, sửa §4, tự tải mẫu ra ngoài repo.
  - E1/E2/E4-benign chạy được trước, không phụ thuộc SOREL.
- **Deliverables:** `evaluation/task11/REPORT.md`, trace frozen (không chứa strings hoặc IOC thô của malware trong Git).
- **Acceptance:**
  - đủ denominator;
  - báo riêng Engineering và Research;
  - kết luận theo bảng quyết định đã đăng ký trước.
- **Chuyển tiếp:** REPORT được review PASS.
- **Rủi ro / dự phòng:** nếu chưa có SOREL thì công bố E1/E2/E4-benign và ghi E3 BLOCKED. Nếu Agent vẫn không hơn RULES thì ghi negative result rồi chuyển vai trò Agent sang giải thích và hỏi đáp (xem audit §3).

## TASK 12: Quét nhanh và dashboard local
- **Mục tiêu:** người dùng không chuyên và hội đồng thấy được hệ thống đang chạy, vì sao một file cần chú ý, và Agent điều tra thế nào.
- **Lý do:** hiện chỉ có CLI. TASK 11 cho thấy chạy Agent cho mọi file thêm 31–32/100 file lành tính phải xem và mất hơn 40 giây mỗi file.
- **Owner duyệt (2026-12-05), thay bản "chỉ đọc" cũ:**
  - K1: `scan --fast`, `watch --fast` dừng sau T0, dùng `triage-policy-v1`; mặc định vẫn là v5.2;
  - K2: backend `dacn/web` và giao diện `webui/`, chỉ bind `127.0.0.1`, chỉ đọc dữ liệu có sẵn;
  - K3: một thao tác ghi duy nhất là "Nhờ AI điều tra", chạy `investigate --case-id` có sẵn. Duyệt chặn và hoàn tác vẫn chỉ qua CLI và D8.
- **Các bước:** 12A quét nhanh; 12B API và ba trang; 12C sửa theo góp ý và kịch bản demo.
- **Kiến trúc và giới hạn:** [`ARCHITECTURE_TASK12.md`](ARCHITECTURE_TASK12.md).
- **Acceptance:**
  - T0 của `--fast` và v5.2 chạy cùng danh sách công cụ, đều qua D1–D9;
  - test: bind loopback, Host/Origin lạ, path traversal, XSS, thiếu token, job trùng hoặc quá hạn;
  - chạy thật một lượt từ `watch --fast` đến hoàn tác.

## TASK 13: Human grading thử, đóng gói, tổng kết
- **Mục tiêu:** đóng milestone Research và Full.
- **Phạm vi:**
  - chấm mù ≥ 30 báo cáo (Owner và 1 người khác, dùng UI chấm offline đã có ở 05D), tính κ;
  - hướng dẫn cài trên máy sạch (script setup, kiểm Ollama và model, manifest LightGBM);
  - `docs/FINAL_REPORT.md`, CHANGELOG, README có kết quả cuối.
- **Acceptance:**
  - κ được báo cáo;
  - cài đặt thử trên một máy hoặc VM sạch thành công;
  - README không có tính năng nào được ghi sai trạng thái.

## Optional (chỉ sau Full Complete)
| # | Tính năng | Lý do còn để Optional |
|---|---|---|
| O1 | capa (tool T2, SLM đề xuất khi cần) | Giá trị nghiên cứu cao (bằng chứng capability ngữ nghĩa), nhưng cần dependency lớn và chậm. Nên làm đầu tiên nếu còn thời gian |
| O2 | Hỏi đáp với Agent về một case trong dashboard | Tận dụng v4.3. Ở 07C/07D, v4.3 đạt 15–17/20 nhưng chưa hơn rõ NOGROUND; query có chỉ mục hơn BASE (07B). Cần UI và giới hạn câu hỏi |
| O3 | Live NTFS trong lab VM, nối với D8 | Cần Owner sửa §4, cần ký request và journal, và cần D8 key bền vững |
| O4 | Whitelist, tìm kiếm lịch sử case, thông báo | Tiện dụng, ít giá trị nghiên cứu |

**Không làm** (xem lý do ở audit §2.4): threat intelligence online, fine-tune SLM, model > 4B, desktop GUI, giám sát process cho điều tra.

**Phân tích động** (cập nhật 2026-12-03):
- Phân tích động trực tiếp (`LIVE_DYNAMIC`) nằm ngoài phạm vi đợt này nhưng vẫn giữ trong kiến trúc: ADR-003, nhánh `DYNAMIC` ở D1, chỉ chạy trong VM cô lập. Hiện **chưa triển khai**.
- Phát lại dữ liệu hành vi do bên khác tạo sẵn (`BEHAVIOR_REPLAY`) là phép kiểm tra riêng 11C-R, chạy sau khi 11C-1A đã khóa kết quả. Đây không phải phân tích động, và không dùng để kết luận hệ thống có phân tích động.
- Đính chính: nhận định "không có dataset hành vi" ở audit §2.4 (2026-11-29) đã lỗi thời. Bản audit được giữ nguyên vì là bản ghi lịch sử.
