# PROJECT AUDIT: DACN-2026-Agent, 2026-11-29

**Người audit:** Planner, Claude session. Đây là audit nội bộ, không phải đánh giá độc lập.
**Đối tượng:** `origin/main` @ `7283d61` (PR #15). Tree giống hệt `integration/task09-mvp` @ `2bbd54a` (đã kiểm `git diff`: 0 file khác).
**Phương pháp:** 4 vòng.
1. Kiểm kê code và báo cáo, có 2 agent đọc chạy song song.
2. Đối chiếu tài liệu với code và chạy thử an toàn. Chỉ dùng bản copy file lành tính của System32; prevention ở chế độ mock; không chạy file nào.
3. Phản biện, kể cả với các kết luận trước đây của Planner.
4. Tổng hợp và lập roadmap ([`docs/ROADMAP.md`](../ROADMAP.md)).

Ký hiệu: **[XM]** đã xác minh trong code, artifact hoặc lệnh chạy; **[GT]** là giả thuyết; **[ĐX]** là đề xuất.

---

## 0. Kết luận ngắn
- **Hệ thống làm được thật (E2E) [XM]:**
  - Quét tĩnh một PE hoặc cả thư mục.
  - LightGBM dự đoán.
  - 6 tool trusted thu bằng chứng: cấu trúc, import, strings, chữ ký/catalog, version info, vị trí/MOTW.
  - Agent Qwen 4B phán đoán theo nhóm bằng chứng và viết báo cáo có trích dẫn.
  - Policy trusted đưa ra đề xuất.
  - Người dùng duyệt qua D8, prevention chạy **mock**, có rollback.
  - `watch` theo dõi một thư mục.
- **Chưa làm được:**
  - Chặn thực thi thật: live NTFS bị khóa trong sản phẩm, chỉ chạy được trong lab VM.
  - Chưa đánh giá trên **malware raw PE** nào.
  - Chưa có giao diện trình diễn.
  - Chưa có human grading.
  - Chưa chứng minh được SLM có giá trị hơn rule hay baseline không grounding.
- **Mức hoàn thành** (§1, theo tiêu chí có trọng số):
  - Implementation: khoảng **68%**. Kiểm chứng: khoảng **49%**, so với bản hoàn thiện cuối.
  - MVP: khoảng **88%** implementation.
  - Research: khoảng **67%** kiểm chứng so với ngưỡng Research Complete.
- **Vấn đề nghiêm trọng nhất:** chưa có bằng chứng thực nghiệm rằng SLM cộng thêm giá trị về phát hiện hay quyết định. Kèm theo đó là chưa có dữ liệu malware raw để đo. Đây là blocker về **nghiên cứu**, không phải về kỹ thuật.
- **Hướng đi:** vẫn hợp lý nếu đổi trọng tâm, từ "thêm cơ chế cho Agent" sang "đo trên dữ liệu thật rồi trình diễn". Còn **4 task core** (10–13) là tới điểm dừng.

---

## 1. Mức độ hoàn thành

### 1.1 Tiêu chí
Mỗi thành phần được chấm trên **hai trục riêng**:
- **Implementation:**
  - 0: chưa có;
  - 1: mock/stub;
  - 2: prototype chạy riêng;
  - 3: tích hợp E2E;
  - 4: hoàn thiện (xử lý lỗi, cấu hình, tài liệu, bền vững).
- **Kiểm chứng:**
  - 0: chưa;
  - 1: unit/MOCK;
  - 2: DEV live với n nhỏ;
  - 3: eval đăng ký trước trên cohort mới, hoặc test set độc lập;
  - 4: confirmatory hoặc human-graded.

Trọng số phản ánh mục tiêu đồ án: phát hiện, điều tra bằng SLM, ngăn chặn, và có sản phẩm trình diễn. Trọng số có thể tranh luận; đổi trọng số thì tính lại theo cùng công thức.

### 1.2 Chấm điểm
| Thành phần | Trọng số | Impl | Kiểm chứng | Bằng chứng chính |
|---|---|---|---|---|
| Phát hiện LightGBM | 15 | 4 | 3 | Test EMBER2018 200k: AUC 0.993, P 0.989, R 0.917, F1 0.952, FPR 0.010, FNR 0.083. Threshold chọn trên validation (`research/independent_static_ml/REPORT.md`, `train_lightgbm.py:113-115`). Trên raw PE mới chỉ có file lành tính (05D 35/35, 0 FP) |
| Evidence tools (6 tool T0 + query T1) | 10 | 3 | 2 | `investigation_v4/evidence_tools.py`, `structure_tool.py`. Chỉ có DEV smoke trên file lành tính |
| Agent điều tra SLM | 20 | 3 | 2 | v4.3 (`investigate`) và v5.2 (`scan`/`watch`). Eval DEV: 07B M1b 7/8 so với 0/8; 07D v4.3 15–17/20 so với NOGROUND 13–14/20; 08 âm. v5.2 mới chỉ có smoke |
| D1–D9 và bảo mật | 10 | 3 | 2 | Có test cho từng D-unit và E2E chain. D8 dùng `InMemoryKeyProvider` trong sản phẩm; approval không được ghi vào Node C (`dacn/mvp.py:238`) |
| Prevention | 10 | 2 | 2 | Sản phẩm chỉ có mock/dry-run (`dacn/mvp.py:127-128` `LIVE_NTFS_DISABLED`). `NtfsLab.cs` chỉ chạy trong lab VM (42+20 check PASS, `docs/task09b/REPORT.md`) |
| Monitoring | 5 | 2.5 | 2 | File watcher đã tích hợp. Process monitor **bị tắt** trong `watch` (`dacn/cli.py:195`). Có thể bỏ file mà không báo (§3.2) |
| CLI/UX | 5 | 3 | 2 | `scan`/`watch`/`prevention`/`investigate`, có demo DEV |
| GUI / presentation demo | 10 | 0 | 0 | Chưa có. UI chấm offline của 05D không phải UI sản phẩm |
| Đánh giá nghiên cứu | 15 | 3 | 2 | Nhiều eval DEV và 1 confirmatory (06B-J, LLM judge chưa rõ model). Human grading: 0. Malware raw: 0 |

### 1.3 Kết quả
- **So với bản hoàn thiện cuối** (mọi thành phần đạt 4/4):
  - Implementation = Σ w·impl/4 = **68.1%**.
  - Kiểm chứng = **48.8%**.
- **MVP:** mức đích là Impl 3 cho phần lõi, 2 cho GUI/nghiên cứu; Kiểm chứng 2, GUI 1, detector 3.
  - Implementation 242.5/275 = **88%**. Phần thiếu: GUI (0/2), prevention chạy đường thật trong lab (2/3), monitoring không bỏ sót file (2.5/3).
  - Kiểm chứng 195/205 = **95%**. Phần thiếu là GUI.
  - Vì vậy MVP gần xong về kỹ thuật. Phần thiếu chính là demo trình diễn.
- **Research Complete:** đích Kiểm chứng 3 cho detector trên raw PE có malware, evidence tools, Agent và đánh giá.
  - Ở mục này, detector được chấm **riêng cho raw PE có malware**: 2/3, vì hiện chỉ có file lành tính. Con số này khác điểm 3 ở §1.2, vốn tính trên EMBER test feature.
  - Hiện có (2+2+2+2) so với 3+3+3+3, có trọng số: 120/180 = **67%**.
- Điểm mạnh nhất là phần **kỹ thuật**. Phần yếu là **bằng chứng nghiên cứu** và **trình diễn**.

### 1.4 Chức năng chạy E2E thật (đo ngày 2026-11-29, file lành tính) [XM]
> Đây là phép đo DEV, chạy 1 lần, n = 5 file. Raw output nằm trong scratchpad của Planner, ngoài repo, nên không tái kiểm được từ Git. Chỉ dùng để chỉ ra vấn đề, không phải benchmark. Demo 09D cho kết quả cùng bậc: khoảng 1 file/phút, 38–80 s mỗi file.
| Chức năng | Kết quả |
|---|---|
| `scan --dir` 5 file System32 | 5/5 COMPLETED, 239 s (37–57 s mỗi file), khoảng **1.25 file/phút** |
| `watch`: thả 5 file cùng lúc, `--duration 150` | Chỉ **3/5** được xử lý (42–45 s mỗi file). 2 file **bị bỏ mà không có cảnh báo** (output chỉ ghi `"scanned": 3`) |
| Tài nguyên | python peak RSS khoảng 123 MB; ollama process khoảng 50 MB; VRAM 1.9 → **6.0 GB** khi model chạy (RTX 3070 8 GB); CPU thấp, dưới 5% một core, vì inference chạy trên GPU |
| Độ lặp lại quyết định | **Lần đo 1 (scan so với watch, cùng bytes nhưng khác thư mục, nên khác input của `file_location`):** `fc.exe` ra MANUAL_REVIEW so với ALLOW; `hostname.exe` ALLOW so với MANUAL_REVIEW; `tar.exe` MANUAL_REVIEW so với ALLOW. **Lần đo 2 (cùng đường dẫn, cùng home, `scan --file` 2 lần liên tiếp):** `fc.exe` MANUAL_REVIEW rồi ALLOW; `hostname.exe` ALLOW rồi MONITOR. Hành động **không lặp lại ở 2/2 file** dù seed của J là tất định (`v5_judge.py:38`). Chưa tách được nguyên nhân [GT: context mỗi run có case_id/evidence id mới; F1/F2 temperature 0.1] |
| Regression | 1031 passed, 1 failed, 4 skipped. Test fail là `tests/task09c/test_pipeline.py::test_debounce_coalesce_and_dedup`; chạy riêng thì fail **2/8** lần |
| Từ chối live | Qua CLI, request không tồn tại bị chặn trước khi tới kiểm live (`UNKNOWN_REQUEST`). Việc từ chối live chỉ được chứng minh bằng unit test và code `mvp.py:127` |

---

## 2. Tính năng còn thiếu
Thang đánh giá: Ưu tiên P0 (phải có) đến P3. Độ khó S/M/L.

### 2.1 Bắt buộc cho MVP
| Tính năng | Mục đích | Giá trị NC | Độ khó | Dependency | Rủi ro | Ưu tiên | Tiêu chí xong |
|---|---|---|---|---|---|---|---|
| `watch` không bỏ sót file mà không báo | tính đúng | thấp | S | — | thấp | P0 | thả 20 file thì 20/20 được xử lý, hoặc báo đúng số bị bỏ |
| Ổn định 2 test flaky của monitoring | tính tái lập | thấp | S | — | có thể là race thật trong `pipeline.py` | P0 | xanh 3 lần liên tiếp |
| Cache theo SHA cho `scan` | giảm thời gian, quyết định ổn định khi quét lại | thấp | S | khóa version | sai cache | P1 | quét lại file cũ dưới 1 s, test invalidate |
| Freeze contract sản phẩm | giảm nợ | thấp | S | Owner duyệt đổi default | — | P1 | chỉ còn v4.3 và v5.2 là mặc định |

### 2.2 Bắt buộc cho toàn bộ dự án
| Tính năng | Mục đích | Giá trị NC | Độ khó | Dependency | Rủi ro | Ưu tiên | Tiêu chí xong |
|---|---|---|---|---|---|---|---|
| Eval E1–E4 (§5) | chứng minh hoặc bác bỏ giá trị của SLM | **rất cao** | M | SOREL (Owner) cho E3 | kết quả âm | P0 | REPORT có P/R/F1/FPR/FNR, so với RULES và NOGROUND |
| Dashboard local chỉ đọc | trình diễn | trung bình | M | TASK 10 | scope creep | P0 | có ảnh thật, kịch bản 5 phút |
| Human grading thử | grading ngữ nghĩa | cao | S–M | người chấm thứ hai | κ thấp | P1 | ≥ 30 báo cáo, có κ |
| Hướng dẫn cài trên máy sạch | tái lập | trung bình | S | — | thiếu model hoặc dataset | P1 | cài được trên VM sạch |

### 2.3 Mở rộng ngoài MVP (Optional)
| Tính năng | Đánh giá |
|---|---|
| **Deep static: capa** | Giá trị NC cao nhất trong nhóm này. Cho bằng chứng capability ngữ nghĩa, độc lập hơn với feature của LightGBM (giải thích nguyên nhân TASK 08 âm). Độ khó M, chậm. **Nên làm đầu tiên nếu còn thời gian** |
| Hỏi đáp với Agent về file | v4.3 đã có và được đo ở 07C/07D: 15–17/20, không khác rõ NOGROUND. Query có chỉ mục hơn BASE (07B). Đây là ứng viên tốt nhất để thể hiện giá trị của SLM, **nhưng chưa được chứng minh hơn baseline LLM không grounding**. Cần UI. Độ khó S–M |
| Agent investigation visualization | Gộp vào dashboard (TASK 12) |
| REA/Ghidra | `benchmarks/re` mới là benchmark riêng, chưa tích hợp. Ghidra nặng (JDK, thời gian dài); capa tận dụng tốt hơn trong scope này. Ưu tiên thấp |
| Case history, search, whitelist, notification | Tiện dụng, giá trị NC thấp. P3 |
| Concurrency, queue | Chỉ cần sửa chuyện bỏ file. Chạy song song bị GPU 8 GB giới hạn: một model, xử lý tuần tự. P3 |
| Đóng gói Windows (installer) | P3. Script setup là đủ |
| Live NTFS nối D8 trong lab VM | Cần §4, ký request/journal, D8 key bền vững. P2 |

### 2.4 Không cần hoặc không đáng đầu tư
| Tính năng | Lý do |
|---|---|
| Dynamic analysis / sandbox | Trái chỉ thị của Owner (không chạy malware). Cần VM cô lập. Rủi ro cao, không kịp thời hạn |
| Real-time process monitoring cho điều tra | Không có dynamic analysis thì danh sách process gần như không giúp điều tra tĩnh. Hiện đang tắt (`cli.py:195`) |
| Threat Intelligence online | Phụ thuộc mạng ngoài, rủi ro privacy, trái nguyên tắc chỉ chạy local |
| Phân tích dữ liệu hành vi có sẵn | Không có dataset hành vi gắn với mẫu đang dùng. Chi phí lớn |
| Fine-tune SLM | Thiếu GPU, thiếu dữ liệu, rủi ro leakage |
| Model > 4B | Trái yêu cầu của giảng viên |
| Desktop GUI | Web dashboard local rẻ hơn và dễ chụp ảnh hơn |

---

## 3. Blocker và vấn đề tồn tại

### 3.1 Trả lời từng câu hỏi
| Câu hỏi | Trả lời có bằng chứng | Loại |
|---|---|---|
| SLM có hơn rule hay baseline không? | **Chưa chứng minh được.** 05C: 0/50 CONFLICTS. 08: không hơn RULES (catch 0.30/0.20 so với 0.15, false alarm 0.30/0.15 so với 0.25, đều trong nhiễu). 06B-J: C có claim sai ở 5–7/20 báo cáo, so với 0/20 của template. 07D: v4.3 không khác rõ NOGROUND mà chậm hơn 2.1–2.6×. Mặt tích cực: 07B cho thấy **query có chỉ mục hơn BASE** (M1b 7/8 so với 0/8; BASE cũng có analyzer nhưng chỉ xem 16 entry đầu). Đổi lại, dòng 1 của 07B KHÔNG đạt: absence không scope tăng từ 0.05 lên 0.60. Còn 07D cho thấy NOGROUND cùng tool cũng đạt RP 6/8. Vậy cái mang lại giá trị là **tool truy xuất**, không phải phần grounding hay năng lực riêng của SLM. Đây là giá trị Q&A, không phải giá trị phát hiện | Blocker **nghiên cứu** |
| Giới hạn 4B có là bottleneck không? | Một phần. Model bám ràng buộc kém (A1/A5: viết phủ định ở 32–34/40 run của 08). Planning kém (DeepPlanning 17.6; bản 9B cũng chỉ 18.0, theo model card). Nhưng nguyên nhân lớn hơn nằm ở bằng chứng (dưới) | Limitation chấp nhận được (bắt buộc ≤ 4B) |
| Vì sao 08 âm? | Bằng chứng cùng nguồn feature EMBER với LightGBM. 16/17 rule là dấu hiệu nghi ngờ, không có phản chứng. Strings chỉ là số đếm. n=10 mỗi nhóm. Đây là lỗi đặt bài toán của Planner, đã ghi trong `PLAN_TASK09.md` | Đã hiểu nguyên nhân |
| 07→09 giải quyết được gì? | **Gốc:** query có chỉ mục (07B), bằng chứng phản chứng (09A.1). **Workaround:** câu phủ định bị lọc ở hậu kỳ (P1), không phải model hết viết. k=3 để giảm dao động nhưng hành động cuối vẫn dao động (§1.4). Policy giữ cờ BLOCKING/ADVISORY để bù độ tin cậy của model | Debt |
| Grounding, absence, consensus, policy có quá phức tạp không? | **Có.** Có 11 contract cùng tồn tại (v3, v3.3, v3.4, v4.0–4.3, NOG, v5.0–5.2). 5 mode CLI, mặc định `investigate` vẫn là `v1`. Grounding v4.3 tốn 2.1–2.6× latency mà độ chính xác không hơn NOGROUND rõ ràng (07D). Lợi ích còn lại là khả năng kiểm chứng và ít câu absence vượt phạm vi | Debt, overengineering một phần |
| Code cũ không cần thiết? | `context_collector_backup.py`, `context_collector_updated.py` không được import. `investigation_v3/workflow_v34.py` chỉ dùng trong eval. `test.txt`, `test123.txt` và 10 file `test_*.py` ở thư mục gốc. v5.0/v5.1 không gọi được từ CLI. **Chưa xóa gì** (cần Owner duyệt) | Debt |
| Agent có điều tra đa bước thật không? | **v4.3 (`investigate`): có**, với vòng tool + query (07B). **v5.2 (`scan`/`watch`): gần như không.** QUERY_STRINGS chỉ dùng ở 2/11 run, mỗi lần 1 query (`evaluation/task09c/DEV_SMOKE_V52.md`). Thực tế là trusted chạy sẵn T0, rồi SLM phán đoán và viết báo cáo | Limitation, nên nói thẳng |
| Process monitoring đóng góp gì? | **Không đóng góp gì cho điều tra:** bị tắt trong `watch`, và `InvestigateSink` bỏ mọi candidate không phải FILE (`mvp.py:108`) | Overclaim cần sửa trong README |
| Có dynamic analysis không? | **Không.** Chỉ có phân tích tĩnh và một file watcher. Target không bao giờ bị chạy trong Python. `NtfsLab.cs` chỉ chạy fixture tự biên dịch trong VM | Ngoài phạm vi (đúng chỉ thị) |
| Phân tích có đủ sâu không? | Ở mức header/section/import/strings/chữ ký. Chưa có capability hay disassembly. **Đầu tư deep static (capa) đáng hơn dynamic** [ĐX] | Limitation |
| Có xử lý nhiều file đồng thời không? | Tuần tự, khoảng 1.25 file/phút. Hàng đợi 256. **Bỏ file mà không báo khi dừng** (đo được 3/5) | **Bug, P0** |
| Vì sao latency cao? | T0 (6 tool) chỉ mất 4–6 s. **Phần lớn thời gian là các lượt SLM** (22–56 s) cộng J khoảng 10 s (5 nhóm × 3 lần). Mọi lượt chạy tuần tự trên 1 GPU. Không có cache theo SHA [XM, `DEV_SMOKE_V52.md`] | Debt, tối ưu được (cache, fast-path, k) |
| Prevention còn thiếu gì? | Live trong sản phẩm. Request và journal chưa ký (`action_digest` là SHA-256 không khóa, cùng tài khoản OS sửa được). D8 authorization dùng key in-memory, không ghi vào Node C. Rollback không có request D8 riêng. `--confirm` là 8 ký tự hex in ra ở `list`, chỉ chống gõ nhầm. Không chặn được `.dll` | Debt, bắt buộc trước khi bật live |
| FP, FN, TOCTOU, vượt quyền? | **FP:** trên file lành tính, 09A/v5.0 báo CONFLICTS nhiều; v5.2 thì 0 đề xuất BLOCK trên 11 file. **FN:** chưa đo được trên malware raw. **TOCTOU:** A8 (hash rồi mới đọc ADS), MOTW giả mạo hoặc bị xóa được. **Vượt quyền:** model không cấp đường dẫn hay tham số (v4/v5); `--lab-root` do người dùng cấp và tự được tạo | Limitation đã ghi; P2 |

### 3.2 Phân loại
- **Blocker thật:**
  1. Chưa có dữ liệu malware raw (SOREL): chặn E3, chặn mọi kết luận về phát hiện trên raw PE, và chặn demo "Agent đề xuất chặn".
  2. Chưa có đánh giá nào cho thấy SLM có giá trị hơn baseline: chặn milestone Research.
  3. Chưa có presentation demo.
- **Technical debt (P0/P1):**
  - `watch` bỏ file mà không báo;
  - test flaky;
  - không có cache theo SHA;
  - quyết định không lặp lại giữa các lần chạy;
  - 11 contract cùng tồn tại;
  - mặc định `investigate` là `v1`;
  - file legacy;
  - request/journal chưa ký.
- **Limitation chấp nhận được:** chỉ phân tích tĩnh; SLM ≤ 4B; một GPU xử lý tuần tự; same-subject approval trên máy một người dùng.
- **Ngoài phạm vi:** dynamic sandbox, threat intel online, chạy malware.

### 3.3 Mâu thuẫn tìm thấy giữa các tài liệu [XM]
1. `TASK06_FINAL_REPORT.md` §5.1 vẫn ghi "review 35.8% so với 98.3%". 05C-R đã đảo lại thành 63.3% so với 28.3%.
2. 05D-J "Claude judge thật": 06A và 06B-J AUDIT cho biết `claude_judge.py` chỉ có 10 judgment nhúng sẵn và không gọi inference.
3. `06B-J REPORT.md` mở đầu bằng "RESEARCH: NOT_RUN", trong khi §13 ghi INCONCLUSIVE.
4. README cũ (bản `2bbd54a`, trước đợt viết lại này) ghi "watcher file và process", trong khi process monitor đang tắt.
5. "EVALUATOR_ONLY" chỉ là quy ước đặt tên. Có 1,051 file EVALUATOR_ONLY trong Git (repo public). Bảo vệ thật nằm ở guard runtime (isolation 80/80, 20/20). Nhãn là của dataset public nên rủi ro thấp, nhưng không được gọi là "ẩn".

---

## 4. Chất lượng nghiên cứu và thực nghiệm
| Khía cạnh | Hiện trạng | Đánh giá |
|---|---|---|
| Dataset | EMBER2018 (feature) cho detector, 08 và 05C. PE lành tính của Windows và vài ứng dụng cho 05D–09 | Phía lành tính thiên về file Microsoft có chữ ký. **Chưa có malware raw** |
| Train/test, leakage | LightGBM: train 510k / val 90k theo thời gian, overlap SHA = 0, threshold chọn trên val. Có kiểm overlap giữa các cohort 06B-J/07B/08. 06A dùng shard train (không độc lập). Cohort 09 dùng lại file của 05D | Detector tốt. Agent eval: nhiều cohort đã bị **dùng lại** (07A/07C/07D) |
| Baseline, ablation | Có: template (05C), no-tool (06B-J), RULES (08), NOGROUND (07D), BASE (07B) | Công bằng hợp lý, nhưng mỗi eval một bộ khác nhau |
| n và seed | 20 case × 2 seed (07B/07D); 40 record × 2 seed (08); 20 case × 1 (06B-J) | **Quá nhỏ.** Nhiễu giữa 2 seed (0.10–0.15) lớn hơn mọi chênh lệch đo được |
| Metric | Detector có đủ P/R/F1/FPR/FNR. Agent chủ yếu dùng metric tất định và regex proxy | Thiếu P/R/F1 cho **đề xuất hành động** (BLOCK/ALLOW) |
| Giá trị bổ sung của Agent | Xem §3.1 | Chưa chứng minh |
| Latency, throughput, CPU, RAM | Latency có ở mọi task. Throughput, RAM, VRAM lần đầu được đo trong audit này (§1.4) | Cần đưa vào E4 |
| Semantic / human grading | Human: **0**. LLM judge: provisional (06B-J, judge model UNKNOWN) | Thiếu |
| Tái lập | Freeze commit, guard HEAD/tree/Ollama/digest, trace write-once, manifest SHA. Model và dataset nằm ngoài Git, có manifest | **Tốt**, là điểm mạnh |

**Thí nghiệm bắt buộc trước khi kết luận dự án hoàn thành** (chi tiết ở ROADMAP TASK 11 và 13):
- **E1:** ≥ 100 PE lành tính mới, đa dạng. Đo FPR, phân bố hành động, tỷ lệ tự động hóa.
- **E2:** khoảng 20 test ngữ cảnh (giả danh, MOTW, Temp).
- **E3:** 100–200 mẫu SOREL đã disarm. Đo TPR/FNR trên raw, P/R/F1 của đề xuất BLOCK.
- **E4:** DET, RULES (L2), NOGROUND, AGENT v5.2 × 2 seed trên E1 ∪ E3, kèm throughput, CPU, RAM, VRAM.
- **Human grading thử:** ≥ 30 báo cáo, 2 người chấm, có κ.

Số test passed **không** được dùng làm bằng chứng cho chất lượng phát hiện hay năng lực AI.

---

## 5. Demo: Technical và Presentation
- **Technical demo (đã có):** `evaluation/demo/DEMO_E2E.md`, `DEMO_SCENARIO.md`, log thật. Có giá trị để tái lập và kiểm chứng.
- **Presentation demo (chưa có).** So sánh các phương án:

| Phương án | Hợp kiến trúc | An toàn | Công sức | Trực quan | Kết luận |
|---|---|---|---|---|---|
| Terminal UI (Rich/Textual) | cao (CLI có sẵn) | cao | S | trung bình | phương án dự phòng |
| **Web dashboard local chỉ đọc** (bind 127.0.0.1, đọc Node C, trace, journal) | cao (chỉ đọc artifact có sẵn) | cao nếu không có endpoint ghi; duyệt vẫn qua CLI/D8 | M | **cao**, dễ chụp ảnh và GIF | **[ĐX] chọn** |
| Desktop GUI (PyQt/Tk) | trung bình | trung bình | L | cao | không chọn |

**Nội dung cần thể hiện:**
- hệ thống đang chạy;
- file mới xuất hiện;
- LightGBM;
- các tool và bằng chứng;
- phán đoán J;
- lượt query;
- đề xuất của Agent và policy;
- bước duyệt D8;
- kết quả prevention, nhãn **MOCK** hiển thị rõ;
- báo cáo.

README chỉ được dùng ảnh hoặc GIF thật sau khi dashboard chạy với dữ liệu thật (TASK 12). Trước đó chỉ dùng output CLI thật.

---

## 6. Trả lời 10 câu hỏi của Owner (tóm tắt)
1. **% hoàn thành:** implementation khoảng 68%, kiểm chứng khoảng 49% so với bản cuối. MVP khoảng 88%. Research khoảng 67%.
2. **Làm được gì:** quét và theo dõi file PE tĩnh. LightGBM cộng 6 tool bằng chứng. Agent 4B phán đoán và viết báo cáo có trích dẫn. Policy đưa đề xuất. Người dùng duyệt D8, chặn mock, rollback. Ngoài ra có hỏi đáp điều tra bằng v4.3.
3. **Còn thiếu:** eval trên malware raw, so sánh giá trị của SLM trên dữ liệu thật, human grading, dashboard, chặn thật (live), sửa lỗi bỏ file.
4. **Stuck ở đâu:** về nghiên cứu, ở chỗ thiếu dữ liệu malware raw và chưa chứng minh được SLM có giá trị. Kỹ thuật không bị kẹt.
5. **Nghiêm trọng nhất:** chưa có bằng chứng SLM cộng giá trị so với rule. Đứng ngay sau là quyết định cuối không lặp lại giữa các lần chạy.
6. **Hướng hiện tại:** hợp lý nếu **dừng thêm cơ chế cho Agent** và chuyển sang đo E1–E4 rồi trình diễn. Tiếp tục tinh chỉnh contract là không đáng.
7. **Đáng làm:** E1–E4, dashboard chỉ đọc, sửa `watch`, cache SHA, human grading; nếu dư thời gian thì capa và hỏi đáp. **Không đáng:** sandbox, threat intel online, fine-tune, desktop GUI, process monitoring cho điều tra.
8. **Còn bao nhiêu task:** 4 task core (10–13), và tối đa 4 optional.
9. **TASK 10:** ổn định MVP (watch, test flaky, cache, freeze contract) và freeze protocol E1–E4. Lý do: đo trên nền đang bỏ file và không ổn định thì số liệu sai.
10. **Khi nào hoàn thành:** khi đạt đủ 3 milestone MVP, Research và Presentation, cộng tổng kết (TASK 13). Sau đó dừng phát triển tính năng.
