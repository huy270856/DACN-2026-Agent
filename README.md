# DACN-2026-Agent

**Phân tích tĩnh Windows PE, kèm AI Agent điều tra (SLM chạy local) và quy trình chặn thực thi có người duyệt.**
Research prototype (đồ án): Python 3.12 · LightGBM / EMBER2018 v2 · Qwen 3.5 4B qua Ollama (local) · Windows.

---

## 1. Project Overview
**Vấn đề.**
- Một file PE mới xuất hiện trên máy (tải về, giải nén, copy vào). Người dùng hoặc analyst cần biết: có nên tin file này không, vì sao, và nên làm gì tiếp.
- Detector ML chỉ cho một điểm số. Agent dùng LLM thì có thể giải thích, nhưng cũng có thể bịa bằng chứng hoặc tự hành động.

**Mục tiêu.**
- Phát hiện tĩnh, thu bằng chứng có thể kiểm chứng, và có một Agent nhỏ (≤ 4B, chạy local) điều tra rồi đề xuất.
- Mọi hành động có tác động lên hệ thống phải đi qua lớp trusted và có người duyệt.

**Phương pháp.**
1. **Phát hiện:** LightGBM trên feature EMBER v2. Output là raw score; raw score **không phải xác suất**.
2. **Bằng chứng:** các tool tất định, chỉ đọc file: cấu trúc PE, bảng import, strings, chữ ký Authenticode/catalog, version info, vị trí file và Mark-of-the-Web.
3. **Điều tra:** Agent Qwen 4B phán đoán theo nhóm bằng chứng (k-vote), có thể truy vấn thêm evidence đã commit, rồi viết kết luận. Mọi phát hiện phải trích handle bằng chứng có thật.
4. **Quyết định:** `action-policy` (code trusted, tất định) quyết định đề xuất cuối từ nhãn detector, các phán đoán và đề xuất của Agent.
5. **Ngăn chặn:** với một file trong thư mục lab, có thể tạo yêu cầu chặn thực thi. Người dùng duyệt qua D8, prevention thực hiện (bản sản phẩm hiện là mock), có journal và rollback.

**Kiến trúc tổng quát.**
- Node B thu thập và định danh file.
- Node C lưu CaseState và evidence.
- Lớp trusted D1–D9: allowlist D4, thực thi D5/D6, validate D7, duyệt D8, commit D9.
- Agent chỉ được **đề xuất**. Agent không cấp đường dẫn, không tự commit bằng chứng, không tự duyệt.

**Giá trị.**
- Báo cáo điều tra có trích dẫn kiểm chứng được.
- Bảng triage cho cả thư mục.
- Một quy trình chặn có người duyệt và đảo ngược được.
- Toàn bộ chạy local, không gọi dịch vụ ngoài, không bao giờ chạy file đáng ngờ.

## 2. Demo
**Technical demo (đã có, chạy thật):**
- [`evaluation/demo/DEMO_E2E.md`](evaluation/demo/DEMO_E2E.md): watch → phát hiện → Agent → yêu cầu chặn → D8 → prevention mock → rollback → triage. Script: `run_demo_e2e.ps1`.
- [`evaluation/demo/DEMO_SCENARIO.md`](evaluation/demo/DEMO_SCENARIO.md): một vụ điều tra v4.3 từng bước qua D1–D9.

Trích output CLI thật (2026-11-29, file lành tính, đã che path; log đầy đủ ở [`evaluation/demo/log/e2e_2026-11-29.txt`](evaluation/demo/log/e2e_2026-11-29.txt)):
```text
[14:32:39.846] STEP 2 dropped <lab>\svchost.exe (MOTW ZoneId=3)
[14:33:36.199] STEP 3 detected + investigated in 56.4 s after drop: detector=benign agent_proposed=MONITOR effective=MONITOR
               groups={"STRUCTURE":"SUSPICIOUS","IMPORTS":"COMMON_IN_BENIGN","STRINGS":"COMMON_IN_BENIGN",
                       "SIGNATURE_PUBLISHER":"COMMON_IN_BENIGN","LOCATION_CONTEXT":"SUSPICIOUS"}
Ranked triage of 6 file(s) in <triage> (trusted action, then model risk):
 #  effective                  risk   detector  agent proposed             file
 1  MANUAL_REVIEW              MEDIUM benign    MANUAL_REVIEW              tar.exe
 2  MONITOR                    MEDIUM benign    MONITOR                    7z.exe
 5  ALLOW                      LOW    benign    ALLOW                      fc.exe
```
Trong demo này Agent đề xuất **MONITOR**. Yêu cầu chặn là do **người dùng** tạo (`prevention request`, requester=USER). Bước chặn là **mock**.

**Presentation demo:** 🗓 planned (TASK 12, dashboard local chỉ đọc). Hiện chưa có ảnh chụp giao diện nào.

## 3. Key Features
Nhãn: ✅ hoạt động (tích hợp E2E) · 🧪 prototype / chạy riêng · 🎭 mock · 🗓 planned

| Tính năng | Trạng thái | Ghi chú |
|---|---|---|
| Quét tĩnh một file / một thư mục, có bảng triage (`scan --file`, `scan --dir`) | ✅ | Xử lý tuần tự, khoảng 1 file/phút (audit: khoảng 1.25 file/phút, DEV 1 lần n=5; demo 09D: 38–80 s mỗi file) |
| Phát hiện LightGBM (EMBER v2) | ✅ | Raw score không phải xác suất; threshold đã khoá |
| 6 tool bằng chứng T0 (cấu trúc, import, strings, chữ ký/catalog, version info, vị trí/MOTW) | ✅ | Chỉ đọc; mọi nội dung từ file là `UNTRUSTED_CONTENT` |
| Agent v5.2 (`scan`/`watch`): phán đoán theo nhóm k=3, F1/F2, đề xuất hành động | ✅ | Đã chạy DEV smoke trên file lành tính; truy vấn T1 hiếm khi được dùng |
| Agent v4.3 điều tra đa bước, trả lời câu hỏi điều tra (`investigate --agent-mode v4.3`) | ✅ | Có eval DEV (07C/07D) |
| `action-policy` v2.1 (cờ BLOCKING/ADVISORY) | ✅ | Tất định, không sửa câu chữ của model |
| D1–D9, allowlist D4 default-deny, duyệt D8 bằng tài khoản OS | ✅ | Key D8 nằm trong bộ nhớ; approval chưa được ghi vào Node C |
| Theo dõi thư mục (`watch`) | ✅ | Đã biết lỗi: có thể bỏ file mà không báo khi hết `--duration` (TASK 10) |
| Giám sát process | 🧪 | Module có sẵn nhưng **tắt** trong `watch`, **không nối vào điều tra** |
| Chặn thực thi trong sản phẩm (`prevention approve`) | 🎭 | Mock (rule mô phỏng) và dry-run. `--mode live` bị từ chối |
| Chặn thực thi NTFS thật | 🧪 | Chỉ chạy trong lab VM (`response/prevention/NtfsLab.cs`), chưa nối với D8 |
| Rollback, journal | 🎭 | Áp lên trạng thái mock |
| Dashboard trình diễn | 🗓 | TASK 12 |
| Đánh giá trên malware raw PE | 🗓 | BLOCKED, chờ dữ liệu được cho phép (TASK 11) |

## 4. System Architecture
```mermaid
flowchart LR
  subgraph IN[Đầu vào]
    W[watch --dir<br/>file watcher] --> SC[ScanCandidate]
    S[scan --file / --dir]
    PM[process monitor<br/>TẮT, không nối]:::off
  end
  SC --> NB[Node B<br/>SHA-256, PE header, format]
  S --> NB
  NB --> NC[(Node C<br/>CaseState, evidence, revision)]
  subgraph D19[Trusted D1–D9]
    D1[D1 ToolCall] --> D4[D4 allowlist<br/>default-deny] --> D5[D5/D6 exec<br/>locked staged copy] --> D7[D7 validate] --> D9[D9 commit]
  end
  NB --> D1
  D9 --> NC
  subgraph T0[T0 tools, read-only]
    LG[LightGBM raw score]
    ST[pe_structure] 
    IMP[pe_imports_table]
    STR[pe_strings]
    SIG[signature]
    VER[version_info]
    LOC[file_location / MOTW]
  end
  D5 --- T0
  NC --> AG
  subgraph AG[Agent Qwen 4B, local Ollama]
    T1[T1 QUERY_IMPORTS / QUERY_STRINGS<br/>evidence đã commit]
    J[J: phán đoán theo nhóm, k=3]
    F[F1 presence / F2 decision + absence có scope]
    T1 --> J --> F
  end
  F --> AP[action-policy v2.1]
  AP --> REP[Report renderer]
  AP -->|BLOCK, hoặc USER request| D8[D8 ApprovalService<br/>tài khoản OS, confirm code]
  D8 --> PV[prevention<br/>MOCK / dry-run, journal, rollback]:::mock
  classDef off fill:#eee,stroke:#999,stroke-dasharray: 4 4,color:#666
  classDef mock fill:#fff4d6,stroke:#c90
```

## 5. How It Works (một file)
1. **Thu thập:** file được thả vào thư mục đang `watch` (file watcher tạo ScanCandidate), hoặc đưa thẳng vào `scan`. Node B băm SHA-256 và đọc header. Case được tạo trong Node C. File không bao giờ được chạy.
2. **T0 (trusted):** LightGBM và 6 tool chạy qua D1–D9 trên một bản copy đã khoá và đã kiểm SHA. Kết quả được commit vào Node C. Mất khoảng 4–6 s.
3. **T1 (Agent, tuỳ chọn):** Agent có thể gọi `QUERY_IMPORTS` / `QUERY_STRINGS` để đọc thêm evidence đã commit. Truy vấn không chạy lại analyzer. Ở v5.2, bước này **hiếm khi được dùng** (2/11 run trong smoke).
4. **J:** với mỗi nhóm (cấu trúc, import, strings, chữ ký/nhà phát hành, vị trí), model được gọi 3 lần với seed khác nhau. Nhãn cuối lấy theo đa số; không đạt đa số thì là NO_CONSENSUS.
5. **F1/F2:** Agent viết các phát hiện, mỗi phát hiện kèm handle (F1). Sau đó Agent chọn kết luận, khẳng định vắng mặt (chỉ trong phạm vi đã đọc hết), mức rủi ro và đề xuất hành động (F2). Verifier kiểm handle và scope.
6. **Policy:** `action-policy` v2.1 hạ hoặc giữ đề xuất. Ví dụ: chặn cần ≥ 2 nhóm SUSPICIOUS có grounding; có cờ BLOCKING thì bắt buộc MANUAL_REVIEW.
7. **D8:** nếu kết quả là BLOCK (hoặc người dùng tự yêu cầu), hệ thống tạo request PENDING. Người dùng duyệt bằng `--confirm <8 hex của action digest>`. Approver là tài khoản OS do D8 xác thực. Mỗi request chỉ duyệt được một lần và có hạn.
8. **Prevention:** chạy mock hoặc dry-run trên đúng file trong lab, đã bind với case, revision và SHA. Có journal, và rollback được.

## 6. Experimental Results
Mọi kết quả về Agent là **DEV**. Chưa có đánh giá nào trên **malware raw PE**. Human grading: **0** báo cáo. Semantic grading: NOT_RUN.

**Detector** (LightGBM, EMBER2018 test 200k, threshold chọn trên validation; [`research/independent_static_ml/REPORT.md`](research/independent_static_ml/REPORT.md)):

| AUC | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|
| 0.993 | 0.989 | 0.917 | 0.952 | 0.010 | 0.083 |

Đây là số đo trên feature record EMBER. Trên raw PE, mới chỉ thử với file lành tính (05D: 35/35, 0 FP).

**Agent điều tra** (TASK 07D, cohort 20 case đã dùng ở 07B/07C, 2 seed, metric proxy tất định; [`evaluation/task07d/REPORT.md`](evaluation/task07d/REPORT.md)):

| Arm | Độ chính xác (s42 / s7, trên 20) | API bịa (i) | Absence không scope | Latency median |
|---|---|---|---|---|
| BASE v3.4 | 7 / 9 | 0–1/17 | 7/19, 11/20 | khoảng 21 s |
| NOGROUND (cùng tool, không grounding) | 13 / 14 (S1 post-hoc: 14 / 15) | 6–7/17 (S1: 0–1/17, phần lớn là artifact) | 7/20 | 16–19 s |
| v4.3 | 15 / 17 | 0/17 | 2–4/20 | 39–41 s |

- v4.3 hơn rõ BASE. So với NOGROUND thì **không khác biệt rõ**, và v4.3 chậm hơn 2.1–2.6×.
- **TASK 08 cho kết quả âm:** khi có fact cấu trúc, AGENT không hơn rule tất định (chênh lệch nằm trong nhiễu; [`evaluation/task08/REPORT.md`](evaluation/task08/REPORT.md)).
- Đến nay **chưa có bằng chứng** SLM cộng thêm giá trị phát hiện so với rule hay baseline.
- **07B:** Agent có query import theo chỉ mục hơn BASE ở việc trích được entry liên quan (M1b 7/8 so với 0/8). Tuy vậy tiêu chí dòng 1 của 07B **KHÔNG đạt**: tỷ lệ câu absence không scope tăng từ 0.05 lên 0.60. Ngoài ra, ở 07D, NOGROUND dùng cùng tool cũng đạt RP 6/8.

**Đo vận hành** (audit 2026-11-29: DEV, đo 1 lần, n=5 file lành tính, raw để ngoài repo; [audit §1.4](docs/audit/PROJECT_AUDIT_2026-11-29.md)):
- `scan --dir`: khoảng **1.25 file/phút** (37–57 s mỗi file, tuần tự trên 1 GPU). Ở demo 09D: khoảng 1 file/phút (38–80 s mỗi file).
- VRAM tăng từ 1.9 lên **khoảng 6 GB** khi model chạy (RTX 3070 8 GB); python peak RSS khoảng 123 MB.
- `watch` với 5 file thả cùng lúc: chỉ xử lý **3/5**. 2 file bị bỏ mà không báo khi hết `--duration`.
- **Quyết định không lặp lại:** chạy `scan --file` 2 lần liên tiếp, cùng đường dẫn và cùng home:
  - `fc.exe`: MANUAL_REVIEW rồi ALLOW;
  - `hostname.exe`: ALLOW rồi MONITOR.
  Như vậy 2/2 file cho hành động khác nhau. Chưa tách được nguyên nhân. Đây là DEV, n nhỏ.

## 7. Installation & Usage
**Yêu cầu:**
- Windows, Python 3.12.
- [Ollama](https://ollama.com) 0.40.16 chạy headless trên loopback (`ollama serve` → `127.0.0.1:11434`), model `qwen3.5:4b`. Khoảng 6 GB VRAM.
- Model LightGBM và dataset EMBER **không nằm trong Git**. Hệ thống tìm chúng qua `research/independent_static_ml/artifacts/model_manifest.json` (có kiểm SHA-256). Cách dựng lại: [`research/independent_static_ml/README.md`](research/independent_static_ml/README.md).

```powershell
pip install -r requirements.txt
# Quét 1 file / 1 thư mục (.exe/.dll, không đệ quy) và in bảng triage
python -m dacn --home .\dacn_data scan --file C:\path\to\file.exe
python -m dacn --home .\dacn_data scan --dir  C:\path\to\folder
# Theo dõi một thư mục lab trong một khoảng thời gian
python -m dacn --home .\dacn_data watch --dir .\lab --lab-root .\lab --duration 180
# Yêu cầu, xem, duyệt (D8), rollback việc chặn thực thi (mock / dry-run)
python -m dacn --home .\dacn_data prevention request  --case CASE-<id> --lab-root .\lab
python -m dacn --home .\dacn_data prevention list
python -m dacn --home .\dacn_data prevention approve  --request APR-<id> --confirm <8-hex> --mode mock
python -m dacn --home .\dacn_data prevention rollback --request APR-<id> --confirm <8-hex>
# Hỏi đáp điều tra cho một file
python -m dacn --home .\dacn_data investigate --file C:\path\to\file.exe --agent-mode v4.3   # hoặc v5
# Kiểm thử
python -m pytest -q
```
- Mặc định của `investigate` vẫn là mode cũ `v1`; nên dùng `--agent-mode v4.3` hoặc `v5`.
- Prevention chỉ chấp nhận target nằm trong `--lab-root`.
- Kết quả test lần đo gần nhất (audit): 1031 passed, 1 failed, 4 skipped. Test fail là test flaky đã biết của monitoring (TASK 10). Số test pass không phải bằng chứng về chất lượng phát hiện hay năng lực AI.

## 8. Security & Limitations
**Bảo mật đang giữ:**
- Không bao giờ chạy file đáng ngờ. Analyzer chỉ đọc. Nội dung từ PE là `UNTRUSTED_CONTENT`, luôn là dữ liệu, không bao giờ là chỉ dẫn.
- Model không cấp đường dẫn hay tham số tool. Model không ghi trực tiếp vào Node C. Model không tạo được approval.
- LLM chỉ chạy local qua Ollama trên loopback, không có dịch vụ ngoài.
- Mọi tool run bind theo SHA-256 và revision. Allowlist mặc định từ chối mọi tool không được khai báo.

**Giới hạn (trung thực):**
- **Không có sandbox ở mức OS.** Job Object, timeout và giới hạn output không phải là sandbox. Không có dynamic analysis.
- **Chặn thực thi trong sản phẩm là mock.** Live NTFS bị khoá (`LIVE_NTFS_DISABLED`) và chỉ chạy được trong lab VM. Chưa chứng minh việc chặn thật trên Windows.
- **D8 còn hạn chế:**
  - key nằm trong bộ nhớ, approval chưa được ghi vào Node C;
  - request và journal chưa được ký, nên cùng tài khoản OS có thể sửa;
  - `--confirm` chỉ chống gõ nhầm;
  - rollback chưa có request D8 riêng;
  - trên máy một người dùng, người yêu cầu và người duyệt là cùng một tài khoản (journal ghi `same_subject_approval`).
- **Raw malicious PE vẫn BLOCKED.** Chưa đo FN trên malware thật. Phía lành tính chủ yếu là file Microsoft có chữ ký.
- **SLM 4B:** bám ràng buộc kém (vẫn viết câu phủ định; P1 phải lọc). Quyết định có thể khác nhau giữa các lần chạy. Ref hợp lệ không chứng minh câu viết là đúng.
- **Monitoring:** process monitor tắt. `watch` có thể bỏ file mà không báo.
- **TOCTOU:** có khe thời gian giữa lúc băm file và lúc đọc ADS. MOTW có thể bị xoá hoặc giả.

## 9. Roadmap
| Milestone | Nội dung | Task |
|---|---|---|
| MVP Complete | `watch` không bỏ sót file mà không báo, test xanh ổn định, freeze contract sản phẩm, cache theo SHA | TASK 10 |
| Research Complete | E1–E4 đăng ký trước: lành tính mới, ngữ cảnh, SOREL đã disarm (nếu được phép); so AGENT với RULES và NOGROUND; human grading thử | TASK 11, 13 |
| Presentation Ready | Dashboard local chỉ đọc, ảnh thật, kịch bản khoảng 5 phút | TASK 12 |
| Full Project Complete | Cả ba milestone trên, cùng báo cáo cuối và hướng dẫn cài trên máy sạch | TASK 13 |

Chi tiết: [`docs/ROADMAP.md`](docs/ROADMAP.md). Optional (chỉ sau khi Full Complete): capa, hỏi đáp trong dashboard, live NTFS nối D8 trong lab VM.

## 10. Documentation
- Audit dự án: [`docs/audit/PROJECT_AUDIT_2026-11-29.md`](docs/audit/PROJECT_AUDIT_2026-11-29.md). Roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md).
- Nhật ký khó khăn: [`docs/CHALLENGES_ARCHITECTURE.md`](docs/CHALLENGES_ARCHITECTURE.md), [`docs/CHALLENGES_TECHNICAL.md`](docs/CHALLENGES_TECHNICAL.md).
- Báo cáo các task:
  - detector: [`REPORT`](research/independent_static_ml/REPORT.md)
  - 07C: [`REPORT_V43`](evaluation/task07c/REPORT_V43.md), [`TASK07_SUMMARY`](evaluation/task07c/TASK07_SUMMARY.md)
  - 07D: [`REPORT`](evaluation/task07d/REPORT.md)
  - 08: [`REPORT`](evaluation/task08/REPORT.md)
  - 09A.2: [`DEV_SMOKE_REV2`](evaluation/task09c/DEV_SMOKE_REV2.md), [`DEV_SMOKE_V52`](evaluation/task09c/DEV_SMOKE_V52.md)
  - 09B: [`REPORT`](docs/task09b/REPORT.md)
  - 09C: [`REPORT`](docs/task09c/REPORT.md)
  - 09D: [`DEMO_E2E`](evaluation/demo/DEMO_E2E.md)
- Lịch sử: [`docs/CHANGELOG.md`](docs/CHANGELOG.md) (tóm tắt từng task), [`docs/HISTORY.md`](docs/HISTORY.md) (README cũ, giữ nguyên văn).
- Quy tắc cho Claude session: [`CLAUDE.md`](CLAUDE.md).
