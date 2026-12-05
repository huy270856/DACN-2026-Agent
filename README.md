# DACN-2026-Agent

## Tổng quan

Đây là một prototype nghiên cứu (đồ án) để kiểm tra file Windows PE mà không chạy file. Khi có file mới xuất hiện trên máy, hệ thống băm và định danh file, chạy bộ phát hiện LightGBM (feature EMBER2018 v2) cùng sáu công cụ đọc file tất định, rồi ghi toàn bộ bằng chứng vào một case. Người dùng xem kết quả trên một dashboard chạy trên chính máy đó. Nếu muốn, họ có thể nhờ một mô hình ngôn ngữ nhỏ (Qwen 3.5 4B, chạy local qua Ollama) đọc lại bằng chứng và viết nhận xét có trích dẫn. Việc chặn một file luôn cần người duyệt, và trong sản phẩm hiện chỉ là mô phỏng.

Agent chỉ được đề xuất. Nó không tự chọn đường dẫn, không tự ghi bằng chứng, không tự duyệt. Mọi lần chạy công cụ đi qua lớp trusted D1–D9 (allowlist mặc định từ chối, chạy trên bản copy đã khóa và kiểm SHA-256, kiểm kết quả, commit). Điểm của LightGBM là raw score, không phải xác suất.

Kiến trúc cuối, phần thêm ở TASK 12 tô xanh, phần thêm ở TASK 13 tô tím (chi tiết ở [`docs/ARCHITECTURE_TASK12.md`](docs/ARCHITECTURE_TASK12.md) và [`docs/CONTRACTS.md`](docs/CONTRACTS.md)):

```mermaid
flowchart LR
  W[watch / scan] --> NB[Node B 1.2.1<br/>SHA-256, PE header, format] --> NC[(Node C<br/>CaseState, evidence)]
  NC --> G{"≤ 8 MiB?"}:::t13
  G -->|không| TL[Chưa phân tích:<br/>file lớn hơn 8 MiB]:::t13
  G -->|có| D[D1–D9 + T0<br/>LightGBM và 6 công cụ chỉ đọc<br/>mỗi lần chạy trong một Job giới hạn RAM] --> NC
  D -->|mặc định| AG[Agent v5.2] --> AP[action-policy-v2.1]
  D -->|--fast| TP[triage-policy-v1.1<br/>chưa gọi AI]:::new
  AP --> ST[(scan record, báo cáo, journal)]
  TP --> ST
  AP -->|BLOCK, hoặc người dùng yêu cầu| D8[D8 duyệt, chỉ qua CLI] --> PV[prevention MOCK]:::mock
  ST -->|chỉ đọc| BE[dacn/web<br/>API trên 127.0.0.1]:::new
  NC -->|chỉ đọc| BE
  BE <--> FE[webui/]:::new
  BE -->|Nhờ AI điều tra: chạy đúng lệnh CLI có sẵn| AG
  classDef new fill:#e3eefc,stroke:#2563eb,color:#123
  classDef mock fill:#fff4d6,stroke:#c90,color:#333
  classDef t13 fill:#efe6fb,stroke:#7c3aed,color:#213
```

## Tuần này (TASK 12 → 13)

- TASK 12 có dashboard local tiếng Việt và chế độ quét nhanh `--fast`, chỉ dùng detector và công cụ tĩnh, khoảng 6,3 s mỗi file (DEV). AI chỉ chạy khi người dùng bấm "Nhờ AI điều tra".
- File lớn hơn 8 MiB nay có trạng thái riêng "Chưa phân tích: file lớn hơn 8 MiB", có case và SHA-256, thay vì báo lỗi quét. Có tính tới chuyện nâng giới hạn (Bậc 2), nhưng thử theo protocol đăng ký trước thì ra INSUFFICIENT_DATA (nhóm 8–32 MiB chỉ có 200 mẫu độc hại, cần 300), nên giữ nguyên 8 MiB ([REPORT](evaluation/task13/REPORT.md)).
- Mỗi lần chạy công cụ, cả nhóm tiến trình nằm trong một Job giới hạn RAM 640 MiB; đỉnh đo được là 303 MiB trên bộ ca xấu nhất ([CONTRACTS](docs/CONTRACTS.md)).
- Sửa bộ kiểm câu "không thấy module" (`absence-rules-v1.2`), vì bản cũ chấp nhận sai một số câu.
- Cài được trên một máy ảo Windows sạch: `setup.cmd` cài thư viện, cài model có kiểm SHA-256 và chạy self-test ([VM_INSTALL](evaluation/task13/VM_INSTALL.md)).
- Toàn bộ test: 1509 passed, 0 failed, 4 skipped.

## Demo

![Danh sách file đã quét](docs/img/task12/danh-sach.png)

![Chi tiết một file, sau khi AI điều tra](docs/img/task12/chi-tiet.png)

Ảnh chụp thật từ dashboard trên một file lành tính của Windows. Kịch bản trình diễn khoảng 5 phút nằm ở [`evaluation/task12/DEMO_SCRIPT.md`](evaluation/task12/DEMO_SCRIPT.md). Demo E2E bằng CLI cũ (watch, Agent, yêu cầu chặn, D8, prevention mock, rollback) vẫn có ở [`evaluation/demo/DEMO_E2E.md`](evaluation/demo/DEMO_E2E.md).

## Một file đi qua hệ thống thế nào

File được thả vào thư mục đang `watch`, hoặc đưa thẳng vào `scan`. Nếu file còn đang được chép, `watch` chờ đến khi mở được và kích thước đứng yên rồi mới quét; quá 120 s thì ghi lại là chưa quét chứ không bỏ im lặng. Node B băm SHA-256 và đọc header, Node C tạo case. LightGBM và sáu công cụ (cấu trúc PE, import, strings, chữ ký Authenticode/catalog, version info, vị trí và Mark-of-the-Web) chạy qua D1–D9, kết quả được commit vào case. File không bao giờ được chạy.

Với `--fast`, hệ thống dừng ở đây và `triage-policy-v1.1` đặt trạng thái theo detector: "Cần chú ý", "Chưa thấy cảnh báo" (không bao giờ viết là "an toàn") hoặc "Lỗi quét". File lớn hơn 8 MiB nhận trạng thái thứ tư "Chưa phân tích: file lớn hơn 8 MiB", được quyết trước khi chạy detector. Không có `--fast`, hoặc khi người dùng bấm "Nhờ AI điều tra", Agent v5.2 đánh giá từng nhóm dấu hiệu (mỗi nhóm hỏi 3 lần, lấy đa số), viết nhận xét kèm handle bằng chứng, rồi `action-policy-v2.1` (code tất định) quyết định đề xuất cuối. Nếu kết quả là chặn hoặc người dùng tự yêu cầu, D8 tạo request chờ duyệt bằng mã xác nhận; prevention chạy mock hoặc dry-run, có journal và hoàn tác được.

## Kết quả

Mọi kết quả về Agent là DEV. Chưa có đánh giá nào trên malware raw PE.

Detector LightGBM trên EMBER2018 test (200k feature record, ngưỡng chọn trên validation): AUC 0.993, precision 0.989, recall 0.917, FPR 0.010, FNR 0.083 ([REPORT](research/independent_static_ml/REPORT.md)). Trên raw PE mới thử với file lành tính.

Các kết quả âm được giữ nguyên:
- TASK 05C: Agent không bắt được lỗi nào của detector (0/50 ca detector sai) ([REPORT](evaluation/task05c/REPORT.md)).
- TASK 07B: query import có chỉ mục giúp đọc import, nhưng câu "không thấy" không có scope tăng lên, nên tiêu chí đăng ký trước (hàng 1) không đạt ([REPORT](evaluation/task07b/REPORT.md)).
- TASK 08: khi có fact cấu trúc, Agent không hơn rule tất định, chênh lệch nằm trong nhiễu ([REPORT](evaluation/task08/REPORT.md)).
- TASK 11: trên 100 file lành tính, số file cần xem lại là detector 0, rule 96, Agent 31/32 (hai seed); 66/100 file đổi hành động giữa hai seed ([REPORT](evaluation/task11/REPORT.md)).
- TASK 11 E2 (nhạy với ngữ cảnh vị trí): KHÔNG ĐẠT. Đối chứng bị nâng mức 9/10 trong khi ngưỡng là ≤ 1/10, và có 1 ca đề xuất BLOCK trên file lành tính đặt dưới tên file hệ thống.
- TASK 11C cổng 1A: FAIL. Số hàm đúng hoàn toàn trên 120: rule 105, SLM có mã 92 ([REPORT](evaluation/task11c/REPORT.md)). 11C-R: INSUFFICIENT_DATA. 11H: NOT_RUN.

Đến nay chưa có bằng chứng SLM 4B cộng thêm giá trị phát hiện so với rule hay detector. Trong sản phẩm nó được giữ ở vai trò đọc lại và viết nhận xét khi người dùng yêu cầu.

Đo vận hành: `scan --fast` trung vị khoảng 6,3 s mỗi file (6,6 s nếu tính cả khởi động CLI; DEV, 20 file lành tính System32, đo 1 lần; [fast_timing.json](evaluation/task12/fast_timing.json)). `scan` đầy đủ với Agent v5.2 (không phải bấm từ dashboard) có p50/p95 là 41,1/56,8 s (seed 42) và 43,4/61,6 s (seed 7) trên 100 file lành tính, RTX 3070 8 GB ([TASK 11 REPORT](evaluation/task11/REPORT.md)).

## Cài đặt và sử dụng

Các bước dưới đây đã được thử trên một máy ảo Windows sạch. Trên máy ảo đã chạy: `setup.cmd`, `scan --fast`, `dashboard` và `investigate`. Bản thử clone từ một git bundle của cùng nhánh này, và gọi thẳng python trong `.venv` (không dùng `Activate.ps1`, vì Windows mặc định có thể chặn script PowerShell). Các lệnh `watch` và `prevention list` chưa được thử trên máy ảo. Nếu máy cho phép chạy script PowerShell, có thể dùng `.venv\Scripts\Activate.ps1` rồi gõ `python -m dacn ...`; đây là tùy chọn, chưa thử trên máy ảo.

1. Cài Python 3.12 từ python.org (đã thử 3.12.10). Lệnh `python` mặc định của Microsoft Store không dùng được; `setup.cmd` sẽ báo lỗi rõ nếu thiếu Python.
2. Cài Git, rồi clone nhánh cuối: `git clone -b feat/task13-finalize <địa chỉ repo>`. Nhánh này chưa được merge vào `main`.
3. Cài Ollama, rồi chạy `ollama pull qwen3.5:4b`. Ollama chỉ nghe trên 127.0.0.1.
4. Xin nhóm file model LightGBM (`model_lightgbm.txt`). Model không nằm trong Git. Khi cài, hệ thống kiểm SHA-256 với `research/independent_static_ml/artifacts/model_manifest.json` và từ chối file sai, kể cả sai 1 byte.
5. Trong thư mục repo, chạy:

```powershell
.\setup.cmd C:\duong\dan\model_lightgbm.txt   # tạo .venv, cài thư viện, cài model, chạy self-test
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data scan --dir C:\path\to\folder --fast        # quét nhanh, chưa gọi AI
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data watch --dir .\lab --lab-root .\lab --fast --duration 600
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data dashboard                                  # mở http://127.0.0.1:8765/
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data investigate --file C:\path\to\file.exe     # có Agent, mặc định v5.2
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data prevention list                            # duyệt chặn chỉ qua CLI
```

Trên máy không có GPU, Agent có thể hết giờ: trên máy ảo 6 lõi CPU, lần điều tra hết giờ sau khoảng 100 s. Khi đó hệ thống ghi INVESTIGATION_INCOMPLETE và đề xuất người xem lại, chứ không tự kết luận. Quét nhanh `--fast` vẫn chạy bình thường. Trên máy dev có RTX 3070 8 GB, `scan` đầy đủ có Agent mất khoảng 41–43 s mỗi file (p50, TASK 11, DEV).

Agent chỉ điều tra file tối đa 8 MiB. Prevention chỉ nhận file nằm trong `--lab-root`.

## Giới hạn

Không có sandbox mức OS; Job Object, timeout và giới hạn output không phải sandbox, và không có phân tích động. Chặn thực thi trong sản phẩm là mô phỏng; NTFS thật bị khóa và chỉ chạy trong lab VM. D8 còn hạn chế: key nằm trong bộ nhớ, approval chưa ghi vào Node C, request và journal chưa ký, và trên máy một người thì người yêu cầu và người duyệt là cùng một tài khoản.

File lớn hơn 8 MiB chỉ được định danh (SHA-256), không được phân tích. Malware raw PE vẫn BLOCKED nên chưa đo được bỏ sót trên malware thật; phía lành tính chủ yếu là file Microsoft có chữ ký. SLM 4B bám ràng buộc kém và đề xuất có thể khác nhau giữa các lần chạy; một trích dẫn hợp lệ không chứng minh câu viết là đúng. Process monitor có code nhưng đang tắt. MOTW có thể bị xóa hoặc giả.

Giới hạn RAM dựa vào Job Object của Windows. Windows không bảo đảm luôn gửi thông báo khi chạm giới hạn, nên có ca chỉ thấy lỗi chung (vẫn fail-closed). Mức 640 MiB mới đo trên một máy dev và một máy ảo; trạng thái của mức này ghi ở [`docs/CONTRACTS.md`](docs/CONTRACTS.md). D5 kiểm SHA-256 của python trong venv, của Python gốc và của `pyvenv.cfg`, nhưng không kiểm DLL của Python, thư viện chuẩn và site-packages. Trên máy ảo 6 lõi CPU không có GPU, Agent hết giờ ở cả hai lần thử. Chưa có đánh giá của người: pilot chấm 11H dừng ở NOT_RUN.

## Lộ trình

Dự án đã đóng về mặt kỹ thuật sau TASK 13. Tổng kết, gồm cả kết quả âm và việc còn mở, ở [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md). Muốn kết luận rộng hơn về Agent cần malware raw PE được phép dùng (đang BLOCKED) và người chấm độc lập.

## Tài liệu

Báo cáo tổng kết: [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md). Audit dự án: [`docs/audit/PROJECT_AUDIT_2026-11-29.md`](docs/audit/PROJECT_AUDIT_2026-11-29.md); roadmap cũ (2026-11-29): [`docs/ROADMAP.md`](docs/ROADMAP.md). Kiến trúc: [`docs/ARCHITECTURE_TASK12.md`](docs/ARCHITECTURE_TASK12.md). Báo cáo TASK 12 và 13: [`evaluation/task12/REPORT.md`](evaluation/task12/REPORT.md), [`evaluation/task13/REPORT.md`](evaluation/task13/REPORT.md); cài đặt: [`evaluation/task13/VM_INSTALL.md`](evaluation/task13/VM_INSTALL.md). Contract: [`docs/CONTRACTS.md`](docs/CONTRACTS.md). Nhật ký khó khăn: [`docs/CHALLENGES_ARCHITECTURE.md`](docs/CHALLENGES_ARCHITECTURE.md), [`docs/CHALLENGES_TECHNICAL.md`](docs/CHALLENGES_TECHNICAL.md). Lịch sử các task: [`docs/CHANGELOG.md`](docs/CHANGELOG.md); README cũ giữ ở [`docs/HISTORY.md`](docs/HISTORY.md). Quy tắc cho Claude session: [`CLAUDE.md`](CLAUDE.md).
