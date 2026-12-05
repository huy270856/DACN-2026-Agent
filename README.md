# DACN-2026-Agent

## Tổng quan

Đây là một prototype nghiên cứu (đồ án) để kiểm tra file Windows PE mà không chạy file. Khi có file mới xuất hiện trên máy, hệ thống băm và định danh file, chạy bộ phát hiện LightGBM (feature EMBER2018 v2) cùng sáu công cụ đọc file tất định, rồi ghi toàn bộ bằng chứng vào một case. Người dùng xem kết quả trên một dashboard chạy trên chính máy đó. Nếu muốn, họ có thể nhờ một mô hình ngôn ngữ nhỏ (Qwen 3.5 4B, chạy local qua Ollama) đọc lại bằng chứng và viết nhận xét có trích dẫn. Việc chặn một file luôn cần người duyệt, và trong sản phẩm hiện chỉ là mô phỏng.

Agent chỉ được đề xuất. Nó không tự chọn đường dẫn, không tự ghi bằng chứng, không tự duyệt. Mọi lần chạy công cụ đi qua lớp trusted D1–D9 (allowlist mặc định từ chối, chạy trên bản copy đã khóa và kiểm SHA-256, kiểm kết quả, commit). Điểm của LightGBM là raw score, không phải xác suất.

Kiến trúc hiện tại, phần mới của TASK 12 tô xanh (chi tiết và bản trước TASK 12 ở [`docs/ARCHITECTURE_TASK12.md`](docs/ARCHITECTURE_TASK12.md)):

```mermaid
flowchart LR
  W[watch / scan] --> NB[Node B 1.2.1<br/>SHA-256, PE header, format] --> NC[(Node C<br/>CaseState, evidence)]
  NC --> D[D1–D9 + T0<br/>LightGBM và 6 công cụ chỉ đọc] --> NC
  D -->|mặc định| AG[Agent v5.2] --> AP[action-policy-v2.1]
  D -->|--fast| TP[triage-policy-v1<br/>chưa gọi AI]:::new
  AP --> ST[(scan record, báo cáo, journal)]
  TP --> ST
  AP -->|BLOCK, hoặc người dùng yêu cầu| D8[D8 duyệt, chỉ qua CLI] --> PV[prevention MOCK]:::mock
  ST -->|chỉ đọc| BE[dacn/web<br/>API trên 127.0.0.1]:::new
  NC -->|chỉ đọc| BE
  BE <--> FE[webui/]:::new
  BE -->|Nhờ AI điều tra: chạy đúng lệnh CLI có sẵn| AG
  classDef new fill:#e3eefc,stroke:#2563eb,color:#123
  classDef mock fill:#fff4d6,stroke:#c90,color:#333
```

## Tuần này (TASK 11 → 12)

- TASK 11 đo AI trên file lành tính: AI làm tăng số file phải xem lại so với chỉ dùng detector (31–32 so với 0 trên 100 file), và E2 về ngữ cảnh vị trí không đạt. Thử cho SLM đọc mã dịch ngược (11C) cũng FAIL ở cổng 1A, và nghiên cứu phụ 11C-R dừng ở INSUFFICIENT_DATA. Pilot chấm của người (11H) dừng ở NOT_RUN vì file trả về không dùng được.
- Vì vậy TASK 12 đổi cách dùng AI: quét nhanh `--fast` chỉ dùng detector và công cụ tĩnh, trung vị khoảng 6,3 s mỗi file (6,6 s nếu tính cả khởi động CLI; DEV, 20 file lành tính System32, đo 1 lần); AI chỉ chạy khi người dùng bấm "Nhờ AI điều tra".
- Có dashboard local tiếng Việt (danh sách, chi tiết file, nhật ký) và `watch` tự quét lại file sau khi chép xong nên không bỏ sót file đang được ghi.
- Toàn bộ test: 1407 passed, 0 failed, 4 skipped.

## Demo

![Danh sách file đã quét](docs/img/task12/danh-sach.png)

![Chi tiết một file, sau khi AI điều tra](docs/img/task12/chi-tiet.png)

Ảnh chụp thật từ dashboard trên một file lành tính của Windows. Kịch bản trình diễn khoảng 5 phút nằm ở [`evaluation/task12/DEMO_SCRIPT.md`](evaluation/task12/DEMO_SCRIPT.md). Demo E2E bằng CLI cũ (watch, Agent, yêu cầu chặn, D8, prevention mock, rollback) vẫn có ở [`evaluation/demo/DEMO_E2E.md`](evaluation/demo/DEMO_E2E.md).

## Một file đi qua hệ thống thế nào

File được thả vào thư mục đang `watch`, hoặc đưa thẳng vào `scan`. Nếu file còn đang được chép, `watch` chờ đến khi mở được và kích thước đứng yên rồi mới quét; quá 120 s thì ghi lại là chưa quét chứ không bỏ im lặng. Node B băm SHA-256 và đọc header, Node C tạo case. LightGBM và sáu công cụ (cấu trúc PE, import, strings, chữ ký Authenticode/catalog, version info, vị trí và Mark-of-the-Web) chạy qua D1–D9, kết quả được commit vào case. File không bao giờ được chạy.

Với `--fast`, hệ thống dừng ở đây và `triage-policy-v1` đặt trạng thái theo detector: "Cần chú ý", "Chưa thấy cảnh báo" (không bao giờ viết là "an toàn") hoặc "Lỗi quét". Không có `--fast`, hoặc khi người dùng bấm "Nhờ AI điều tra", Agent v5.2 đánh giá từng nhóm dấu hiệu (mỗi nhóm hỏi 3 lần, lấy đa số), viết nhận xét kèm handle bằng chứng, rồi `action-policy-v2.1` (code tất định) quyết định đề xuất cuối. Nếu kết quả là chặn hoặc người dùng tự yêu cầu, D8 tạo request chờ duyệt bằng mã xác nhận; prevention chạy mock hoặc dry-run, có journal và hoàn tác được.

## Kết quả

Mọi kết quả về Agent là DEV. Chưa có đánh giá nào trên malware raw PE.

Detector LightGBM trên EMBER2018 test (200k feature record, ngưỡng chọn trên validation): AUC 0.993, precision 0.989, recall 0.917, FPR 0.010, FNR 0.083 ([REPORT](research/independent_static_ml/REPORT.md)). Trên raw PE mới thử với file lành tính.

Các kết quả âm được giữ nguyên:
- TASK 08: khi có fact cấu trúc, Agent không hơn rule tất định, chênh lệch nằm trong nhiễu ([REPORT](evaluation/task08/REPORT.md)).
- TASK 11: trên 100 file lành tính, số file cần xem lại là detector 0, rule 96, Agent 31/32 (hai seed); 66/100 file đổi hành động giữa hai seed ([REPORT](evaluation/task11/REPORT.md)).
- TASK 11 E2 (nhạy với ngữ cảnh vị trí): KHÔNG ĐẠT. Đối chứng bị nâng mức 9/10 trong khi ngưỡng là ≤ 1/10, và có 1 ca đề xuất BLOCK trên file lành tính đặt dưới tên file hệ thống.
- TASK 11C cổng 1A: FAIL. Số hàm đúng hoàn toàn trên 120: rule 105, SLM có mã 92 ([REPORT](evaluation/task11c/REPORT.md)). 11C-R: INSUFFICIENT_DATA. 11H: NOT_RUN.

Đến nay chưa có bằng chứng SLM 4B cộng thêm giá trị phát hiện so với rule hay detector. Trong sản phẩm nó được giữ ở vai trò đọc lại và viết nhận xét khi người dùng yêu cầu.

Đo vận hành: `scan --fast` trung vị khoảng 6,3 s mỗi file (6,6 s nếu tính cả khởi động CLI; DEV, 20 file lành tính System32, đo 1 lần; [fast_timing.json](evaluation/task12/fast_timing.json)). `scan` đầy đủ với Agent v5.2 (không phải bấm từ dashboard) có p50/p95 là 41,1/56,8 s (seed 42) và 43,4/61,6 s (seed 7) trên 100 file lành tính, RTX 3070 8 GB ([TASK 11 REPORT](evaluation/task11/REPORT.md)).

## Cài đặt và sử dụng

Cần Windows, Python 3.12 và Ollama chạy trên loopback với model `qwen3.5:4b` (khoảng 6 GB VRAM). Model LightGBM và dataset EMBER không nằm trong Git; hệ thống tìm chúng qua `research/independent_static_ml/artifacts/model_manifest.json` có kiểm SHA-256.

```powershell
pip install -r requirements.txt
python -m dacn --home .\dacn_data scan --dir C:\path\to\folder --fast        # quét nhanh, chưa gọi AI
python -m dacn --home .\dacn_data watch --dir .\lab --lab-root .\lab --fast --duration 600
python -m dacn --home .\dacn_data dashboard                                  # mở http://127.0.0.1:8765/
python -m dacn --home .\dacn_data investigate --file C:\path\to\file.exe     # mặc định v5.2
python -m dacn --home .\dacn_data prevention list                            # duyệt chặn chỉ qua CLI
python -m pytest -q
```

Agent chỉ điều tra file tối đa 8 MiB. Prevention chỉ nhận file nằm trong `--lab-root`.

## Giới hạn

Không có sandbox mức OS; Job Object, timeout và giới hạn output không phải sandbox, và không có phân tích động. Chặn thực thi trong sản phẩm là mô phỏng; NTFS thật bị khóa và chỉ chạy trong lab VM. D8 còn hạn chế: key nằm trong bộ nhớ, approval chưa ghi vào Node C, request và journal chưa ký, và trên máy một người thì người yêu cầu và người duyệt là cùng một tài khoản.

File lớn hơn 8 MiB hiện bị báo lỗi quét thay vì được định danh (sẽ xử lý ở TASK 13). Malware raw PE vẫn BLOCKED nên chưa đo được bỏ sót trên malware thật; phía lành tính chủ yếu là file Microsoft có chữ ký. SLM 4B bám ràng buộc kém và đề xuất có thể khác nhau giữa các lần chạy; một trích dẫn hợp lệ không chứng minh câu viết là đúng. Process monitor có code nhưng đang tắt. MOTW có thể bị xóa hoặc giả.

## Lộ trình

TASK 13 là task cuối: sửa câu "không thấy module" bị chấm sai, đọc file có giới hạn và cho file trên 8 MiB một trạng thái riêng thay vì lỗi, chuẩn bị đề xuất giới hạn RAM cho analyzer để nhóm duyệt. Sau đó dự án đóng về mặt kỹ thuật. Chi tiết ở [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Tài liệu

Kiến trúc TASK 12: [`docs/ARCHITECTURE_TASK12.md`](docs/ARCHITECTURE_TASK12.md). Báo cáo TASK 12: [`evaluation/task12/REPORT.md`](evaluation/task12/REPORT.md). Contract: [`docs/CONTRACTS.md`](docs/CONTRACTS.md). Nhật ký khó khăn: [`docs/CHALLENGES_ARCHITECTURE.md`](docs/CHALLENGES_ARCHITECTURE.md), [`docs/CHALLENGES_TECHNICAL.md`](docs/CHALLENGES_TECHNICAL.md). Lịch sử các task: [`docs/CHANGELOG.md`](docs/CHANGELOG.md); README cũ giữ ở [`docs/HISTORY.md`](docs/HISTORY.md). Quy tắc cho Claude session: [`CLAUDE.md`](CLAUDE.md).
