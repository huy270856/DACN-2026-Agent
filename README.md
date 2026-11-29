# DACN-2026-Agent

Hệ thống phát hiện và ngăn chặn malware Windows PE bằng phân tích tĩnh, có AI Agent (SLM Qwen 3.5 4B chạy local) tự điều tra và đề xuất xử lý.

## Tổng quan

Khi có một file `.exe`/`.dll` mới, hệ thống làm các bước sau:
1. Mô hình LightGBM (EMBER2018 v2) đưa ra dự đoán.
2. Các công cụ phân tích tĩnh thu bằng chứng: cấu trúc PE, import, strings, chữ ký số, thông tin phiên bản, vị trí file.
3. Agent dùng SLM đọc bằng chứng, truy vấn thêm khi cần, đánh giá rủi ro và viết báo cáo. Mỗi nhận định trích dẫn bằng chứng cụ thể.
4. Nếu cần chặn, người dùng duyệt rồi hệ thống chặn thực thi file. Việc chặn có thể hoàn tác.

Toàn bộ chạy trên máy, không gọi dịch vụ ngoài, và không bao giờ chạy file cần kiểm tra. Mọi thao tác của Agent đều qua lớp kiểm soát tin cậy D1–D9 (cấp quyền, thực thi, kiểm tra, duyệt, lưu bằng chứng). Agent chỉ được đề xuất, không tự hành động.

```mermaid
flowchart LR
  F[File PE mới<br/>watch / scan] --> B[Node B<br/>thu thập, SHA-256]
  B --> C[(Node C<br/>hồ sơ case, bằng chứng)]
  C --> T[Công cụ tĩnh qua D1–D9<br/>LightGBM, cấu trúc, import,<br/>strings, chữ ký, version, vị trí]
  T --> C
  C --> A[Agent Qwen 4B<br/>truy vấn, phán đoán, báo cáo]
  A --> P[action-policy<br/>quyết định đề xuất]
  P --> R[Báo cáo]
  P -->|đề xuất chặn| D8[D8: người dùng duyệt]
  D8 --> X[Chặn thực thi<br/>mock, có rollback]
```

## Tuần này (TASK 07 → 09D)

- **Agent điều tra (07):** thêm truy vấn import có chỉ mục và bước kết luận hai bước có trích dẫn (v4.3). Khi so với Agent không grounding dùng cùng công cụ, v4.3 trả lời đúng 15–17/20 câu, phiên bản không grounding đúng 13–14/20. v4.3 chậm hơn khoảng 2 lần; lợi thế chính là mọi kết luận đều kiểm chứng được ([07D](evaluation/task07d/REPORT.md)).
- **Thử trên malware (08):** dùng EMBER feature record. Agent không phát hiện tốt hơn bộ rule viết tay. Từ đó nhóm chuyển sang thu bằng chứng phong phú hơn ([08](evaluation/task08/REPORT.md)).
- **Sản phẩm (09):**
  - thêm 4 công cụ: strings, chữ ký/catalog, thông tin phiên bản, vị trí file và Mark-of-the-Web;
  - Agent v5.2 phán đoán theo từng nhóm bằng chứng;
  - ghép luồng hoàn chỉnh: `watch` → Agent → người dùng duyệt → chặn (mock) → rollback; có demo chạy thật ([DEMO_E2E](evaluation/demo/DEMO_E2E.md)).
- Có audit toàn dự án và roadmap tới khi hoàn thành ([audit](docs/audit/PROJECT_AUDIT_2026-11-29.md), [roadmap](docs/ROADMAP.md)).

## Demo

[`evaluation/demo/DEMO_E2E.md`](evaluation/demo/DEMO_E2E.md) là demo chạy thật ngày 2026-11-29, dùng file lành tính:
1. Thả một bản `svchost.exe` giả vào thư mục đang theo dõi. File này là bản copy của notepad, có Mark-of-the-Web.
2. Hệ thống phát hiện file, Agent điều tra và đề xuất MONITOR.
3. Người dùng yêu cầu chặn rồi duyệt.
4. Hệ thống chặn (mock), sau đó rollback.

Demo cũng có bước quét một thư mục 6 file và xếp hạng kết quả. Trích log thật:

```text
[14:32:39.846] STEP 2 dropped <lab>\svchost.exe (MOTW ZoneId=3)
[14:33:36.199] STEP 3 detected + investigated in 56.4 s after drop: detector=benign agent_proposed=MONITOR effective=MONITOR
 #  effective      risk   detector  agent proposed   file
 1  MANUAL_REVIEW  MEDIUM benign    MANUAL_REVIEW    tar.exe
 5  ALLOW          LOW    benign    ALLOW            fc.exe
```

Ngoài ra có [`DEMO_SCENARIO.md`](evaluation/demo/DEMO_SCENARIO.md), mô tả từng bước một vụ điều tra. Giao diện trình diễn (dashboard) chưa có, dự kiến làm ở TASK 12.

## Tính năng

| Tính năng | Trạng thái |
|---|---|
| Quét một file hoặc cả thư mục, xếp hạng kết quả (`scan`) | chạy thật |
| Theo dõi thư mục, tự điều tra file mới (`watch`) | chạy thật. Lỗi đã biết: có thể bỏ sót file khi dừng |
| LightGBM phát hiện trên feature EMBER v2 | chạy thật |
| 6 công cụ bằng chứng tĩnh | chạy thật |
| Agent v5.2 cho `scan`/`watch`, Agent v4.3 trả lời câu hỏi điều tra (`investigate`) | chạy thật, mới đánh giá ở mức DEV |
| Người dùng duyệt qua D8, journal, rollback | chạy thật (đang áp lên bản chặn mock) |
| Chặn thực thi | mock trong sản phẩm. Bản NTFS thật chỉ chạy trong lab VM |
| Giám sát process | có module, chưa nối vào điều tra |
| Dashboard trình diễn | dự kiến (TASK 12) |

## Cách hoạt động

1. **Thu thập:** Node B băm SHA-256 và đọc header, tạo case trong Node C.
2. **Thu bằng chứng:** LightGBM và 6 công cụ chạy trên một bản copy đã khóa, mất khoảng 4–6 giây.
3. **Truy vấn thêm:** Agent có thể truy vấn thêm import hoặc strings đã lưu.
4. **Phán đoán:** Agent đánh giá từng nhóm bằng chứng (cấu trúc, import, strings, chữ ký, vị trí). Mỗi nhóm chạy 3 lần và lấy đa số.
5. **Kết luận:** Agent viết kết luận có trích dẫn. Câu "không có X" chỉ được chấp nhận trong phạm vi đã đọc hết.
6. **Đề xuất:** `action-policy` (code tất định) quyết định đề xuất cuối: ALLOW, MONITOR, MANUAL_REVIEW hoặc chặn.
7. **Duyệt và chặn:** muốn chặn thì phải có người dùng duyệt bằng mã xác nhận. Hệ thống ghi journal, và rollback được.

## Kết quả

**LightGBM** trên tập test EMBER2018, 200k mẫu ([REPORT](research/independent_static_ml/REPORT.md)):

| AUC | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|
| 0.993 | 0.989 | 0.917 | 0.952 | 0.010 | 0.083 |

**Agent** (07D, cùng 20 câu hỏi, 2 seed):

| Phiên bản | Trả lời đúng (/20) | Câu "không có" vượt phạm vi (/20) | Thời gian/câu |
|---|---|---|---|
| BASE v3.4 | 7–9 | 7–11 | ~21 s |
| Không grounding, cùng công cụ | 13–14 | 7 | ~17 s |
| v4.3 | 15–17 | 2–4 | ~40 s |

**Lưu ý khi đọc kết quả:**
- Các kết quả của Agent là đánh giá DEV với số mẫu nhỏ.
- Chưa có đánh giá trên malware raw PE.
- Chưa có chấm bằng người.
- Agent chưa chứng minh được là phát hiện tốt hơn rule (TASK 08).
- Tốc độ hiện tại khoảng 1 file/phút, chạy tuần tự trên GPU 8 GB.
- Cùng một file chạy hai lần có thể ra đề xuất khác nhau. Lỗi này sẽ xử lý ở TASK 10.

Chi tiết ở [audit](docs/audit/PROJECT_AUDIT_2026-11-29.md).

## Cài đặt và sử dụng

**Yêu cầu:**
- Windows, Python 3.12.
- [Ollama](https://ollama.com) 0.40.16 chạy `ollama serve` trên `127.0.0.1:11434`, với model `qwen3.5:4b` (khoảng 6 GB VRAM).
- Model LightGBM và dataset EMBER không có trong Git; xem [`research/independent_static_ml/README.md`](research/independent_static_ml/README.md).

```powershell
pip install -r requirements.txt
python -m dacn --home .\dacn_data scan --file C:\path\to\file.exe
python -m dacn --home .\dacn_data scan --dir  C:\path\to\folder
python -m dacn --home .\dacn_data watch --dir .\lab --lab-root .\lab --duration 180
python -m dacn --home .\dacn_data prevention request  --case CASE-<id> --lab-root .\lab
python -m dacn --home .\dacn_data prevention list
python -m dacn --home .\dacn_data prevention approve  --request APR-<id> --confirm <8-hex> --mode mock
python -m dacn --home .\dacn_data prevention rollback --request APR-<id> --confirm <8-hex>
python -m dacn --home .\dacn_data investigate --file C:\path\to\file.exe --agent-mode v4.3
python -m pytest -q
```

## Bảo mật và giới hạn

- Không bao giờ chạy file cần kiểm tra. Nội dung đọc từ file chỉ được xử lý như dữ liệu.
- Model không chọn đường dẫn, không ghi trực tiếp bằng chứng, không tự duyệt.
- Model chạy local, không dùng LLM bên ngoài.
- Chỉ phân tích tĩnh; không có sandbox hay phân tích động.
- Chặn thực thi trên máy chính hiện là mock. Bản chặn thật chỉ chạy trong lab VM.
- File request và journal của bước duyệt chưa được ký. Trên máy một người dùng, người yêu cầu và người duyệt là cùng một tài khoản.

## Roadmap

| Task | Nội dung |
|---|---|
| 10 | Ổn định MVP: `watch` không bỏ file, sửa test flaky, quyết định lặp lại được, cache theo SHA |
| 11 | Đánh giá trên file lành tính mới và mẫu malware SOREL; so sánh Agent với rule |
| 12 | Dashboard trình diễn chạy local |
| 13 | Chấm bằng người, hướng dẫn cài đặt, báo cáo cuối |

Chi tiết ở [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Tài liệu

- [Audit](docs/audit/PROJECT_AUDIT_2026-11-29.md), [Roadmap](docs/ROADMAP.md), [Changelog](docs/CHANGELOG.md), [README cũ](docs/HISTORY.md)
- Khó khăn: [kiến trúc](docs/CHALLENGES_ARCHITECTURE.md), [kỹ thuật](docs/CHALLENGES_TECHNICAL.md)
- Báo cáo:
  - [LightGBM](research/independent_static_ml/REPORT.md)
  - 07: [07C](evaluation/task07c/REPORT_V43.md), [07D](evaluation/task07d/REPORT.md)
  - 08: [08](evaluation/task08/REPORT.md)
  - 09: [09B](docs/task09b/REPORT.md), [09C](docs/task09c/REPORT.md), [09D demo](evaluation/demo/DEMO_E2E.md)
