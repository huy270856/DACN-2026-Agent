# DACN-2026-Agent

# 🎬 DEMO

<p align="center">
  <a href="https://www.youtube.com/watch?v=OxlgXa9t5HU&t=5s">
    <img src="https://img.youtube.com/vi/OxlgXa9t5HU/maxresdefault.jpg" alt="DACN-2026-Agent Demo" width="100%">
  </a>
</p>

<p align="center">
  <b>▶ Nhấn vào hình ảnh để xem video demo hệ thống</b>
</p>

---

## Tổng quan

DACN-2026-Agent là prototype nghiên cứu cho bài toán phát hiện và điều tra file Windows PE mà không thực thi file cần phân tích. Hệ thống định danh file bằng SHA-256, chạy bộ phát hiện LightGBM dùng model chính thức EMBER2024 (đặc trưng thrember v3), thu thập bằng chứng tĩnh từ nhiều công cụ và lưu toàn bộ kết quả vào một hồ sơ (case).

Người dùng thao tác qua dashboard chạy cục bộ trên máy: chọn file hoặc thư mục để quét, theo dõi thư mục, xem kết quả, xem bằng chứng, yêu cầu AI điều tra thêm khi cần và cách ly file đáng ngờ (luôn có người xác nhận). Thành phần AI sử dụng Qwen 3.5 4B chạy local qua Ollama để đọc lại bằng chứng và viết nhận xét có trích dẫn; AI chỉ đưa ra đánh giá, không tự chọn file, không tự sửa evidence và không tự phê duyệt hành động.

Mọi analyzer đều đi qua lớp kiểm soát D1–D9: allowlist mặc định từ chối, kiểm định danh file, giới hạn tài nguyên, kiểm kết quả và commit vào Node C. Điểm LightGBM được hiển thị dưới dạng raw score, không được diễn giải như xác suất.

## Kiến trúc

```mermaid
flowchart LR
  UI[Dashboard local\nTổng quan / Quét / Kết quả / Nhật ký] --> CMD[User command API\n127.0.0.1]
  CMD --> S[Scan / Watch]
  S --> NB[Node B\nSHA-256, PE header, format]
  NB --> NC[(Node C\nCaseState + evidence)]

  NC --> G{"File PE ≤ 8 MiB?"}
  G -->|Không| TL[Chưa phân tích\nchỉ giữ định danh]
  G -->|Có| D[D1–D9 + T0\nexecution control]

  D --> ML[LightGBM EMBER2024]
  D --> TOOLS[6 công cụ tĩnh]
  ML --> P{Chế độ}
  TOOLS --> P

  P -->|FAST| TRIAGE[triage-policy-v1.1]
  P -->|FULL / yêu cầu AI| AI[Agent v5.2\nQwen 3.5 4B]
  AI --> POLICY[action-policy-v2.1]

  TRIAGE --> R[(Scan record / report)]
  POLICY --> R
  R --> UI
  NC --> UI

  UI -. người dùng bấm Cách ly .-> Q[D8 duyệt + xác nhận Windows]
  Q --> QZ[Dừng tiến trình, chuyển file\nvào thư mục cách ly, chặn chạy]
  QZ -. Khôi phục .-> UI
```

Chi tiết contract và các boundary kỹ thuật nằm trong [`docs/CONTRACTS.md`](docs/CONTRACTS.md) và [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md).

## Tuần này (TASK 14 → 17)

- **TASK 14 – đo lại detector trên malware thật.** Thử model cũ (EMBER2018) trên 478 mẫu malware mới từ MalwareBazaar (xuất hiện từ 2025) và 135 file sạch. Ở ngưỡng đang dùng, model cũ chỉ bắt được 111/478 = 23,2%, dù không báo nhầm file sạch nào (0/135). Trên cùng tập, model EMBER2024 có AUC 0,987 so với 0,966 của model cũ; khi cùng cho phép báo nhầm ≤ 1%, EMBER2024 bắt được 83,7% so với 41,5%. Lý do: model 2018 được train trên dữ liệu cũ nên không nhận ra malware mới.
- **TASK 15 – cách ly file thật.** Dừng tiến trình đang chạy từ file, chuyển file vào thư mục cách ly và chặn chạy; khôi phục được. Luôn cần người gõ mã và bấm xác nhận của Windows. Đã thử cách ly và khôi phục trên VM.
- **TASK 16 – đổi detector sang EMBER2024.** Ngưỡng 0,6343 chọn tại mức báo nhầm 1% trên tập test chính thức của EMBER2024 (539.940 file), ở đó bắt được 96,7% malware. Trên 467 mẫu của TASK 14 (DEV), detector mới bắt 425/467 = 91,0%, báo nhầm 5/134 file sạch. Thử trên VM offline: 10/10 mẫu malware 2025 chọn ngẫu nhiên đều bị phát hiện.
- **TASK 17 – làm lại giao diện dashboard.** Thêm trang Tổng quan, gọn chữ, trang chi tiết có nút Cách ly; bỏ các khung chặn mô phỏng (MOCK/LAB_REAL) khỏi giao diện.

Nhãn malware lấy từ MalwareBazaar, chưa xác minh độc lập; các số trên run TASK 14 là kết quả DEV. Chi tiết: [`evaluation/task14_detector_eval/run_001/RESULTS.md`](evaluation/task14_detector_eval/run_001/RESULTS.md), [`evaluation/task16/REPORT.md`](evaluation/task16/REPORT.md), [`evaluation/task17/UI_REPORT.md`](evaluation/task17/UI_REPORT.md).

## Chức năng chính

- **Quét file hoặc thư mục** từ giao diện. Folder scan chỉ xét `.exe` và `.dll`, không đệ quy.
- **FAST scan**: Node B + LightGBM + các công cụ tĩnh, không gọi AI.
- **FULL scan / AI investigation**: Agent v5.2 đọc evidence và tạo báo cáo điều tra khi được yêu cầu.
- **Theo dõi thư mục (watch)**: nhận file mới hoặc thay đổi và đưa vào hàng đợi quét; trạng thái tác vụ được lưu cục bộ.
- **Dashboard local**: xem danh sách file, chi tiết case, bằng chứng, báo cáo AI và nhật ký hoạt động.
- **Giới hạn file 8 MiB**: file lớn hơn vẫn được băm và tạo case nhưng không chạy detector/Agent.
- **Giới hạn tài nguyên analyzer**: các tiến trình phân tích chạy trong Windows Job Object với giới hạn RAM 640 MiB.
- **Cách ly / khôi phục**: dừng tiến trình chạy từ file, chuyển file vào thư mục cách ly và chặn chạy. Mỗi lần cách ly hoặc khôi phục đều cần mã xác nhận và hộp xác nhận của Windows, kết quả được ghi vào case.

Luồng MOCK và `LAB_REAL` cũ vẫn còn trong code nhưng không còn hiện trên giao diện.

## Demo

![Trang tổng quan](docs/img/task17/tong-quan.png)

![Chi tiết một file cần chú ý](docs/img/task17/chi-tiet.png)

Ảnh chụp giao diện TASK 17 trên máy chỉ có file Windows lành tính.

Kịch bản demo cũ của dashboard nằm ở [`evaluation/task12/DEMO_SCRIPT.md`](evaluation/task12/DEMO_SCRIPT.md). Các lệnh và contract sản phẩm mới hơn nằm ở [`evaluation/task13/PRODUCT_COMMANDS.md`](evaluation/task13/PRODUCT_COMMANDS.md).

## Một file đi qua hệ thống thế nào

File được chọn trực tiếp từ giao diện hoặc xuất hiện trong thư mục đang được theo dõi. Node B định danh file, tính SHA-256, đọc PE header và tạo dữ liệu đầu vào cho Node C. File không được thực thi trong quá trình phân tích.

Nếu file hợp lệ và không vượt quá 8 MiB, hệ thống chạy LightGBM cùng sáu nhóm công cụ tĩnh: cấu trúc PE, imports, strings, chữ ký Authenticode/catalog, version information và thông tin vị trí/MOTW. Mọi tool call đều đi qua lớp D1–D9 trước khi kết quả được commit vào case.

Ở chế độ **FAST**, `triage-policy-v1.1` tạo trạng thái quét từ detector và evidence mà không gọi AI. Ở chế độ **FULL**, hoặc khi người dùng bấm **Nhờ AI điều tra**, Agent v5.2 đọc evidence theo từng nhóm, chạy nhiều lượt đánh giá và chuyển kết quả sang `action-policy-v2.1` để tạo đề xuất cuối cùng.

Nếu file cần chú ý, người dùng có thể bấm **Cách ly**. Hệ thống tạo yêu cầu, hiện đúng file và các tiến trình sẽ bị dừng; người dùng gõ mã và bấm xác nhận của Windows thì mới thực hiện. AI chỉ được đề xuất, không bao giờ tự duyệt.

## Kết quả nghiên cứu

Các kết quả về Agent được xem là kết quả nghiên cứu/DEV, không phải chứng nhận khả năng phát hiện malware trong thực tế.

Detector hiện tại (EMBER2024, ngưỡng 0,6343) trên tập test chính thức EMBER2024 (539.940 file): AUC **0,998**, bắt **96,7%** malware ở mức báo nhầm **1%** (Win32 0,73%, Win64 1,06%, .NET 2,47%). Trên 478 mẫu MalwareBazaar 2025 của TASK 14 (DEV): bắt 425/467 mẫu chấm được, báo nhầm 5/134 file sạch. Nguồn: [`evaluation/task16/REPORT.md`](evaluation/task16/REPORT.md).

Model cũ (EMBER2018) trên EMBER2018 test set 200.000 feature record, với threshold chọn trên validation, đạt:

- AUC: **0.993**
- Precision: **0.989**
- Recall: **0.917**
- FPR: **0.010**
- FNR: **0.083**

Nguồn: [`research/independent_static_ml/REPORT.md`](research/independent_static_ml/REPORT.md). Trên malware 2025 thật, model này chỉ bắt được 23,2% (TASK 14), nên đã được thay.

Một số kết quả quan trọng của phần Agent:

- TASK 05C: Agent không phát hiện được lỗi nào trong 50 trường hợp detector sai.
- TASK 08: khi đã có fact cấu trúc PE, Agent không cho thấy lợi thế rõ ràng so với rule tất định.
- TASK 11 E1: trên 100 file giả định lành tính theo nguồn, detector yêu cầu xem lại 0 file, rule 96 file, Agent 31/32 file ở hai seed; 66/100 file đổi hành động giữa hai seed.
- TASK 11 E2: kiểm tra độ nhạy với ngữ cảnh vị trí không đạt tiêu chí đặt trước.
- TASK 11C cổng 1A: rule đúng hoàn toàn 105/120 hàm, SLM 92/120.
- Human grading 11H: `NOT_RUN`.

Vì vậy, Qwen 3.5 4B hiện được giữ ở vai trò **đọc lại evidence và hỗ trợ viết nhận xét**, không thay thế detector hay rule engine.

Mốc kiểm thử gần nhất (full suite TASK 16) là **2018 passed, 0 failed, 6 skipped**. Đây là unit/integration test, không phải kết quả đánh giá malware.

## Cài đặt

### Yêu cầu

- Windows
- Python **3.12**
- Git
- Ollama
- Model `qwen3.5:4b`
- File model `EMBER2024_PE.model` (model chính thức EMBER2024, lưu ngoài Git)

Clone nhánh hiện tại:

```powershell
git clone https://github.com/huy270856/DACN-2026-Agent.git
cd DACN-2026-Agent
```

Cài Qwen local:

```powershell
ollama pull qwen3.5:4b
```

Cài môi trường và model LightGBM:

```powershell
.\setup.cmd C:\duong\dan\EMBER2024_PE.model
```

`setup.cmd` tạo `.venv`, cài dependency, kiểm SHA-256 của model và chạy self-test. Model không nằm trong Git; `setup.cmd` nhận diện detector theo SHA-256 của file.

## Sử dụng

### Cách đơn giản nhất

Sau khi setup thành công:

```powershell
.\start.cmd
```

Launcher khởi động dashboard trên loopback và mở trang quét trong trình duyệt. Dữ liệu mặc định được lưu cục bộ trong application home.

Từ giao diện có thể:

1. Chọn **file** hoặc **thư mục**.
2. Chọn **Quét nhanh** hoặc **Quét đầy đủ**.
3. Theo dõi trạng thái tác vụ và mở kết quả.
4. Mở một case để xem evidence.
5. Yêu cầu **AI điều tra** khi cần.
6. Bấm **Cách ly** với file cần chú ý, hoặc **Khôi phục** file đã cách ly.

### CLI

```powershell
# Quét nhanh một thư mục
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data scan --dir C:\path\to\folder --fast

# Quét một file với pipeline đầy đủ
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data scan --file C:\path\to\file.exe

# Theo dõi thư mục
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data watch --dir C:\path\to\folder --fast --duration 600

# Điều tra một file bằng Agent v5.2
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data investigate --file C:\path\to\file.exe

# Cách ly file của một case (cần duyệt bằng mã xác nhận và hộp xác nhận của Windows)
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data prevention quarantine --case <case_id>
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data prevention approve --request <request_id> --confirm <ma> --mode live
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data prevention rollback --request <request_id> --confirm <ma>

# Mở dashboard trực tiếp
.\.venv\Scripts\python.exe -m dacn --home .\dacn_data dashboard
```

Trên máy không có GPU, Qwen có thể hết timeout. Trong thử nghiệm VM 6 CPU không GPU được ghi trong TASK 13, Agent hết giờ khoảng 97–105 giây và hệ thống chuyển sang `INVESTIGATION_INCOMPLETE` / `MANUAL_REVIEW` thay vì tự đưa ra kết luận thành công.

## Giới hạn

- Hệ thống chủ yếu thực hiện **phân tích tĩnh**; không có sandbox phân tích động mức OS.
- File cần phân tích không được chạy bởi pipeline scan/investigate.
- Detector và Agent chỉ xử lý file tối đa **8 MiB**; file lớn hơn chỉ được định danh và ghi nhận trạng thái chưa phân tích.
- LightGBM score là raw score, không phải xác suất malware.
- Qwen 3.5 4B có thể cho kết quả khác nhau giữa các lần chạy và chưa chứng minh được giá trị phát hiện bổ sung so với detector/rule.
- Detector báo nhầm khoảng 1% file sạch (file .NET khoảng 2,5%). Chưa có bằng chứng AI lọc được báo nhầm (TASK 05C: AI bắt 0/50 lỗi của detector), nên người dùng vẫn phải xem trước khi cách ly.
- Đánh giá trên malware thật mới ở mức DEV (TASK 14, nhãn MalwareBazaar chưa xác minh độc lập); chưa có đánh giá confirmatory.
- Cách ly không chặn thời gian thực và không tự chạy: luôn cần người bấm. Phần dừng tiến trình chỉ được thử trên file lành tính, vì dự án không chạy malware.
- Job Object, timeout và giới hạn output giúp kiểm soát analyzer nhưng không phải sandbox bảo mật hoàn chỉnh.
- Giới hạn RAM 640 MiB được chọn từ các phép đo DEV/VM; Windows không bảo đảm mọi trường hợp chạm giới hạn đều phát notification theo cùng một cách.
- Human evaluation vẫn chưa hoàn tất.

## Tài liệu

- Tổng kết dự án: [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md)
- Contract kỹ thuật: [`docs/CONTRACTS.md`](docs/CONTRACTS.md)
- Kiến trúc dashboard: [`docs/ARCHITECTURE_TASK12.md`](docs/ARCHITECTURE_TASK12.md)
- API dashboard: [`docs/DASHBOARD_API_V1.md`](docs/DASHBOARD_API_V1.md)
- TASK 13 product commands: [`evaluation/task13/PRODUCT_COMMANDS.md`](evaluation/task13/PRODUCT_COMMANDS.md)
- TASK 13 report: [`evaluation/task13/REPORT.md`](evaluation/task13/REPORT.md)
- TASK 14 đánh giá detector: [`evaluation/task14_detector_eval/run_001/RESULTS.md`](evaluation/task14_detector_eval/run_001/RESULTS.md)
- TASK 16 EMBER2024: [`evaluation/task16/REPORT.md`](evaluation/task16/REPORT.md), kiểm thử VM [`evaluation/task16/VM_E2E.md`](evaluation/task16/VM_E2E.md)
- TASK 17 giao diện: [`evaluation/task17/UI_REPORT.md`](evaluation/task17/UI_REPORT.md)
- Cài đặt VM: [`evaluation/task13/VM_INSTALL.md`](evaluation/task13/VM_INSTALL.md)
- Lịch sử thay đổi: [`docs/CHANGELOG.md`](docs/CHANGELOG.md)
- Nhật ký khó khăn kỹ thuật: [`docs/CHALLENGES_TECHNICAL.md`](docs/CHALLENGES_TECHNICAL.md)
- Nhật ký khó khăn kiến trúc: [`docs/CHALLENGES_ARCHITECTURE.md`](docs/CHALLENGES_ARCHITECTURE.md)
