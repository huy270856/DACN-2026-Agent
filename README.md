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

Người dùng thao tác qua dashboard chạy cục bộ trên máy: chọn file hoặc thư mục để quét, theo dõi thư mục, xem kết quả, xem bằng chứng, hỏi trợ lý AI về file bằng tiếng Việt và cách ly file đáng ngờ (luôn có người xác nhận). Thành phần AI dùng Qwen 3.5 chạy local qua Ollama: tự chọn công cụ để xem thêm, đọc bằng chứng và trả lời có trích dẫn. AI không quyết định kết quả quét, không tự chọn file, không tự sửa evidence và không tự phê duyệt hành động.

Mọi analyzer đều đi qua lớp kiểm soát D1–D9: allowlist mặc định từ chối, kiểm định danh file, giới hạn tài nguyên, kiểm kết quả và commit vào Node C. Điểm LightGBM được hiển thị dưới dạng raw score, không được diễn giải như xác suất.

## Kiến trúc

```mermaid
flowchart LR
  UI[Dashboard local\nTổng quan / Quét / Kết quả / Nhật ký] --> CMD[User command API\n127.0.0.1]
  CMD --> S[Scan / Watch]
  S --> NB[Node B\nSHA-256, PE header, format]
  NB --> NC[(Node C\nCaseState + evidence)]

  NC --> G{"File PE ≤ 16 MiB?"}
  G -->|Không| TL[Chưa phân tích\nchỉ giữ định danh]
  G -->|Có| D[D1–D9 + T0\nexecution control]

  D --> ML[LightGBM EMBER2024]
  D --> TOOLS[6 công cụ tĩnh]
  ML --> P{Chế độ}
  TOOLS --> P

  P -->|FAST| TRIAGE[triage-policy-v1.1]
  P -->|FULL / yêu cầu AI| AI[Agent v5.2\nQwen 3.5 4B]
  AI --> POLICY[action-policy-v2.1]

  NC --> CHAT[Trợ lý AI - nghiên cứu\nQwen 3.5 9B hoặc 4B]
  CHAT -->|chọn công cụ| D
  D --> CODE[Đọc mã tĩnh\nREA + Ghidra]
  CHAT --> UI

  TRIAGE --> R[(Scan record / report)]
  POLICY --> R
  R --> UI
  NC --> UI

  UI -. người dùng bấm Cách ly .-> Q[D8 duyệt + xác nhận Windows]
  Q --> QZ[Dừng tiến trình, chuyển file\nvào thư mục cách ly, chặn chạy]
  QZ -. Khôi phục .-> UI
```

Chi tiết contract và các boundary kỹ thuật nằm trong [`docs/CONTRACTS.md`](docs/CONTRACTS.md) và [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md).

## Tuần này (TASK 18 → 28)

- **TASK 18, 20, 24 – hoàn thiện sản phẩm.** Xóa được kết quả quét. File cách ly được mã hóa khi lưu, tự xóa sau 30 ngày (đổi được). Quét được file tới 16 MiB; chưa mở 32 MiB vì 9/94 file cỡ 16–32 MiB làm detector chạm giới hạn RAM.
- **TASK 22 – "Xem sâu".** Đọc mã bên trong file bằng REA và Ghidra, chỉ phân tích tĩnh, không chạy file.
- **TASK 19, 23 – thử cho AI kết luận mã độc, không đạt.** Thêm bằng chứng từ capa và YARA thì Qwen 4B bắt 38/60 malware nhưng báo nhầm 15/60 file sạch. Fine-tune Qwen 4B thì bắt 312/339 malware, ngang LightGBM (311/339), nhưng báo nhầm 38/457 file sạch so với 5/457. Vì vậy kết quả quét vẫn do LightGBM quyết định.
- **TASK 25 → 27 – tìm vai trò khác cho AI.** Trợ lý hiểu câu lệnh tiếng Việt không hơn luật viết tay (45% so với 53% trên 60 tình huống giả lập). Khi hỏi đáp về một file, Agent tự chọn được công cụ, nhưng bản tốt nhất (9B) chỉ hữu ích ở 11/17 câu và gây hiểu sai ở 6/24 câu, vượt mức cho phép là 2. Phần dùng được đã vào sản phẩm: thẻ "Giải thích dễ hiểu về file này", do code viết từ bằng chứng.
- **TASK 28 – trợ lý AI trên dashboard.** Hỏi bằng tiếng Việt về một file đã quét; Agent tự chọn công cụ, trả lời kèm căn cứ và nói rõ điều chưa biết. Đây là tính năng nghiên cứu, tắt mặc định, câu trả lời có thể sai. Đang làm tiếp: giữ nhiều chi tiết kỹ thuật hơn khi đưa mã cho AI đọc, và chuẩn bị dữ liệu để fine-tune.

Các số của phần AI là kết quả DEV trên mẫu nhỏ; câu trả lời hỏi đáp do một LLM khác chấm, chưa có người chấm độc lập. Chi tiết: [`TASK 22`](evaluation/task22/REPORT.md), [`TASK 24`](evaluation/task24/REPORT.md), [`TASK 25`](evaluation/task25/REPORT.md), [`TASK 26`](evaluation/task26/REPORT.md), [`TASK 27`](evaluation/task27/REPORT.md), [`TASK 28`](evaluation/task28/PLAN.md). Báo cáo TASK 19 và 23 nằm ở nhánh `feat/task19-ai-evidence` và `feat/task23-finetune`. Các tuần trước: [`docs/CHANGELOG.md`](docs/CHANGELOG.md).

## Chức năng chính

- **Quét file hoặc thư mục** từ giao diện. Folder scan chỉ xét `.exe` và `.dll`, không đệ quy.
- **FAST scan**: Node B + LightGBM + các công cụ tĩnh, không gọi AI.
- **FULL scan / AI investigation**: Agent v5.2 đọc evidence và tạo báo cáo điều tra khi được yêu cầu.
- **Theo dõi thư mục (watch)**: nhận file mới hoặc thay đổi và đưa vào hàng đợi quét; trạng thái tác vụ được lưu cục bộ.
- **Giải thích dễ hiểu về file**: thẻ do code viết, nói file tự khai là gì, ai ký, có thể làm gì và điều chưa biết. Không cần AI.
- **Trợ lý AI (nghiên cứu)**: hỏi đáp nhiều lượt về một file đã quét, có hiện công cụ đang chạy và căn cứ của từng câu. Phải tự bật trong trang chi tiết file.
- **Xem sâu**: đọc mã giả của các hàm đáng chú ý bằng REA và Ghidra, với file tới 8 MiB.
- **Dashboard local**: xem danh sách file, chi tiết case, bằng chứng, báo cáo AI và nhật ký hoạt động.
- **Giới hạn file 16 MiB**: file lớn hơn vẫn được băm và tạo case nhưng không chạy detector/Agent. Xem sâu và cách ly chỉ nhận file tới 8 MiB.
- **Giới hạn tài nguyên analyzer**: các tiến trình phân tích chạy trong Windows Job Object với giới hạn RAM 640 MiB (riêng phần đọc mã bằng Ghidra là 6 GiB).
- **Cách ly / khôi phục / xóa hẳn**: dừng tiến trình chạy từ file, chuyển file vào thư mục cách ly (đã mã hóa) và chặn chạy; tự xóa sau 30 ngày khi dashboard đang mở. Mỗi lần cách ly hoặc khôi phục đều cần mã xác nhận và hộp xác nhận của Windows, kết quả được ghi vào case.

Luồng MOCK và `LAB_REAL` cũ vẫn còn trong code nhưng không còn hiện trên giao diện.

## Demo

![Trang tổng quan](docs/img/task17/tong-quan.png)

![Chi tiết một file cần chú ý](docs/img/task17/chi-tiet.png)

![Trợ lý AI trả lời về một file](docs/img/task28/tro-ly-ai.png)

Hai ảnh đầu chụp giao diện TASK 17, ảnh cuối là trợ lý AI của TASK 28. Tất cả đều chụp với file lành tính.

Kịch bản demo cũ của dashboard nằm ở [`evaluation/task12/DEMO_SCRIPT.md`](evaluation/task12/DEMO_SCRIPT.md). Các lệnh và contract sản phẩm mới hơn nằm ở [`evaluation/task13/PRODUCT_COMMANDS.md`](evaluation/task13/PRODUCT_COMMANDS.md).

## Một file đi qua hệ thống thế nào

File được chọn trực tiếp từ giao diện hoặc xuất hiện trong thư mục đang được theo dõi. Node B định danh file, tính SHA-256, đọc PE header và tạo dữ liệu đầu vào cho Node C. File không được thực thi trong quá trình phân tích.

Nếu file hợp lệ và không vượt quá 16 MiB, hệ thống chạy LightGBM cùng sáu nhóm công cụ tĩnh: cấu trúc PE, imports, strings, chữ ký Authenticode/catalog, version information và thông tin vị trí/MOTW. Mọi tool call đều đi qua lớp D1–D9 trước khi kết quả được commit vào case.

Ở chế độ **FAST**, `triage-policy-v1.1` tạo trạng thái quét từ detector và evidence mà không gọi AI. Ở chế độ **FULL**, hoặc khi người dùng bấm **Nhờ AI điều tra**, Agent v5.2 đọc evidence theo từng nhóm, chạy nhiều lượt đánh giá và chuyển kết quả sang `action-policy-v2.1` để tạo đề xuất cuối cùng.

Sau khi quét, người dùng có thể bật **Trợ lý AI** trong trang chi tiết và hỏi về file. Agent xem bằng chứng đã có, nếu thiếu thì chọn thêm công cụ (tìm chuỗi, xem import, đọc mã bằng Ghidra...) rồi mới trả lời. Code kiểm lại từng câu AI viết, gắn căn cứ và tự viết phần kết quả quét và khuyến nghị. Câu trả lời của AI không làm đổi kết quả quét.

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
- TASK 19: cho Qwen 4B đọc thêm kết quả capa và YARA, bắt 38/60 malware nhưng báo nhầm 15/60 file sạch.
- TASK 23: Qwen 4B sau fine-tune bắt 312/339 (92,0%), báo nhầm 38/457 (8,3%); LightGBM trên cùng tập là 311/339 và 5/457 (1,1%).
- TASK 26 và 27: hỏi đáp về file không đạt ngưỡng đặt trước (`FAIL`). TASK 28 xây tiếp ở dạng nghiên cứu, kết quả nghiên cứu là `PARTIAL`.
- Human grading 11H: `NOT_RUN`.

Vì vậy, Qwen 3.5 được giữ ở vai trò **điều tra thêm và giải thích file cho người dùng**, không thay thế detector hay rule engine.

Mốc kiểm thử gần nhất (TASK 28, `python -m pytest -q tests`) là **2567 passed, 0 failed, 5 skipped**. Đây là unit/integration test, không phải kết quả đánh giá malware.

## Cài đặt

### Yêu cầu

- Windows
- Python **3.12**
- Git
- Ollama
- Model `qwen3.5:4b`; thêm `qwen3.5:9b` nếu dùng trợ lý AI (đã thử với GPU 8 GB)
- File model `EMBER2024_PE.model` (model chính thức EMBER2024, lưu ngoài Git)

Clone nhánh hiện tại:

```powershell
git clone https://github.com/huy270856/DACN-2026-Agent.git
cd DACN-2026-Agent
```

Cài Qwen local:

```powershell
ollama pull qwen3.5:4b
ollama pull qwen3.5:9b   # cho trợ lý AI
```

Cài môi trường và model LightGBM:

```powershell
.\setup.cmd C:\duong\dan\EMBER2024_PE.model
```

`setup.cmd` tạo `.venv`, cài dependency, kiểm SHA-256 của model và chạy self-test. Model không nằm trong Git; `setup.cmd` nhận diện detector theo SHA-256 của file.

Xem sâu và phần đọc mã của trợ lý AI cần thêm Node, REA, Ghidra và JDK (tùy chọn, cài ngoài Git). Xem cách khai báo bằng `.\.venv\Scripts\python.exe -m dacn.install_rea --help`. Không có thì các phần còn lại vẫn chạy.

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
5. Bật **Trợ lý AI (nghiên cứu)** để hỏi về file, hoặc yêu cầu **AI điều tra** khi cần.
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
- Detector và Agent chỉ xử lý file tối đa **16 MiB**, Xem sâu và cách ly tối đa **8 MiB**; file lớn hơn chỉ được định danh và ghi nhận trạng thái chưa phân tích.
- LightGBM score là raw score, không phải xác suất malware.
- Trợ lý AI có thể trả lời sai, thiếu hoặc lạc đề. Mới thử trên ít file lành tính, chưa thử trên malware thật. Mỗi câu thường mất 10–90 giây.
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
- TASK 22 Xem sâu: [`evaluation/task22/REPORT.md`](evaluation/task22/REPORT.md)
- TASK 24 giới hạn kích thước file: [`evaluation/task24/REPORT.md`](evaluation/task24/REPORT.md)
- TASK 28 trợ lý AI: [`evaluation/task28/PLAN.md`](evaluation/task28/PLAN.md)
- Cài đặt VM: [`evaluation/task13/VM_INSTALL.md`](evaluation/task13/VM_INSTALL.md)
- Lịch sử thay đổi: [`docs/CHANGELOG.md`](docs/CHANGELOG.md)
- Nhật ký khó khăn kỹ thuật: [`docs/CHALLENGES_TECHNICAL.md`](docs/CHALLENGES_TECHNICAL.md)
- Nhật ký khó khăn kiến trúc: [`docs/CHALLENGES_ARCHITECTURE.md`](docs/CHALLENGES_ARCHITECTURE.md)
