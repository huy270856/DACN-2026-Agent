# TASK 16 — Đổi detector sản phẩm từ EMBER2018 sang EMBER2024

Owner duyệt ngày 2026-12-13: chọn phương án (C) và mốc FPR 1% làm mặc định.

## Tóm tắt

- **Engineering: PASS** (đang chờ reviewer). Detector mặc định giờ là model chính thức `EMBER2024_PE`, dùng EMBER feature version 3 qua thrember (vendor nguyên văn, có pin SHA-256). Contract mới có version: `static-prediction-v2` và `pe-predict-input-v2`. Detector 2018 vẫn dùng được với `--detector ember2018`. Full suite xanh. E2E trên host PASS cho `scan --fast`, quét có Agent (inference Qwen thật), dashboard và cách ly/khôi phục.
- **Research: ngưỡng `threshold-2024-v2` = 0.6343** chọn trên tập test chính thức EMBER2024 (deterministic, độc lập với run_001). TPR ước tính trên run_001 là **DEV**, vì run_001 cũng là nơi chọn ngưỡng DEV trước đó. Chưa có đánh giá confirmatory nào trên dữ liệu thực tế của người dùng.

## 1. Thay đổi

| Phần | Nội dung |
|---|---|
| Extractor | `research/ember2024_detector/`: `features.py`, `pefile_warnings.txt` và LICENSE của thrember ở revision `0ef753e8`, chép nguyên văn. SHA khớp `evaluation/ember2024_poc/source_file_manifest.json`. Mỗi lần nạp đều kiểm SHA; D5 cũng pin cả hai file. `.gitattributes` đặt `-text` để giữ đúng byte khi checkout. |
| Vì sao không cài gói `thrember` | `__init__` của gói import cả `model.py` (polars, matplotlib, huggingface_hub) và đòi `lightgbm>=4.6`. Sản phẩm chỉ cần `features.py`. Đã kiểm: model 2024 cho điểm giống hệt trên lightgbm 4.5.0 của sản phẩm và 4.7.0 của POC. |
| Thư viện mới (`requirements.txt`) | `pefile==2024.8.26`, `signify==0.7.1` cùng `asn1crypto`, `oscrypto`, `certvalidator`, `mscerts`. Cùng version với POC và TASK 14. thrember chỉ parse Authenticode: không gọi `verify()`, không fetch qua mạng. |
| Adapter D5 | `research/ember2024_detector/d5_adapter.py`, cùng cấu trúc lệnh với adapter 2018. Fail closed: file không phải PE, pefile không parse được, vượt 8 MiB, hoặc vector sai số chiều/kiểu/không hữu hạn thì không chấm. Quy tắc nhận file giống `admit` của POC/TASK 14, nên điểm khớp run_001. |
| Contract | `static-prediction-v2` gồm `detector: ember2024`, feature v3, 2568 chiều, `extractor.parser`; và `pe-predict-input-v2` (`feature_version: 3`). D7 chỉ nhận cặp v1/v1 hoặc v2/v2. Tool version `0.2.0`, provider `dacn_lightgbm_ember2024`. Case cũ mang v1 vẫn đọc được. |
| Chọn detector | `dacn/investigation.py::detector_spec/active_detector`. Mặc định `ember2024`; đổi bằng `--detector` (CLI) hoặc `DACN_DETECTOR`. `FEATURE_RECORD_REPLAY` luôn dùng 2018. |
| Manifest | `research/ember2024_detector/artifacts/model_manifest.json`. Model nằm ngoài Git (`.gitignore`). Thiếu ngưỡng hoặc ngưỡng không hợp lệ thì detector không chạy. |
| Cài model | `python -m dacn.install_model [--detector …] <file>`. Bỏ `--detector` thì tự chọn theo SHA của file. `setup.cmd` kiểm model 2024 và kiểm `pefile`/`signify` import được dưới `-I`. |
| Cache | `scan-cache-v3`: khóa thêm tên detector và ngưỡng. |
| Hiển thị | Dashboard có thêm dòng "Bộ phát hiện" và "Lưu ý về báo nhầm". Phiếu điều tra v5 có câu ghi chú cố định (trusted code, không đưa vào prompt Agent). Báo cáo 05B hiện đúng parser (LIEF hoặc pefile). |

## 2. Ngưỡng

Model card, mã nguồn thrember và paper đều không công bố giá trị điểm cắt; chúng chỉ báo TPR tại FPR.

| Version | Giá trị | Chọn trên | Trạng thái |
|---|---|---|---|
| `threshold-2024-dev-v1` | 0.9 | TASK 14 run_001, 0 FP/134 benign (**DEV**) | Đã bị thay |
| **`threshold-2024-v2`** | **0.6343001279734934** | FPR 1% trên benign của tập test PE chính thức EMBER2024 | **Mặc định, LOCKED** |

- **Nguồn:** HF `joyce8/EMBER2024` revision `3d23efef7c0f0b702c5024400cfff4c3744a3832`, ba file:
  - `Win32_test.zip`: 2.593.425.203 B, sha `c05f6562…5dfdb`
  - `Win64_test.zip`: 1.176.459.716 B, sha `52a5a05c…ce10`
  - `Dot_Net_test.zip`: 220.481.493 B, sha `b74c4181…6299`

  Cả ba sha khớp LFS oid. Zip chỉ chứa JSONL feature và nhãn, không có binary. Lưu tại `D:\datasets\ember2024`, ngoài Git. Script đọc JSONL thẳng trong zip, không giải nén.
- **Phát hiện về dữ liệu:** JSONL chính thức liệt kê **mỗi file hai lần**, cùng sha và cùng nhãn, chỉ khác trường capa `caps`. Lần chạy đầu (script v1) đếm đôi nên mẫu số và khoảng tin cậy sai. Ngưỡng gần như không đổi vì hai bản luôn đi thành cặp. Script v2 khử trùng theo sha, và dừng nếu hai bản khác nhãn hoặc khác feature. Kết quả v1 không được dùng; chỉ v2 được ghi lại.
- **Sau khử trùng:** 539.940 file (269.940 benign, 270.000 malware), 0 dòng không nhãn. ROC AUC 0,99819; paper công bố 0,9969, chưa kiểm vì sao chênh.
- **Kết quả** ([threshold_v2_results.json](threshold_v2_results.json), quy tắc score ≥ t là malware):

| Mốc | t | TPR test (Wilson 95%) | FP test | FPR theo loại file (Win32 / Win64 / .NET) | run_001 (DEV): TPR, FP |
|---|---|---|---|---|---|
| **FPR 1% (chọn)** | 0,63430 | 0,9674 (0,9668–0,9681) | 2699/269.940 | 0,73% / 1,06% / **2,47%** | 0,910 (425/467), **5/134** |
| FPR 0,1% | 0,95575 | 0,8849 (0,8837–0,8861) | 269/269.940 | 0,05% / 0,14% / 0,30% | 0,734 (343/467), 0/134 |
| DEV 0.9 (cũ) | 0,9 | 0,922 | 614/269.940 | — | 0,803, 0/134 |

- **Kiểm thêm ngưỡng DEV 0.9:** 0 FP trên 24 benign của POC (13 file còn nguyên sha, chấm lại qua code sản phẩm thì điểm trùng khít POC). 0 FP trên 35 benign của 05D (18 file đã đổi sha do Windows cập nhật). Đây chỉ là kiểm tra sơ bộ, không phải ước lượng FPR.
- **Báo nhầm kỳ vọng khoảng 1% file sạch, riêng .NET khoảng 2,5%; run_001 (DEV) có 5/134 file sạch bị báo nhầm.** UI và phiếu điều tra đều ghi rõ điều này. **Chưa có bằng chứng Agent lọc được báo nhầm** (TASK 05C: Agent bắt 0/50 lỗi của detector).

## 3. Kiểm tra

| Loại | Kết quả |
|---|---|
| Unit test TASK 16 (`tests/test_task16_ember2024.py`) | 24 passed. Gồm: SHA của file vendor; file vendor bị sửa thì bị từ chối; file không phải PE hoặc không parse được; vượt kích thước; adapter chạy dưới `-I` trên file benign; sai feature version hoặc sai SHA model; contract v1/v2 không trộn được; chọn detector; ngưỡng thiếu hoặc không hợp lệ thì không chạy; `install_model`; D1–D9 thật ghi evidence v2; replay dùng 2018; ghi chú báo nhầm; manifest v2. |
| Full suite trước khi khóa v2 (ngưỡng DEV) | 2011 passed, 5 failed, 6 skipped. Cả 5 lỗi là test gắn cứng giá trị 2018 (2381 chiều, 0,8322, cache v2). Đã cho các test đó chạy với `ember2018` hoặc cập nhật lên v3. |
| **Full suite cuối** ([full_suite_v2.txt](full_suite_v2.txt), sha `ac607d27…c245`) | **2018 passed, 0 failed, 6 skipped** (đều là skip có sẵn), 103 subtests. Ba lỗi pefile cũ của `ember2024_poc` giờ PASS vì đã cài pefile. |
| E2E `scan --fast` notepad | rc 0. Payload `static-prediction-v2`, detector `ember2024`, điểm 0,0344 < 0,9 (lúc đó còn ngưỡng DEV). PASS |
| E2E `scan` đầy đủ có Agent, notepad (**inference Qwen thật**, `qwen3.5:4b`) | rc 0, 80 s, `FULL_V5`, `COMPLETED`, benign, điểm 0,0344 < ngưỡng 0,6343. Kết luận cuối MONITOR, `failure` None. Phiếu có câu ghi chú báo nhầm ([e2e_raw/01](e2e_raw/01_scan_full_agent_report.md)). PASS |
| E2E dashboard | Danh sách và chi tiết hiện "Bộ phát hiện: EMBER2024", "Lưu ý về báo nhầm" và ngưỡng 0,6343. Báo cáo HTML trả 200 và có ghi chú. Bấm "Nhờ AI điều tra" trên PING.EXE sau `scan --fast` qua Playwright: job chạy xong sau 73 s, inference Qwen thật, `failure` None ([e2e_raw/02](e2e_raw/02_dashboard_ai_report.md)). PASS |
| E2E cách ly (CLI, bản sao lành tính của PING.EXE) | `approve` thiếu `--mode live` thì bị từ chối (rc 6). Với `--mode live`: `QUARANTINED_VERIFIED`, tiến trình `TERMINATED`, file gốc biến mất, bản cách ly bị `Everyone:(DENY)(X)`, receipt `IN_NODE_C`. `rollback`: `RESTORED_VERIFIED`, SHA trùng bản gốc, chạy lại exit 0 ([e2e_raw/03_*](e2e_raw/)). PASS |

Quan sát, không sửa vì thuộc trình bày hoặc nghiên cứu, không phải lỗi detector: trong lượt AI ở dashboard, Agent đề xuất chặn PING.EXE (một file sạch), và policy hạ xuống "Cần người xem lại". Đây vẫn là hành vi của model 4B đã ghi ở TASK 11/15. Dashboard không bấm nút quét trực tiếp, vì việc chọn file đi qua hộp thoại native; luồng quét được kiểm bằng CLI cùng worker.

## 4. Các điểm đã kiểm, không sửa

- `TS_MAX = 2019-01-01` trong `structure_rules.py` chỉ dùng ở `pe-structure-rules-v1` (bản gốc, đã đóng băng). Từ v1.1 đến v1.4 (bản đang dùng), `HDR_TIMESTAMP_UNUSUAL` chỉ báo khi timestamp bằng 0 hoặc lớn hơn thời điểm phân tích. Vì vậy file hiện đại không bị gắn cờ, và không cần v1.5.
- Luật cấu trúc và các analyzer bằng chứng vẫn dùng LIEF; chỉ detector đổi sang pefile.
- Kết quả đóng băng (TASK 05–14) giữ nguyên detector 2018, không chấm lại.

## 5. Giới hạn

- Score thô, không phải xác suất. Theo tác giả, model là baseline chưa tinh chỉnh.
- Ngưỡng chọn trên tập test chính thức (VirusTotal, tháng 9–12/2024). Phân bố file trên máy người dùng có thể khác: run_001 cho thấy 5/134 báo nhầm, cao hơn 1% nhiều, nhưng 134 file là quá ít để ước lượng.
- Nhãn malware của run_001 lấy từ MalwareBazaar, chưa xác minh độc lập (TASK 14).

## 6. Interpreter (review L1)

- **Full suite** (`full_suite_dev.txt`, `full_suite_v2.txt`) chạy bằng **Python 3.12 hệ thống** (`C:\Users\<user>\AppData\Local\Programs\Python\Python312\python.exe`), vì `.venv` không có pytest. Tôi đã cài cùng các version `pefile`/`signify`/`asn1crypto`/`oscrypto`/`certvalidator`/`mscerts` vào Python hệ thống; `lightgbm` 4.5.0 và `numpy` 2.5.4 trùng với `requirements.txt`.
- **E2E ở mục 3** (`scan --fast`, `scan` có Agent, dashboard, cách ly) cũng chạy bằng Python hệ thống. Adapter D5 chạy bằng `sys.executable` của tiến trình `dacn` (với `-I`), tức cũng là Python hệ thống.
- **`.venv` của sản phẩm** (Python 3.12, bản `setup.cmd` tạo ra): đã cài các dependency mới với đúng version ghim, `pip check` sạch.
  - Lệnh kiểm của `setup.cmd`, `.venv\Scripts\python.exe -I -c "import jsonschema, numpy, lightgbm, lief, pefile, signify"`, chạy OK (`lightgbm` 4.5.0, `pefile` 2024.8.26).
  - `load_model_manifest()` trả về `threshold-2024-v2`.
  - Chạy lại `scan --fast` notepad bằng `.venv` (adapter chạy bằng python của `.venv` với `-I`): `COMPLETED`, benign, `NO_ALERT`. Evidence ghi `static-prediction-v2`, `ember2024`, điểm 0,0344, ngưỡng 0,6343. PASS.
- Chưa chạy lại quét có Agent và dashboard bằng `.venv`. Hai luồng này dùng cùng adapter và detector với `scan --fast`.
- L2–L4 của review: chỉ ghi lại, không sửa, theo chỉ đạo của Planner. Nội dung chi tiết nằm trong biên bản review.
