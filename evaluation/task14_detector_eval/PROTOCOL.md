# TASK 14 — PROTOCOL `task14-v1.1`: EMBER2018 vs EMBER2024 trên PE mới

Owner duyệt hướng 2026-12-11. File này được commit **trước khi có dữ liệu thật**. Không sửa sau khi
đã xem kết quả; nếu buộc phải đổi thì tạo `PROTOCOL_v2.md` (ghi lý do, ngày) và giữ nguyên file này.

Lịch sử (đều trước khi có dữ liệu thật):
- `task14-v1`: commit 388b414.
- `task14-v1.1` (2026-12-12): sửa theo review độc lập, gồm F1/F2 và L1–L7. Phiên bản này bắt buộc
  target_sha256, `--plan` và 2 report; analyze chỉ nhận zip; thêm `BENIGN_IN_MALWAREBAZAAR`; sửa cách đếm
  của select_samples; thêm quy tắc chạy lần đầu và đóng băng tham số.

## 1. Câu hỏi

Dữ liệu gồm PE Windows mới (malware có first_seen ≥ 2025-01-01, tức sau cửa sổ EMBER2024
24/09/2023–14/12/2024) và PE lành tính tải từ trang của hãng. Hai câu hỏi:

- EMBER2018 (model đang dùng, ngưỡng khóa) bắt được bao nhiêu malware, báo nhầm bao nhiêu benign?
- EMBER2024 (bản pretrained chính thức) có phân tách hai nhóm tốt hơn EMBER2018 không?

Không train lại, không đổi ngưỡng sản phẩm. EMBER2024 không có ngưỡng hay verdict sản phẩm.

## 2. Loại bằng chứng

RAW_PE_E2E, chỉ phân tích tĩnh (không chạy mẫu), thực hiện trong VM VirtualBox offline. Nhãn malware
lấy từ MalwareBazaar (signature, first_seen), **chưa xác minh độc lập**. **DEV/diagnostic, không phải
confirmatory.** Kết quả chỉ áp dụng cho tập mẫu này.

## 3. Đóng băng trước khi chạy

- **Không đổi tham số mặc định** của cả ba script. Nếu buộc phải đổi thì tạo protocol version mới
  trước khi chạy. analyze.py so tham số thực tế (lấy từ 2 report) với mặc định, và đánh dấu mọi khác biệt
  là **LỆCH PROTOCOL** trong `results.json` lẫn `RESULTS.md`.
- `select_samples.py` và `build_corpus.py` phải dùng **cùng bộ CSV MalwareBazaar**. Nếu khác thì bị
  đánh dấu LỆCH PROTOCOL.
- **Benign được đóng băng bằng chính `corpus.json`.** sha256 của file này nằm trong
  `selection_report.json` (`corpus_sha256`) và trong `authorization.draft.json`. Owner ghi lại giá trị
  này **trước khi chạy runner**.
- **Lần chạy hoàn chỉnh ĐẦU TIÊN là kết quả chính.** Nếu có chạy lại (vì bất kỳ lý do gì) thì báo cả
  hai lần, không được chọn lần nào đẹp hơn. Mỗi lần chạy ghi vào thư mục mới.

## 4. Chọn mẫu malware trước khi tải (`select_samples.py`, chạy trong VM)

Đầu vào là CSV dump của MalwareBazaar, một hoặc nhiều file, đọc theo kiểu streaming. Dòng bắt đầu bằng
`#` là comment; dòng comment chứa `sha256_hash` và `first_seen_utc` là header. Mặc định:
`--min-first-seen 2025-01-01 --per-family 10 --max-total 600`.

1. Lọc từng dòng. Mỗi dòng rơi vào đúng một nhóm, nên luôn có
   `rows_read = tổng excluded + số SHA hợp lệ`. Các lý do loại:
   - `BAD_ROW`: dòng hỏng;
   - `WRONG_TYPE`: `file_type_guess` ∉ {exe, dll};
   - `TOO_OLD`: first_seen < min;
   - `DUAL_USE`: family thuộc danh sách ở mục 7.

   `signature` rỗng hoặc `n/a` → family `UNATTRIBUTED`, áp cap như mọi family.

   Với SHA hợp lệ:
   - nếu bất kỳ dòng nào khác (kể cả dòng bị loại) mang cùng SHA nhưng metadata khác (family, ngày,
     loại file) → loại SHA đó, mọi dòng hợp lệ của nó tính là `METADATA_CONFLICT`;
   - nếu không có mâu thuẫn, các dòng lặp lại tính là `DUPLICATE_ROW`.
2. Trong mỗi family: sắp sha256 tăng dần, lấy tối đa `per-family`.
3. Sắp các family theo `sha256(tên family, UTF-8)` để tránh thiên lệch theo bảng chữ cái.
4. Chọn vòng tròn: mỗi vòng lấy 1 mẫu từ mỗi family còn mẫu, lặp tới khi đủ `max-total` hoặc hết.

Output:
- `to_download.txt`: SHA256 theo thứ tự chọn;
- `selection_plan.csv`;
- `plan_report.json`: số dòng đọc, số loại theo lý do, số family, phân bố tháng first_seen, sha256 của
  từng CSV input và của 2 file output.

**Owner tải đúng các SHA256 trong danh sách**, không thêm, không thay. Mẫu không tải được (bị gỡ, lỗi)
vẫn nằm trong mẫu số, tính là `UNAVAILABLE`; **không chọn mẫu thay thế**. Script không tải gì.

## 5. Dựng corpus (`build_corpus.py`, chạy trong VM, stdlib, chỉ đọc bytes)

Tham số mặc định: `--min-first-seen 2025-01-01 --cap 20 --max-bytes 67108864`. `--bazaar-csv` dùng
đúng bộ CSV đã đưa vào select_samples.

- Duyệt đệ quy `--malware-dir` và `--benign-dir`, bỏ qua symlink, junction và reparse point. Các mục
  bị bỏ này được ghi riêng ở `walk_skipped_entries`, không tính là file. Thư mục gốc nằm dưới link thì
  bị từ chối. Benign: mỗi thư mục con cấp 1 là một product; file nằm thẳng ở gốc benign-dir bị loại.
- Thứ tự loại (mỗi file một lý do; luôn có `files_seen = tổng excluded + số đã chọn`, xem
  `accounting_ok`):
  1. `BENIGN_FILE_OUTSIDE_PRODUCT_DIR`
  2. `TOO_LARGE` (> max-bytes, không đọc), `UNREADABLE`
  3. `LABEL_CONFLICT`: SHA có ở cả malware lẫn benign, loại mọi bản ở cả hai bên
  4. `NOT_PE` (header hỏng: MZ, e_lfanew, `PE\0\0`, optional magic 0x10b/0x20b, data directory)
     hoặc `UNSUPPORTED_MACHINE` (Machine ∉ {0x14c, 0x8664})
  5. Chỉ với malware, lần lượt:
     - `METADATA_CONFLICT`
     - `NO_METADATA` (SHA không có trong CSV)
     - `WRONG_TYPE` (không phải exe/dll)
     - `TOO_OLD` (first_seen < min)
  6. Chỉ với benign: `BENIGN_IN_MALWAREBAZAAR`, khi SHA của file benign có trong CSV MalwareBazaar
  7. `DUPLICATE_SHA`: trùng trong cùng nhãn thì giữ 1; benign trùng giữa các product thì giữ ở product
     có tên nhỏ nhất
  8. `OVER_CAP`
- `is_dotnet` = data directory 14 (CLR) có RVA ≠ 0 và size ≠ 0.
- Malware: family = signature (`n/a` → `UNATTRIBUTED`). `dual_use` xác định theo mục 7; mẫu dual-use
  vẫn vào corpus nhưng được báo riêng.
- Cap: mỗi group (family hoặc product) tối đa `cap` file, chọn tất định theo sha256 tăng dần.
- `sample_id` S0001…: malware trước rồi tới benign, mỗi phần sắp theo (group, sha256). Tối đa 5000 mẫu
  và `corpus.json` ≤ 2 MiB; nếu vượt thì dừng, không ghi gì.
- Output:
  - `corpus.json` (schema `static-corpus-v1` của runner);
  - `labels_export.csv` (không có path, không có tên file);
  - `selection_report.json`: có `corpus_sha256`, `labels_export_sha256`, tham số, sha256 các CSV;
  - `authorization.draft.json`: luôn `NOT_GRANTED`. Owner tự sửa `status`, `owner_acknowledged`,
    `authorized_by`, `issued_utc`. **`export_target_sha256` phải giữ là `true`.**
- Màn hình chỉ in số đếm hoặc mã lỗi, không in path hay traceback.

Sau đó Owner chạy runner và export của kit Codex trong VM, rồi verify zip bằng `export.py` trusted trên
host. **Mang về host đúng 5 file**, đều chỉ chứa dữ liệu, không có path:
1. zip export;
2. `labels_export.csv`;
3. `selection_report.json`;
4. `selection_plan.csv`;
5. `plan_report.json`.

Không mang mẫu, `corpus.json` hay CSV MalwareBazaar.

## 6. Metric (`analyze.py`, chạy trên host)

Đầu vào bắt buộc: `--results` (chỉ nhận zip export), `--labels`, `--selection-report`, `--plan`,
`--plan-report`.

Các trường hợp **FAIL cứng** (không ghi output):
- zip sai member, vượt giới hạn kích thước, checksum sai, hoặc `models` khác 2 hash model của kit;
- tập sample_id của labels và kết quả không trùng khít;
- dòng có score mà `target_sha256` null (nghĩa là export_target_sha256=false);
- `target_sha256` khác sha256 trong labels;
- sha256 của labels khác `labels_export_sha256` trong selection_report;
- số mẫu theo nhãn khác `totals` trong selection_report;
- sha256 của plan khác `selection_plan_sha256` trong plan_report.

Định nghĩa nhóm và metric:
- **Nhóm chính:** MALICIOUS và không dual-use (gồm cả `UNATTRIBUTED`), và phải có trong danh sách chọn.
  Malware không dual-use nằm ngoài danh sách được báo riêng. Benign = BENIGN.
- **M1** (chính): EMBER2018 ở ngưỡng khóa `0.8321860386013389`, score ≥ ngưỡng là malicious. Báo TPR
  và FPR kèm khoảng tin cậy Wilson 95%.
  - **ITT** (bản chính): malware có status ≠ OK tính là bỏ sót; benign có status ≠ OK không tính là
    báo nhầm.
  - Báo thêm bản chỉ tính mẫu OK, và TPR trên toàn danh sách chọn (UNAVAILABLE = bỏ sót).
- **M2:** ROC-AUC của từng model trên các mẫu có status OK (OK nghĩa là có score ở cả hai model). Báo
  hiệu AUC(2024) − AUC(2018) kèm CI 95% bằng paired bootstrap:
  - 2000 lần, seed 20261211;
  - lấy lại mẫu có hoàn lại, riêng trong malware và riêng trong benign;
  - dùng cùng chỉ số mẫu cho cả hai model;
  - CI theo percentile 2.5 và 97.5.
- **M3:** với mỗi model, ngưỡng t là mức thấp nhất sao cho FPR trên benign OK ≤ 1% (và ≤ 5%), tức cho
  phép tối đa ⌊n_benign × p⌋ báo nhầm. Báo TPR tại t. Cùng quy tắc cho cả hai model; hiệu TPR kèm CI
  paired bootstrap, trong đó ngưỡng được tính lại ở từng lần bootstrap. **Đây là ngưỡng hậu nghiệm để
  so sánh, không phải ngưỡng sản phẩm.** Với n_benign < 100, FPR ≤ 1% nghĩa là 0 báo nhầm.
- **Nhóm con** (chỉ mô tả, không kiểm định): is_dotnet, machine, mỗi family có ≥ 10 mẫu, dual-use,
  UNATTRIBUTED, size > 8 MiB.
- **Mẫu số đầy đủ:** đếm status theo nhãn (nhóm chính, dual-use, benign, ngoài danh sách) và UNAVAILABLE.
- **Output:** `results.json` và `RESULTS.md`. Cả hai ghi tham số thực tế, `corpus_sha256`, sha256 các CSV
  và sha256 của mọi file input, cùng danh sách LỆCH PROTOCOL (nếu có).

## 7. Danh sách dual-use (cố định, so khớp nguyên tên, không phân biệt hoa thường)

ConnectWise, ScreenConnect, AnyDesk, TeamViewer, NetSupport, Atera, AteraAgent, SimpleHelp,
RemoteUtilities, CoinMiner, XMRig, NiceHash.

## 8. Xử lý lỗi và ràng buộc

- Không chạy lại riêng các mẫu lỗi để cải thiện số. Mọi status ≠ OK vẫn nằm trong mẫu số.
- Không sửa kết quả hay file input đã đóng băng. Chạy lại thì ghi vào thư mục mới và báo theo mục 3.
- Không thực thi mẫu. Script chỉ đọc bytes, không gọi subprocess hay shell, không dùng mạng.
- Mẫu, `corpus.json` (có path) và CSV MalwareBazaar không được commit hay gửi ra dịch vụ ngoài.
- Raw score của LightGBM không phải xác suất đã hiệu chỉnh.
