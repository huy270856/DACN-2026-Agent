# TASK 14 — PROTOCOL `task14-v1`: EMBER2018 vs EMBER2024 trên PE mới

Owner duyệt hướng 2026-12-11. File này được commit **trước khi có dữ liệu thật**. Không sửa sau khi
đã xem kết quả; nếu buộc phải đổi thì tạo `PROTOCOL_v2.md` (ghi lý do, ngày) và giữ nguyên file này.

## 1. Câu hỏi

Trên PE Windows mới (malware first_seen ≥ 2025-01-01, tức sau cửa sổ EMBER2024
24/09/2023–14/12/2024) và PE lành tính tải từ hãng:

- EMBER2018 (đang dùng, ngưỡng khóa) bắt được bao nhiêu malware, báo nhầm bao nhiêu benign?
- EMBER2024 (pretrained chính thức) có phân tách tốt hơn EMBER2018 không?

Không train lại, không đổi ngưỡng sản phẩm. EMBER2024 không có ngưỡng/verdict sản phẩm.

## 2. Loại bằng chứng

RAW_PE_E2E, chỉ phân tích tĩnh (không chạy mẫu), trong VM VirtualBox offline. Nhãn malware lấy từ
MalwareBazaar (signature, first_seen), **chưa xác minh độc lập**. **DEV/diagnostic, không phải
confirmatory.** Kết quả chỉ áp dụng cho tập mẫu này.

## 3. Chọn mẫu malware trước khi tải (`select_samples.py`, chạy trong VM)

Đầu vào: CSV dump của MalwareBazaar (một hoặc nhiều file, đọc streaming; dòng bắt đầu bằng `#`
là comment, dòng comment chứa `sha256_hash` và `first_seen_utc` là header). Mặc định:
`--min-first-seen 2025-01-01 --per-family 10 --max-total 600`.

1. Lọc dòng: `file_type_guess` ∈ {exe, dll}; ngày `first_seen` ≥ min; bỏ family dual-use (mục 6).
   `signature` rỗng hoặc `n/a` → family `UNATTRIBUTED`, áp cap như mọi family. Dòng hỏng → `BAD_ROW`.
   SHA256 lặp với metadata giống nhau → giữ 1 (`DUPLICATE_ROW`); khác nhau ở bất kỳ dòng nào → loại SHA đó
   (`METADATA_CONFLICT_SHA`).
2. Trong mỗi family: sắp sha256 tăng dần, lấy tối đa `per-family`.
3. Sắp family theo `sha256(tên family, UTF-8)` (tránh thiên lệch theo bảng chữ cái).
4. Chọn vòng tròn: mỗi vòng lấy 1 mẫu từ mỗi family còn mẫu, tới khi đủ `max-total` hoặc hết.

Output: `to_download.txt` (thứ tự chọn), `selection_plan.csv`, `plan_report.json` (số dòng đọc, số loại
theo lý do, số family, phân bố tháng first_seen, sha256 của từng CSV input và của 2 file output).

**Owner tải đúng các SHA256 trong danh sách**, không thêm, không thay. Mẫu không tải được (bị gỡ, lỗi)
vẫn nằm trong mẫu số, tính là `UNAVAILABLE`; **không chọn mẫu thay thế**. Script không tải gì.

## 4. Dựng corpus (`build_corpus.py`, chạy trong VM, stdlib, chỉ đọc bytes)

Tham số mặc định: `--min-first-seen 2025-01-01 --cap 20 --max-bytes 67108864`.

- Duyệt đệ quy `--malware-dir` và `--benign-dir`; bỏ symlink/reparse point (`REPARSE_OR_SYMLINK`).
  Benign: mỗi thư mục con cấp 1 là một product; file nằm thẳng ở gốc benign-dir bị loại.
- Thứ tự loại: `TOO_LARGE` (> max-bytes, không đọc) → `LABEL_CONFLICT` (SHA có ở cả malware lẫn benign:
  loại mọi bản ở cả hai bên) → `NOT_PE` (header hỏng: MZ, e_lfanew, `PE\0\0`, optional magic
  0x10b/0x20b, data directory) / `UNSUPPORTED_MACHINE` (Machine ∉ {0x14c, 0x8664}) → (chỉ malware)
  `METADATA_CONFLICT` → `NO_METADATA` (SHA không có trong CSV) → `WRONG_TYPE` (không phải exe/dll) →
  `TOO_OLD` (first_seen < min) → `DUPLICATE_SHA` (trùng trong cùng nhãn: giữ 1; benign trùng giữa
  product → giữ ở product có tên nhỏ nhất) → `OVER_CAP`.
- `is_dotnet` = data directory 14 (CLR) có RVA ≠ 0 và size ≠ 0.
- Malware: family = signature (`n/a` → `UNATTRIBUTED`), `dual_use` theo mục 6 (vẫn vào corpus, báo riêng).
- Cap: mỗi group (family hoặc product) tối đa `cap` file, chọn tất định theo sha256 tăng dần.
- `sample_id` S0001…: malware trước rồi benign, mỗi phần sắp theo (group, sha256). Tối đa 5000 mẫu,
  `corpus.json` ≤ 2 MiB, nếu vượt thì dừng, không ghi gì.
- Output: `corpus.json` (schema `static-corpus-v1` của runner), `labels_export.csv` (không path, không
  tên file), `selection_report.json`, `authorization.draft.json` (luôn `NOT_GRANTED`; Owner tự sửa
  `status`, `owner_acknowledged`, `authorized_by`, `issued_utc`). Màn hình chỉ in số đếm.

Sau đó Owner chạy runner + export của kit Codex trong VM, verify zip bằng `export.py` trusted trên host,
và mang về đúng 2 file: zip export và `labels_export.csv` (không mang mẫu).

## 5. Metric (`analyze.py`, chạy trên host)

Ghép theo `sample_id`; tập sample_id hai bên phải trùng khít; `target_sha256` khác sha256 trong labels →
**FAIL cứng**, không ghi output.

- **Nhóm chính:** MALICIOUS và không dual-use (gồm cả `UNATTRIBUTED`). Benign = BENIGN. Malware
  ngoài danh sách chọn (khi có `--plan`) bị tách khỏi nhóm chính, báo riêng.
- **M1** (chính): EMBER2018 ở ngưỡng khóa `0.8321860386013389`, score ≥ ngưỡng là malicious.
  TPR và FPR kèm Wilson 95%. **ITT:** malware status ≠ OK tính là bỏ sót; benign status ≠ OK không tính
  là báo nhầm. Báo thêm bản chỉ tính mẫu OK. Có `--plan` thì báo thêm TPR trên toàn danh sách chọn
  (UNAVAILABLE = bỏ sót).
- **M2:** ROC-AUC từng model trên mẫu status OK (OK nghĩa là có score ở cả hai model). Hiệu
  AUC(2024) − AUC(2018) kèm CI 95% paired bootstrap: 2000 lần, seed 20261211, lấy lại mẫu có hoàn lại
  riêng trong malware và trong benign, cùng chỉ số cho hai model, CI theo percentile 2.5/97.5.
- **M3:** với mỗi model, ngưỡng t = mức thấp nhất sao cho FPR trên benign OK ≤ 1% (và ≤ 5%), tức cho
  phép tối đa ⌊n_benign × p⌋ báo nhầm; báo TPR tại t. Cùng quy tắc cho hai model; hiệu TPR kèm CI
  paired bootstrap (ngưỡng tính lại trong từng lần bootstrap). **Đây là ngưỡng hậu nghiệm để so sánh,
  không phải ngưỡng sản phẩm.** Với n_benign < 100, FPR ≤ 1% nghĩa là 0 báo nhầm.
- **Nhóm con (mô tả, không kiểm định):** is_dotnet, machine, mỗi family có ≥ 10 mẫu, dual-use,
  UNATTRIBUTED, size > 8 MiB.
- **Mẫu số đầy đủ:** đếm status theo nhãn (nhóm chính, dual-use, benign, ngoài danh sách) và UNAVAILABLE.
- Output: `results.json`, `RESULTS.md`.

## 6. Danh sách dual-use (cố định, so khớp nguyên tên, không phân biệt hoa thường)

ConnectWise, ScreenConnect, AnyDesk, TeamViewer, NetSupport, Atera, AteraAgent, SimpleHelp,
RemoteUtilities, CoinMiner, XMRig, NiceHash.

## 7. Xử lý lỗi và ràng buộc

- Không rerun riêng mẫu lỗi để cải thiện số. Mọi status ≠ OK vẫn nằm trong mẫu số.
- Không sửa kết quả hay file input đã đóng băng; chạy lại thì ghi vào thư mục mới.
- Không thực thi mẫu; script chỉ đọc bytes, không gọi subprocess/shell, không dùng mạng.
- Mẫu, corpus.json (có path), CSV MalwareBazaar không được commit hay gửi ra dịch vụ ngoài.
- Raw score LightGBM không phải xác suất đã hiệu chỉnh.
