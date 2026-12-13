# TASK 14 — Đánh giá detector EMBER2018 vs EMBER2024

Quy tắc đã khóa nằm ở [PROTOCOL.md](PROTOCOL.md) (`task14-v1.1`). Không đổi tham số mặc định. Lần chạy
hoàn chỉnh đầu tiên là kết quả chính. Không commit mẫu, `corpus.json`, CSV MalwareBazaar, zip export hay
labels thật vào Git.

## Trong VM (Python 3.12, chỉ stdlib, không cần venv)

```powershell
# 0) (v1.2, có mạng) Lấy metadata qua MalwareBazaar API. Không tải mẫu nào.
#    Đặt key trong cửa sổ PowerShell này, KHÔNG ghi vào file:
$env:MB_AUTH_KEY = Read-Host "MalwareBazaar Auth-Key"
python -I -B fetch_metadata.py --recent-csv C:\DACNPrivate\recent.csv --out-dir C:\DACNPrivate\meta_001
Remove-Item Env:MB_AUTH_KEY
#    Lỗi giữa chừng -> chạy lại với --out-dir mới (meta_002...) và giữ cả thư mục cũ để báo cáo.

# 1) Chọn trước danh sách SHA256 cần tải (chỉ đọc metadata, không tải gì)
python -I -B select_samples.py --bazaar-csv C:\DACNPrivate\meta_001\bazaar_api.csv --out-dir C:\DACNPrivate\plan_002
# Owner tự tải đúng các SHA trong plan_002\to_download.txt vào C:\DACNPrivate\malware

# 2) Dựng corpus với cùng bộ CSV (benign: mỗi thư mục con cấp 1 là một product)
python -I -B build_corpus.py --malware-dir C:\DACNPrivate\malware --benign-dir C:\DACNPrivate\benign `
  --bazaar-csv C:\DACNPrivate\meta_001\bazaar_api.csv --out-dir C:\DACNPrivate\corpus_001 `
  --authorization-doc C:\DACNPrivate\docs\MALWARE_DATA_AUTHORIZATION.md
```

Sau bước 2:

1. Ghi lại `corpus_sha256` trong `corpus_001\selection_report.json` trước khi chạy runner.
2. Copy `authorization.draft.json` thành `authorization.json`.
3. Tự sửa 4 field cấp quyền: `status`, `owner_acknowledged`, `authorized_by`, `issued_utc`.
4. Giữ `export_target_sha256` là `true`. Nếu để `false`, analyze.py sẽ FAIL.

Tiếp theo chạy `runner.py` và `export.py create/verify` của kit, theo GUIDE.md của kit.

## Mang về host đúng 6 file (chỉ chứa dữ liệu, không có path)

1. zip export (`safe_export_*.zip`);
2. `corpus_001\labels_export.csv`;
3. `corpus_001\selection_report.json`;
4. `plan_002\selection_plan.csv`;
5. `plan_002\plan_report.json`;
6. `meta_001\fetch_report.json` (provenance của metadata; không mang `bazaar_api.csv` hay thư mục `raw`).

## Trên host

```powershell
# verify zip bằng export.py trusted của kit trước, rồi:
.\.venv\Scripts\python.exe evaluation\task14_detector_eval\analyze.py --results <safe_export_001.zip> `
  --labels <labels_export.csv> --selection-report <selection_report.json> `
  --plan <selection_plan.csv> --plan-report <plan_report.json> `
  --out-dir evaluation\task14_detector_eval\run_001
```
