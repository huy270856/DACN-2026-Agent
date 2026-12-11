# TASK 14 — Đánh giá detector EMBER2018 vs EMBER2024

Quy tắc đã khóa nằm ở [PROTOCOL.md](PROTOCOL.md) (`task14-v1`). Không commit mẫu, corpus.json, CSV
MalwareBazaar, zip export hay labels thật vào Git.

## Trong VM (Python 3.12, chỉ stdlib, không cần venv)

```powershell
# 1) Chọn trước danh sách SHA256 cần tải (chỉ đọc metadata, không tải gì)
python -I -B select_samples.py --bazaar-csv C:\DACNPrivate\full.csv --out-dir C:\DACNPrivate\plan_001
# Owner tự tải đúng các SHA trong plan_001\to_download.txt vào C:\DACNPrivate\malware

# 2) Dựng corpus (benign: mỗi thư mục con cấp 1 là một product)
python -I -B build_corpus.py --malware-dir C:\DACNPrivate\malware --benign-dir C:\DACNPrivate\benign `
  --bazaar-csv C:\DACNPrivate\full.csv --out-dir C:\DACNPrivate\corpus_001 `
  --authorization-doc C:\DACNPrivate\docs\MALWARE_DATA_AUTHORIZATION.md
# Owner copy authorization.draft.json -> authorization.json, tự sửa status/owner_acknowledged/authorized_by/issued_utc
```

Sau đó chạy `runner.py` và `export.py create/verify` của kit theo GUIDE.md của kit.
Mang về host: zip export, `corpus_001\labels_export.csv`, `plan_001\selection_plan.csv`.

## Trên host

```powershell
# verify zip bằng export.py trusted của kit trước, rồi:
.\.venv\Scripts\python.exe evaluation\task14_detector_eval\analyze.py --results <safe_export_001.zip> `
  --labels <labels_export.csv> --plan <selection_plan.csv> --out-dir evaluation\task14_detector_eval\run_001
```
