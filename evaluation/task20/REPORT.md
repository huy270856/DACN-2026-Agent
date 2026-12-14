# TASK 20: Kho cách ly mã hóa, xóa vĩnh viễn và tự xóa sau thời hạn giữ

Owner duyệt ngày 2026-12-15. Nhánh `feat/task20-quarantine-retention`, tách từ `feat/task18-delete-and-ctrlc` (72e0e30). Commit local, chưa push.

## Hoàn thành kỹ thuật: PASS
Có review PASS, E2E thật trên host đạt 22/22 và full suite xanh (số liệu ở phần Kiểm thử). Bước dashboard bấm Yes ở hộp thoại native ghi NOT_RUN, lý do ở dưới.

## Hoàn thành nghiên cứu: không áp dụng
Đây là việc sản phẩm, không có kết luận nghiên cứu mới. Detector, threshold, D4 policy và luồng duyệt cách ly/khôi phục giữ nguyên.

## Bối cảnh
Trước TASK 20, file cách ly nằm mãi trong `<home>/quarantine/<action_id>.quarantined`. Byte còn nguyên: file chỉ bị đổi tên và gắn ACE deny Execute cho Everyone. Cũng không có cách nào xóa file đó.

## 1. Mã hóa khi lưu (`prevention-live-v2`)
- **Định dạng:** header `DACNQV2\n`, sau đó là byte gốc XOR với keystream SHAKE-256(key ‖ số thứ tự chunk 1 MiB). Key dài 32 byte, sinh ngẫu nhiên cho từng file. Key được ghi vào intent trước khi mã hóa byte đầu tiên, và được ghi vào metadata khi xong.
- **Mục tiêu:** vô hiệu hóa chứ không giữ bí mật. Key nằm cạnh file, nên ai đọc được kho thì giải mã được. Đã ghi rõ ở `docs/CONTRACTS.md`.
- **Thứ tự cách ly** (`live.py::_encode_move`):
  1. Mở file gốc một lần với quyền GENERIC_READ|DELETE và share READ. Tiến trình khác không ghi, đổi tên hay thay file được trong lúc này (có test chứng minh).
  2. Mã hóa vào `.part`, rồi fsync.
  3. So SHA-256 của byte đã đọc với digest Node B.
  4. Giải mã lại `.part` để kiểm SHA-256.
  5. Publish thành `.quarantined`.
  6. Xóa file gốc qua chính handle ở bước 1 (disposition POSIX).
  7. Đặt ACL deny Execute.
- **Khi lỗi:** lỗi trước bước 6 thì bản trong kho bị xóa, file gốc ở nguyên chỗ, intent ghi `FAILED_MOVE`. Nếu sau bước 6 mà file gốc vẫn còn nhìn thấy, cả hai bản đều được giữ lại và kết quả là MANUAL_CHECK (sửa theo review M1).
- **Khôi phục v2:** giải mã vào `.restore` trong kho, kiểm SHA-256, rồi rename hoặc copy với `xb` về chỗ cũ. Không bao giờ ghi đè. Bản mã hóa chỉ bị xóa sau cùng.
- **Item v1** (TASK 15/18): vẫn khôi phục theo đúng đường v1. E2E đã khôi phục một item do chính code TASK 18 (72e0e30) tạo ra.

## 2. Xóa vĩnh viễn
- **Engine:** `LiveQuarantine.purge`, chạy QUARANTINED, rồi PURGING (vẫn giữ key cho tới khi byte đã xóa xong), rồi PURGED.
  - Xóa `.quarantined`, `.part` và `.restore`, và xóa key ở cả metadata lẫn intent.
  - Metadata giữ lại sha256, `original_path`, `quarantined_at`, `deleted_at`, `deleted_by`.
  - Đường dẫn được tính từ action_id đã qua regex. Có kiểm lstat (không link, không reparse point) và `resolve().parent == qdir`.
  - Gọi lại thì idempotent.
- **`mvp.purge_quarantine`:**
  - Lấy request lock trước, rồi tới case lock. Nếu đang khôi phục thì trả `REQUEST_BUSY`.
  - Chỉ nhận request đã ghi `QUARANTINED_VERIFIED`.
  - Ghi request `PURGED` và journal `op: purge` với requester `USER` hoặc `retention-policy`.
- **Không ghi receipt vào Node C.** `response-audit-live-v1` bắt buộc có approval event D8, mà purge không có. Muốn ghi thì phải thêm contract receipt mới, tức là đổi Node C. Biên nhận là journal cộng với metadata trong kho.
- **TASK 18:** `delete_scans` không còn chặn case đã PURGED. Có test và E2E: trước khi xóa vĩnh viễn thì bị từ chối `QUARANTINE_ACTIVE`, sau đó thì xóa được.
- **API:** `POST /api/v2/quarantine/delete`, qua guard token/Origin sẵn có, đi `dacn.commands` sang `mvp`.
- **UI:** modal của dashboard. Không có MessageBox native, vì xóa bản cách ly làm giảm rủi ro. Khôi phục vẫn giữ D8 và hộp thoại native như cũ.

## 3. Tự xóa sau thời hạn giữ
- **Cấu hình:** `<home>/mvp/quarantine_retention.json` (`quarantine-retention-v1`). Mặc định 30 ngày, đặt được 1–365. Giá trị được kiểm ở API (400) và kiểm lại ở `mvp.set_retention`.
- **Cách tính tuổi:** tính từ `quarantined_at` trong metadata của kho, không dùng mtime.
  - Thiếu timestamp hoặc timestamp ở tương lai thì bỏ qua và báo (`MISSING_TIMESTAMP` / `FUTURE_TIMESTAMP`). Báo ra stderr và ghi journal `retention_run` khi danh sách thay đổi.
  - Chỉ xóa item mà `verify()` đang báo `QUARANTINED_VERIFIED`.
  - Purge bị bỏ dở (PURGING/PURGED) thì lần chạy sau hoàn tất (sửa theo review M3).
  - Cấu hình hỏng thì không xóa gì.
- **Lịch chạy:** chạy khi dashboard/launcher khởi động, sau đó mỗi giờ khi dashboard còn chạy (thread daemon trong `Api`). **Không có service chạy nền.**
- **UI** (thẻ "Cách ly" ở trang chi tiết file):
  - Hiện "Tự xóa sau N ngày" hoặc "Tự xóa hôm nay", cùng hai nút Khôi phục… và Xóa vĩnh viễn….
  - Có ô "Giữ file cách ly: [N] ngày" với nút Lưu (Enter cũng lưu).
  - Không dùng innerHTML hay inline style. Thêm một class CSS `.days-input`.

## Kiểm thử
| Loại | Kết quả |
|---|---|
| Unit + tích hợp `tests/test_task20_quarantine_retention.py` (Windows thật, bản sao PING.EXE, icacls thật) | 18 passed |
| `tests/test_task15_live_quarantine.py` (đã sửa 3 assert cho v2: sha của vault, `move`, điểm lỗi cross-volume) | 14 passed |
| Full suite `python -m pytest tests` (system Python) | 1324 passed, 0 failed, 5 skipped (không có skip nào trong file test TASK 20), 103 subtests passed. Lượt chạy đầu (trước khi sửa) có 1 fail ở test allowlist import của web; đã sửa bằng cách thêm tên `dacn.commands` mới vào allowlist, theo tiền lệ TASK 15C/18 |
| Review độc lập (subagent reviewer) | PASS, 0 High/Critical; 3 Medium, 8 Low |
| E2E thật trên host, temp home, chỉ dùng bản sao PING.EXE | 22/22 PASS |
| Kiểm UI trên trình duyệt (Playwright, dashboard thật) | PASS: hiện countdown; 400 bị từ chối ở client; 20 lưu được; Esc hủy modal; Enter xác nhận xóa; trạng thái chuyển PURGED |

Các bước E2E (script không commit vì nằm ngoài repo):
1. Item v1 tạo bằng code 72e0e30 (worktree tạm, đã gỡ). File trong kho là byte thô.
2. Ba item v2 cách ly bằng CLI `prevention approve --mode live`: gõ mã xác nhận, D8 `LocalOsAuthenticator`, receipt `IN_NODE_C`. Một tiến trình ping thật đã bị dừng.
3. File trong kho bắt đầu bằng `DACNQV2`; file gốc không còn.
4. Kiểm guard: gọi không có token trả 403; `days=0` trả 400; `days=10` lưu được.
5. API hiện "Tự xóa sau 10 ngày".
6. Xóa kết quả quét kiểu TASK 18 bị từ chối, sau đó xóa vĩnh viễn qua HTTP cho PURGED (byte và key đều mất), rồi xóa kết quả quét kiểu TASK 18 thành công.
7. Khôi phục v2 bằng CLI cho `RESTORED_VERIFIED` và receipt vào Node C. Bản ping khôi phục chạy lại được (rc=0).
8. Khôi phục item v1 bằng code mới cho `RESTORED_VERIFIED`.
9. Đặt tay `quarantined_at` của một item thành 11 ngày trước rồi khởi động lại dashboard: item được tự xóa lúc khởi động, journal ghi requester `retention-policy`.
10. Kho không còn byte nào.

**NOT_RUN:** cách ly và khôi phục qua dashboard cần ai đó bấm Yes ở hộp thoại native Windows. Phần này không đổi trong TASK 20. Cùng luồng D8 đó đã chạy qua CLI (gõ mã xác nhận). Cần Owner bấm thử một lần trên dashboard.

## Review: các mục chưa sửa (đã ghi lại, không phải lỗi core)
- **M2** (có từ v1): nếu `ACL_FAILED` hoặc ghi metadata lỗi sau khi file gốc đã bị xóa, item nằm ở MANUAL_CHECK. Khi đó không restore hay purge qua UI được, và retention bỏ qua item đó. Với v2, muốn lấy lại bằng tay phải giải mã bằng key trong intent; chưa có công cụ cho việc này.
- **Low:**
  - Copy khôi phục cross-volume lỗi giữa chừng để lại file cụt ở chỗ cũ (v1 cũng vậy).
  - Crash sau rename nhưng trước khi meta thành RESTORED: lúc đó "Xóa vĩnh viễn" vẫn được phép.
  - Trong lúc khôi phục, bản `.restore` tạm thời là PE thô nằm trong kho.
  - Kiểm junction trên `qdir` gần như không có tác dụng vì `qdir` đã được resolve sẵn.
  - Lỗi `OSError` khi ghi lại intent trong purge thành lỗi 500; lần gọi sau tự hoàn tất.
- **Đã sửa sau review:**
  - M1 (giữ bản trong kho khi file gốc vẫn còn) và M3 (hoàn tất purge dở dang), mỗi mục có test riêng.
  - `effect_summary` không còn ghi "never deleted".
  - Journal `retention_run` chuyển sang ghi qua `dacn.commands` vì lớp web không tự ghi file.
  - UI không hiện mã thô `PURGED_BY_USER`.

## Giới hạn đã biết
- File khôi phục từ v2 là file mới, nên mất ACL riêng và timestamp gốc.
- Receipt RESTORE của item v2 vẫn ghi `engine_version = prevention-live-v1` vì đó là hằng số của contract receipt. Format thật nằm trong `version` của metadata.
- Tự xóa chỉ chạy khi dashboard đang mở.
- Không thêm lệnh CLI để xóa vĩnh viễn hay đặt hạn giữ, vì ngoài phạm vi. Hai việc này làm từ dashboard.

## Challenge log
Không có khó khăn lớn nào đáng ghi vào `docs/CHALLENGES_*.md`. Các vấn đề gặp phải đều nhỏ: exit code 4 của `scan --fast` khi thiếu model trong worktree cũ, và console cp1252 khi in tiếng Việt.

## File thay đổi
`response/prevention/live.py`, `dacn/mvp.py`, `dacn/commands.py`, `dacn/web/api.py`, `dacn/web/server.py`, `webui/js/api.js`, `webui/js/pages/detail.js`, `webui/js/pages/files.js`, `webui/styles/app.css`, `docs/CONTRACTS.md`, `tests/test_task20_quarantine_retention.py` (mới), `tests/test_task15_live_quarantine.py`, `tests/test_task12_web.py` (allowlist), `evaluation/task20/REPORT.md`.
