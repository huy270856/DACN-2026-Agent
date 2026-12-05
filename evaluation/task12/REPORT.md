# TASK 12: quét nhanh và dashboard tiếng Việt (12A, 12B, 12C)

Plan đã duyệt: K1–K3 (Owner, 2026-12-05). Commit local trên nhánh `feat/task12-dashboard`: 12A `819dc47`, 12B `332806a`, 12C (commit này). Chưa push.

## Engineering completion: PASS

| Phần | Kết quả | Bằng chứng |
|---|---|---|
| 12A `scan/watch --fast` | Dùng chung Node B, D1–D9 và T0 với v5.2; không dùng cache v5.2; không tạo yêu cầu chặn; lỗi không bao giờ thành "Chưa thấy cảnh báo" | `tests/test_task12_fast.py`, review 12A/12B PASS |
| Thời gian `--fast` | 20 file lành tính System32, DEV, 1 lần, tuần tự: median 6,3 s mỗi bản ghi (6,2–6,6 s); cả tiến trình CLI median 6,6 s. Plan dự kiến khoảng 5 s | `fast_timing.json` |
| 12B dashboard | API chỉ đọc trên 127.0.0.1; chỉ một thao tác ghi là chạy lệnh `investigate` có sẵn | `tests/test_task12_web.py`, `docs/DASHBOARD_API_V1.md` |
| 12C sửa trang Chi tiết | A1 bước 5–6 lấy từ `flag_classes`, `agent_proposed_action`, `action`, `grounded_suspicious_groups`; A2 "File chỉ được đọc, không bao giờ được chạy" (trang và báo cáo tải về); A3 nhận xét tiếng Anh của AI nằm trong mục đóng, vẫn có nhãn bản nháp | test `test_step_texts_follow_real_recommendation_fields` |
| 12C ca minh họa | `dashboard --demo-replay`: một ca phát lại từ trace TASK 08 đóng băng (`sample_0017`, seed 42), kiểm SHA-256 cố định, không nút điều tra hay chặn, không đi qua Node C hay D1–D9 | `dacn/web/replay.py`, 2 test |
| 12C demo thật | Một lượt liền: `watch --fast` → dashboard → "Nhờ AI điều tra" (Qwen thật, loopback, 70 s) → request → approve mock (D8) → rollback | `demo_12c_log.md` |
| Full regression | **1367 passed, 0 failed, 4 skipped** (101 subtests passed) | chạy trên cây code cuối của 12C |

### Test Node B chập chờn (mục B)
- **Nguyên nhân:** lỗi đúng/sai thật của Node B trên Windows, không phải lỗi viết test. Node B chỉ so `(dev, inode, size, mtime)` trước và sau khi băm. NTFS chỉ nhích mtime theo nhịp đồng hồ hệ thống, nên ghi đè cùng kích thước trong cùng nhịp không bị phát hiện. Tái hiện: 1.902/2.000 lần ghi đè 4 byte có stat giống hệt.
- **Sửa:** Node B 1.2.1 mở file trên Windows không cho tiến trình khác ghi trong lúc đọc (`CreateFileW` không có `FILE_SHARE_WRITE`). File đang bị ghi trả `readable=UNAVAILABLE` (`file_open_for_writing`). POSIX không đổi.
- **Test:** `test_04` trên Windows kiểm lần ghi bị từ chối và SHA-256 đúng; thêm `test_04b`. Hai test cũ trong `test_context_collector.py` đổi chỗ mock từ `os.open` sang `open_stable_read`. Sau khi sửa: chạy lặp 5 lần nhóm test Node B, đều pass, và full suite pass. Chi tiết: `docs/CHALLENGES_TECHNICAL.md` T9.

## Research completion: NOT_RUN
TASK 12 là việc kỹ thuật và demo. Không có đánh giá nghiên cứu mới, không có nhãn thật, không chấm điểm người. Thời gian `--fast` là đo DEV một lần trên 20 file lành tính, không phải đánh giá độc lập.

## Phần nào thật, mock, phát lại
- **Thật:** quét nhanh, dashboard, Qwen trên máy (Ollama 0.40.16, `qwen3.5:4b`, loopback), D8 duyệt và hoàn tác.
- **Mock:** việc chặn. Windows không bị thay đổi; SHA-256 file trước và sau như nhau.
- **Phát lại:** ca "Cần chú ý". Track `FEATURE_RECORD_REPLAY`: record EMBER2018, không có file PE trên máy. Nhãn tham chiếu của evaluator không được đọc.

## Hạn chế đã biết
- Không có malware dạng raw PE (vẫn BLOCKED). Ca cảnh báo chỉ là phát lại.
- Chặn là mock. D8 còn các hạn chế đã ghi (khóa ký và danh tính, không có sandbox OS).
- `--fast` chậm hơn dự kiến (6,3 s so với khoảng 5 s).
- Job của dashboard chỉ nằm trong bộ nhớ; khởi động lại thì mất job đã lỗi.
- Nhận xét của AI vẫn là tiếng Anh nguyên văn (đã gói vào mục đóng).
- Node B: trên POSIX vẫn chỉ dựa vào stat.
- Do review 12C phát hiện, **chưa sửa**:
  - Ca minh họa sẽ **không hiện trên bản clone sạch**. Repo có `core.autocrlf=true` và `.gitattributes` không đánh `-text` cho trace TASK 08, nên checkout mới đổi xuống dòng và SHA-256 lệch với giá trị pin. Khi đó `dashboard --demo-replay` dừng với lỗi "missing or changed" (fail-closed). TASK 13 cần thêm `-text` cho file này hoặc pin theo blob Git.
  - Nếu writer đóng file trong vòng TTL dedup 2 s của `watch`, sự kiện đóng bị gộp và file không được quét lại. Scan record lỗi vẫn còn; người dùng phải quét lại bằng tay. Lỗi này có từ trước 12C.
- Sửa sau review 12C (High H1, commit riêng): file còn bị ghi lúc tiếp nhận nay luôn có scan record `SCAN_ERROR` ở cả `scan`, `watch`, `--fast` và chế độ đầy đủ, với câu "File đang được chương trình khác ghi, nên hệ thống chưa quét". Trước đó chế độ đầy đủ không ghi record nào.
- Do review 12B phát hiện, **chưa sửa** (theo chỉ thị chỉ sửa lỗi core):
  1. JSON lồng rất sâu (RecursionError không nằm trong BROKEN) làm trang danh sách, request và journal trả 500. Chỉ xảy ra khi có người cố ý phá file.
  2. `total_latency_s` là số nguyên quá lớn (OverflowError), hoặc `value` của evidence trong case sai kiểu, làm trang chi tiết hoặc nhật ký trả 500.
  3. `clean()` chưa lọc U+180E và U+E0001 (vô hình, không phá được dấu nháy).
  4. `lab_root` chứa `"` hoặc có khoảng trắng kèm `\` ở cuối: PowerShell 5.1 có thể tách sai tham số của lệnh chép (trùng L1 cũ).
  5. Test chưa phủ trường hợp dấu nháy kiểu chữ.
  6. Từ review 12B trước đó, cũng chưa sửa: GET có body không bị từ chối (L2); đóng cửa sổ bằng nút X có thể để lại tiến trình điều tra (L3, suy luận); kill treo quá lâu thì job nhả khóa sớm (L4).

## Khác plan
- Ca minh họa là tùy chọn `--demo-replay`, mặc định tắt, để người dùng thường không thấy ca không có thật.
- Dấu hiệu tiếng Việt của ca minh họa lấy từ `final_state` trong trace (CaseState sau các tool đã chạy lúc đó), chỉ đọc.
- Node B đổi hành vi trên Windows (mục B): file đang bị tiến trình khác mở để ghi sẽ không được băm.
- Ảnh demo ở `D:\dacn_task12\screens` (`12c-*`), không commit.
