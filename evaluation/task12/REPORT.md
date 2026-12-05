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
| Full regression | 12C: 1367 passed; sau H1: 1369 passed; sau 12D: 1400 passed; **sau sửa flake: 5/5 lượt 1407 passed, 0 failed, 4 skipped** (101 subtests passed) | chạy trên cây code cuối của từng bước |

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

## Hạn chế đã biết (sau 12D)
- Không có malware dạng raw PE (BLOCKED, chờ Owner). Ca cảnh báo chỉ là phát lại.
- Chặn là mock; D8 còn các hạn chế đã ghi (khóa ký và danh tính, không có sandbox OS).
- PE lớn hơn 8 MiB không được phân tích (ngân sách analyzer v5 có từ trước). Scan record ghi lỗi rõ ("PE exceeds 8 MiB analyzer budget"), không bị bỏ.
- Job của dashboard chỉ nằm trong bộ nhớ; khởi động lại thì mất lịch sử job đã lỗi.
- `--fast` mất 6,3 s mỗi file (dự kiến khoảng 5 s). Đây là số đo, không phải lỗi.
- Nhận xét của AI giữ nguyên văn tiếng Anh (cố ý, đã gói vào mục đóng).
- Node B trên POSIX chỉ dựa vào stat; sản phẩm chỉ chạy Windows. Trên Windows, vùng ánh xạ bộ nhớ có quyền ghi tạo từ trước vẫn có thể đổi nội dung (xem T9).
- `scan --file` chạy một lần: file đang bị ghi thì báo lỗi "hãy quét lại sau", không tự chờ.

## Rà soát lỗi đã biết (12D)
Owner quyết ngày 2026-12-05: giữ Node B 1.2.1; sửa mọi lỗi sửa được mà không lệch kiến trúc, kể cả lỗi nhỏ. Mỗi mục SỬA có test fail trước khi sửa và pass sau khi sửa.

| Mã | Lỗi | Nguyên nhân gốc | Ảnh hưởng | Chi phí / rủi ro khi sửa | Quyết định |
|---|---|---|---|---|---|
| M-a | File đang chép bị ghi lỗi ngay, không tự quét lại; writer đóng trong 2 s thì sự kiện bị dedup | Sink quét ngay khi nhận sự kiện; Node B 1.2.1 từ chối file đang có writer; watcher dedup sự kiện đóng | Người dùng chép file vào thư mục theo dõi có thể nhận "Lỗi quét" dù file bình thường | Thấp. Chỉ ở `InvestigateSink`, không sửa Node B hay pipeline | **SỬA**: thử mở trước khi quét; đang bận thì chờ (tối đa 64 file, kiểm mỗi 1 s, cần kích thước đứng yên 2 lần, tối đa 120 s), rồi quét đúng đường cũ. Hết giờ hoặc dừng watch: ghi `SCAN_ERROR` kèm `intake_wait` và đếm `busy_at_stop`/`pending_at_stop`. Không phụ thuộc sự kiện nên hết lỗi dedup 2 s |
| M-b | Ca replay không hiện trên clone sạch | `core.autocrlf=true`, trace không có `-text`, checkout đổi LF→CRLF | `--demo-replay` dừng (fail-closed) | Rất thấp; blob Git đã đúng byte pin | **SỬA**: `.gitattributes` `-text` cho đúng file. Pin không đổi. Kiểm bằng `git clone` local: trước 1821a067…, sau d8b32217… (khớp), ca hiện ra |
| 12C-H1 | Chế độ đầy đủ không ghi record khi tiếp nhận lỗi | `scan_file` không bắt ngoại lệ | File biến mất khỏi kết quả | Đã sửa ở `bb36885` | **ĐÃ SỬA** |
| L1 | JSON lồng sâu làm trang trả 500 | `RecursionError` không nằm trong `BROKEN` | Một file hỏng làm sập trang | Thấp | **SỬA**: thêm `RecursionError`, `OverflowError`; kiểm cả scan, request, journal, report |
| L2 | Số quá lớn hoặc evidence sai kiểu làm trang trả 500 | Lỗi không bắt theo từng mục | Một mục hỏng làm sập trang | Thấp | **SỬA**: báo cáo hỏng thành "không đọc được"; evidence hỏng chỉ mất phần giải thích |
| L3 | `clean()` lọt ký tự vô hình | Danh sách liệt kê tay | Tên file có thể giấu ký tự | Thấp | **SỬA**: lọc theo Unicode category (Cc, Cf, Co, Cs, Cn, Zl, Zp, khoảng trắng lạ, chữ hiển thị trống) |
| L4 | `lab_root` có `"` hoặc khoảng trắng kèm `\` cuối làm lệnh chép sai | PowerShell 5.1 tự đặt lại dấu nháy khi truyền cho chương trình | Lệnh chép chạy sai thư mục | Thấp | **SỬA**: bỏ `\` cuối (trừ gốc ổ đĩa); có `"` thì không tạo lệnh, giải thích lý do. Kiểm bằng PowerShell 5.1 thật |
| L5 | Chưa có test dấu nháy kiểu chữ | Thiếu test | Không có | Rất thấp | **SỬA**: thêm test |
| 12B-L2 | GET có body không bị từ chối | Server không đọc body của GET | Body thành request kế tiếp (không khai thác được từ trình duyệt) | Rất thấp | **SỬA**: trả 400 |
| 12B-L3 | Đóng cửa sổ để lại tiến trình điều tra | Tiến trình con không gắn vào Job Object | Qwen tiếp tục chạy ngầm | Thấp; dùng lại `orchestrator/execution_control.WindowsJob` | **SỬA**: tạo con ở trạng thái treo, gán vào job `KILL_ON_JOB_CLOSE`, rồi mới chạy. Tái hiện trước (giết tiến trình cha đột ngột): 1 tiến trình mồ côi; sau: 0 |
| 12B-L4 | Kill treo thì job nhả khóa sớm | Hết thời gian chờ coi như đã chết | Có thể chạy hai điều tra cùng lúc | Thấp | **SỬA**: chỉ nhả khi xác nhận cả cây tiến trình đã chết; trạng thái `STOPPING` có câu cho người dùng |
| 12C-L | Đếm lỗi hai lần; câu bước 6 nói "đến từ lỗi" khi AI tự đề xuất; T9 chưa nói vùng ánh xạ; log có tên tài khoản | Code và tài liệu | Câu chữ sai lệch nhỏ | Rất thấp | **SỬA** |
| — | Không có malware raw PE; chặn là mock và giới hạn D8 | Chính sách dữ liệu và kiến trúc | Demo chỉ có ca phát lại | Cần Owner/giảng viên | **GIỮ LÀ HẠN CHẾ** |
| — | Job chỉ nằm trong bộ nhớ | Thiết kế 12B | Mất lịch sử job lỗi khi khởi động lại | Lưu job xuống đĩa là tính năng mới | **GIỮ LÀ HẠN CHẾ** |
| — | `--fast` 6,3 s | Số đo | Không | — | **GIỮ** (không phải lỗi) |
| — | Node B POSIX chỉ dựa vào stat | Không có khóa bắt buộc trên POSIX | Sản phẩm chỉ chạy Windows | Cao, không có lợi ích | **GIỮ LÀ HẠN CHẾ** |
| — | Nhận xét AI bằng tiếng Anh | Cố ý giữ nguyên văn (không sửa lời model) | Khó đọc | Dịch là sửa lời model | **GIỮ** |
| — | PE > 8 MiB không phân tích | Ngân sách analyzer v5 | File lớn chỉ có record lỗi | Đổi ngân sách là đổi contract v5 | **GIỮ LÀ HẠN CHẾ** (ngoài TASK 12) |
| — | Verifier chấp nhận tên DLL thiếu đuôi `.dll` | `absence-rules-v1.1` | Câu "không thấy" sai có thể được nhận | Đổi contract, ảnh hưởng khóa cache | **NGOÀI TASK 12**, Planner trình Owner |

### Test chập chờn sau 12D (đã tìm ra và sửa)
- **Hiện tượng:** 1 test fail trong full suite, không giữ được tên. Chạy lại 5 lượt có ghi tên (`-rfE`, junit ở `D:/dacn_task12/regress`): lượt 1 fail `test_task12_web.py::test_post_needs_token_origin_and_takes_no_parameters`, lượt 2 fail `test_task12d_web.py::test_get_with_body_is_rejected`, lượt 3–5 xanh. Cả hai lỗi đều là `ConnectionAbortedError [WinError 10053]` phía client.
- **Nguyên nhân gốc:** lỗi của server dashboard, không phải lỗi viết test, và không liên quan luồng retry hay Job Object. Khi trả 4xx, server đóng socket mà chưa đọc hết body. Trên Windows, đóng socket còn dữ liệu chưa đọc sẽ gửi RST, và client có thể mất phản hồi lỗi. Lỗi này có từ 12B (POST body sai) và lộ thêm khi 12D từ chối GET có body.
- **Sửa (`da6342b`):** sau phản hồi lỗi, server flush, đóng chiều ghi, đọc bỏ phần body còn lại (tối đa 1 MiB, 1 s), rồi mới đóng. Test mới lặp 100 lần với body 200 KB: trước sửa 2/10 lượt pass, sau sửa 10/10.
- **Xác nhận:** 5 lượt full suite sau sửa (lượt 6–10): đều 1407 passed, 0 failed, 4 skipped.

### Chạy thật `watch` với file lớn (12D, DEV)
`watch --fast` 45–60 s trên thư mục lab, chép bằng script ghi từng khúc và giữ handle mở:
- File 86 MiB (bản sao một file cài đặt của Windows), chép 8,2 s: sink chờ 10,1 s (10 lần kiểm), rồi quét đúng 1 lần. Kết quả `SCAN_ERROR` vì "PE exceeds 8 MiB analyzer budget" (giới hạn có sẵn, xem trên). Bản sao thứ hai bằng `cp`: cũng lỗi ngân sách. 0 file bị bỏ, `sink_errors=0`.
- File 5,7 MiB (bản sao `Taskmgr.exe`), chép 6 s: sink chờ 7,1 s (7 lần kiểm), rồi quét: `COMPLETED`, benign, `MONITOR`, 8,4 s. Trước 12D (12C) file như vậy sẽ thành `SCAN_ERROR` `file_open_for_writing`.

## Khác plan
- Ca minh họa là tùy chọn `--demo-replay`, mặc định tắt, để người dùng thường không thấy ca không có thật.
- Dấu hiệu tiếng Việt của ca minh họa lấy từ `final_state` trong trace (CaseState sau các tool đã chạy lúc đó), chỉ đọc.
- Node B đổi hành vi trên Windows (mục B): file đang bị tiến trình khác mở để ghi sẽ không được băm.
- Ảnh demo ở `D:\dacn_task12\screens` (`12c-*`), không commit.
