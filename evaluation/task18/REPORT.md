# TASK 18: Xóa kết quả quét + start.cmd tắt bằng Ctrl+C

Owner duyệt ngày 2026-12-13. Nhánh `feat/task18-delete-and-ctrlc`, tách từ `origin/main` sau khi TASK 17 đã merge (PR #22).

## Hoàn thành kỹ thuật: PASS
Có review PASS, E2E trên host và full suite xanh.

## Hoàn thành nghiên cứu: không áp dụng
Đây là việc sản phẩm, không có kết luận nghiên cứu nào mới.

## 18B. Launcher

### Kiểm giả thuyết trước khi sửa
- Đối chứng: một script tối giản đang `child.wait()` vẫn bắt được Ctrl+C.
- Launcher thật thì không. faulthandler cho thấy nó đứng yên ở `launcher.py:105 child.wait()` sau khi nhận Ctrl+C.
- Sau khi launcher chết, tiến trình python gốc (không phải redirector của venv) vẫn LISTEN cổng 8765.

### Cách sửa
- `spawn_in_job`: dùng lại `WindowsJob` với `KILL_ON_JOB_CLOSE`, giống TASK 12D. Tiến trình con được tạo ở trạng thái SUSPENDED, đưa vào job rồi mới resume.
- Hệ quả: đóng cửa sổ bằng nút X thì kernel giết cả cây tiến trình.
- `wait_child`: chờ theo từng lát 0,5 giây thay vì một lần `wait()`.
- `stop_tree`: psutil terminate, sau đó kill, cuối cùng `TerminateJobObject`.
- Launcher in "Nhấn Ctrl+C để tắt", "Đang tắt…", "Đã tắt.".

### Kết quả
- Chạy `start.cmd` trong console mới rồi gửi Ctrl+C: cổng trống. Làm 2 lần liên tiếp, lần sau mở lại được ngay.
- **Câu "Terminate batch job (Y/N)?" không bỏ được.** cmd.exe tự hỏi sau khi tiến trình con trả về, phía Python không chặn được. Lúc câu hỏi hiện ra thì server đã tắt hết, nên Y hay N đều không ảnh hưởng.

## 18A. Xóa kết quả quét

### Backend
- Hàm mới: `mvp.delete_scans`, `mvp.clear_finished_jobs`.
- Web gọi các hàm này qua `dacn.commands`, không import `dacn.mvp`. Allowlist của test bảo vệ có thêm 3 tên, theo tiền lệ TASK 15C/16.
- Endpoint mới: `POST /api/v2/scans/delete` (tối đa 100 id mỗi request) và `POST /api/v2/jobs/clear`.
- Hai endpoint này dùng chung guard token/Origin với các POST khác.

### Dữ liệu bị xóa
- SCAN record, case Node C, `COL-*`, `RUN-*` (gồm `target.bin`), báo cáo `CASE-*-v5-*`, entry `scan_cache`, job đã kết thúc.
- Cách map case sang RUN và COL:
  - COL lấy từ `collection_ids`;
  - RUN lấy từ các `tool_run_id` trong case_state, cộng các RUN có `execution_receipt.case_id` trùng với case;
  - RUN có receipt ghi case khác thì giữ lại.
- Trên dữ liệu thật, cả 21/21 RUN đều map được.

### Dữ liệu giữ lại
- `journal.jsonl`: chỉ thêm một dòng `SCANS_DELETED`, không ghi đường dẫn.
- `run_ledger.jsonl`, `ledgers/CASE-*` (audit D0 của từng case), `quarantine/`, `mvp/requests/`.
- `mvp/locks/<case>.lock`: file khóa rỗng, giữ lại có chủ ý vì xóa đi sẽ tranh chấp với tiến trình đang chờ khóa.

### Từ chối (theo từng mục)
| Mã | Khi nào |
|---|---|
| `QUARANTINE_ACTIVE` | Request ở trạng thái PENDING còn hạn, APPROVED_USED hoặc MANUAL_CHECK_REQUIRED |
| `REQUESTS_UNREADABLE` | Không đọc được file request. Từ chối tất cả |
| `JOB_RUNNING` | Đang có job quét, hoặc job AI trên case |
| `CASE_LOCKED` | Case có `case_state.json.lock` |
| `LAB_BLOCK_ACTIVE` | Lab đang chặn file của case |

### An toàn đường dẫn
- id phải khớp regex.
- Từ chối symlink và junction.
- `resolve()` phải nằm đúng dưới thư mục cha.
- `rmtree` của Python 3.12 không đi theo link.
- Lỗi xảy ra giữa chừng được trả về trong `errors`, không coi là thành công.

### UI
- Trang Kết quả:
  - có cột checkbox và ô chọn tất cả;
  - nút "Xóa đã chọn (N)" và "Xóa tất cả";
  - modal xác nhận có Hủy và Esc, khóa đóng trong lúc đang xóa;
  - toast hiện kết quả.
- Trang Quét: nút "Xóa tác vụ đã xong".
- Không dùng `innerHTML`, không inline style.

## Sửa sau review
- **M1 (TOCTOU giữa xóa và cách ly):**
  - Thêm khóa OS theo case `_case_op_lock`. `delete_scans` giữ khóa này suốt lúc xóa từng case. `request_quarantine` và đoạn trong approve từ lúc đọc case tới khi ghi `APPROVED_USED` cũng dùng khóa đó.
  - Trong khi giữ khóa, kiểm lại requests, job, `.lock` và lab.
  - Xóa entry cache trước, đếm lại tham chiếu SCAN (tính cả scan mới sinh từ cache hit), rồi mới xóa.
  - Có test mô phỏng chen ngang.
- **M2:** từ chối `LAB_BLOCK_ACTIVE`. Trạng thái đọc qua `commands.lab_snapshot`, chỉ đọc, không sửa `response/control/`. Đọc lỗi thì coi như đang chặn.
- **M3:** nếu một lô sau bị lỗi HTTP, toast chuyển màu lỗi và giữ lại thông báo lỗi.
- **L1:** đổi thứ tự, xóa dữ liệu case trước rồi mới xóa SCAN record. Case xóa lỗi thì SCAN record được giữ.

## Giới hạn đã biết
- **L2:** `RUN-*` mồ côi không được dọn. Đó là các RUN không có receipt và không thuộc case nào, ví dụ staging lỗi còn sót `target.bin` (`orchestrator/executor.py:252-262`). Giữ lại là chủ ý để an toàn, nhưng nghĩa là chưa dọn hết bản sao file.
- **L3:** lúc chụp trạng thái ban đầu, scan record hỏng bị đọc thành `{}`, nên case mà nó trỏ tới không được tính vào tham chiếu. Phần sửa M1 đã chặn được hậu quả: khi kiểm lại dưới khóa, record không đọc được bị coi là vẫn trỏ tới case, nên case đó được giữ lại.
- **L4:** nếu Ctrl+C rơi đúng vào khoảng giữa `Popen` và `AssignProcessToJobObject`, sẽ sót lại một process mồ côi ở trạng thái suspended. Process đó không giữ cổng.
- **L5:** con số trong modal "Xóa tất cả" là `data.files.length`, chưa tính các record không đọc được. Server vẫn xóa các record đó.
- Một lần quét bằng CLI đang chạy, không qua job của dashboard, không bị coi là `JOB_RUNNING`. Chỉ có việc xóa cache trước và đếm lại tham chiếu dưới khóa là thu hẹp được cửa sổ này.
- Trạng thái đã cách ly thật (APPROVED_USED) chỉ được kiểm bằng unit test. Trong E2E chỉ thử với request PENDING, vì cách ly thật cần bấm Yes ở hộp thoại Windows.
- Không làm CLI `scans delete` (tùy chọn).

## Kiểm tra
| Hạng mục | Kết quả |
|---|---|
| Unit + API `test_task18_delete` | 25 passed |
| Launcher `test_task18_launcher` + `test_task13_launcher` | 8 passed |
| Full suite `python -m pytest tests` (system Python) | 1307 passed, 0 failed, 4 skipped, 103 subtests passed |

Ở lần chạy full suite trước khi sửa theo review, `test_task13_lab::test_same_request_concurrent_start_is_one_node_c_transition` fail 1 lần. Chạy riêng thì luôn pass. Đánh giá là test flaky, không liên quan TASK 18.

### E2E trên host
Home tạm, chỉ dùng bản sao lành tính whoami/ping/hostname.exe của System32. Owner chưa thử lại trên máy của mình.

| Bước | Kết quả |
|---|---|
| Quét 3 file (FAST) | PASS |
| Xóa 1 file bằng checkbox, có toast | PASS |
| Esc đóng modal | PASS |
| Tạo request cách ly ping.exe rồi "Xóa tất cả": ping.exe bị bỏ qua kèm lý do, còn lại bị xóa, trên đĩa chỉ còn dữ liệu của ping | PASS |
| Ctrl+C start.cmd: cổng trống, mở lại được ngay (2 lần) | PASS |

- Console trình duyệt: 0 lỗi.
- Sửa M1–M3 được kiểm bằng test. Sau các sửa đó chưa chạy lại E2E trên trình duyệt.

### E2E chạy lại sau khi sửa M1–M3 (2026-12-13)
Home tạm mới, chỉ dùng bản sao lành tính whoami/ping/hostname.exe.

| Bước | Kết quả |
|---|---|
| Quét 3 file (FAST) | PASS |
| Xóa whoami.exe bằng checkbox, toast "Đã xóa 1 kết quả", còn 2 dòng | PASS |
| Tạo request cách ly ping.exe sau khi đã thêm khóa (HTTP 202, PENDING) | PASS |
| Esc đóng modal "Xóa tất cả" | PASS |
| "Xóa tất cả" khi ping.exe có request PENDING: xóa 1, bỏ qua 1 kèm lý do, chỉ còn ping.exe | PASS |
| Approve cách ly thật sau khi thêm khóa | **NOT_RUN** (cần Owner bấm Yes ở hộp thoại Windows, lần này không có Owner) |
| Ctrl+C start.cmd: "Đã tắt.", cổng trống (2 lần) | PASS |

Console trình duyệt: 0 lỗi.

## Re-review phần sửa M1: PASS
Commit được review: a8d97e9. Kết luận của reviewer:
- Không có deadlock. Hộp thoại Windows chạy xong rồi mới lấy case lock. Thứ tự khóa luôn một chiều: request trước, case sau.
- Logic cách ly và khôi phục giữ nguyên.
- Nhóm test quarantine/15/18/web/lab: 139 passed, 0 failed, 0 skipped.

Giới hạn còn lại, không chặn commit:
- `submit_ai`, scan lấy kết quả từ cache (cache-hit), request LAB_REAL và BLOCK giả lập (mock) không lấy case lock.
  - Khoảng hở chỉ cỡ mili giây.
  - Trường hợp xấu nhất: một SCAN hoặc job trỏ tới case đã bị xóa. Đường khôi phục cách ly không bị mất.
- Các file `mvp/locks/CASE-*.lock` không bao giờ được dọn (nit).
- Approve cách ly thật sau khi thêm khóa: NOT_RUN. Chờ Owner bấm Yes ở hộp thoại Windows trong lần test tới.
