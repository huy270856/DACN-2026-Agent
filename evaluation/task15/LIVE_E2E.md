# TASK 15C — E2E cách ly file thật trên host (2026-12-12)

**Ai chạy:** session dev (Claude) chạy trên máy host, dưới tài khoản Windows `Admin` của Owner.
- Lệnh CLI và các cú bấm trên dashboard đều do session này thực hiện qua Playwright, không phải Owner tự bấm.
- D8 ghi người duyệt là tài khoản OS chạy lệnh (`LocalOsAuthenticator`), nên người yêu cầu và người duyệt trùng nhau (`same_subject_approval=true`, giới hạn máy một người dùng đã biết).

**File đích:** bản copy của `C:\Windows\System32\PING.EXE`, đặt trong thư mục tạm của session, ngoài repo.
- SHA-256 `e4224d18…dd468`.
- Chạy bằng `-t 127.0.0.1`, là tiến trình lành tính chạy lâu.
- Không có file nghi vấn nào được chạy.

**Home DACN:** một thư mục tạm mới cho mỗi luồng. Đã xóa sau khi chạy.

## 1. CLI

Output đầy đủ ở [live_raw/01_cli_live_e2e.txt](live_raw/01_cli_live_e2e.txt), đã che tên máy, SID và tên group.

| Bước | Kết quả | Trạng thái |
|---|---|---|
| Chạy `fakeping.exe -t` | PID 18736 | — |
| `scan --fast --file …fakeping.exe` | `COMPLETED`, `benign`, `NO_ALERT`, case `CASE-d970…` | PASS |
| `prevention quarantine --case …` | request `APR-57ed…`, mã xác nhận `4f9b2dd7`, danh sách tiến trình `[fakeping.exe 18736]`, effect summary ghi đường dẫn, SHA và tiến trình | PASS |
| `approve` không có `--mode live` | rc 6, `QUARANTINE_NEEDS_LIVE_MODE` | PASS (từ chối đúng) |
| `approve --mode live` | `QUARANTINED_VERIFIED`; tiến trình 18736 `TERMINATED`; move `RENAME`; receipt `RCP-b645…` `IN_NODE_C`, revision 16 | PASS |
| Tiến trình còn sống? File gốc còn? | `alive=False`, `exists=False` | PASS |
| ACL của bản cách ly | `Everyone:(DENY)(X)` | PASS |
| Chạy bản cách ly | bị từ chối (Windows không cho chạy) | PASS |
| Node C | `lifecycle READY_FOR_INVESTIGATION` (không đổi); `response_history` có 1 receipt `QUARANTINE_FILE`, approver `Admin`, đủ pid/name/create_time và đường dẫn cách ly; note "Node C executed no OS action" | PASS |
| `rollback` (khôi phục) | `RESTORED_VERIFIED`; receipt `RCP-2f5a…` `RESTORE_FILE`, `restores_receipt_id` = receipt cách ly; revision 17 | PASS |
| File gốc sau khôi phục | có lại, SHA trùng bản ban đầu | PASS |
| Chạy lại sau khôi phục | exit 0 | PASS |
| `prevention list` và journal | state `RESTORED`; journal có 3 dòng: request, approve+execute, restore | PASS |

## 2. Dashboard

Dashboard chạy với `--port 8799` trên loopback. Thao tác qua Playwright trên trang chi tiết file. Lệnh POST đi qua token và Origin, giống job API.

| Bước | Kết quả | Trạng thái |
|---|---|---|
| Chạy `webping.exe -t` (PID 18348) rồi `scan --fast` | case `CASE-4427…` | — |
| Thẻ "Cách ly file (thật)" → "Yêu cầu cách ly file này" | Tạo request, trạng thái "Đang chờ duyệt", có giờ hết hạn. Nút AI bị khóa vì đang có yêu cầu chờ (K3) | PASS |
| "Duyệt cách ly…" | Hộp xác nhận ghi: cảnh báo đây là thay đổi THẬT, đường dẫn đầy đủ của file, "webping.exe (PID 18348)", mã `2c13c104` và ô nhập mã | PASS |
| Gõ mã → "Cách ly ngay" | Trang tải lại, hiện nút "Khôi phục…". Tiến trình 18348 đã chết, file gốc không còn, chạy bản cách ly bị `WinError 5 Access is denied`. Node C có receipt `QUARANTINE_FILE` `QUARANTINED_VERIFIED`, approver `Admin`, pids `[18348]`, lifecycle giữ `READY_FOR_INVESTIGATION` | PASS |
| "Khôi phục…" → gõ mã → "Khôi phục file" | Hiện "Đã khôi phục file". File có lại với SHA trùng, chạy lại rc 0. Node C có receipt `RESTORE_FILE` `RESTORED_VERIFIED`, `restores_receipt_id` trỏ về receipt cách ly, revision 17 | PASS |

## 3. Ghi chú và giới hạn

- **Không cách ly nửa vời:** chỉ được kiểm bằng unit test (`TERMINATE_FAILED`, tiến trình chạy lại, lỗi ACL → `MANUAL_CHECK_REQUIRED`). E2E không cố tình gây lỗi.
- **Một lần kiểm bị treo:** khi tôi dùng `Start-Process` của PowerShell để thử chạy bản cách ly, lệnh bị treo tới timeout, có lẽ do shell hiện hộp thoại lỗi. Tôi đã dừng tác vụ đó và kiểm lại bằng `subprocess`, kết quả `WinError 5`. Đây là cách kiểm, không phải lỗi sản phẩm.
- **Tiến trình mới sau khi duyệt:** tiến trình xuất hiện sau lúc tạo yêu cầu thì không nằm trong danh sách đã duyệt, nên action bị từ chối với `PROCESSES_CHANGED` và không có tác động nào (unit test). Người dùng phải tạo yêu cầu mới.
- **Phạm vi:** đây không phải chặn thời gian thực. Bản copy ở nơi khác vẫn chạy được. Chủ file có thể tự gỡ ACE. Tiến trình của user khác thì không khớp được.
- **Đây không phải bằng chứng trên malware.** Chỉ dùng file lành tính.

## 4. Chạy lại sau review 15C (M1–M4 và Low đã sửa)

**CLI:** chạy lại toàn bộ luồng; kết quả giống mục 1 (output ở [live_raw/02](live_raw/02_cli_live_e2e_after_review.txt)).
- Không có `--mode live` thì rc 6.
- Cách ly: `QUARANTINED_VERIFIED`, tiến trình dừng, ACL `Everyone:(DENY)(X)`, chạy lại bị từ chối, receipt `IN_NODE_C`.
- Khôi phục: `RESTORED_VERIFIED`, SHA trùng, chạy lại exit 0. Lifecycle giữ nguyên, revision lên 17.

**Dashboard với hộp thoại native thật (M1):** mục đích là kiểm rằng không ai bấm thì không có gì xảy ra. Bấm Yes thật là bước nghiệm thu của Planner/Owner.

| Bước | Kết quả | Trạng thái |
|---|---|---|
| Yêu cầu cách ly → "Duyệt cách ly…" → gõ đúng mã → "Cách ly ngay" | Web hiện "Đang dừng tiến trình và cách ly…" | — |
| Sau 3 s, liệt kê cửa sổ desktop | Có cửa sổ hiển thị tên `DACN - xác nhận thay đổi thật`; ping vẫn sống; file vẫn còn | PASS (hộp thoại thật xuất hiện) |
| Không ai bấm, chờ hết 60 s | Web báo `NATIVE_CONFIRMATION_DECLINED: nothing was changed (No, closed or no answer in time)` | PASS |
| Kiểm tác động | Ping vẫn sống, file còn, thư mục cách ly rỗng, Node C không có receipt (revision 15 không đổi), journal có `native_confirm` với `DECLINED_OR_TIMEOUT` | PASS |

**Chưa chạy:** bấm Yes thật trên hộp thoại. Phần sau khi bấm Yes (cách ly, khôi phục, receipt) đã được kiểm:
- bằng confirmer giả trong test: `test_task15_live_wiring`, gồm các ca No, timeout, lỗi hộp thoại, và khôi phục cũng phải có Yes;
- bằng E2E dashboard ở mục 2, chạy trước khi có hộp thoại.

## 5. Nghiệm thu Owner (bấm Yes thật), 2026-12-13 khoảng 09:54 giờ máy

Planner yêu cầu tiêu đề "3. Nghiệm thu Owner", nhưng file đã có mục 3 (ghi chú) và mục 4, nên mục này đánh số 5.

**Ai làm gì:**
- **Owner** tự bấm trên dashboard và tự bấm **Yes** trên hộp thoại native của Windows, cho cả bước cách ly lẫn bước khôi phục.
- **Planner** thu bằng chứng, rồi để lại thư mục home nghiệm thu cho session dev đọc.
- **Session dev** đọc trực tiếp journal, case Node C, metadata cách ly, file đích và ACL (2026-12-13), sau đó xóa thư mục đó theo yêu cầu.

**Đối tượng:** `fakeping.exe` là bản copy của `PING.EXE`, SHA-256 `e4224d18…dd468`, chạy bằng `-t 127.0.0.1`, PID 3348. `scan --fast` cho case `CASE-d794f066…`, kết quả `benign`/`NO_ALERT`.

| Bước | Bằng chứng (dev đã đọc lại từ file) | Trạng thái |
|---|---|---|
| Owner bấm "Duyệt cách ly…", gõ mã, rồi bấm Yes trên hộp thoại native | Journal có `approve+execute`, `mode live`, approver `Admin`, `same_subject_approval true`, `QUARANTINED_VERIFIED`. Node C có receipt `QUARANTINE_FILE` `RCP-e6072c43…`: `processes_stopped` = [3348 `fakeping.exe` `TERMINATED`], `authentication_method local_os_account`. Planner xác nhận PID 3348 đã mất | PASS |
| Owner bấm "Khôi phục…", gõ mã, rồi bấm Yes (ảnh chụp của Owner có hộp "DACN - RESTORE from quarantine", mã `8f428ff7`) | Journal có `restore`, `RESTORED_VERIFIED`, `IN_NODE_C`. Node C có receipt `RESTORE_FILE` `RCP-84900db9…` với `restores_receipt_id` = `RCP-e6072c43…`. Metadata cách ly ở trạng thái `RESTORED`, thư mục cách ly không còn file `.quarantined` | PASS |
| Sau khôi phục | File có lại, SHA-256 trùng `PING.EXE`, `icacls` không còn ACE deny. Planner chạy lại, exit 0. Case vẫn `READY_FOR_INVESTIGATION`, revision 17, có đủ 2 receipt | PASS |

**Kết luận:** PASS, có người bấm thật.

**Giới hạn bằng chứng:**
- Owner không chụp màn hình bước cách ly. Bằng chứng cho bước đó là journal, receipt và tiến trình đã mất.
- Khi bấm Yes, code không ghi một dòng journal riêng cho hộp thoại (chỉ trường hợp từ chối mới ghi `native_confirm`). Vì vậy "người bấm Yes" là xác nhận của Owner/Planner, còn file chỉ chứng minh tác động đã xảy ra và được duyệt qua D8.
- Người duyệt trùng người yêu cầu (máy một người dùng), như đã ghi ở mục 3 và trong `docs/CONTRACTS.md`.

**Còn lại trước khi commit:**
- 2 bước AI live (chờ Owner bật Ollama);
- một lần chạy full suite mới.
