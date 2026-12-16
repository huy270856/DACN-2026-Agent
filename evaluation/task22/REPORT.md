# TASK 22A/22B: "Xem sâu", xem mã tĩnh bằng REA/Ghidra

Owner duyệt ngày 2026-12-15. Nhánh `feat/task22-rea`, tách từ `feat/task20-quarantine-retention` (46105c5). Commit local, chưa push. 22C (bộ pilot VM và protocol đóng băng) chưa làm: phải báo coordinator trước.

## Hoàn thành kỹ thuật: PASS
- Code, hợp đồng, D4/D5/D6, giao diện và unit test đã xong. Full suite xanh (mục 5).
- **E2E thật lần 5** (adapter hiện tại, Owner/người dùng duyệt chạy lại ngày 2026-12-16):
  - notepad: DONE trong 201 giây, 8 hàm.
  - whoami: DONE trong 25 giây.
  - InstallUtil (.NET): DONE trong 1,8 giây.
  - Cả ba không còn scratch sót lại.
- Reviewer: PASS sau khi sửa lỗi High H1.
- Playwright: PASS, kể cả thẻ hàm và mã giả của notepad.

## Hoàn thành nghiên cứu: không áp dụng
Đây là công cụ cho người đọc. AI không đọc mã và không kết luận từ mã (bài học TASK 11C). Không đổi detector, ngưỡng, D8 hay luồng cách ly.

## 1. Thành phần
| Phần | File |
|---|---|
| Tool D1–D9 `static.code_view_rea` 0.1.0 | `investigation_v4/code_view_tool.py` (D2 install với pin, D7 normalize, runner) |
| Adapter (chạy dưới D6) | `investigation_v4/code_view_adapter.py` |
| Chọn hàm và chuỗi hành vi | `investigation_v4/code_rules.py` (`code-select-v1`, `code-chain-rules-v1`) |
| Tiến trình Low integrity | `investigation_v4/low_integrity.py` |
| Cài đặt ngoài Git | `investigation_v4/rea_tools.py`, `rea_tools_manifest.json`, `dacn/install_rea.py`, `setup.cmd` |
| Hợp đồng | `d0/schemas/code-view-{input,output}-v1`, `effects.writes_isolated_scratch`, `docs/CONTRACTS.md` (mục TASK 22A) |
| D4/D5/D6 | `policy_engine.py` (`scratch_write_tools`), `executor.py` (xóa scratch, giới hạn RAM), `execution_control.py` |
| Giao diện | `webui/js/pages/code.js` (`#/code/<scan>`), nút "Xem sâu" ở trang chi tiết, API `GET /api/v2/files/<scan>/code-view` và `POST /api/v2/code-view` |

## 2. Kiểm soát (containment-v1, KHÔNG phải sandbox cấp OS)
- **Low integrity:** rea (Node) và Ghidra (Java) chạy bằng token SAFER NORMALUSER hạ xuống Low integrity. Tiến trình được tạo ở trạng thái suspended, đưa vào Job rồi mới resume.
- **Chỉ ghi được trong scratch:**
  - `<run>/scratch` được gắn nhãn Low, và HOME, APPDATA, TEMP trỏ vào đó. Đây **không** phải chỗ duy nhất tiến trình Low ghi được: các chỗ có nhãn Low như LocalLow vẫn ghi được (xem giới hạn bên dưới).
  - Test thật: tiến trình Low ghi vào thư mục Medium bị từ chối, ghi vào scratch thì được.
  - E2E lần 5 (11:00:23–11:04:11 giờ máy): không có file nào mới hoặc bị sửa trong `%USERPROFILE%\AppData\LocalLow` và `%APPDATA%\ghidra` trong khoảng đó (kiểm theo LastWriteTime). LocalLow vẫn có ghi ở thời điểm khác, do cache chứng chỉ của Windows (CryptnetUrlCache) và trình duyệt Playwright sau E2E. Chỉ kiểm một lần chạy, không phải bằng chứng cho mọi file.
- **Job Object:**
  - Lồng trong Job của D6, kill-on-close.
  - Giới hạn RAM 6 GiB riêng cho tool loại này; analyzer khác giữ 640 MiB.
  - Hạn chót 225 giây trong adapter (dừng mềm sớm hơn để trả phần đã có) và 240 giây ở D6. Output tối đa 256 KiB.
- **Xóa scratch:**
  - Adapter xóa trước khi trả kết quả, D5 xóa lại sau khi adapter thoát. Không đi theo link/junction; dùng đường dẫn `\\?\` vì Ghidra tạo đường dẫn dài hơn 260 ký tự.
  - Nếu không xóa được, receipt ghi `CLEANUP_INCOMPLETE` và executor tự cách ly.
- **Giới hạn đã biết:**
  - **Mạng KHÔNG bị chặn.** Cần luật tường lửa (quyền admin) hoặc AppContainer.
  - Tiến trình Low vẫn đọc được phần lớn ổ đĩa và ghi được vào các chỗ có nhãn Low. Job không giới hạn số tiến trình con.
  - Chỉ các file đầu vào được hash lại mỗi lần chạy. Cây rea/Ghidra/JDK chỉ được kiểm tree digest lúc cài.

## 3. Danh sách lệnh và đầu vào
- **Lệnh được phép:** inspect, function, decompile, xrefs, search, trace, inspect-managed-members, inspect-managed-native-boundaries, inspect-pe-resources, ánh xạ sang tên tool MCP cố định.
- **Lệnh bị chặn:** mọi tên có gdb, rizin, debug, frida, capture, observe, attach, launch, spawn, process, run_, execute, inject, emulat, browser, mitm hoặc pwn bị từ chối trước khi xét danh sách được phép.
- **Tham số:** `code-view-input-v1` chỉ chứa hai hằng số. Mọi truy vấn gửi cho rea do code tin cậy đặt.
- **Chuỗi lấy từ file:** chỉ được dùng làm từ khóa `trace_feature` để tìm hàm tham chiếu tới chuỗi đó, tức là dữ liệu chứ không phải lệnh.

## 4. Thời gian và RAM đo được (máy DEV, 16 luồng, 32 GB)
| File | Lần | Kết quả | Thời gian | Peak RAM của Job |
|---|---|---|---|---|
| whoami.exe (native) | 1 | DONE, 0 hàm có dấu hiệu | 59 s | 1621 MiB |
| whoami.exe | 2 (chạy song song với một phép đo khác) | DONE, 0 hàm | 84 s | – |
| InstallUtil.exe (.NET) | 1 / 2 | DONE, 0 hàm | 3,1 s / 5,9 s | 397 / 403 MiB |
| notepad.exe | 1 (heap 2,5 GiB) | FAILED (TIMEOUT, scratch còn sót vì đường dẫn dài) | 226 s | 2100 MiB |
| notepad.exe | 2 (heap 4 GiB) | FAILED (TIMEOUT) | 226 s | 2179 MiB |
| notepad.exe | 3 (tắt bớt analyzer) | TIMEOUT sạch, scratch đã xóa | 226 s | 2859 MiB |
| notepad.exe | 4 (tool nhẹ, dừng mềm) | NOT_RUN: Claude Code dừng vì máy thiếu RAM | – | – |
| **notepad.exe** | **5 (adapter hiện tại)** | **DONE**, 8/31 hàm, 0 chuỗi hành vi, `partial` = false | **201 s** (Ghidra phân tích 117 s) | **2885 MiB** |
| **whoami.exe** | **5** | **DONE**, 0 hàm | **25 s** | **1627 MiB** |
| **InstallUtil.exe** | **5** | **DONE**, 0 hàm | **1,8 s** | **400 MiB** |

- Lần 5 chạy khi máy rảnh (Ollama tắt), giới hạn RAM của Job là 6144 MiB. Cả ba: integrity LOW, có Job Object, scratch đã xóa, không file nào sót lại.
- **notepad ra 0 chuỗi hành vi là hợp lý.** Các hàm được chọn ghi file, ghi registry (`Software\Microsoft\Notepad`), gọi `ShellExecuteW` với link trợ giúp và `GetProcAddress` (WIL/ntdll). Không có tổ hợp nào khớp quy tắc tải về rồi chạy, tiêm tiến trình hay khóa Run.
- Thời gian notepad khá sát ngân sách 240 giây. Trên máy chậm hơn hoặc với file lớn hơn, kết quả có thể là `partial` hoặc TIMEOUT.

- **whoami và InstallUtil ra 0 hàm là đúng:** whoami không import API nào trong danh mục (đã kiểm bằng pefile), và InstallUtil không gọi API .NET nào trong danh mục.
- **Đo riêng bằng probe** (rea MCP ở Low integrity trong Job):
  - Phân tích notepad: 168 s, 218–247 s tùy tải máy, và khoảng 152 s khi tắt 6 analyzer.
  - Mỗi `trace_feature` sau khi phân tích khoảng 0,0 s. `procedure_pseudo_code` 0,9 s. `analyze_function` 2,8 s và trả về 4 MB, nên adapter không dùng nữa.

## 5. Kiểm thử
- `tests/test_task22_code_view.py`: 38 passed (sau khi sửa theo review). Nội dung:
  - danh sách lệnh được phép/bị chặn;
  - model không chèn được tham số;
  - chọn hàm tất định;
  - các quy tắc chuỗi hành vi;
  - D4 scratch;
  - executor xóa scratch, không đi theo junction, đặt giới hạn RAM;
  - tiến trình Low không ghi được ra ngoài;
  - TIMEOUT, chặn message quá lớn, chặn output vượt ngân sách;
  - NOT_AVAILABLE và TOO_LARGE không chạy tool;
  - DTO giữ mã dưới dạng chữ;
  - viewer không dùng HTML.
- `tests/test_task12_web.py`: thêm test API code view (trạng thái NONE, 400/403/404/409).
- **Full suite** (`python -m pytest tests`, Python hệ thống), chạy lại sau khi sửa theo review: **1363 passed, 0 failed, 5 skipped**, 105 subtests, 903 giây.
  - 2 SyntaxWarning đến từ `test_security_resilience.py` và `test_windows_advanced.py` ở gốc repo, có từ trước.
  - Lần chạy trước khi sửa: 1361 passed, 0 failed, 5 skipped. Không test nào bị skip trong file TASK 22.
- **Reviewer (lần 1): FAIL** vì một lỗi High:
  - **H1:** quy tắc chuỗi hành vi nhận hàm ở dạng danh sách (đầu ra thật của adapter) nhưng đọc như dict, nên không chuỗi nào dựa trên API hoặc chuỗi ký tự của chính hàm có thể khớp. Test cũ dùng dict viết tay nên không bắt được.
  - Đã sửa: `chains()` nhận cả hai dạng. Thêm `AdapterScanToChainTests`, chạy `native_scan` với Session giả rồi đưa đầu ra qua `chains()`.
- **Medium đã sửa:**
  - M1: tiến trình Low chỉ kế thừa ba đầu pipe (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). Test `LowIntegrityHandleTests` đã được đối chứng: cùng phép thử in ra "LEAK" khi cho kế thừa.
  - M2 (một phần): K3 `investigate()` từ chối khi đang xem sâu.
  - M3: tài liệu ghi rõ LocalLow vẫn ghi được và Job không giới hạn số tiến trình.
  - M4: sửa docstring.
- **Medium còn lại, ghi nhận, không sửa:**
  - Kiểm tra AI và kiểm tra code view chạy dưới hai khóa khác nhau nên có thể đua nhau (TOCTOU). Node C vẫn nhất quán nhờ `expected_revision` của D9, chỉ job thua bị lỗi.
  - Chế độ agent cũ (legacy) tóm tắt mọi evidence SUCCESS, kể cả mã giả UNTRUSTED. Projector v4/v5 (mặc định) lọc facet nên không bị.
- **Reviewer (lần 2): PASS.** Không còn High/Critical. Còn mở: race M2 (Medium), chmod trước unlink và pin cây runtime chỉ lúc cài (Low).
- **Playwright lần 1 (phạm vi hẹp):** dashboard chạy trên home E2E tạm (chỉ file lành), không bấm chạy REA.
  - Trang Xem sâu của whoami: DONE, 0 hàm, có câu "không chứng minh file an toàn".
  - notepad: FAILED có giải thích. InstallUtil tải được.
  - Từ trang chi tiết, dùng Tab tới "Xem sâu" rồi Enter thì mở đúng trang. Esc không gây lỗi; trang không có hộp thoại nên Esc không có việc gì để đóng.
  - Console: 0 lỗi, 0 cảnh báo.
- **Playwright lần 2: PASS** trên home của E2E lần 5.
  - Từ trang chi tiết bấm "Xem sâu" thì mở trang của notepad. Trang hiện 8 thẻ hàm: API, nhóm tiếng Việt, chuỗi URL, "Được gọi từ" và mã giả.
  - Cả 8 khối `pre` không có phần tử con, tức mã chỉ ở dạng chữ. Khối mã nhận focus bằng bàn phím (tabindex 0).
  - Không có inline style hay script trong `main`. Esc không gây lỗi. Console: 0 lỗi, 0 cảnh báo.
- **Sửa sau E2E (nhỏ, kèm test):**
  - DTO đưa `partial` ra trang, và trang báo "danh sách có thể chưa đủ" khi việc tìm hàm dừng sớm. Trước đó người đọc không được báo.
  - `size_bytes` = 0 (tool nhẹ không trả kích thước) được hiện là không rõ, thay vì "0 byte".

## 6. Quyết định và lệch so với đề bài
- **Không tự chạy trong quét AI.** Mỗi file sẽ tốn thêm 1 đến 4 phút; chỉ chạy khi người dùng bấm "Xem sâu". Đề bài cho phép cả hai đường.
- **Danh mục API mở rộng.** `structure_rules.py` chỉ có `IMP_DYNAMIC_RESOLVE`, nên danh mục (12 nhóm) được thêm vào `code_rules.py` và đánh version cùng `code-select-v1`.
- **File .NET không có mã giả,** vì Ghidra từ chối file managed. Trang hiện danh sách lời gọi, `ldstr` và P/Invoke từ `inspect-managed-*`.
- **Tắt 6 analyzer của Ghidra** cho vừa ngân sách thời gian. Hệ quả: hàm thư viện giữ tên FUN_ và kiểu tham số thô hơn. Điều này được ghi trong `limitations` của mỗi kết quả.
