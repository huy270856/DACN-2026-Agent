# TASK 15C — ghi chú thiết kế: nhật ký cách ly vào Node C và các điểm cần Planner quyết

Trạng thái: phần 1 (engine) đã viết; nối dây chưa làm. Phần 1 gồm hai file mới:
- `response/prevention/live.py` (`prevention-live-v1`);
- `tests/test_task15_live_quarantine.py`: 10 test, pass 3/3 lượt.

Chưa sửa `dacn/mvp.py`, `api.py`, `cli.py` hay `webui`. Chưa commit.

## 1. Engine `prevention-live-v1`, đúng theo plan 15C

- **Điều kiện target** (`check_target`), lỗi nào cũng là từ chối:
  - đường dẫn tuyệt đối, ổ cục bộ cố định (`GetDriveTypeW == DRIVE_FIXED`), không phải UNC;
  - trong chuỗi thư mục không có symlink/reparse point (cùng quy tắc với `Prevention._no_links`), và `realpath` phải trùng với đường dẫn gốc;
  - không nằm trong `%SystemRoot%`, DACN home hay thư mục cách ly; không phải `sys.executable`;
  - phải là file thường, tối đa 512 MiB.
- **Lúc apply:**
  - băm lại SHA-256; khác `verified_digest` thì báo `TARGET_CHANGED`, không có tác động nào;
  - nếu có tiến trình khớp PID 0/4 hoặc tên csrss/lsass/smss/wininit/winlogon/services/lsaiso/System/Registry thì từ chối cả action (`PROTECTED_PROCESS`).
- **Intent và tính dùng một lần:**
  - `quarantine/<action_id>.intent.json` được tạo kiểu exclusive (`open("x")`) trước mọi tác động, nên apply lần hai báo `ALREADY_USED`;
  - phase được cập nhật qua tmp + `os.replace`.
- **Diệt tiến trình** bằng psutil 7.2.2:
  - chỉ khớp tiến trình có `realpath`+`normcase` của image trùng đúng target;
  - kiểm lại `create_time`, nên PID đã bị tái dùng thì không động tới;
  - thứ tự `terminate()` → chờ 5 s → `kill()` → chờ;
  - nếu `AccessDenied` hoặc timeout thì báo `TERMINATE_FAILED`, ghi phase `FAILED_TERMINATE` và **không di chuyển file**;
  - nếu tiến trình chạy lại ngay sau khi bị diệt thì cũng báo `TERMINATE_FAILED`.
- **Cách ly:**
  - di chuyển bằng `os.replace` sang `<home>/quarantine/<action_id>.quarantined`; nếu file còn bị khóa ngay sau khi tiến trình thoát thì retry tối đa 3 s;
  - khác volume thì copy → kiểm SHA → xóa file gốc;
  - chặn chạy bằng `icacls <file> /deny *S-1-1-0:(X)`, tham số cố định; icacls lấy từ `%SystemRoot%\System32`;
  - ghi metadata: đường dẫn gốc, SHA, thời điểm, người duyệt, các tiến trình đã diệt (pid, name, create_time, kết quả).
- **Verify:**
  - đường dẫn gốc trống, file cách ly còn và đúng SHA, không còn tiến trình nào chạy từ đường dẫn gốc;
  - có intent mà không có metadata (crash giữa chừng hoặc thất bại), hoặc icacls lỗi, thì trả `MANUAL_CHECK_REQUIRED`, không tự đoán.
- **Khôi phục:**
  - chỉ khi trạng thái là QUARANTINED và file cách ly đúng SHA;
  - đường dẫn gốc đã có file khác thì báo `ORIGINAL_PATH_OCCUPIED` và không ghi đè;
  - gỡ deny ACE, chuyển file về (đường copy dùng `open("xb")`), kiểm SHA;
  - phải có xác nhận riêng ở caller (D8), như `rollback()`.
- **Test trên file tạm**, và tiến trình duy nhất được chạy là **bản copy của `PING.EXE`**:
  - đã kiểm: tiến trình chết; file vào thư mục cách ly; chạy lại file cách ly bị từ chối (OSError); khôi phục xong chạy lại được;
  - các trường hợp bị từ chối, junction, `TARGET_CHANGED`, dùng lại action, crash giữa intent và tác động, lỗi ACL, tái dùng PID, khôi phục khi đường dẫn đã bị chiếm.
- **Giới hạn:**
  - tiến trình mà tài khoản hiện tại không đọc được image path (của user khác hoặc được bảo vệ) thì không khớp được, chỉ được đếm (`unreadable_count`);
  - đây không phải chặn thời gian thực: bản copy ở nơi khác vẫn chạy được;
  - người sở hữu file có thể tự gỡ ACE;
  - phần diệt tiến trình **không** được kiểm trên malware.

## 2. Nhật ký vào Node C: lifecycle không cho ghi, cần Planner quyết

Kiểm thực tế: case sinh ra từ `scan` và `scan --fast` (E2E 15B, 3 case) đều có `lifecycle_status = READY_FOR_INVESTIGATION`.

`case_manager._response` cho bản ghi kiểu cũ (`human_approved` + `description`) chỉ chấp nhận `AWAITING_APPROVAL` hoặc `INVESTIGATING`, nên ghi `response` trực tiếp sẽ bị từ chối ("Response record requires investigation"). Có ngoại lệ: bản ghi receipt `response-audit-v2/v3/lab-v1` đi qua `_response_receipt`, đường này **không kiểm lifecycle** vì nó là audit của một thao tác đã xong.

Các phương án:

| # | Cách | Đổi schema/contract? | Đánh giá |
|---|---|---|---|
| A | Chuyển case `START_INVESTIGATION` (READY → INVESTIGATING) rồi ghi `response` kiểu cũ | Không | Không khuyến nghị: tạo ra một "cuộc điều tra" không có thật chỉ để mở khóa ghi, làm sai ý nghĩa lifecycle |
| **B** | Thêm envelope `response-audit-live-v1` đi qua đường receipt, giống lab-v1: receipt gồm action_id, `prevention-live-v1`, sha256, đường dẫn gốc và đích, các tiến trình đã diệt, kết quả verify, approver, `approved_at_revision`; Node C chỉ lưu audit, không cấp quyền OS | **Có**: version envelope mới trong `case_manager._receipt_payload` và validator trong `response.control.contract` (hoặc validator riêng nằm trong `response/prevention`) | **Khuyến nghị**: nhất quán với LAB receipt đã có, không ép lifecycle, version rõ ràng. Cần Planner/Owner duyệt version mới |
| C | Chỉ ghi nhật ký ngoài Node C (metadata cách ly + journal mvp) | Không | Không đạt yêu cầu plan ("nhật ký có trong Node C") |

Với B: validator nên đặt trong `response/prevention/` để không phụ thuộc `response/control` (MOCK, vùng cấm). `_receipt_payload` hiện import `response.control.contract`, nên nhánh live cần một hàm validate riêng. Tôi chờ Planner chọn rồi mới làm.

## 3. Đọc request/journal prevention bằng `read_text` (đánh giá lại ghi chú 15B)

- `dacn/mvp.py::_save` ghi file request bằng `Path.write_text`. Cách này **không atomic**: mở file với chế độ truncate rồi mới ghi.
- Reader (`_load`, `list_requests`, `_requests` của dashboard qua `_small_json`) vì vậy có thể đọc trúng **file rỗng hoặc dở**. Khi đó lỗi là `ValueError` (JSON hỏng), không phải `PermissionError`.
  - Dashboard tính file đó là unreadable và K3 từ chối (fail-closed), nên không sai kết quả.
  - Nhưng nếu `approve` hoặc `rollback` đọc trúng thì lệnh hỏng, và nếu writer crash giữa chừng thì file request có thể hỏng vĩnh viễn.
- Journal `.jsonl` ghi kiểu append. Reader bỏ dòng rỗng nhưng không bỏ dòng dở.
- Luồng demo 15B không chạm tới chỗ này: không file nào nằm trong lab root nên không tạo request. Vì vậy **chưa tái hiện được trên demo**.
- **Đề xuất cho phần nối dây 15C** (sửa `dacn/mvp.py`, làm sau khi 15A/15B commit):
  - request ghi bằng `cm.write_atomic` và đọc bằng `cm.read_json`, để có retry sharing của cả hai phía;
  - reader journal bỏ qua dòng cuối nếu dòng đó dở, và báo `unreadable`;
  - kèm test tái hiện, ví dụ 1 thread `_save` liên tục và 1 thread `list_requests`.

## 4. Quyết định của Planner và phần đã làm (phần 2)

- **Ghi Node C:** Planner chọn B. Đã làm `response-audit-live-v1`, chi tiết trong `docs/CONTRACTS.md`.
  - Validator ở `response/prevention/receipt.py`.
  - `case_manager` chỉ thêm version vào `RECEIPT_AUDIT_VERSIONS` và rẽ nhánh validator.
  - `orchestrator/trust.py::historical_receipt_envelope` cũng phải thêm nhánh chọn validator: đây là chỗ D8 ký receipt, nên không tránh được.
- **Request và journal:** ghi bằng `cm.write_atomic`, đọc bằng `cm.read_json`. Reader journal chỉ bỏ dòng cuối nếu dòng đó dở. Có test hammer và test dòng dở.
  - Còn giới hạn: khi reader đọc liên tục không nghỉ, writer có thể hết 1 s retry và báo PermissionError. Test đặt nhịp 2 ms thì pass. Dashboard thực tế poll khoảng 1 s/lần.
- **Nối dây:** chi tiết ở `LIVE_E2E.md`.
  - `mvp.request_quarantine`; `approve --mode live` và `rollback` cho request `QUARANTINE`.
  - CLI `prevention quarantine`.
  - Dashboard: thẻ "Cách ly file (thật)", POST `/api/v2/quarantine/{request,approve,restore}`. Web layer đi qua `dacn.commands`, giống lab, nên test guard chỉ thêm 4 tên vào allowlist.
- **Danh sách tiến trình nằm trong `effect_summary`,** tức là thuộc action digest đã duyệt. Có tiến trình mới thì `PROCESSES_CHANGED`.
- **Khôi phục** có D8 `record_decision` riêng, cho một request `RESTORE_FILE` mới, nên receipt riêng không bị dedup trùng `action_id`.
