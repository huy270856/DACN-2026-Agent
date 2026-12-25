# API dashboard `dashboard-api-v1` (TASK 12)

Chạy: `python -m dacn --home <home> dashboard --port 8765`, rồi mở `http://127.0.0.1:8765/`. Giao diện `webui/` chỉ biết các JSON dưới đây. Thêm trường là được; đổi nghĩa hoặc bỏ trường phải lên v2.

## Endpoint
| Method | Đường dẫn | Trả về |
|---|---|---|
| GET | `/api/v1/files` | `files[]`, `counts` theo trạng thái, `unreadable`, `scan_command` |
| GET | `/api/v1/files/{scan_id}` | Các trường của một dòng và `headline`, `next_step`, `notes[]`, `case_error`, `signs`, `prevention`, `investigation`, `reports[]`, `technical[]` |
| GET | `/api/v1/files/{scan_id}/report` | File HTML để tải về, không có script |
| GET | `/api/v1/activity` | `events[]` (tối đa 500, mới nhất trước), `total`, `unreadable` |
| GET | `/api/v1/prevention` | `requests[]` kèm lệnh CLI để chép. Luôn `simulated: true` |
| GET | `/api/v1/health` | Ollama có mở cổng không, job đang chạy, số bản ghi hỏng |
| GET | `/api/v1/session` | `token` của lần chạy dashboard này |
| POST | `/api/v1/cases/{case_id}/investigate` | 202 và `job`. Thao tác ghi duy nhất |
| GET | `/api/v1/jobs/{job_id}` | `job`: `state`, `message`, `elapsed_s`, `timeout_s`, `report_id` |

Dòng file: `id`, `name`, `status`, `status_text`, `scanned_at`, `mode` (`FAST`/`FULL`), `source`, `case_id`, `partial`, `investigated`.

`status`: `ATTENTION` (Cần chú ý), `NO_ALERT` (Chưa thấy cảnh báo), `ERROR` (Lỗi quét), `TOO_LARGE` (Chưa phân tích: file lớn hơn 8 MiB; thêm ở TASK 13A-1, chỉ bổ sung, `counts` có thêm khóa này). Với file lớn hơn 8 MiB, `investigation.allowed` là false và `POST .../investigate` trả 409 `FILE_TOO_LARGE`. `NO_ALERT` chỉ xuất hiện khi detector báo benign và lần quét có quyết định hợp lệ. Detector báo malicious thì luôn là `ATTENTION`.

`signs`: `items[]` (tối đa 5), `rest[]`, `unexplained[]`, `disclaimer`. Mỗi dấu hiệu có `code`, `tone`, `seen`, `meaning`, `common`, `order_reason`, và `values[]` là chữ lấy từ file. Thứ tự tất định, theo ba tầng trong `dacn/web/explain_vi.py`: nguồn gốc file và chữ ký, rồi cấu trúc ít gặp, rồi dấu hiệu hay gặp.

`job.state`: `RUNNING`, `DONE`, `INCOMPLETE` (có báo cáo nhưng không có kết luận hợp lệ), `FAILED`, `TIMEOUT`, `STOPPED`. Không có phần trăm tiến độ vì hệ thống không đo được. Job chỉ nằm trong bộ nhớ của dashboard.

## Ca minh họa (TASK 12C)
`dashboard --demo-replay` thêm một dòng `REPLAY-TASK08-0017` (`replay: true`, `mode: REPLAY`, `case_id: null`). Dữ liệu đọc từ trace TASK 08 đóng băng, kiểm SHA-256 cố định trong `dacn/web/replay.py`; sai hash thì dashboard không chạy. Chi tiết có `replay_view`, `prevention` và `investigation` là `null`, không có báo cáo tải về (404). Không đi qua Node C hay D1–D9. Mặc định tắt.

## Trợ lý AI cho file (TASK 28, nghiên cứu, mặc định tắt)
| Method | Đường dẫn | Body | Trả về |
|---|---|---|---|
| GET | `/api/v2/file-chat/setting` | | `research_chat`: `enabled`, `warning` (`version`, `text`) |
| POST | `/api/v2/file-chat/setting` | `enabled`, `accepted_warning` | Như trên. Bật thì phải gửi đúng `warning.version` |
| GET | `/api/v2/files/{scan_id}/file-chat` | | Cuộc trò chuyện của file |
| POST | `/api/v2/file-chat/ask` | `scan_id`, `question` | `job`. Mỗi lúc một câu hỏi |
| POST | `/api/v2/file-chat/deeper` | `scan_id` | `job`. Gửi lại câu hỏi gần nhất và nhờ AI xem thêm |
| POST | `/api/v2/file-chat/cancel` | `scan_id` | `job` |
| POST | `/api/v2/file-chat/retry-code` | `scan_id` | Cho AI thử lại công cụ đọc mã đã hỏng ở lần trước |
| POST | `/api/v2/file-chat/feedback` | `scan_id`, `turn_id`, `rating`, `comment` | `rating`: `CORRECT`, `WRONG`, `UNCLEAR` và các mã của bước B. Lưu là ý kiến, `verified: false` |

Cuộc trò chuyện có `turns[]`, `left_out`, `job`, `can_ask` (`allowed`, `code`, `text`), `busy_with` (file khác đang được hỏi), `detector` (`alerted`, `text`), `model` (`ready`, `text`), `code` (đọc mã được hay không, `can_retry`), `can_deepen`. Khi tắt, mọi lệnh hỏi bị từ chối.

Yêu cầu cách ly luôn được làm trước: câu hỏi đang chạy bị dừng. Khi có yêu cầu chờ duyệt, hoặc trợ lý đã dùng hết phần của nó trong hồ sơ (60 lần chạy công cụ hoặc hồ sơ 2 MiB), AI chỉ trả lời từ những gì đã đọc.

## Lỗi
`{"error": {"code", "message"}}`, `message` là tiếng Việt cho người dùng. Mã chính: `NOT_FOUND`, `BAD_HOST`, `BAD_ORIGIN`, `BAD_TOKEN`, `BAD_BODY`, `JOB_RUNNING` (kèm `job`), `BLOCK_REQUEST_PENDING`, `REQUESTS_UNREADABLE`, `CASE_UNREADABLE`, `CASE_CLOSED`, `NOT_A_PE_FILE`, `OLLAMA_OFFLINE`.

## Bảo mật
- Chỉ bind `127.0.0.1`, giữ cổng độc quyền. `Host` phải đúng `127.0.0.1:<port>` hoặc `localhost:<port>`. `Origin` lạ bị từ chối. Không có CORS.
- CSP không cho script/style nội tuyến và nguồn ngoài. File tĩnh lấy từ danh sách lập lúc khởi động, URL không bao giờ thành đường dẫn.
- POST cần `Origin` đúng và header `X-DACN-Token`. Body phải rỗng hoặc `{}`; trình duyệt chỉ chọn được mã case đã có trong scan record.
- K3 chạy đúng `python -m dacn --home <home> investigate --case-id <id>`, một job mỗi lúc, tối đa 900 giây, hết giờ thì dừng cả cây tiến trình.
- Dashboard không đọc byte PE, không gọi analyzer, không ghi Node C, không duyệt hay hoàn tác chặn.
- Trên Windows, đang mở đọc file case sẽ làm thao tác ghi thay thế của Node C thất bại. Vì vậy khi job chạy, dashboard dùng bản đã đọc trước đó. Lệnh CLI chạy tay song song vẫn còn một khe rất ngắn: dashboard chỉ tránh được khi thấy file `.lock`.

**Giới hạn:** token chống trang web khác gửi lệnh, không chống chương trình khác chạy cùng tài khoản Windows. Không có đăng nhập.
