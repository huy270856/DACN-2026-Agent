# TASK 13 — user-scan-command-v1 / dashboard v2

Gói 3A giữ vanilla ES modules/CSS tokens và loopback stdlib server. `start.cmd`
mở launcher bằng venv đã cài. Launcher từ chối cổng đang dùng, truyền secret
ngẫu nhiên qua stdin pipe của child; readiness trả HMAC bind challenge mới,
home digest và PID child/venv descendant. Không theo redirect, không proxy;
HTTP 200 chung không đủ để mở browser. Secret không vào argv/env/log/HTTP.

## API allowlist

- `POST /api/v2/selections/pick`: đúng `{kind: FILE|FOLDER}`. Chỉ đây mới mở
  native Tk chooser foreground; không nhận path do browser/model tự viết.
- `POST /api/v2/scans`: đúng selection ID, FAST/FULL, limit 1–500 và idempotency
  key. Selection server-owned, opaque, TTL 600 s; tối đa 64 lựa chọn giữ lại.
- `GET /api/v2/jobs` và `/api/v2/jobs/UJOB-…`: trạng thái/count/result references
  được lưu ở normal-user SQLite, không phải response/D8 store.
- `POST /api/v2/jobs/cancel`: đúng job ID; cancel giữa các file, không ngắt D9.
- Mọi POST giữ Host/Origin/Sec-Fetch-Site/token; v2 thêm strict JSON object,
  unique keys, Content-Type JSON, 4096-byte body budget. Không CORS.
- API v1 và case-ID investigation cũ giữ tương thích. Web handlers chỉ gọi
  user command service, không import analyzer/Node C writer/response signer.

## Execution và recovery

Intent QUEUED được persist trước dispatch. SQLite claim atomic, tối đa 20 job
QUEUED/RUNNING/STOPPING. Heavy lane dùng chung user jobs, v1 AI và CLI
scan/investigate, kể cả từng file do watch xếp hàng. Watch producer không giữ
heavy lane suốt phiên. Claim bind PID + process start time; lease hết hạn không
cướp việc từ process còn sống/không đọc được. v1 AI child redeem one-time opaque
ticket bound case và ancestry/PID/start time của parent; không có env bool
bypass. Đây là serialization normal-user, không phải OS authorization boundary.

Restart chỉ đánh dấu job có owner đã chết/đổi identity là INTERRUPTED, giữ result
references và không tự replay. QUEUED intent từ creator còn sống có thể được
worker chung claim; không phải replay operation đã chạy. Chưa có auto-unlock
abandoned Node C lock. Cancel chờ file hiện tại hoàn tất theo budget hiện hữu.

Selection snapshot đọc có giới hạn 8 MiB + 1 và fstat trước/sau; revalidate trước
submit và trước từng file. Đây là input check, không thay SHA/identity có thẩm
quyền của Node B. File lớn giữ outcome >8 MiB hiện hữu. Folder nonrecursive,
chỉ exe/dll, tối đa 10.000 mục discovery; refusal rõ nếu vượt. Counts gồm
discovered/eligible/skipped_unsupported/skipped_limit/planned/processed/failed/
pending. Unsupported gồm thư mục con. Lỗi file có scan record đúng FAST/FULL,
không biến thành sạch và không làm mất các file khác.

CLI và UI cùng gọi `dacn.commands.scan_one` → MVP hiện hữu. Không có pipeline
detector/Agent thứ hai. Scan records/cases/reports vẫn là nguồn kết quả; user job
store chỉ giữ orchestration và references. Các job chưa làm bất kỳ response nào.

## UI và giới hạn đã kiểm

Trang Quét chọn file/folder, FAST/FULL, giới hạn, trạng thái/count, dừng và link
kết quả. Giữ tokens sáng/tối, semantic labels, text nodes, inline errors và
aria status; không giả % tiến độ AI. Native chặn/restore và watch UI chưa được
gắn vào gói 3A; màn hình ghi chưa khả dụng, không gọi MOCK là LIVE.

Unit/integration dùng inert fixtures, synthetic scan outputs và local HTTP;
không inference/PE execution. Node `--check` chỉ kiểm syntax. Playwright
`browser_navigate` vào synthetic local fixture bị treo và bị ngắt sau 468 s,
không trả page/snapshot: browser E2E/visual accessibility QA **NOT_RUN**.
Fixture process do dev tạo đã xác minh command và dừng. Không retry/install
browser hoặc mở native chooser unattended. Native picker foreground và launcher
browser thật còn cần xác nhận trong VM/product smoke; không đồng nhất HTTP tests
với trải nghiệm GUI đã kiểm.

## M1 — watch và durable AI (bổ sung sau 3A)

`user-watch-session-v1` chỉ lưu observation lifecycle và counters, không cấp
quyền response. `POST /api/v2/watches/start` nhận đúng selection_id/mode/
idempotency_key; `/watches/stop` nhận đúng watch_id; `GET /api/v2/watches` trả
session và accepted job references. Thư mục nonrecursive, nhận file mới/thay
đổi, không tự quét file sẵn có. Sau restart session chết thành INTERRUPTED,
không tự bật producer. Stop từ chối file mới; accepted jobs tiếp tục hoặc được
người dùng cancel riêng. API stop trả hữu hạn, có thể còn STOPPING trong lúc
producer kết thúc; không tuyên bố đã kill một sink đang treo.

Application queue giới hạn hai watch jobs chờ/chạy để manual scan/AI có chỗ;
manual job được lấy trước watch job kế tiếp. Counter `metrics.dropped_queue_full`
là application queue; `metrics.observation.dropped_queue_full` là pipeline queue,
không cộng nhập hai denominator. UI hiển thị overflow, errors và pending lúc
dừng; observation có thể bị bỏ lỡ khi quá tải.

`user-ai-command-v1` qua `POST /api/v2/investigations` nhận đúng case_id và
idempotency_key; case phải nằm trong scan records hiện hữu và qua các refusal
cũ. Intent persist trước dispatch, bind revision/TargetRef và cùng WorkStore.
CLI runner dùng chung nằm trong `dacn/investigation_jobs.py`; web/jobs.py export
tương thích API cũ. UI reload/cancel/poll dùng durable UJOB. Không có model path,
shell command hoặc filesystem path tự do từ browser.

Exit 0 không đủ để COMPLETED: bounded report read, contract, final CaseState,
revision và verified SHA-256 hiện diện/khớp Node C là bắt buộc. FINISHED_FLAGGED
thành PARTIAL; timeout/missing/mismatched report thành FAILED. API dùng cùng
reader; bad reports giữ file nhưng hiển thị unreadable, chọn báo cáo valid trước
đó làm nội dung; không dùng identity UNAVAILABLE để khớp nhờ cùng path.

Browser CDP dùng Chrome cài sẵn/Node built-ins, không package mới. Harness
`browser_m1.cjs` giới hạn 90 s, profile riêng và cleanup PID riêng; Chrome sandbox
giữ bật. Lượt đầu sau 3 checks bị lỗi harness DOM readiness khi reload; artifact
giữ nguyên. Lượt run3 có 18 checks PASS trên **MOCK_UI**, gồm FAST/FULL, partial
error, reload, watch enqueue/stop, synthetic AI, cancel, narrow/reduced-motion/
keyboard/labels. Có ảnh sáng/tối, không nhận đó là semantic/human research hay
screen reader audit. Actual Win32 observation→durable queue có test inert file
riêng; scanner vẫn fake. Native picker dialog, live Qwen, native block/restore
và target execution không nằm trong bằng chứng M1 này.
