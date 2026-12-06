# TASK 13 — Native control 2C1: bootstrap, request và reauthentication

Trạng thái engineering: **PARTIAL**, source native build và boundary tests PASS;
deployment/service/Windows login trên VM **NOT_RUN**. Effects và restore **NOT_AVAILABLE**
ở 2C1. Đây không phải bằng chứng block thực tế hay nghiên cứu mới.

## Contract và trust boundary

- `control-install-v1`: manifest CODE được pin bằng SHA trong HKLM có DACL riêng.
  `python_image`, `worker_script`, `service_image` phải là canonical relative member
  của `files`. Native host kiểm hash, owner/DACL/reparse của toàn bộ runtime/code,
  manifest và parent trước khi mở key hoặc chạy Python. `.pth` không được chấp nhận.
- Service dùng **NT SERVICE\DACNControl**, đối chiếu SCM StartName và token SID thật.
  Không dùng LocalSystem làm runtime. SYSTEM/admins/TrustedInstaller là chủ code
  được tin cậy; đây không phải bảo vệ chống administrator sửa cài đặt.
- CODE/HKLM/SCM client validation tách khỏi DATA validation của service. Operator
  không đọc/enumerate DATA/key/DB/WAL/SHM. Service kiểm owner, ACL, reparse của DATA
  và ancestors; quyền tạo sibling không đồng nghĩa quyền thay protected child.
- Pipe local có explicit ACL, reject remote và FIRST_PIPE_INSTANCE. Client kiểm
  actual server PID với SCM PID, dedicated SID và protected image trước dữ liệu
  approval. Server kiểm PID/token SID/active Windows session thật; JSON không cấp
  quyền khai báo peer, path/SDDL, native observation hay attestation.
- `private-control-bootstrap-v1` và `private-control-worker-v1`: channel stdin/stdout
  inherited, bounded frame/deadline; Python `-I -S -B`, environment được xóa. Worker
  đọc độc lập HKLM/manifest hash, kiểm parent PID/start/image và service SID. Key
  audit từ DPAPI CurrentUser chỉ truyền trên private channel, không web/coordinator.
- `native-approval-request-v1`: immutable request HMAC, idempotency, registered
  root volume/file ID, target SHA/file ID/ACL digest/case revision, nonce/expiry.
  Queue pending tối đa 32 trong cùng SQLite transaction. Node C vẫn sở hữu case;
  private ledger không được tác giả facts thay Node B/C.
- Native companion hiển thị canonical action rồi CredUI. Packed credentials đi
  binary frame native-to-native, `LogonUser` và exact SID validation trong C#;
  không password managed string, Python/browser/argv/env/log/DB. Partial frame bị
  lỗi/timeout được xóa. Public JSON không có credential/approved boolean fallback.
- `VerifiedIdentity` chỉ sinh từ native Windows validation. Authority/seal giữ
  native; Python chỉ ghi bound approval result qua private dispatcher. Audit proof,
  MOCK approval và readonly preflight không cấp OS authority. 2C1 trả
  `APPROVED_NATIVE_NO_EFFECT`, `can_apply=false`; không tạo receipt giả hoặc chạy PE.

## Kit review trước khi chạy trong VM

Files: `response/control/windows/Build-Control.ps1`, `Install-Control.ps1`,
`Manage-Control.ps1`, `Bundle-Validation.ps1`, `Control-Validation.ps1`.
Chưa chạy install/start/stop/uninstall trên host.

Build chỉ dùng Framework csc có sẵn, không download/SDK; stage toàn bộ host,
Python 3.12 runtime local và whitelist app vào bundle có canonical path/size/SHA
từng file. Installer bắt buộc `ExpectedBundleManifestSha256` độc lập từ artifact
đã review, không tự tin hash mới trong cùng BuildDirectory hoặc repo. Nó từ chối
missing/extra/reparse/.pth, copy đúng manifest members bằng source stream không
share write/delete sang protected CODE rồi so cùng pins trước native execution.
Trusted installation inputs (operator SID, CaseState root, **managed root mới**)
tách khỏi executable pins. Runtime copy bỏ site-packages/.pth;
mọi CODE object được đặt trusted owner và ACL. DATA riêng không cấp operator read.
Service manual-start dedicated account; cài đặt không tự start. Case directory
được cấp service read rõ ràng. Không đổi owner/ACL original targets, không copy
original rồi tuyên bố đã block original. Root mới ban đầu rỗng, định danh native.

`Manage-Control.ps1` có preflight/start/stop/status/read-only recover/uninstall.
Uninstall yêu cầu status được native server xác minh, từ chối outstanding state;
giữ CODE/registry/DATA/key/ledger/root để recovery, không recursive delete.
2C2 phải mở rộng status/recovery và kit theo native effect lifecycle trước gate VM.
Installation thất bại không tự xóa state hay đổi account để thử tiếp.

## Bằng chứng đã chạy và giới hạn

`python -m pytest tests/test_task13_live_control.py tests/test_task13_native_install_guards.py tests/test_task13_native_ipc.py tests/test_task13_native_preflight.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-native-2c1-final-a591d2 --tb=short`

Exit 0: **51 passed, 0 failed, 0 skipped**, 26,11 s. Compiler thật; actual DEV
readonly pipe/preflight; pure ACL guard và synthetic partial secret stream; private
domain dùng native observations/attestations giả ghi rõ unit test. Actual isolated
worker được chạy và từ chối unregistered/unprivileged bootstrap, không log payload.
Không gọi CredUI/LogonUser với credentials thật và không sửa target ACL/service.

PowerShell Parser.ParseFile: 5 scripts PASS. Invoke phiên bản Build-Control.ps1
ban đầu trên host
bị `PSSecurityException: running scripts is disabled`; không đổi/bypass execution
policy. Phiên bản full-bundle chưa invoke. Compiler đã được chạy qua Python test harness, không nhận script invocation
là PASS. Installer/runtime packaging, native service-account DPAPI profile, peer
token query rights, SCM service startup, login UI, reboot và uninstall **NOT_RUN**;
phải xác minh trong VM trước claim end-to-end. Readonly DEV executable trong `.tmp`
không có protected bootstrap/security isolation của installed service.

Research completion: **PARTIAL**, giữ nguyên human κ PENDING, raw malicious PE
BLOCKED và negative/null results. Build/test control không chứng minh Agent hữu ích.
