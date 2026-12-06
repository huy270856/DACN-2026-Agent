# TASK 13 — response-audit-v2, first vertical slice

Trạng thái: implementation MOCK, không có native Windows effect. Bản mới sửa
thiếu immutable receipt identity, dedup và durable delivery của response legacy.
`casestate-v1` và response payload legacy vẫn đọc/ghi theo quy tắc cũ; chỉ payload
`schema_version=response-audit-v2` đi theo đường mới.

- SQLite giữ operation intent, single-use challenge/nonce/expiry, mock block
  state, immutable receipt và immutable outbox body. `BEGIN IMMEDIATE` serialize
  writer độc lập; effect MOCK + consume + receipt/outbox cùng transaction.
- `ACT-/CHL-/RCP-/ROOT-` là các ID có loại khác nhau. Idempotency key không được
  đổi sang action khác. Restore phải tạo action/challenge/approval mới, bind
  receipt block đang active và cùng case/identity, không dùng approval block.
- Identity gồm configured root ID, volume/file ID, SHA-256, target SID, path.
  SID/authentication đều mang nhãn MOCK. `before_acl_digest=null`, verification
  `MOCK_STATE_ONLY`; không đo hoặc đổi Windows ACL. Native sau này phải pin
  handles/parents và dùng OSAuthority riêng; không tái dùng audit proof.
- Synthetic approvals có version **control-mock-approval-v1**, validator riêng
  trong D8. Schema production `d0-v1` không đổi và từ chối event MOCK. MOCK
  service chỉ kiểm digest/expiry/revision, không nhận key và không ký legacy
  response; `authorize_response` bị từ chối. Chỉ audit signer ký receipt v2.
  Caller không truyền `approved=True`.
- Receipt lưu `approved_at_revision` và approval event ban đầu. D8 chỉ ký
  envelope audit mới cho delivery; `commit_revision` là CAS hiện tại, không đổi
  approval gốc và không gia hạn quyền OS. D9 gọi Node C; Node C dedup receipt ID
  + digest/body và action ID dưới case lock. Cùng receipt ACK lại không append,
  không ghi nonce, không tăng revision. Cùng ID khác body bị từ chối.
- Case CLOSED vẫn immutable: outbox chưa giao được giữ pending cho xử lý rõ
  ràng. Thay đổi assessment sau operation không làm biến mất receipt lịch sử;
  đường response legacy vẫn giữ check stale assessment.

## Giới hạn custody và crash

Đây chưa phải protected native broker. SQLite/triggers không chống người có
quyền sửa DB; receipt chưa được ký độc lập tại creation. D8 audit keys ngẫu nhiên
trong process, đổi sau restart; chưa có persistent protected key custody. Không
đưa keys cho web/Agent/provider. Signer chỉ dùng trong trusted broker/D9, không
phải endpoint nhận receipt tùy ý từ browser.

Crash trước SQLite commit rollback toàn MOCK transaction. ACK loss sau Node C
commit được retry chính receipt cũ, kể cả backend restart. Không suy ra exactly
once cho OS effects: native backend thật phải có intent-before-effect,
readback/reconciliation và không giữ SQLite write transaction qua OS mutation.
Reparse checks/rehash hiện chỉ là MOCK preflight, chưa có handle-level native
identity guarantee. Không claim native block/restore, reauthentication hoặc
tamperproof journal đã chạy.

## Verification

`tests/test_task13_control.py`: actual SQLite/Node C, inert text targets, MOCK
auth/effects; separate restore, concurrent processes, nonce/replay/expiry/stale
identity, atomic rollback, ACK loss/restart, late outbox, conflicting receipt,
closed case and forged/replayed audit envelopes. Native/VM/live: NOT_RUN.
