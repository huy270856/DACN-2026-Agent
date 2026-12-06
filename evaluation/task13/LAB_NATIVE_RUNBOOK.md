# TASK 13 M2 — same-user benign VM lab

Trạng thái hiện tại: source / HOST_FAKE_OS / native compile và framing đã kiểm;
**native dialog, target ACL effects và direct launch trên VM NOT_RUN**. Kit chưa
được dùng để cài/chạy service. Service/CaseIO/token handoff cũ PARKED, giữ source.

## Phạm vi và contract

- Chỉ Windows VM có BIOS marker tương ứng; một operator dùng token thông thường,
  không elevated. Dedicated lab root và file thuộc SID operator, NTFS local,
  manifest benign SHA/file ID, không volume/profile/system root hoặc reparse/
  known hardlink. Helper nằm ngoài lab root. Không tự UAC, chown hoặc sửa quyền
  để làm preflight thành công; thiếu WRITE_DAC là lỗi cần chuẩn bị lab đúng.
- `control-lab-operation-v1`, `manual-benign-lab-actions-v1`,
  `control-lab-approval-v1` và `response-audit-lab-v1` tách MOCK v2/service v3.
  Mode `LAB_REAL`, method `NATIVE_SAME_USER_CONFIRMATION`; **không** fresh login,
  MFA, chống hostile same-user process hoặc OS key isolation. Chủ file vẫn có
  thể tự bỏ deny ACE. DPAPI user scope chỉ bảo vệ at rest tốt nhất có thể.
- Native MessageBox default **No** ghi case/action/path/full SHA/SID/revision/
  operation digest. READY không đổi ACL. Parent reacquire NodeClock, D4/D8
  revision/identity/expiry, consume nonce và commit intent/per-file lease trước
  khi gửi APPLY. SQLite transaction đã đóng trước SetDacl. Native mở lại exact
  handle/hash/ACL/file ID, kiểm expiry sát effect, readback + AccessCheck bằng
  current duplicated user token. Product không gọi Process.Start cho target.
- READY_FOR_INVESTIGATION dùng đúng START_INVESTIGATION của Node C qua helper
  D9 có CAS/stable event, sau preflight hợp lệ. Không gán lifecycle trực tiếp,
  không bắt Agent đổi verdict. Request bind revision sau transition.
- Restore tạo request/confirmation **mới**, trỏ active block receipt; so đúng
  ACL và bỏ đúng owned ACE, không reset ACL. Drift hoặc lost result giữ lease,
  RECOVERY_REQUIRED; recovery chỉ đọc, không replay hoặc tự xóa trạng thái.
- Immutable receipt/outbox được D8 ký; D9 commit/dedup dưới NodeClock. Retry
  historical audit không cấp lại OS approval. Keys không vào browser/helper.
- Identity LAB dùng `volume_serial_64` từ GetFileInformationByHandleEx trên cùng
  handle để khớp Node B/Python st_dev; legacy preflight volume_id32 giữ nguyên.
  Handle pin không chứng minh có thể ngăn mọi alias mới; hostile local process/
  administrator, preexisting writable mapping và owner tự undo nằm ngoài scope.

## Gate trước thực nghiệm

1. Review source/test/kit này; VM snapshot sạch, benign fixture compile bằng
   Framework compiler cài sẵn, app/model/dependencies giữ manifest hiện hữu.
2. Ghi snapshot name, Windows build, operator SID/token (non elevated), repo
   HEAD + dirty source SHA, Python/dependencies, helper/source SHA và đầy đủ lệnh.
3. Chỉ dùng executable `BenignHello.cs` do Prepare-LabVm.ps1 tạo: in một dòng,
   exit0; không tải mẫu. Direct launch chỉ nằm ở harness Verify-LabVm.ps1 và
   chỉ sau khi manifest/hash/operator/VM check; không chạy target phân tích khác.
4. Runtime/tool permissions của phiên vẫn áp dụng. Không tự bypass PowerShell
   execution policy; nếu script bị policy chặn thì ghi NOT_RUN và xin đúng quyền
   cho script đã review. Không đổi policy máy hoặc cài service.

## Lệnh chuẩn bị (trên VM, sau gate; hiện NOT_RUN)

Dùng root/output/app home **mới**, không overlap, không xóa thư mục cũ. Ví dụ
operator có thể chọn các thư mục con riêng dưới profile VM:

```powershell
.\evaluation\task13\Prepare-LabVm.ps1 -LabRoot "$env:USERPROFILE\DACN-Benign-Lab-01" -OutputDirectory "$env:USERPROFILE\DACN-Lab-Evidence-01"
```

Script kiểm VM/non elevation trước tạo file, không đổi ACL/SCM/registry. Giữ
`prepared.json`, benign manifest, source và hash; không commit PE. Ghi hai SHA:
SHA của `benign-manifest.json` từ output và SHA `prepared.json` sau chuẩn bị.
Đăng ký dùng **literal hash đã kiểm**, không bỏ pin để làm lệnh chạy:

```powershell
python -m response.control.lab_cli --home <APP_HOME> register --root <LAB_ROOT> --manifest <EVIDENCE_DIR>\benign-manifest.json --expected-manifest-sha256 <EXACT_REVIEWED_BENIGN_MANIFEST_SHA256>
```

Register chỉ đọc target/root để tạo normal-user registration. Không thay
registration đã có, không tự grant quyền. Helper compile chỉ 3 nguồn
Preflight.cs/NativeNtfs.cs/LabMain.cs; không service/runtime Python privileged.

## Một flow bằng UI và ba launch checks

1. Chạy launcher bình thường; quét nhanh `lab-target.exe` qua native picker.
   Lưu scan/case ID và detector raw result nguyên trạng. Đây là manual USER
   lab action; không dùng demo để kết luận Agent phát hiện/chặn malware.
2. Chạy BEFORE (target + unrelated control cùng benign bytes đều phải launch):

```powershell
.\evaluation\task13\Verify-LabVm.ps1 -Stage BEFORE -PreparedManifest <EVIDENCE_DIR>\prepared.json -ExpectedPreparedSha256 <LITERAL_PREPARED_SHA256> -EvidenceFile <EVIDENCE_DIR>\before-01.json
```

3. Detail UI → tạo yêu cầu LAB_REAL → mở native confirmation. Thử **No** một
   lần: zero effect, request không reuse; tạo request mới. Trước Yes so đúng
   canonical fields. Không có web approved boolean, password hay key.
4. Chạy Verify-LabVm.ps1 với `-Stage BLOCKED`, evidence file mới: target phải
   CreateProcess denied WinError5; control ngoài lab root vẫn exit0/dòng đúng.
   Lưu receipt/D9 revision + AccessCheck result, không chỉ screenshot button.
5. UI → tạo yêu cầu restore riêng từ active receipt → native Yes → verify
   `-Stage RESTORED`, evidence mới: target/control đều launch. UI phải bỏ nút
   restore ở block receipt đã inactive; lịch sử vẫn giữ nguyên.
6. Reload/restart app: history/status còn; pending audit retry cùng receipt
   không tăng revision lần hai. Không tự replay pending/intents/control.

## Negative / recovery checks cần ghi riêng

- Native No/EOF/timeout trước APPLY: không effect; nonce/action không trở thành
  approved response qua browser injection. Case/revision/hash/ACL đổi → deny.
- Preexisting target deny, hardlink/reparse, root/profile/system/outside root,
  missing WRITE_DAC, wrong SID hoặc không VM → clear error, không auto elevate.
- Sau block, thay ACL **chỉ trên benign VM fixture theo kế hoạch được duyệt**:
  restore phải RECOVERY_REQUIRED; không full-reset/chown. Không thử trên host.
- Crash/lost result sau intent/effect: giữ lease/evidence, read-only compare;
  không tự chặn lại hoặc restore vì timeout. Manual cleanup chỉ sau xem raw ACL
  và snapshot; kit không có lệnh xóa ledger/lease/registration để giả pass.

Engineering completion M2: IN_PROGRESS, chờ review + VM evidence. Research:
PARTIAL như trước; không có malware/raw-PE confirmatory hoặc kết luận SLM mới.
