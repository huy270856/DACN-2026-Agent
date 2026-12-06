# TASK 13 — native-control-preflight-v1

Đã triển khai C# helper **chỉ đọc** và Python client. Build bằng compiler có
sẵn `.NET Framework64/v4.0.30319/csc.exe`, reference System.Web.Extensions,
không cần SDK, NuGet hoặc download. Output EXE của test nằm trong `.tmp/`,
không commit. Client giữ SHA-256 executable lúc build và từ chối file bị đổi.

Hai command allowlist: `--capabilities` và `--preflight <root> <target> <sid>`.
Mọi command khác, kể cả `--apply`, đều DENIED. `can_apply=false` luôn luôn;
interactive authentication, IPC peer authentication và OSAuthority đều chưa
triển khai. Helper không có API sửa ACL, service hoặc chạy target.

## Dữ kiện native thực sự đo

- Windows version từ RtlGetVersion, CLR version, caller token SID, elevated
  administrator role và process session ID.
- Root/target canonical, local fixed NTFS; từ chối drive root, protected root,
  ngoài root, UNC/ADS, reparse points, hard-linked target và target >8 MiB.
- Pin mọi parent directory bằng handle, reject reparse attributes. Target giữ
  nguyên handle qua SHA-256, GetSecurityInfo, descriptor digest và AccessCheck;
  share mode không cho writer/delete trong thời gian quan sát.
- Volume serial/file index/size từ GetFileInformationByHandle. Native volume
  serial và file index là namespace native; chưa tự đồng nhất với Python
  `stat.st_dev/st_ino` của MOCK contract.
- `before_acl_digest` là SHA-256 của canonical SDDL owner/group/DACL đã đọc từ
  handle. Đây là quan sát, không phải stored preimage/khả năng restore.
- AccessCheck cho target SID chỉ chạy khi SID đó trùng caller, bằng duplicated
  caller impersonation token. SID khác trả `NOT_RUN_NO_TARGET_TOKEN`; không dùng
  caller token giả làm target user. Không nhận hoặc kiểm credential.

## Giới hạn và bước tiếp theo

Build/client hiện chỉ cho trusted local development. Hash check chưa pin file
executable handle xuyên CreateProcess; thư mục build không phải protected
installation root. Output budget của client được kiểm sau capture, không phải
hard process output isolation; helper hiện allowlist và output có giới hạn
descriptor/metadata, không nhận code tùy ý. Chưa có authenticated IPC/service hoặc root registry,
authority chống replay, native interactive approval, apply/verify/restore.
Không được nhận preflight observation như giấy phép đổi ACL.

Windows production broker phải nối **một** durable lifecycle store ở gói 2A,
intent-before-effect/readback/reconciliation, protected native authority, exact
owned ACE và drift/restore guard, scripts install/reboot/recovery/uninstall;
không giữ SQLite writer transaction qua OS mutation. Chỉ live trong VM gate
được review và quyền tương ứng. Native preflight PASS không chứng minh native
control, containment hay research completion.
