# M2 local source handoff — không cần push GitHub

Snapshot hiện tại nằm ngoài Git, chỉ để chuyển source sang VM sau review:

| Artifact | SHA-256 |
|---|---|
| `.tmp/task13-lab-source-closure-20261206-c295ae/source.zip` | `25d534930ec1fa06ed3782a6a8d5c8b1819180ca028f623d13368ac567b73c0e` |
| Cùng thư mục, `manifest.json` | `b9e9ba21e59b5344667a4eb3a5ee3a926423881b7eab7c871938837c1a6c6177` |

195 text source files, base HEAD `18a5b63` cộng local edits **chưa commit**;
không suy diễn GitHub/branch hiện có những byte này. Manifest liệt kê từng
relative path/size/SHA. Nếu sửa code sau snapshot, phải tạo snapshot **mới**,
giữ snapshot cũ làm lịch sử và cập nhật hash review; không âm thầm ghi đè.

ZIP chỉ gồm runtime Python/C#/schema, vanilla UI, launcher, model manifest và
benign VM kit. Không có PE/model weights/dataset/sample, runtime app homes,
`.tmp`, Git metadata, `.env`, keys/credentials, coding-agent config/skills.
Source service/CaseIO/token/installer PARKED bị loại khỏi gói. M2 chỉ ba C#
Preflight/NativeNtfs/LabMain. Runtime evaluation import closure và ancestor
__init__ có trong manifest; evaluator datasets/labels/results không đóng gói.
Snapshot 211 files cũ vẫn giữ làm lịch sử, không dùng cho gate VM hiện tại.

Trên VM, copy hai artifact bằng shared folder/copy local được Owner cho phép.
Không tự bật share/service/firewall mới. Dùng **thư mục source mới**, không ghi
đè checkout/venv/userdata cũ, không git reset/merge. Trước khi extract hoặc chạy:

Copy thêm utility `evaluation/task13/source_handoff.py` được review như một file
riêng; SHA phải là `c542c89723e1f05bb5d1f95fa13277e9c33020646e501afce711fa62185bc65b`.
Kiểm bằng Get-FileHash của PowerShell trước chạy, không nhờ chính utility tự
chứng thực source của nó:

```powershell
if ((Get-FileHash -LiteralPath <REVIEWED_SOURCE_HANDOFF_PY> -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'c542c89723e1f05bb5d1f95fa13277e9c33020646e501afce711fa62185bc65b') { throw 'Verifier source changed' }
& '<ABSOLUTE_EXISTING_PYTHON_EXE>' -B '<ABSOLUTE_REVIEWED_SOURCE_HANDOFF_PY>' verify --archive <SOURCE_ZIP> --manifest <MANIFEST_JSON> --expected-zip-sha256 25d534930ec1fa06ed3782a6a8d5c8b1819180ca028f623d13368ac567b73c0e --expected-manifest-sha256 b9e9ba21e59b5344667a4eb3a5ee3a926423881b7eab7c871938837c1a6c6177 --destination <FRESH_SOURCE_DIRECTORY>
```

Utility verify phải được lấy từ source/handoff được review ở ngoài ZIP hoặc
đối chiếu source trước dùng; không chạy utility chưa xác thực để tự chứng thực.
Verify kiểm mọi member và independent pins **trước tạo destination**, từ chối
extra/missing/path traversal/reparse/case alias, không overwrite. Đây là normal-user source transfer,
không phải protected install hoặc trust boundary chống operator sửa source.

Sau extract, trong process Python riêng, kiểm import/resource/compile không effect:

```powershell
& '<ABSOLUTE_EXISTING_PYTHON_EXE>' -I -B '<ABSOLUTE_REVIEWED_SOURCE_HANDOFF_PY>' smoke --root <FRESH_SOURCE_DIRECTORY> --build-output <FRESH_HELPER_BUILD_DIRECTORY>
```

Host đã chạy chính gói c295ae: 195 members VERIFIED; isolated import 11 modules,
32 schemas và 13 offline assets PASS; native helper compile PASS. Chưa thực thi
helper dialog/effects. Verification tests 14 PASS gồm corrupt/pin/path/extra/
missing/parked/sensitive/no-overwrite. Các kết quả này không chứng minh VM có
dependency/model/runtime; phải kiểm lại trên VM trước flow.

Dependencies/model không được tải lại tự động. Có thể dùng Python/venv **đã
cài trên VM** với versions theo requirements.txt bằng cách cd vào fresh source
directory rồi gọi absolute `<EXISTING_VENV>\Scripts\python.exe -m ...`.
Nếu dependencies thiếu, ghi blocker cụ thể; không tự cài qua network.

Model weights dùng bản local đã có ở VM hoặc file model do Owner cho phép copy
tường minh; không đưa vào source ZIP. File đích là
`research/independent_static_ml/artifacts/model_lightgbm.txt`. SHA phải bằng
`5db192ec1bda850d0e1873af705b57d05aad414aa35e8520c8315ece1c509609` trước dùng,
không retrain/đổi threshold để làm smoke pass. Giữ model manifest trong ZIP.

Chuẩn bị lab bằng `LAB_NATIVE_RUNBOOK.md`. Sau setup một lần, dùng launcher
`<EXISTING_VENV>\Scripts\python.exe -m dacn.launcher --home <APP_HOME_MOI>` từ
fresh source directory, hoặc start.cmd khi có venv tại vị trí launcher yêu cầu.
Block/restore/recovery/receipt retry đi bằng UI + native confirmation; CLI kit
chỉ tạo fixture/registration và quan sát direct launch benign trước/sau.

Handoff chuẩn bị xong **không** đồng nghĩa source đã được copy, VM đã bật, UI
đã có native dialog, hay ACL/launch/recovery đã PASS. Những bước đó hiện NOT_RUN.
