# TASK 09D — Demo MVP end-to-end (DEV, chạy thật 2026-11-29)

- **Kind:** DEV demo, Real Qwen inference (`qwen3.5:4b`, Ollama 0.40.16, loopback). Track RAW_PE_E2E. Đây là minh hoạ một lần chạy, không phải kết quả đánh giá.
- **Prevention:** chạy ở chế độ **MOCK**: rule chặn được mô phỏng và lưu trong SQLite của lab, **không thay đổi Windows**. Live NTFS bị khoá cứng trong build này (`LIVE_NTFS_DISABLED`), chờ Owner sửa CLAUDE.md §4.
- **File dùng:** chỉ file lành tính. Không có file nào được thực thi.
- **Lệnh chạy:** `powershell -ExecutionPolicy Bypass -File evaluation\demo\run_demo_e2e.ps1`. Runtime nằm ở `evaluation/demo/runtime/e2e` (gitignored).
- **Log thật:** `evaluation/demo/log/e2e_2026-11-29.txt`. Tên tài khoản OS đã được thay bằng `<os-account>`.
- **Code:** branch `integration/task09-mvp` @ `ef9ec14`.

## Luồng và thời gian từng bước
| Bước | Việc | Thời gian / kết quả |
|---|---|---|
| 1 | `dacn watch --dir <lab> --duration 180` (theo dõi thư mục lab, giới hạn thời gian) | 14:32:36 |
| 2 | Thả `svchost.exe` vào lab (bản copy của notepad) và gắn Zone.Identifier ZoneId=3 | 14:32:39 |
| 3 | Watcher bắt được file → Node B intake thật → 6 tool T0 qua D1–D9 → Agent v5.2 (J k=3) → action-policy-v2.1 | **56.4 s** sau khi thả file (riêng phần điều tra 54.5 s). Detector `benign`. J: STRUCTURE **SUSPICIOUS**, LOCATION_CONTEXT **SUSPICIOUS**, IMPORTS/STRINGS/SIGNATURE là COMMON_IN_BENIGN. **Agent đề xuất MONITOR**, policy giữ MONITOR. Không có request nào do AGENT tạo. |
| 4 | **Người dùng** tự yêu cầu chặn: `dacn prevention request --case <id>` (requester=USER) | D8 tạo request PENDING, confirm code `c2f03092`, TTL 600 s |
| 5 | `dacn prevention approve --request … --confirm c2f03092 --mode mock` | D8 xác thực tài khoản OS local, `same_subject_approval: true`. prevention: PLANNED → MOCK_APPLIED → MOCK_VERIFIED. Target được băm lại; `pe_check: HEADER_ONLY_NOT_EXECUTED`. Mất dưới 1 s. |
| 5b | Thử approve lại với `--mode live` | Bị từ chối, nhưng do **REQUEST_NOT_PENDING (single-use)** chứ không phải do `LIVE_NTFS_DISABLED`. Script kiểm theo thứ tự này nên lần chạy chưa minh hoạ được việc từ chối live; phần đó được kiểm bằng unit test (`test_outside_lab_and_live_fail_closed`). |
| 6 | `dacn prevention rollback --request … --confirm c2f03092` | MOCK_ROLLED_BACK (`OWNED_SIMULATED_RULE_REMOVED`), có ghi người thực hiện (subject OS). |
| 7 | `dacn scan --dir <triage>` trên 6 bản copy lành tính | 364 s cho 6 file (38–80 s mỗi file). Bảng xếp hạng ở dưới. |

Journal (`home/mvp/journal.jsonl`) ghi 3 dòng: `request` (requester USER), `approve+execute` (mock, approver = subject OS, `same_subject_approval: true`, giới hạn "single-user host … no separation of duties"), và `rollback`.

Bảng triage (thứ tự: hành động trusted, rồi rủi ro do model đánh giá; đây KHÔNG phải xác suất):
```
 1  MANUAL_REVIEW   MEDIUM benign  MANUAL_REVIEW   tar.exe
 2  MONITOR         MEDIUM benign  MONITOR         7z.exe
 3  MONITOR         MEDIUM benign  MONITOR         git.exe
 4  MONITOR         MEDIUM benign  MONITOR         whoami.exe
 5  ALLOW           LOW    benign  ALLOW           fc.exe
 6  ALLOW           LOW    benign  ALLOW           ping.exe
```

## Ghi trung thực
1. Agent **không** đề xuất chặn file svchost giả. Agent đề xuất MONITOR, dù J thấy LOCATION và STRUCTURE là SUSPICIOUS. Việc chặn trong demo là do **người dùng yêu cầu** (requester=USER), đi qua D8. Luồng Agent đề xuất chặn chỉ mới được kiểm bằng MOCK planner (`tests/test_task09d_mvp.py`). Trên mẫu thật, luồng này đang chờ dữ liệu SOREL đã disarm được Owner cho phép.
2. Bước "chặn" là **mô phỏng**. Kết quả không chứng minh file bị chặn thực thi trên Windows (`live_execution_verified: false`, `SIMULATION_ONLY_NOT_EXECUTION_PROOF`).
3. Approve và rollback được thực hiện bởi chính tài khoản OS đã tạo request. Đây là giới hạn của máy một người dùng (không có tách nhiệm vụ), và đã được ghi trong journal.
4. Watch theo dõi trong một khoảng cố định (180 s), nên script phải chờ watch kết thúc (khoảng 2 phút) mới sang bước 4.
5. Latency: phát hiện + điều tra mất khoảng 56 s mỗi file. Triage thì tuần tự, khoảng 60 s mỗi file, nên với thư mục lớn sẽ chậm.
