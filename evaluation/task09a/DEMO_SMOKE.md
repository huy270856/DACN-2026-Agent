# TASK 09A — DEMO SMOKE (`--agent-mode v4.3`)

> **DEV SMOKE, không phải eval.** Qwen thật (`qwen3.5:4b`, Ollama 0.40.16, loopback), track `RAW_PE_E2E`. Mỗi file
> chạy đúng 1 lần, chỉ đọc tĩnh, **không thực thi** file nào. n = 5 PE lành tính của Windows, nên không kết luận
> được gì về độ chính xác. Code: commit `79c2029` (branch `feat/task09a-cli-v43`).

Lệnh:

```powershell
python -m dacn --home .\dacn_data\task09a_smoke_1 investigate --file "<PE>" --agent-mode v4.3
```

| File | Trạng thái CLI | Investigation | Verdict detector (raw score, không phải xác suất) | Relation của Agent | Đề xuất (chưa thực thi) | Tool call | Query | Latency (s) |
|---|---|---|---|---|---|---|---|---|
| `C:\Windows\System32\cmd.exe` | COMPLETED | FINISHED_FLAGGED | BENIGN (0.002076) | CONFLICTS | MANUAL_REVIEW | 2 | 1 | 39.1 |
| `C:\Windows\System32\notepad.exe` | COMPLETED | FINISHED_FLAGGED | BENIGN (0.002958) | NOT_INFORMATIVE | MANUAL_REVIEW | 2 | 4 | 42.3 |
| `C:\Windows\System32\calc.exe` | COMPLETED | FINISHED_FLAGGED | BENIGN (0.074260) | CONFLICTS | MANUAL_REVIEW | 2 | 2 | 44.5 |
| `C:\Windows\explorer.exe` | COMPLETED | FINISHED_FLAGGED | BENIGN (0.000804) | CONFLICTS | MANUAL_REVIEW | 2 | 0 | 37.3 |
| `C:\Windows\System32\taskmgr.exe` | COMPLETED | FINISHED_FLAGGED | BENIGN (0.000617) | CONFLICTS | MANUAL_REVIEW | 2 | 1 | 40.8 |

- `mspaint.exe` không có trong System32 của máy này nên dùng `taskmgr.exe` thay thế.
- **5/5 COMPLETED**, có final hợp lệ, không có `INVESTIGATION_INCOMPLETE`. Lỗi gốc của Owner (v3.3 `CLAIM_LITERAL_MISMATCH` → `VALIDATION_REPAIR_EXHAUSTED`) không lặp lại ở v4.3.
- Dòng đầu báo cáo luôn là `Kết luận detector: BENIGN (raw score …, không phải xác suất, threshold 0.8322)`. Detector đúng ở cả 5 file và không bị đổi nhãn.

## Hạn chế quan sát được (ghi lại, chưa sửa)

1. **Agent báo CONFLICTS ở 4/5 file Windows lành tính.** Đây là cùng hiện tượng với TASK 08 A7 (báo động giả cao ở TN). Basis là các fact cấu trúc mà binary Windows hợp lệ vẫn có:
   - `SEC_NAME_UNUSUAL` cho section `fothk` / `.imrsiv`. Đây là section chuẩn của Windows (thunk CFG, immersive), nhưng không có trong danh sách rules v1.
   - `GEN_NO_SIGNATURE`: binary hệ thống được ký qua catalog, không có chữ ký Authenticode nhúng.
   - `HDR_TIMESTAMP_UNUSUAL` ở taskmgr, explorer và calc (timestamp 2936530605, 3256690699, 4113593387). Windows dùng reproducible build, nên trường timestamp là hash, có thể lớn hơn thời điểm hiện tại. Rule v1.1 đã làm đúng spec (0 hoặc lớn hơn hiện tại), nhưng vẫn bật với kiểu build này.
   - `IMP_DYNAMIC_RESOLVE`, `STR_URLS`, `STR_EMBEDDED_MZ`.
2. Đề xuất `MANUAL_REVIEW` ở 5/5 file, vì policy hiện hành (`recommendation.derive`, không đổi) chuyển mọi run có cờ verifier sang `MANUAL_REVIEW`, và cờ `free_text_absence_rejected` bật gần như mọi run (A5).
3. Latency 37–45 s mỗi file.

Đây là các quyết định về rule hoặc policy. Tôi không tự chỉnh trên 5 file smoke (sẽ là overfit). Để Owner/Planner quyết, ví dụ thêm `fothk`/`.imrsiv` vào danh sách section chuẩn, hoặc bỏ timestamp khỏi nhóm rule mạnh.

## Completion
- **Engineering: PASS.** CLI mode v4.3, header verdict, rules v1.1; unit tests, MOCK_LLM và full regression 919 passed / 0 failed / 4 skipped.
- **Research:** NOT_APPLICABLE. Đây là smoke cho demo, không phải eval.

---

# Validation rules v1.2 — danh sách đăng ký TRƯỚC khi chạy (2026-11-28)

> **DEV smoke, không phải eval.** Code: commit `a089a5f` (rules `pe-structure-rules-v1.2`). Mỗi file chạy đúng 1 lần qua
> `python -m dacn --home .\dacn_data\task09a_validation_1 investigate --file <PE> --agent-mode v4.3`. Chỉ đọc tĩnh.
> Sau khi thấy kết quả thì KHÔNG chỉnh gì thêm.

**Tập validation (10 PE lành tính, chưa dùng ở smoke trước):**
1. `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
2. `C:\Windows\System32\svchost.exe`
3. `C:\Windows\System32\conhost.exe`
4. `C:\Windows\System32\mmc.exe`
5. `C:\Windows\System32\msiexec.exe`
6. `C:\Windows\System32\certutil.exe`
7. `C:\Windows\System32\robocopy.exe`
8. `C:\Windows\regedit.exe`
9. `C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe` (không phải Microsoft; repo không có `.venv` nên dùng Python 3.12 đã cài)
10. `C:\Program Files\Git\mingw64\bin\git.exe` (không phải Microsoft)

**Tập đã thấy (5 file của smoke trước), chạy lại sau và báo riêng:** cmd.exe, notepad.exe, calc.exe, explorer.exe, taskmgr.exe.
