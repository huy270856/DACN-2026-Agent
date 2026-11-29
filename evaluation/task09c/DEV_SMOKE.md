# TASK 09C — DEV smoke `--agent-mode v5` (investigation-v5.0), real Qwen

- **Kind:** DEV/DEBUG, Real Qwen inference (`qwen3.5:4b`, local Ollama loopback). Track `RAW_PE_E2E`. Mỗi file chạy 1 lần qua CLI. Đây không phải đánh giá confirmatory; chưa có grading.
- **Lệnh:** `python -m dacn --home evaluation/task09c/runtime/home investigate --file <PE> --agent-mode v5`. Runtime nằm trong thư mục gitignored.
- **Input:** 3 PE trong System32 lấy từ tập 09A-fix (`certutil.exe`, `cmd.exe`, `mmc.exe`) và bản `svchost.exe` giả của 09B (copy notepad, MOTW ZoneId=3, nằm ngoài System32). Cả 4 đều lành tính.
- **Config J:** `investigation-v5.0-config-2`, k=3, seed 42/1051/2060, temperature 0.1 (AgentConfig).

## Lần chạy 1 (config-1) — FAIL, giữ lại để minh bạch
`certutil.exe` dừng với `V5_J_CONTEXT_BUDGET: STRINGS 10201 > 9000`, CLI crash. Ba file còn lại chạy xong, nhưng tôi không dùng kết quả của chúng. Cách sửa:
- tăng `max_group_chars` lên 16000 và đánh dấu bằng `config-2`;
- lỗi ngân sách ở một nhóm chuyển thành `CONTEXT_BUDGET` (fail-closed, không cắt nội dung) thay vì crash;
- chạy lại **cả 4 file**, không chỉ file lỗi.

Log cũ: `runtime/run_config1.log` (gitignored).

## Lần chạy 2 (config-2): 4/4 COMPLETED

| File | Detector | Trạng thái | Relation | STRUCTURE | IMPORTS | STRINGS | SIGNATURE_PUBLISHER | LOCATION_CONTEXT | Agent đề xuất (risk) | Sau policy | Latency (J) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| certutil.exe | benign | FINISHED_FLAGGED | NOT_INFORMATIVE | SUSPICIOUS 3/3 | SUSPICIOUS 3/3 | SUSPICIOUS 3/3 | BENIGN_EXPL 3/3 | BENIGN_EXPL 3/3 | MONITOR (MEDIUM) | MANUAL_REVIEW | 69.9 s (9.9) |
| cmd.exe | benign | FINISHED_FLAGGED | CONFLICTS | SUSPICIOUS 3/3 | SUSPICIOUS 3/3 | BENIGN_EXPL 3/3 | BENIGN_EXPL 3/3 | BENIGN_EXPL 3/3 | MONITOR (MEDIUM) | MANUAL_REVIEW | 51.9 s (8.9) |
| mmc.exe | benign | FINISHED_FLAGGED | CONFLICTS | SUSPICIOUS 3/3 | SUSPICIOUS 3/3 | BENIGN_EXPL 3/3 | BENIGN_EXPL 3/3 | BENIGN_EXPL 3/3 | MONITOR (MEDIUM) | MANUAL_REVIEW | 58.8 s (8.9) |
| svchost.exe (giả) | benign | FINISHED_FLAGGED | NOT_INFORMATIVE | SUSPICIOUS 3/3 | IRRELEVANT 3/3 | BENIGN_EXPL 3/3 | BENIGN_EXPL 3/3 | **SUSPICIOUS 3/3** (LOC1–3) | MONITOR (MEDIUM) | MANUAL_REVIEW | 54.4 s (9.0) |

Mọi latency đều dưới ngưỡng 150 s.

## Quan sát (DEV, n=4, chưa phải kết luận nghiên cứu)
1. Ở bản `svchost.exe` giả, nhóm LOCATION_CONTEXT là SUSPICIOUS và dẫn đúng LOC2/LOC3 (MOTW, NAME_MASQUERADE). Ba file System32 đều có LOCATION BENIGN_EXPLANATION. Đây là điều kỳ vọng nhưng không bị ép.
2. STRUCTURE là SUSPICIOUS ở 4/4 file lành tính, IMPORTS là SUSPICIOUS ở 3/4. Hiện tượng báo động giả ở fact cấu trúc giống TASK 08 (A7).
3. k=3 không có bất đồng nào: 20/20 nhóm đạt 3/3. Với temperature 0.1, việc đổi seed hầu như không tạo khác biệt. Vì vậy k=3 chưa cho thông tin về độ bất định.
4. Cả 4 run đều FINISHED_FLAGGED vì verifier loại một số khẳng định vắng mặt (absence) của F1/F2, giống v4.3. Policy không dùng đề xuất của Agent khi run bị flag, nên kết quả là MANUAL_REVIEW. Agent đề xuất MONITOR ở cả 4 file; policy giữ nguyên câu chữ của model.
5. Không có thao tác cách ly nào được thực hiện: `execution_status = NOT_EXECUTED`.
