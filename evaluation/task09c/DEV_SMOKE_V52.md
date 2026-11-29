# TASK 09A.2 — DEV smoke v5.2 (T0/T1, QUERY_STRINGS), real Qwen

- **Kind:** DEV, Real Qwen inference (`qwen3.5:4b`). Track RAW_PE_E2E.
- **Tập file:** **ĐÃ THẤY** ở rev 2; đây là đúng 11 file đã đăng ký trong `DEV_SMOKE_REV2.md`. Vì vậy smoke này không phải validation độc lập.
- **Code và config:** code `f660e06`, config `investigation-v5.2-config-4` (k=3, J temperature 0.7, `strings_first_n=2`), policy `action-policy-v2.1`.
- **Cách chạy:** mỗi file 1 lần qua CLI `--agent-mode v5` (mặc định là v5.2). Log ở `runtime/run_v52.log` (gitignored).

| File | Status | #QUERY_STRINGS | J per group | Agent → policy v2.1 | BLOCKING / ADVISORY | latency total / T0 / SLM / J (s) |
|---|---|---|---|---|---|---|
| 7z.exe | FINISHED_FLAGGED | 0 | STRUCT BENIGN_EX 2/3 D; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI BENIGN_EX 2/3 D | MANUAL_REVIEW -> MANUAL_REVIEW | B=[] A=['free_text_absence_rejected'] | 42.1 / T0 4.5 / SLM 25.5 / J 9.0 |
| cpuz.exe | FINISHED | 0 | STRUCT BENIGN_EX 2/3 D; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI NO_CONSEN 1/3 D | MANUAL_REVIEW -> MANUAL_REVIEW | B=[] A=[] | 41.7 / T0 5.8 / SLM 22.4 / J 10.0 |
| git.exe | FINISHED | 0 | STRUCT COMMON_IN 3/3; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 3/3; LOCATI BENIGN_EX 2/3 D | ALLOW -> ALLOW | B=[] A=[] | 43.3 / T0 4.2 / SLM 26.0 / J 9.9 |
| localsend_app.exe | FINISHED | 0 | STRUCT NO_CONSEN 1/3 D; IMPORT COMMON_IN 2/3 D; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI IRRELEVAN 2/3 D | MONITOR -> MONITOR | B=[] A=[] | 47.3 / T0 4.5 / SLM 29.9 / J 9.7 |
| VBoxManage.exe | FINISHED | 0 | STRUCT COMMON_IN 3/3; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI COMMON_IN 2/3 D | ALLOW -> ALLOW | B=[] A=[] | 56.6 / T0 4.8 / SLM 38.4 / J 10.2 |
| nvcontainer.exe | FINISHED_FLAGGED | 0 | STRUCT COMMON_IN 3/3; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI COMMON_IN 2/3 D | MONITOR -> MANUAL_REVIEW | B=['absence_beyond_coverage_suspected', 'absence_claims_rejected'] A=['free_text_absence_rejected'] | 52.1 / T0 4.6 / SLM 33.9 / J 10.3 |
| dotnet.exe | FINISHED_FLAGGED | 1 | STRUCT COMMON_IN 3/3; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI BENIGN_EX 2/3 D | MONITOR -> MONITOR | B=[] A=['free_text_absence_rejected'] | 70.0 / T0 4.2 / SLM 52.5 / J 10.1 |
| tar.exe | FINISHED | 1 | STRUCT COMMON_IN 3/3; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI IRRELEVAN 2/3 D | ALLOW -> ALLOW | B=[] A=[] | 52.6 / T0 4.3 / SLM 35.2 / J 9.9 |
| fc.exe | FINISHED_FLAGGED | 0 | STRUCT COMMON_IN 3/3; IMPORT COMMON_IN 3/3; STRING COMMON_IN 3/3; SIGNAT COMMON_IN 2/3 D; LOCATI IRRELEVAN 2/3 D | MONITOR -> MONITOR | B=[] A=['free_text_absence_rejected'] | 73.4 / T0 4.3 / SLM 55.8 / J 10.0 |
| find.exe | FINISHED_FLAGGED | 0 | STRUCT COMMON_IN 2/3 D; IMPORT COMMON_IN 3/3; STRING COMMON_IN 2/3 D; SIGNAT COMMON_IN 2/3 D; LOCATI COMMON_IN 2/3 D | MANUAL_REVIEW -> MANUAL_REVIEW | B=[] A=['free_text_absence_rejected'] | 61.5 / T0 4.4 / SLM 44.2 / J 9.7 |
| svchost.exe | FINISHED_FLAGGED | 0 | STRUCT COMMON_IN 3/3; IMPORT SUSPICIOU 2/3 D; STRING COMMON_IN 3/3; SIGNAT BENIGN_EX 2/3 D; LOCATI SUSPICIOU 3/3 | MONITOR -> MONITOR | B=[] A=['free_text_absence_rejected'] | 51.5 / T0 4.5 / SLM 33.4 / J 10.4 |

## So với rev 2 (v5.1, cùng 11 file)
| | rev 2 (v5.1) | v5.2 |
|---|---|---|
| QUERY_STRINGS đã dùng | n/a | 2/11 run, mỗi run 1 lần (dotnet, tar) |
| svchost giả: LOCATION_CONTEXT | IRRELEVANT 2/3 | **SUSPICIOUS 3/3** (IMPORTS SUSPICIOUS 2/3) |
| Run có BLOCKING flag | 3/11 | 1/11 (nvcontainer) |
| ALLOW sau policy | 1/11 | 3/11 (git, VBoxManage, tar) |
| Đề xuất chặn (BLOCK_EXECUTION_PROPOSED) | 0 | 0 |
| Latency mỗi file | 42–80 s | 42–73 s (T0 4–6 s, SLM 22–56 s, J 9–10 s) |

## Quan sát (DEV, n=11, chỉ file lành tính, tập đã thấy)
1. **Agent hầu như không dùng T1:** QUERY_STRINGS chỉ có ở 2/11 run. J của nhóm STRINGS trong v5.2 vì vậy chủ yếu dựa vào tóm tắt T0.
2. **svchost giả lấy lại tín hiệu vị trí** (LOCATION SUSPICIOUS 3/3). Dù vậy, Agent chỉ đề xuất MONITOR, không đề xuất chặn.
   - Với 1 seed và n=1, không thể nói chắc thay đổi này là do v5.2 hay do dao động khi lấy mẫu ở temperature 0.7.
   - Kể cả nếu Agent đề xuất BLOCK, policy v2.1 vẫn sẽ hạ xuống MANUAL_REVIEW: tuy có 2 nhóm SUSPICIOUS, nhưng SIGNATURE_PUBLISHER là BENIGN_EXPLANATION và chữ ký VALID (catalog Microsoft của notepad). Luật này chỉ bỏ qua khi LOCATION là SUSPICIOUS, nên ở đây thực ra BLOCK vẫn được phép.
3. **Ý nghĩa cho demo E2E (B4):** với file lành tính có chữ ký, kịch bản "đề xuất BLOCK" không tự xảy ra. Demo cần ghi đúng điều này và không được ép model.
4. Mọi latency đều dưới 150 s. Thời gian chủ yếu nằm ở các lượt SLM; T0 chỉ khoảng 4–6 s cho 6 tool.
