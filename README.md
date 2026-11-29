# DACN-2026 — Phát hiện, điều tra và chặn thực thi Windows PE có AI Agent (research prototype)

**TL;DR**
- Đây là **research prototype** (đồ án), chưa phải sản phẩm. Hệ thống phân tích **tĩnh** file Windows PE và không bao giờ chạy file.
- Luồng xử lý: Node B thu thập file. LightGBM (EMBER2018 v2) phát hiện; raw score của nó **không phải xác suất**. Các tool tất định cung cấp bằng chứng. Agent Qwen 4B chạy local qua Ollama, điều tra và đề xuất hành động.
- `action-policy` (code trusted) quyết định đề xuất cuối. Mọi thao tác đi qua lớp trusted D1–D9; muốn chặn thì phải có người duyệt qua D8.
- Chặn thực thi hiện chỉ có **mock/dry-run**. Live NTFS đang bị khoá.
- Chạy: `python -m dacn scan --file <PE>`, `scan --dir <folder>`, `watch --dir <lab>`, `prevention list|request|approve|rollback`.
- Mọi kết quả là **DEV**. Semantic grading và human grading: **NOT_RUN**.

```mermaid
flowchart LR
  subgraph IN[Đầu vào]
    W[watch --dir<br/>monitoring 09C] --> SC
    S[scan --file / --dir] --> SC
  end
  SC[ScanCandidate] --> NB[Node B<br/>intake: SHA-256, PE header, format]
  NB --> NC[(Node C<br/>CaseState, evidence, revision)]
  subgraph D19[Trusted D1–D9]
    D1[D1 ToolCall] --> D4[D4 policy<br/>allowlist, default-deny] --> D5[D5/D6 exec<br/>locked staged copy] --> D7[D7 validate] --> D9[D9 commit]
  end
  NB --> D1
  D9 --> NC
  subgraph T0[T0 tools, read-only]
    LG[LightGBM<br/>raw score]
    ST[pe_structure]
    STR[pe_strings]
    SIG[signature]
    VER[version_info]
    LOC[file_location / MOTW]
    IMP[pe_imports_table]
  end
  D5 --- T0
  NC --> AG
  subgraph AG[Agent Qwen 4B, local Ollama]
    T1[T1 QUERY_IMPORTS / QUERY_STRINGS<br/>committed evidence only]
    J[J: per-group judgments, k=3]
    F[F1 presence / F2 decision + scoped absence]
    T1 --> J --> F
  end
  F --> AP[action-policy v2.1<br/>BLOCKING / ADVISORY flags]
  AP --> REP[Report renderer<br/>model text verbatim + literals]
  AP -->|BLOCK, or USER request| D8[D8 ApprovalService<br/>authenticated OS user, confirm code]
  D8 --> PV[prevention<br/>mock / dry-run, journal, rollback]
```

## Tuần này (TASK 07 → 09D)
- **07:** v4.3 grounding gồm query có chỉ mục, final hai bước, ledger, absence có scope và renderer. **08:** kết quả âm, Agent không hơn rule tất định.
- **07D:** v4.3 tốt hơn rõ so với BASE/v4.0. So với baseline không grounding có cùng tool thì độ chính xác **không khác biệt rõ**, còn v4.3 chậm hơn khoảng 2.1–2.6×.
- **09D:** có MVP end-to-end: watch → Agent v5.2 → D8 → prevention mock → rollback, kèm demo chạy thật.

## Tính năng
- **Phân tích tĩnh, chỉ đọc:**
  - LightGBM EMBER v2 (threshold đã khoá);
  - 7 tool trusted: imports table, PE structure, strings, Authenticode (embedded + catalog), version info, vị trí file + Mark-of-the-Web + NAME_MASQUERADE.
  - Mọi nội dung lấy từ file đều được đánh dấu `UNTRUSTED_CONTENT`.
- **Agent v4.3 / v5.2:**
  - mọi phát hiện phải trích handle có thật (E#, I#, F#, S#);
  - absence chỉ được chấp nhận trong phạm vi đã đọc hết;
  - phán đoán theo nhóm dùng k-vote;
  - Agent đề xuất `ALLOW|MONITOR|MANUAL_REVIEW|BLOCK_EXECUTION_PROPOSED`; policy trusted quyết định cuối.
- **Trusted orchestration D1–D9:**
  - default-deny allowlist;
  - bind target theo SHA-256 và revision;
  - không có đường nào để model ghi trực tiếp vào Node C;
  - D8 duyệt bằng tài khoản OS đã xác thực.
- **Chặn thực thi (MVP):**
  - yêu cầu do AGENT (khi policy trả BLOCK) hoặc USER tạo;
  - D8 duyệt bằng `--confirm` (8 ký tự đầu của action digest), mỗi request chỉ duyệt được một lần, có hạn hết;
  - chỉ áp dụng trong thư mục lab; prevention chạy ở chế độ **mock/dry-run**, có journal và rollback.

## Cài đặt
- Windows, **Python 3.12**: `pip install -r requirements.txt`.
- **Ollama 0.40.16** chạy headless trên loopback (`ollama serve`, `127.0.0.1:11434`) với model `qwen3.5:4b`. Không gọi LLM API bên ngoài.
- **Model LightGBM và dataset EMBER đặt ngoài Git.** Hệ thống tìm chúng qua `research/independent_static_ml/artifacts/model_manifest.json` (có kiểm SHA-256). Cách dựng lại: xem `research/independent_static_ml/README.md`.

## Chạy nhanh
```powershell
# Quét một file (Node B -> 6 tool T0 -> Agent v5.2 -> policy); nếu policy ra BLOCK thì tạo request chờ duyệt
python -m dacn --home .\dacn_data scan --file C:\path\to\file.exe
# Quét một thư mục (.exe/.dll, không đệ quy) và in bảng triage đã xếp hạng
python -m dacn --home .\dacn_data scan --dir C:\path\to\folder
# Theo dõi một thư mục lab trong một khoảng thời gian; file PE mới sẽ được điều tra tự động
python -m dacn --home .\dacn_data watch --dir .\lab --lab-root .\lab --duration 180
# Chặn thực thi (mock/dry-run): người dùng yêu cầu, xem danh sách, duyệt, rollback
python -m dacn --home .\dacn_data prevention request --case CASE-<id> --lab-root .\lab
python -m dacn --home .\dacn_data prevention list
python -m dacn --home .\dacn_data prevention approve --request APR-<id> --confirm <8-hex> --mode mock
python -m dacn --home .\dacn_data prevention rollback --request APR-<id> --confirm <8-hex>
# Điều tra một file theo contract cụ thể
python -m dacn --home .\dacn_data investigate --file C:\path\to\file.exe --agent-mode v4.3   # hoặc v5
```
`--mode live` bị từ chối (`LIVE_NTFS_DISABLED`). Prevention chỉ chấp nhận target nằm trong `--lab-root`.

## Demo
- Demo end-to-end (09D): [`evaluation/demo/DEMO_E2E.md`](evaluation/demo/DEMO_E2E.md), chạy bằng `run_demo_e2e.ps1`.
  - Kịch bản: watch → thả một `svchost.exe` giả (bản copy của notepad, có MOTW) → Agent điều tra → người dùng yêu cầu chặn → D8 duyệt → chặn mock → rollback.
  - Sau đó chạy `scan --dir` trên 6 file lành tính.
  - **Trong demo, Agent đề xuất MONITOR. Việc chặn là do USER yêu cầu.**
- Một vụ điều tra v4.3 từng bước D1–D9: [`evaluation/demo/DEMO_SCENARIO.md`](evaluation/demo/DEMO_SCENARIO.md).

## Kết quả chính (TASK 07D, DEV trên cohort đã dùng, metric tất định)
| Arm | Độ chính xác (s42 / s7, trên 20) | Bịa API (i) | Absence không scope | Latency median |
|---|---|---|---|---|
| BASE v3.4 | 7 / 9 | 0–1/17 | 7/19, 11/20 | khoảng 21 s |
| NOGROUND (cùng tool, không grounding) | 13 / 14 (S1 post-hoc: 14 / 15) | 6–7/17 (S1: 0–1/17, phần lớn là artifact của metric) | 7/20 | 16–19 s |
| v4.3 | **15 / 17** | 0/17 | 2–4/20 | 39–41 s |

Giới hạn của các số trên:
- Đây là cohort 20 case đã dùng ở 07B/07C, chạy 2 seed. Metric là proxy bằng regex, chưa có semantic hay human grading. Không suy rộng được.
- TASK 08 cho kết quả âm. Chi tiết ở [`evaluation/task07d/REPORT.md`](evaluation/task07d/REPORT.md).

## Kiểm thử
```powershell
python -m pytest -q        # 2026-11-29 trên integration/task09-mvp: 1031 passed, 4 skipped
```
Các test có MOCK_LLM chỉ kiểm cơ chế, không phải bằng chứng về hành vi tự chủ của Agent.

## Cấu trúc thư mục
| Thư mục | Nội dung |
|---|---|
| `dacn/` | CLI (`python -m dacn`), luồng MVP `mvp.py`, backend detector |
| `context_collector.py`, `case_manager.py` | Node B (thu thập) và Node C (CaseState) |
| `orchestrator/` | D1–D9: registry, policy (D4), executor (D5/D6), validator (D7), trust và approval (D8), bridge (D9) |
| `investigation_v4/` | Agent v4.x/v5.x: contract, projector, workflow, các tool trusted, J, action-policy, renderer |
| `monitoring/` | watcher file và process (TASK 09C) |
| `response/prevention/` | prevention mock/dry-run, journal, NtfsLab (TASK 09B) |
| `research/independent_static_ml/` | pipeline LightGBM/EMBER (model đặt ngoài Git) |
| `evaluation/<task>/` | protocol, metrics, trace frozen, báo cáo từng task |
| `docs/` | kiến trúc, nhật ký khó khăn, [`HISTORY.md`](docs/HISTORY.md) (README cũ) |

## Bảo mật và giới hạn
- Hệ thống **không bao giờ chạy** file đáng ngờ. Analyzer chỉ đọc. Mọi nội dung lấy từ PE là `UNTRUSTED_CONTENT`, được xử lý như dữ liệu, không bao giờ là chỉ dẫn.
- **Chưa có sandbox ở mức OS.** Job Object, timeout và giới hạn output không phải là sandbox.
- **Live NTFS đang bị khoá.** Chặn thực thi mới có mock (rule mô phỏng) và dry-run; chưa chứng minh được việc chặn thật trên Windows.
- Duyệt D8 trên máy một người dùng: người yêu cầu và người duyệt có thể là cùng một tài khoản OS (journal ghi `same_subject_approval`). Rollback chưa có request D8 riêng. File request và journal chưa được ký.
- **Raw malicious PE vẫn BLOCKED** cho tới khi có văn bản cho phép. Đánh giá malicious hiện chỉ dùng EMBER feature record (track `FEATURE_RECORD_REPLAY`).
- Raw score LightGBM không phải xác suất. Agent không đổi nhãn detector. Ref hợp lệ không chứng minh câu model viết là đúng.

## Tài liệu và báo cáo
- Báo cáo các task:
  - 07C: [`evaluation/task07c/REPORT_V43.md`](evaluation/task07c/REPORT_V43.md), [`TASK07_SUMMARY.md`](evaluation/task07c/TASK07_SUMMARY.md)
  - 07D: [`evaluation/task07d/REPORT.md`](evaluation/task07d/REPORT.md)
  - 08: [`evaluation/task08/REPORT.md`](evaluation/task08/REPORT.md)
  - 09A.1/09A.2: [`DEV_SMOKE_REV2.md`](evaluation/task09c/DEV_SMOKE_REV2.md), [`DEV_SMOKE_V52.md`](evaluation/task09c/DEV_SMOKE_V52.md)
  - 09B: [`docs/task09b/REPORT.md`](docs/task09b/REPORT.md)
  - 09C: [`docs/task09c/REPORT.md`](docs/task09c/REPORT.md)
  - 09D: [`evaluation/demo/DEMO_E2E.md`](evaluation/demo/DEMO_E2E.md)
- Nhật ký khó khăn: [`docs/CHALLENGES_ARCHITECTURE.md`](docs/CHALLENGES_ARCHITECTURE.md), [`docs/CHALLENGES_TECHNICAL.md`](docs/CHALLENGES_TECHNICAL.md).
- Lịch sử (README cũ, TASK 04–06): [`docs/HISTORY.md`](docs/HISTORY.md). Hướng dẫn cho Claude session: [`CLAUDE.md`](CLAUDE.md).
