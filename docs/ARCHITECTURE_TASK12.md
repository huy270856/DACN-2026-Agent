# Kiến trúc TASK 12: quét nhanh và dashboard

Owner duyệt plan ngày 2026-12-05, gồm K1, K2 và K3. Kiến trúc lõi không đổi: dashboard là lớp hiển thị đặt lên trên, quét nhanh là một điểm dừng sớm trong luồng đã có.

## AS-IS (trước TASK 12)
```mermaid
flowchart LR
  W[watch --dir] --> NB[Node B<br/>SHA-256, PE header, format]
  S[scan --file / --dir] --> NB
  PM[process monitor<br/>có code, đang TẮT]:::off -.-> NB
  NB --> NC[(Node C<br/>CaseState, evidence, revision)]
  NC --> D[D1 ToolCall, D4 allowlist, D5/D6 chạy bản copy khóa,<br/>D7 kiểm, D9 commit]
  D --> NC
  D --- T0[T0: LightGBM, cấu trúc, import, strings,<br/>chữ ký, version, vị trí/MOTW]
  NC --> AG[Agent Qwen v5.2<br/>LUÔN chạy cho mọi file]
  AG --> AP[action-policy-v2.1] --> R[báo cáo .json/.md, scan record]
  AP -->|BLOCK, hoặc người dùng yêu cầu| D8[D8 duyệt] --> PV[prevention MOCK / dry-run<br/>journal, hoàn tác]:::mock
  classDef off fill:#eee,stroke:#999,stroke-dasharray: 4 4,color:#666
  classDef mock fill:#fff4d6,stroke:#c90,color:#333
```

## TO-BE (★ là phần mới)
```mermaid
flowchart LR
  W[watch / scan] --> NB[Node B] --> NC[(Node C)]
  NC --> D[D1–D9 + T0<br/>KHÔNG ĐỔI] --> NC
  D -->|mặc định| AG[Agent v5.2] --> AP[action-policy-v2.1]
  D -->|★ --fast| TP[★ triage-policy-v1<br/>Agent HOÃN]:::new
  AP --> ST[(scan record, báo cáo, journal)]
  TP --> ST
  AP -->|BLOCK, hoặc người dùng yêu cầu| D8[D8 duyệt, chỉ qua CLI] --> PV[prevention MOCK]:::mock
  ST -->|chỉ đọc| BE[★ dacn/web<br/>API /api/v1, 127.0.0.1]:::new
  NC -->|chỉ đọc| BE
  BE <-->|JSON| FE[★ webui/]:::new
  BE -->|★ K3: chạy tiến trình<br/>dacn investigate --case-id| AG
  classDef new fill:#e3eefc,stroke:#2563eb,color:#123
  classDef mock fill:#fff4d6,stroke:#c90,color:#333
```

## Giữ nguyên
| Thành phần | Ghi chú |
|---|---|
| Node B, Node C, D1–D9, D8 | Không đổi code, schema hay quyền |
| LightGBM, ngưỡng, 6 công cụ tĩnh | Không đổi |
| Agent v5.2, v4.3, verifier, `action-policy-v2.1` | Vẫn là contract sản phẩm và mặc định của CLI |
| Prevention, journal, hoàn tác | Vẫn mock/dry-run. Live vẫn khóa |
| Process monitor (tắt), REA/Ghidra (chưa tích hợp), nhánh DYNAMIC (chưa triển khai), hỏi đáp v4.3, các mode legacy, cache | TASK 12 không dùng nhưng không xóa |

## Thay đổi
| | Thay đổi | Giới hạn |
|---|---|---|
| **K1** | `scan --fast`, `watch --fast`: dừng sau T0, `triage-policy-v1` đặt trạng thái theo detector | Opt-in. Không `--fast` thì hành vi như cũ. Không dùng scan cache của v5.2, không tự tạo yêu cầu chặn |
| **K2** | `dacn/web` (API) và `webui/` (giao diện) | Chỉ đọc dữ liệu có sẵn. Lõi không import `dacn/web`; xóa lớp này thì CLI vẫn chạy |
| **K3** | Một thao tác ghi từ trình duyệt: "Nhờ AI điều tra" | Chạy đúng tiến trình CLI có sẵn với mã case đã kiểm. Một job mỗi lúc, có token và timeout |

### K1 trong code
- `investigation_v4/application_v5.py::prepare_t0` là phần Node B + detector + T0 tách ra từ `investigate`. Đường v5.2 và `fast_triage` gọi cùng hàm này. Không có pipeline thứ hai.
- `investigation_v4/triage_policy.py`:

| Kết quả detector | `triage_status` | `effective_action` | Câu cho người dùng |
|---|---|---|---|
| malicious | `NEEDS_ATTENTION` | `MANUAL_REVIEW` | Cần chú ý |
| benign | `NO_ALERT` | `MONITOR` | Chưa thấy cảnh báo (không viết "an toàn") |
| thiếu, lỗi, không hiểu được | `ERROR` | không có | Lỗi quét |

- T0 thiếu một phần: giữ trạng thái theo detector, liệt kê phần thiếu ở `t0_missing`.
- Scan record có thêm `scan_mode` (`FAST_T0` hoặc `FULL_V5`), `policy` và `lab_root`. Record cũ không có các trường này được đọc là `FULL_V5`.
- Ở chế độ nhanh, mọi lần quét lỗi đều được ghi thành record.

### K3 và D8
Điều tra làm tăng revision của case, nên yêu cầu chặn đang chờ sẽ bị D8 từ chối (đúng thiết kế). Vì vậy backend không nhận điều tra khi case có yêu cầu `PENDING` còn hạn. Kết quả v5.2 hiện riêng, không ghi đè kết quả quét nhanh.

## Số đo
`scan --fast` trên 20 file lành tính System32, DEV, 1 lần, tuần tự: median 6,3 s mỗi file (6,2–6,6 s), cả tiến trình CLI median 6,6 s. Dữ liệu: `evaluation/task12/fast_timing.json`. Plan dự kiến khoảng 5 giây.

## Giới hạn có sẵn, TASK 12 không giải quyết
Approval của D8 chưa ghi vào Node C; request và journal chưa ký; live NTFS bị khóa; không có sandbox mức OS; chưa có PE malware thật được phép dùng.
