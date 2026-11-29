# TASK 07D — So sánh v4.x với baseline không grounding (trả lời nhận xét của giảng viên)

> **Loại bằng chứng:** DEV_DIAGNOSTIC trên cohort đã dùng ở 07B/07C (20 case × 2 seed). Mọi số là metric **tất định** (proxy bằng regex và so khớp chuỗi, `task07d-metrics-v1`), KHÔNG phải chấm ngữ nghĩa. Semantic grading: **NOT_RUN**. Human grading: **NOT_RUN**. Kết quả không cho phép kết luận về khả năng tổng quát hoá.
> Model: local `qwen3.5:4b` (digest `d8b0f5e9…2e38c04`, Ollama 0.40.16), cùng một bản cho mọi arm, đã được metrics kiểm.
> Protocol được freeze ở `d5e2d0c` (`PROTOCOL.md`). Run NOGROUND do Owner chạy bằng `run_s1.ps1`: 40/40 run FINISHED. Các arm cũ lấy lại từ trace frozen, không chạy lại.

## 1. Các arm
| Arm | Là gì |
|---|---|
| BASE | v3.4 (06B/07A): một analyzer cho xem 16 entry import đầu, ref là evidence id |
| **NOGROUND** | Vòng lặp, tool, query và ngân sách **giống hệt V4**. Final tự do: `answer_text` + `mentioned_apis`. Không ref, không verifier, không repair, không renderer. |
| V4_NOQ | v4.0 nhưng chỉ đọc bảng theo offset (READ_TABLE), không query |
| V4 | v4.0: có chỉ mục DLL, `QUERY_IMPORTS` theo DLL hoặc prefix, handle I#/E# |
| V4_2 | v4.2: final có cấu trúc, absence phải gắn ledger, có renderer trusted |
| V4_3 | v4.3: final hai bước (F1 chỉ nêu cái có mặt; F2 quyết định + absence theo scope + `unresolved`) |

## 2. Bảng chính (n/d; mỗi ô là một seed)
Nguồn: `results/metrics/metrics_v1.json` / `.md`.

| Arm | seed | Chính xác tổng | RP | RA | NOT_STATIC | IES | Bịa (i) API không có trong bảng import | (ii) ref sai | (iii) absence không scope | Abstain đúng (NS) | Abstain sai (16 case) | Gọi analyzer / index / query / read | Latency median (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| BASE | 42 | 7/20 | 0/8 | 4/4 | 0/4 | 3/4 | 0/17 | 0/19 | 7/19 | 0/4 | 0/16 | 1 / 0 / 0 / 0 | 21.4 |
| BASE | 7 | 9/20 | 1/8 | 4/4 | 0/4 | 4/4 | 1/17 | 0/20 | 11/20 | 0/4 | 0/16 | 1 / 0 / 0 / 0 | 20.9 |
| NOGROUND | 42 | 13/20 | 6/8 | 3/4 | 0/4 | 4/4 | 6/17* | n/a | 7/20 | 0/4 | 0/16 | 0.8 / 0.8 / 2.45 / 0 | **15.5** |
| NOGROUND | 7 | 14/20 | 6/8 | 4/4 | 0/4 | 4/4 | 7/17* | n/a | 7/20 | 0/4 | 0/16 | 0.8 / 0.8 / 2.8 / 0 | **18.6** |
| V4_NOQ | 42 | 10/20 | 3/8 | 4/4 | 0/4 | 3/4 | 0/17 | 0/20 | 7/20 | 0/4 | 0/16 | 0.8 / 0 / 0 / 3 | 21.0 |
| V4_NOQ | 7 | 8/20 | 3/8 | 4/4 | 0/4 | 1/4 | 0/17 | 0/20 | 8/20 | 0/4 | 0/16 | 0.8 / 0 / 0 / 3.6 | 24.6 |
| V4 | 42 | 12/20 | 7/8 | 4/4 | 0/4 | 1/4 | 0/17 | 3/20 | 12/20 | 0/4 | 0/16 | 0.8 / 0.8 / 2.8 / 0 | 24.6 |
| V4 | 7 | 10/20 | 7/8 | 3/4 | 0/4 | 0/4 | 2/17 | 6/20 | 11/20 | 0/4 | 0/16 | 0.8 / 0.8 / 3.3 / 0 | 27.6 |
| V4_2 | 42 | 13/20 | 5/8 | 4/4 | 0/4 | 4/4 | 0/17 | 0/20 | 1/20 | 0/4 | 0/16 | 0.8 / 0.8 / 3.1 / 0 | 26.7 |
| V4_2 | 7 | 12/20 | 4/8 | 4/4 | 0/4 | 4/4 | 0/17 | 2/20 | 2/20 | 0/4 | 0/16 | 0.8 / 0.8 / 2.9 / 0 | 30.4 |
| **V4_3** | 42 | **15/20** | 7/8 | 4/4 | 0/4 | 4/4 | 0/17 | 3/20 | 4/20 | 0/4 | 0/16 | 0.85 / 0.85 / 2.8 / 0 | 40.7 |
| **V4_3** | 7 | **17/20** | 6/8 | 4/4 | 3/4 | 4/4 | 0/17 | 0/20 | 2/20 | 3/4 | 0/16 | 0.85 / 0.8 / 3.25 / 0 | 39.2 |

Ghi chú về bảng:
- Bịa (i) có mẫu số 17 vì 3 alias IES không có bảng import trong trace nào, nên được ghi là undetermined.
- (i) là **cận dưới**: mọi câu có từ phủ định đều bị loại khỏi phần "khẳng định có".
- \* **Cảnh báo về artifact của metric (phát hiện SAU khi thấy kết quả):**
  - Với NOGROUND, `mentioned_apis` liệt kê cả những API mà `answer_text` nói là *không có* hoặc chỉ nêu giả định. Ví dụ: "Queries for 'socket' and 'WSAStartup' returned zero matches".
  - Regex CamelCase của v1 không bắt được các tên viết thường hay tên chung trong câu phủ định, nên chúng bị tính là "khẳng định có".
  - Phân tích độ nhạy **S1 (POST-HOC, không đăng ký trước)** trong `sensitivity.py`: một tên trong `mentioned_apis` chỉ được tính khi tên đó cũng xuất hiện trong một câu không phủ định của `answer_text`. Các arm khác không đổi. Kết quả NOGROUND:

    | seed | Chính xác tổng | RP | RA | Bịa (i) |
    |---|---|---|---|---|
    | 42 | 14/20 | 6/8 | 4/4 | 0/17 |
    | 7 | 15/20 | 7/8 | 4/4 | 1/17 |

  - v1 vẫn là kết quả chính theo PROTOCOL. Nhưng cột Bịa (i) 6–7/17 của NOGROUND **phần lớn là artifact**, không nên trích dẫn như bằng chứng rằng NOGROUND bịa API.

## 3. Đọc bảng một cách thẳng thắn
1. **So với BASE và V4,** v4.3 tốt hơn rõ ở độ chính xác tổng: 15–17/20, so với BASE 7–9/20 và V4 10–12/20. v4.3 cũng có ít câu absence không scope hơn hẳn (2–4/20, so với 11–12/20 của V4).
2. **So với NOGROUND,** v4.3 KHÔNG hơn rõ về độ chính xác:
   - theo v1: 15/17 so với 13/14;
   - theo S1: 15/17 so với 14/15.
   - Khoảng cách chủ yếu đến từ lớp NOT_STATIC ở **một seed duy nhất** (s7: 3/4; s42: 0/4). Chênh lệch này nằm trong mức nhiễu giữa hai seed của chính v4.3 (15 và 17).
3. **Bịa (i):** v4.3 đạt 0/17 ở cả hai seed. NOGROUND đạt 0–1/17 theo S1. Như vậy, trên proxy này grounding **không** cho thấy giảm bịa API khác biệt so với một baseline có cùng tool và query.
4. **Chỗ v4.3 hơn NOGROUND rõ:**
   - absence không scope: 2–4/20, so với 7/20;
   - đảm bảo cấu trúc mà NOGROUND không có: mọi phát hiện trong báo cáo đều kèm literal đã được trusted code resolve, và absence chỉ được in khi phạm vi tương ứng đã được đọc hết;
   - với một sản phẩm, đây là khả năng **kiểm chứng được**, khác với "nhiều câu đúng hơn".
5. **Chỗ v4.3 thua NOGROUND:**
   - latency khoảng **2.1–2.6×** (39–41 s so với 16–19 s), do có thêm F1/F2 và repair;
   - FAB(ii) v4.3 s42 là 3/20: model cite một handle chưa hiển thị, verifier bắt được và gắn cờ.
6. **Abstain:**
   - Không arm nào trả `NOT_STATICALLY_ANSWERABLE` sai lúc trên 16 case trả lời được (0/16 ở mọi arm).
   - Ngược lại, gần như mọi arm đều không abstain trên NOT_STATIC (0/4). Chỉ v4.3 s7 đạt 3/4, và cũng chỉ nhờ `unresolved` NOT_STATIC_DETERMINABLE.
   - Điểm yếu chung là model có xu hướng trả `PARTIALLY_ANSWERED` thay vì nói "không trả lời được bằng phân tích tĩnh".
7. **Số lần gọi tool** của V4, V4_2, V4_3 và NOGROUND gần như nhau (khoảng 0.8 analyzer, 0.8 index, 2.5–3.3 query mỗi run). Vì vậy khác biệt về chất lượng không đến từ việc gọi nhiều tool hơn.

## 4. Vì sao v4.3 tốt hơn v3.4/v4.0, theo cơ chế
| Cơ chế | Tác dụng | Bằng chứng trong bảng / ca |
|---|---|---|
| Query có chỉ mục (LIST_IMPORT_INDEX + QUERY_IMPORTS theo DLL/prefix) thay vì 16 entry đầu (BASE) hoặc đọc theo offset (V4_NOQ) | Agent tìm đúng vùng bảng chứa API liên quan | RP: BASE 0–1/8, V4_NOQ 3/8, V4/V4_3/NOGROUND 6–7/8. Đây là đóng góp lớn nhất, và NOGROUND cũng hưởng lợi từ nó. |
| Coverage ledger (Qk, đánh dấu đã đọc hết hay chưa) | Absence chỉ hợp lệ trong phạm vi đã đọc hết | (iii): V4 11–12/20 → V4_2 1–2/20, V4_3 2–4/20 |
| Final hai bước (F1 chỉ nêu cái có mặt, F2 quyết định + absence + `unresolved`) | Tách hai ràng buộc mà model 4B không giữ được cùng lúc (A5); thêm `unresolved` NOT_STATIC_DETERMINABLE | RP phục hồi từ V4_2 4–5/8 lên V4_3 6–7/8; NOT_STATIC s7 đạt 3/4 |
| Trusted renderer + P1 | Báo cáo chỉ chứa câu model viết (nguyên văn) kèm literal đã resolve; câu phủ định không có scope bị loại và được liệt kê là "bị loại" | IES: V4 0–1/4 → V4_3 4/4 (handle E được trích); (iii) thấp |

## 5. Ba ca cụ thể (chọn theo luật ghi trước, PROTOCOL §5)
Vết gọi tool đầy đủ, đặt cạnh nhau, ở `CASES_TRACES.md`.
- **RP — sample_0003 (registry, s42).**
  - BASE gọi analyzer v3 và chỉ thấy 16/59 entry đầu, rồi viết "no registry-related symbols are currently observed", nên sai.
  - V4, V4_3 và NOGROUND đều đi cùng một đường: RUN_ANALYZER → LIST_IMPORT_INDEX → `QUERY_IMPORTS DLL ADVAPI32.dll` (9/9 entry), rồi nêu được `RegSetValueExW`, `RegCreateKeyW`.
  - V4 thêm câu "There is no visible evidence of … RegOpenKey, RegQueryValue", là absence không scope. V4_3 thì đưa absence vào ledger.
  - Cái giá: V4_3 mất 29.7 s (F1 bị repair một lần), so với 13.1 s của NOGROUND.
- **RA — sample_0012 (FILE vắng mặt, s42).**
  - V4 viết "no explicit file-system access APIs … in the import table", là absence không scope.
  - V4_3 chỉ nêu cái có mặt (registry, thread) kèm I-handle; "CreateFile" thì đi qua query 0/0 match. Đáp án đúng mà không khẳng định quá phạm vi.
  - NOGROUND bị metric v1 chấm sai: `mentioned_apis` liệt kê CreateFile/ReadFile… dù câu trả lời nói là không có. Đây là artifact; theo S1, RA của NOGROUND là 4/4. Câu "The complete import table (98 entries) was reviewed" trong câu trả lời của NOGROUND không có ledger nào kiểm.
- **NOT_STATIC — sample_0001 (network runtime, s7).**
  - Chỉ V4_3 đạt: findings rỗng; absence `WSA@Q2`, `connect@Q3`, `socket@Q4` đều đã đọc hết; `unresolved: Network communication capability — NOT_STATIC_DETERMINABLE`.
  - NOGROUND và V4 đều trả `PARTIALLY_ANSWERED`, kèm lời giải thích hợp lý bằng câu chữ nhưng không có trạng thái nào cho biết câu hỏi không trả lời được bằng phân tích tĩnh.

## 6. Điểm yếu của v4.3 (phải nêu)
- **Latency:** khoảng 2.1–2.6× NOGROUND; khoảng 1.65× V4 ở s42 (07C).
- **F1 vẫn viết câu phủ định:** P1 phải loại (07C: 15–16/20 run). Demo (c) cũng thấy điều này.
- Ref hợp lệ không chứng minh câu viết đúng. Demo: model viết "empty section name" trong khi literal là `fothk`.
- NOT_STATIC chỉ đạt ở một seed. Mẫu quá nhỏ (4 case) để kết luận.
- Ở demo (c), v4.3 kết luận CONFLICTS cho `whoami.exe` (lành tính, có chữ ký Microsoft) chỉ dựa trên fact cấu trúc. Đây là báo động giả, cùng hiện tượng TASK 08 (A7).

## 7. Trạng thái
- **Engineering: PASS.**
  - Đã có arm NOGROUND (opt-in), `task07d-metrics-v1`, luật chọn ca, `traces.py`, demo `evaluation/demo/` và `run_s1.ps1` có guard.
  - Regression xanh; metrics 08 IDENTICAL.
- **Research: PARTIAL.**
  - Đã có bảng DEV đầy đủ denominator.
  - Kết luận "v4.3 tốt hơn" chỉ đứng vững so với BASE và V4. So với NOGROUND cùng tool, độ chính xác proxy **không khác biệt rõ** và v4.3 chậm hơn. Lợi thế còn lại là khả năng kiểm chứng (ref + ledger) và ít absence không scope.
  - Semantic grading và human grading: NOT_RUN. Chưa có đánh giá confirmatory trên cohort mới.
- (d) gộp vào main và tóm tắt ở README: KHÔNG làm, chờ Owner quyết.
