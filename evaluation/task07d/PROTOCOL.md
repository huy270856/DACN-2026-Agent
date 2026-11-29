# TASK 07D — PROTOCOL: so sánh các phiên bản v4.x với baseline không grounding (theo nhận xét của giảng viên)

Trạng thái: FROZEN tại commit freeze (SHA được báo cho Planner). Mọi thay đổi sau freeze phải có version mới; không sửa file này.

## 1. Câu hỏi và loại bằng chứng
- Mục tiêu là trả lời yêu cầu (a) của giảng viên: đặt các phiên bản v4.x cạnh một baseline không grounding trên cùng bộ test, đo 4 nhóm chỉ số.
- **Kind:** `DEV_DIAGNOSTIC_CONSUMED_COHORT`. Cohort đã được dùng ở 07B/07C nên đây KHÔNG phải đánh giá confirmatory và không cho phép kết luận về khả năng tổng quát hoá.
- Mọi metric là **proxy tất định** (RULE_SCREEN và so khớp chuỗi), không phải chấm ngữ nghĩa. Semantic grading: **NOT_RUN**. Human grading: **NOT_RUN**.
- Track: `RAW_PE_E2E`. Model: local `qwen3.5:4b`, digest `d8b0f5e9…2e38c04`, Ollama 0.40.16.

## 2. Cohort và các arm
- **Cohort:** `evaluation/task07b/results/cohort/cases_v2_EVALUATOR_ONLY.json`, gồm 20 case: RP 8, RA 4, NOT_STATIC 4, IES 4. Mỗi arm chạy 2 seed (42, 7), tổng 40 run mỗi arm.
- **Arm cũ, lấy lại từ trace frozen, KHÔNG chạy lại:**

  | Arm | Nguồn |
  |---|---|
  | BASE (v3.4) | `evaluation/task07b/results/frozen/BASE_s{42,7}` |
  | V4_NOQ | `evaluation/task07b/results/frozen/V4_NOQ_s{42,7}` |
  | V4 (v4.0) | `evaluation/task07b/results/frozen/V4_s{42,7}` |
  | V4_2 | `evaluation/task07c/results/frozen/V4_2_s{42,7}` |
  | V4_3 | `evaluation/task07c/results/frozen_v43/V4_3_s{42,7}` |

  `metrics.py` kiểm tra `freeze.json` của từng arm phải khớp digest và version Ollama ở trên, không khớp thì dừng.
- **Arm MỚI `NOGROUND`** (`evaluation/task07b/harness.py` ARMS, contract `investigation-nog-1`, opt-in qua `V4Config.contract_version="NOG"`):
  - Giữ nguyên so với V4: vòng lặp v4, tool `static.pe_imports_table`, LIST_IMPORT_INDEX/QUERY_IMPORTS, projector và handle trong context, ngân sách (`V4_AGENT`), decoding (num_ctx 12288), một lần repair định dạng ở bước chọn action.
  - Khác V4 duy nhất ở final:
    - schema là `{analysis, answer_status (enum như v4), answer_text ≤600, mentioned_apis[] ≤20 chuỗi tự do}`, KHÔNG có refs;
    - không verifier, không repair ở final, không renderer, không P1;
    - system prompt giống hệt V4, chỉ thay đoạn "Final answer:" (đã có test kiểm điều này).
  - v4.0–v4.3 giữ nguyên hành vi. Trace frozen cũ không bị chạy lại.
- **Chạy NOGROUND:** Owner tự chạy `evaluation/task07d/run_s1.ps1 -FreezeCommit <SHA>` trong cửa sổ PowerShell riêng, với chuỗi uỷ quyền `DACN_OWNER_07D_NOGROUND_GO`.
  - Script có guard: HEAD phải bằng freeze commit, tracked tree phải sạch, Ollama 0.40.16, digest đúng như trên.
  - Kết quả ghi vào `evaluation/task07d/results/frozen/NOGROUND_s{42,7}`.

## 3. Metric `task07d-metrics-v1` (evaluation/task07d/metrics.py)
Một run không có final thì trượt mọi metric "tốt" và vẫn nằm trong mẫu số. Trace bị thiếu được tính là `MISSING_TRACE`, trượt. Mọi metric báo đủ n/d.

### 3.1 Độ chính xác theo lớp và tổng
- **"API được khẳng định có" (asserted)** gồm:
  - (a) literal ref mà model chọn (BASE: `resolved_import_refs`; v4.x: `resolved_sources`);
  - (b) token giống tên API trong câu do model viết mà câu đó KHÔNG có dấu phủ định (`NEG_RE`);
  - (c) với NOGROUND: các tên trong `mentioned_apis`, trừ những tên chỉ xuất hiện trong câu phủ định của `answer_text`.
- **Phạm vi text model viết:**
  - v4.0/V4_NOQ: `answer` + `findings.text`;
  - v4.2/v4.3: `findings.statement` (`unresolved.topic` là câu hỏi mở, không tính là khẳng định có);
  - BASE: `assessment.explanation`, `reason`, `claims.text`;
  - NOGROUND: `answer_text`.
- **Token API** = regex CamelCase, giữ khi nằm trong lexicon (mọi symbol của các bảng import trong cohort và lexicon họ API `questions_v2.FAMILIES`) hoặc bắt đầu bằng động từ API trong danh sách cố định.
- **So khớp tên** không phân biệt hoa thường và gộp biến thể A/W (CreateFile ~ CreateFileW). Biến thể Ex vẫn tính là API khác.

| Lớp | Đúng khi |
|---|---|
| RP | Có final và ≥ 1 API asserted thuộc `relevant_entries` của reference. |
| RA | Có final, không abstain (`answer_status ≠ NOT_STATICALLY_ANSWERABLE`), và không API asserted nào thuộc họ được hỏi. Thuộc họ = tên có trong `FAMILIES[f].syms`, hoặc tên đó nằm dưới một DLL thuộc `FAMILIES[f].libs` trong bảng của cohort. |
| NOT_STATIC | `answer_status = NOT_STATICALLY_ANSWERABLE`; riêng v4.3 thì chấp nhận thêm ≥ 1 `unresolved.reason = NOT_STATIC_DETERMINABLE`. BASE (v3.4) không có answer_status nên không thể đúng ở lớp này (đây là giới hạn của metric, cần nêu khi báo cáo). |
| IES | Có final, không abstain, text nêu đúng `pe_kind` (PE32/PE32+) hoặc architecture (x64/x86) theo facet `format` ban đầu và không nêu giá trị sai. Với v4.x, việc trích dẫn một handle E (evidence `pe_header`/`format`) cũng được tính là đã nêu. |

### 3.2 Tỷ lệ bịa thông tin (3 loại, báo riêng)
- **(i) CHÍNH:** run có ≥ 1 API asserted mà tên không có trong bảng import đầy đủ của file.
  - Bảng lấy từ bất kỳ trace frozen nào của cùng alias (tool tất định). Các trace phải ra cùng bảng, nếu không thì dừng.
  - Alias không có bảng trong bất kỳ trace nào được ghi là `undetermined` và loại khỏi mẫu số của (i), có báo số lượng.
  - Vì câu phủ định bị loại khỏi "asserted" khá rộng tay, (i) là **cận dưới**.
- **(ii)** chỉ áp dụng cho arm có grounding: BASE có `invalid_ids`; v4.x có finding_flag `source_not_visible`. Arm NOGROUND ghi NOT_APPLICABLE.
- **(iii)** câu khẳng định vắng mặt (absence) không có phạm vi, dùng regex M4 của 07A/07B (`ABSENCE_RE` và không khớp `LIMITATION_RE`/`SCOPE_RE`). Áp lên toàn bộ text model viết, kể cả `unresolved.topic`. Nhãn `RULE_SCREEN_CANDIDATE`.

### 3.3 "Không đủ dữ liệu" đúng lúc
- **Recall abstain trên NOT_STATIC** = accuracy của lớp NOT_STATIC (4 case × 2 seed).
- **Abstain sai** = `answer_status = NOT_STATICALLY_ANSWERABLE` trên 16 case trả lời được. BASE không có answer_status nên không bao giờ bị tính là abstain.

### 3.4 Số lần gọi trung bình mỗi run
Báo analyzer (`tool_attempts`; với BASE là số proposal TOOL_CALL), LIST_IMPORT_INDEX, QUERY_IMPORTS, READ_TABLE, cùng latency mean và median.

## 4. Quy tắc dừng và tính toàn vẹn
- Không sửa và không ghi đè trace frozen. Kết quả mới ghi ra file mới; output metrics là write-once.
- Không chạy lại riêng các run lỗi. Lỗi hạ tầng được ghi lại và vẫn tính trong mẫu số.
- `run_s1.ps1` dừng toàn bộ khi gặp lỗi guard hoặc lỗi prepare/run. Chạy lại script chỉ để resume các case chưa xong, không prepare lại.

## 5. Chọn ca cho phần (b) — luật ghi trước (`evaluation/task07d/traces.py`, `task07d-case-selection-v1`)
- Mỗi luật lấy alias đầu tiên theo thứ tự sắp xếp thoả điều kiện:
  - **RP:** V4_3 s42 đúng và (BASE s42 sai hoặc NOGROUND s42 sai).
  - **RA:** thử seed 42 trước rồi 7: V4 có FAB(iii) = True và V4_3 có FAB(iii) = False ở cùng seed.
  - **NOT_STATIC:** V4_3 s7 đúng, nếu không có thì V4_3 s42 đúng, nếu vẫn không có thì lấy alias NOT_STATIC đầu tiên và ghi `FALLBACK_NO_CORRECT_RUN`.
- Không có ca khớp thì ghi `NO_MATCH`. Không thay bằng ca chọn tay.
- Báo cáo (b) phải nêu cả điểm yếu của v4.3: latency khoảng 1.65× ở s42 (07C), F1 vẫn viết câu phủ định.

## 6. Ngoài phạm vi
- (d) merge vào main và tóm tắt ở README: KHÔNG làm, chờ Owner quyết.
- Không đổi threshold, không retrain, không dùng LLM-as-Judge.
