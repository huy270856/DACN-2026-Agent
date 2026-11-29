# Kịch bản demo: một vụ điều tra tĩnh từ đầu đến cuối (TASK 07D-c)

- **Kind:** DEV demo. Real Qwen inference (`qwen3.5:4b`, Ollama 0.40.16, chạy local trên loopback). Track `RAW_PE_E2E`. Đây chỉ là minh hoạ cho một lần chạy, không phải kết quả đánh giá.
- **Lệnh:** `powershell -ExecutionPolicy Bypass -File evaluation\demo\run_demo.ps1`
  - mặc định chạy `C:\Windows\System32\whoami.exe`;
  - bên trong gọi `python -m dacn --home evaluation\demo\runtime\home investigate --file <PE> --agent-mode v4.3`;
  - thư mục runtime được gitignore.
- **Câu hỏi điều tra:** CLI v4.3 chưa có tham số để nhập câu hỏi riêng nên dùng câu hỏi cố định: *"Does the available static evidence about this file support, conflict with, or say nothing about the static detector's prediction? State what is observed, what is not, and what remains unknown."*
- **Trích log thật:** lần chạy 2026-11-29, case `CASE-2c48a958…`. Nội dung bên dưới do `evaluation/demo/show_trace.py` trích từ report JSON thật.

## Bước 1 — Node B intake (không chạy file)
Node B băm SHA-256, đọc header và nhận diện định dạng. Kết quả: `PE32+ x64 EXE`, sha256 `23240ef9…6cd3`, `target_ref` có `identity STRONG`, revision 3.

## Bước 2 — LightGBM qua D1–D9 (trusted, chạy trước Agent)
`predicted_label=benign`, `raw_score=0.003465`, `threshold=0.8322`. Raw score không phải xác suất. Kết quả detector chỉ là `detector_context`: không có handle, Agent không trích dẫn được.

## Bước 3 — Agent đề xuất tool, Controller kiểm, D4 cho phép, D5–D9 thực thi và commit
| Lượt | Agent chọn | Đường trusted |
|---|---|---|
| 1 | RUN_ANALYZER `static.pe_structure` | D1: tham số pinned `rules v1.2`, không do model viết. D4: ALLOW (`static_readonly_allowed`). D5/D6: binding VERIFIED (locked handle + SHA của bản staged). D7: 1 observation `UNTRUSTED_CONTENT`. D9: commit revision 5. |
| 2 | RUN_ANALYZER `static.pe_imports_table` | Đi qua cùng chuỗi D1/D4/D5–D7. D9: commit revision 7. |
| 3 | LIST_IMPORT_INDEX | Chỉ đọc evidence đã commit. |
| 4 | QUERY_IMPORTS `SYMBOL_PREFIX CreateRemoteThread` | Ra 0/0 entry. Lượt này được ghi vào coverage ledger thành Q2. |
| 5 | ANSWER | — |
| 6–7 | FINAL F1 (câu khẳng định có) | P1 loại câu phủ định "…no embedded signature." Đã repair 1 lần, câu đó vẫn bị loại. |
| 8 | FINAL F2 (quyết định + absence + câu hỏi còn mở) | `absence_claims` `CreateRemoteThread@Q2` được chấp nhận vì Q2 đã đọc hết. |

## Bước 4 — Verifier và báo cáo do trusted renderer dựng
- `status FINISHED_FLAGGED`. Cờ duy nhất là `free_text_absence_rejected` (câu phủ định đã bị P1 loại).
- `detector_relation = CONFLICTS`, basis là F1, F3, F4, F5: tên section lạ `fothk`, không có chữ ký nhúng, timestamp bất thường, có 4 chuỗi MZ nhúng.
- Báo cáo trích nguyên văn câu do model viết kèm literal của handle. Phần khẳng định vắng mặt chỉ in theo đúng phạm vi ledger. Phần chưa xem được ghi rõ là "CHƯA xem".

## Bước 5 — Đề xuất (trusted, CHƯA thực thi)
`MANUAL_REVIEW`, ưu tiên HIGH, `execution_status NOT_EXECUTED`, `requires_human_decision True`. Không có containment. Latency 34.4 s; 16711 prompt token, 2349 output token.

## Điểm yếu thấy ngay trong demo (cần nói khi trình bày)
1. **Báo động giả trên file lành tính.** `whoami.exe` là binary Microsoft có chữ ký catalog, nhưng Agent kết luận CONFLICTS chỉ dựa trên fact cấu trúc. Đây đúng là hiện tượng TASK 08 đã ghi (A7): fact cấu trúc gây báo động giả, và v4.3 không có tool chữ ký catalog (tool này được thêm ở TASK 09A.1).
2. **Model viết sai nội dung so với fact nó trích.** Câu "empty section name" sai, vì literal F1 cho thấy section tên `fothk`. Ref hợp lệ không chứng minh câu viết đúng (CLAUDE.md §3).
3. F1 vẫn viết câu phủ định; P1 phải loại, kể cả sau lần repair.
