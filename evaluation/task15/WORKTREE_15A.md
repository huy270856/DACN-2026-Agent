# TASK 15A — Phân loại 24 file sửa dở và quyết định đợt 3

Nguồn đối chiếu:
- `evaluation/audit_remediation/{FINAL,BATCH1,BATCH2,BATCH3}_REPORT.md`;
- `evaluation/critical_bug_audit/REPORT.md` (2026-12-09).

Báo cáo `critical_bug_audit` ra **sau** FINAL_REPORT của audit_remediation. Nó đã sửa 2 test fail của đợt 3 mà không cần nới guard web read-only (xem mục 2).

Bản sao lưu toàn bộ diff trước khi làm 15A nằm ngoài repo (scratchpad). 15A **không sửa và không gỡ hunk nào**.

## 1. Bảng phân loại

Ký hiệu nguồn:
- **Đ1:** BUG01–03, gồm report/job/UI state và false success.
- **Đ2:** BUG04, gồm Ollama readiness, model metadata và setup.
- **Đ3:** BUG05–06, gồm read snapshot, WAL và GET read-only.
- **CBA:** sửa thêm của `critical_bug_audit`:
  - CORE-05: GET không lấy writer lock;
  - CORE-06: writer retry khi Windows sharing violation;
  - CORE-07: WAL init retry BUSY/LOCKED;
  - CORE-08: final rác không được coi là DONE.

| File | Hunk / nội dung | Nguồn | Giữ? |
|---|---|---|---|
| `agent/planner.py` | `reported_model` / `model_mismatch` trong meta và payload lỗi | Đ2 | Giữ |
| `case_manager.py` | `write_atomic`: retry `os.replace` khi PermissionError 5/32/33, tối đa 1 s, chỉ trên Windows | CBA CORE-06 | Giữ |
| `dacn/cli.py` | `_validated_env_agent_config`; cảnh báo `scan` dùng v5.2 pinned defaults | Đ2 | Giữ |
| `dacn/investigation_jobs.py` | Log stderr đầy đủ ở local; phân loại TIMEOUT/OLLAMA/VALIDATION; `report_outcome` | Đ1 | Giữ |
| `dacn/investigation_reports.py` | `final_validation_error`, `has_valid_final`, `extract_failure`, `classify_failure`, `report_outcome` | Đ1 + CBA CORE-08 | Giữ |
| `dacn/user_jobs.py` | `get/all/latest_for_case` chuyển sang `store.read()` | Đ3 | Giữ |
| `dacn/user_jobs.py` | AI job rows có `detail/message`; lỗi TIMEOUT không lặp message | Đ1 | Giữ |
| `dacn/watch.py` | `snapshot_view` dùng chung; `WatchManager.snapshots` đọc persisted (không constructor/recovery); `get/all` qua `read()` | Đ3 + CBA CORE-05 | Giữ |
| `dacn/web/api.py` | `ollama_state` /api/tags (no proxy/redirect, bounded); `_require_ollama`; `OLLAMA_MODEL_MISSING` | Đ2 | Giữ |
| `dacn/web/api.py` | `_latest_reports`, `_latest_job_for_case`, `_resolve_investigation_state`, `investigation_state` cho list/detail/activity, `_user_ai_view`, `_job_view` failure_kind | Đ1 | Giữ |
| `dacn/web/api.py` | `watch_views` qua `WatchManager.snapshots`; `_case` không lấy lock: thấy `.lock` thì dùng cache warm hoặc báo bận, còn lại đọc atomic generation rồi validate | Đ3 + CBA CORE-05 | Giữ |
| `dacn/web/views.py` + `dacn/web/api.py` (khoảng dòng 449) | `conclusion()` dùng `NOTABLE_CODES` thay cho 2 mã cố định; api truyền cả `sg["items"] + sg["rest"]` | Đ1 (BUG01: NO_ALERT có dấu hiệu đáng để ý thì dùng lời khuyên thận trọng) | Giữ |
| `dacn/web/report_html.py` | HTML hiện job lỗi/hủy mới hơn report cũ | Đ1 | Giữ |
| `dacn/web/views.py` | `INV_STATE_VI`, map trạng thái điều tra | Đ1 | Giữ |
| `dacn/work_lock.py` | WAL init ngoài transaction, có retry BUSY/LOCKED 10 s; `read()` snapshot `mode=ro` + `query_only` | Đ3 + CBA CORE-07 | Giữ |
| `docs/CHALLENGES_TECHNICAL.md` | T12 (GET read-only / SQLite, RESOLVED); T13 (judge binding của POC EMBER2024/local AI); BOM ở dòng 1 (đã bỏ trong 15B theo quyết định Planner) | CBA + POC Codex | Giữ T12. **T13 nói về POC chưa track:** Planner quyết có đưa vào commit 15A không. BOM đã bỏ |
| `setup.cmd` | Kiểm SHA model qua manifest; in cảnh báo readiness theo model cấu hình | Đ2 | Giữ |
| `tests/test_task12_fast.py` | So FAST/FULL cùng target SHA / model SHA / raw score / threshold / label / feature_count | CBA | Giữ |
| `tests/test_task12_web.py` | Fixture `valid_final()` đủ contract cho report thành công | CBA CORE-08 | Giữ |
| `tests/test_task12d_web.py` | Import `valid_final`; dùng fixture hợp lệ | CBA CORE-08 | Giữ. Nit: import đặt trước docstring nên docstring module thành chuỗi thường |
| `tests/test_task13_ai_jobs.py` | Như trên | CBA CORE-08 | Giữ (cùng nit) |
| `webui/js/app.js` | Readiness Ollama/model trên header | Đ2 | Giữ |
| `webui/js/pages/activity.js`, `detail.js`, `files.js`, `scan.js`, `webui/js/ui.js`, `webui/styles/app.css` | Hiển thị trạng thái điều tra (DONE/FLAGGED/FAILED/CANCELLED/TIMEOUT), failure kind, chi tiết lỗi | Đ1 | Giữ |

Các file test chưa track thuộc phần remediation:
- `tests/test_audit_batch1.py` (Đ1), `tests/test_audit_batch2.py` (Đ2), `tests/test_audit_batch3.py` (Đ3);
- `tests/test_critical_bug_audit.py` (CBA).

Hunk "không rõ nguồn": chỉ có T13 + BOM trong `docs/CHALLENGES_TECHNICAL.md`, đã nêu ở trên.

## 2. Quyết định đợt 3

**Giữ, không gỡ, không cần `batch3_partial.patch`.**

Lý do: 2 test fail mà FINAL_REPORT nêu nay đều PASS, và ranh giới web read-only còn nguyên:
- `test_task12_web.py` import guard: `api.py` không còn gọi `cm.locked_case`. Chuỗi `locked_case` không xuất hiện trong `dacn/web/api.py`. Watch đi qua `WatchManager.snapshots` (static, chỉ đọc).
- `test_dashboard_get_writes_nothing`: GET không tạo hoặc xóa `.lock`, nên mtime thư mục không đổi. Phía writer chịu được reader nhờ retry có hạn 1 s trong `write_atomic`, và retry đó giữ generation cũ khi lỗi.

Kiểm lại trong phiên này:
- **Targeted (8 file audit/web):** 164 passed, 0 failed, 0 skipped.
- **Full suite:** xem mục 3.

## 3. Test

Python 3.12.10 hệ thống với pytest 9.2.0, vì `.venv` không có pytest.

```
python -m pytest -q -p no:cacheprovider --ignore=evaluation/ember2024_poc/tests_final.txt --ignore=evaluation/local_ai_poc/tests_final.txt
```

Kết quả: **1946 passed, 3 failed, 6 skipped, 101 subtests passed**, 497 s. Log ở [full_suite_15A.txt](full_suite_15A.txt).

- **3 failed:** đều là lỗi đã biết, `evaluation/ember2024_poc/tests/test_harness.py::test_malformed_never_admitted` ×3. Python hệ thống không có `pefile`; đây là test POC chưa track của Codex.
- **2 `--ignore`:** `tests_final.txt` là log UTF-16 bị doctest glob thu nhầm.
- 6 skipped không tính là pass.

**Chưa commit**, theo quy tắc Owner: chỉ commit sau khi 15B xác minh, review độc lập PASS và Planner tự kiểm.


**Ghi chú sau 15B:** các file trên còn có thêm sửa của 15B (`case_manager.py`, `dacn/web/api.py`, `dacn/web/views.py`, rules v1.4, ...). Xem mục 6 của `E2E_SMOKE.md`. Bảng ở trên chỉ phân loại phần có sẵn trước TASK 15.
