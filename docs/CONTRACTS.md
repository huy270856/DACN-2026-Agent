# Contract sản phẩm (freeze TASK 10, 2026-12-01)

Kể từ TASK 10, mỗi luồng sản phẩm chỉ có **một** contract mặc định. Code của các contract cũ được giữ nguyên để tái lập kết quả cũ, không xóa.

| Luồng | Contract sản phẩm | Lệnh |
|---|---|---|
| Quét / giám sát / điều tra tự động | `investigation-v5.2` (`V52_CONFIG = investigation-v5.2-config-4`, action-policy-v2.1) | `scan`, `watch`, `investigate --agent-mode v5` |
| Hỏi đáp về một case | `investigation-v4.3` (query có chỉ mục + final hai bước) | `investigate --agent-mode v4.3` |

Mode **legacy** (chỉ opt-in, in cảnh báo `dacn warning: ... LEGACY` ra stderr khi chạy Agent): `v1`, `multistep`, `multistep-repair`. `--no-agent` không chạy SLM nên không cảnh báo.

Mặc định `investigate`: xem `dacn/cli.py` (`--agent-mode`). Thay đổi contract phải có version mới, lý do và Owner duyệt (CLAUDE.md §5).

Cache kết quả `scan` (TASK 10) có khóa gồm SHA-256 target, model, rules/policy và contract; đổi một thành phần là cache cũ không còn khớp.

Rules `pe-structure-rules-v1.3` (RAW_PE): thời điểm phân tích không nằm trong fact; chỉ khôi phục được từ timestamp lần chạy tool ở D-layer (D1–D9).
