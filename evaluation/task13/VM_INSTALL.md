# TASK 13B: cài trên máy ảo sạch (VirtualBox), 2026-12-05

Mọi số liệu trong file này là **VM, CPU only, not comparable with the host**.

**Máy ảo:**
- Windows 11 Home 10.0.26300; 6 CPU logic; 12 GiB RAM; không có GPU, chỉ có VirtualBox Graphics Adapter.
- Owner cài Python 3.12.10, Git và Ollama, rồi `ollama pull qwen3.5:4b`.
- Chạy `vm_test.ps1`, không cần quyền admin.

**Gói kiểm thử:**
- Bundle `feat/task13-finalize` ở HEAD `7740bef`; script ở `d216be7` và `b71a497`.
- `SHA256SUMS.txt` khớp ở cả hai pha.

Log đã che tên. Trong Git chỉ có 3 file JSON ở `vm_logs/`: `summary_precheck.json`, `summary_full.json` và `ram_measure_vm.json`. Các file `*.log` bị `.gitignore` nên chỉ nằm ở máy local (`D:\dacn_task13m_share\out`); trích đoạn cần thiết chép ở mục 1 và 2. Hai điều cần biết khi đọc:
- Username trên máy ảo là `test`, mà script lúc đó che theo chuỗi con. Vì vậy trong log, `unittest` và `test_…` hiện thành `unit<user>` và `<user>_…`. Nội dung không mất, chỉ khó đọc. Script đã sửa để chỉ che theo dạng đường dẫn và theo ranh giới từ.
- Log case/context JSON không được chép.

## Kết quả

| Bước | Kết quả |
|---|---|
| precheck: `python` là alias Microsoft Store, chưa cài Python | PASS. `setup.cmd` exit 1, thông báo "khong tim thay Python 3.12" |
| clone từ bundle, `core.autocrlf=true` | PASS. HEAD khớp `7740bef`; replay pin exit 0 |
| `setup.cmd <model>` | **FAIL** (exit 1, 456 s). Model được cài đúng SHA, nhưng self-test fail 1 test, xem mục 1 |
| `setup.cmd <model sửa 1 byte>` | PASS. Bị từ chối (exit 1); model đã cài giữ nguyên |
| unittest | exit 0 (24 s). Đây là lần chạy riêng, sau khi self-test trong `setup.cmd` đã fail: test_08 không bị lỗi ở lần này, đúng với giả thuyết phụ thuộc thời gian |
| `scan --fast`, 20 file System32 (bản chép, chỉ đọc) | PASS. 20/20 benign, MONITOR; 418,6 s, tức 20,9 s/file (host: 6,5 s/file) |
| dashboard / `--demo-replay` | PASS. `/` và `/api/v1/files` đều 200; sẵn sàng sau 1,1 s và 0,6 s; chỉ nghe 127.0.0.1 |
| RAM theo 1a, bộ `--worst`, mức 640 MiB | Đỉnh: detector 303, structure 302, imports 209, evidence 190 MiB. Breakaway 0; không có MEMORY_LIMIT. Một lần TIMEOUT, xem mục 3 |
| Ollama | PASS. Chỉ nghe 127.0.0.1; `qwen3.5:4b` ID `d8b0f5e9760c`. Digest khớp host (`d8b0f5e9…92e38c04`) |
| `investigate` có Agent, bản chép notepad | INVESTIGATION_INCOMPLETE, xem mục 2 |

## 1. Self-test fail trên VM: `test_08_process_exits_while_collecting`

- Test cũ chạy một tiến trình con `sleep(0.4)`, rồi cha chờ 0,7 s và giả định con đã thoát.
- Trên máy ảo, Python khởi động chậm hơn 0,3 s, nên lúc collect con vẫn còn sống. Kết quả là `'SUCCESS' != 'FAILED'`. Trích log setup (đã che tên): `FAIL: test_08_process_exits_while_collecting ... AssertionError: 'SUCCESS' != 'FAILED'`, rồi `FAILED (failures=1, skipped=3)` trên 130 test.
- Đây là lỗi của test, phụ thuộc tốc độ máy, không phải lỗi sản phẩm. Nhưng nó khiến người cài mới thấy "Cài đặt CHƯA xong".
- Đã sửa:
  - con chạy `pass`;
  - cha `wait()` tới khi con thoát thật, rồi bỏ đối tượng `Popen` để nhả handle;
  - nếu Windows đã tái dùng PID đó thì skip, không đoán.
- Đã rà các test mà `setup.cmd` chạy (`unittest` ở thư mục gốc) tìm dạng "sleep rồi giả định trạng thái". Chỉ còn `test_security_resilience.py:82`; đó là vòng chờ một file cổng, có hạn 20 s, không giả định thời gian, nên giữ nguyên.

## 2. Agent trên CPU: hết giờ, fail-closed

- `Ollama inference failed: TimeoutError` sau 105 s. Trích log: `overall_status: INVESTIGATION_INCOMPLETE`, `recommendation_action: MANUAL_REVIEW`, `trusted_collection` gồm 6 tool, tất cả `outcome: SUCCESS`.
- 6 tool thu thập tin cậy đều SUCCESS. Detector ra benign, raw score 0,005086 (không phải xác suất).
- Không có final hợp lệ, nên hệ thống đề xuất MANUAL_REVIEW. Đây là fail-closed, đúng thiết kế.
- KHÔNG nới timeout. Kết luận: trên máy chỉ có CPU (6 lõi ảo), Agent v5 với qwen3.5:4b không chạy xong trong budget hiện tại. Phần `scan --fast`, tức detector và các tool, vẫn dùng được.

## 3. Một lần structure TIMEOUT trong đo RAM

- File: `overlay_random_8mib.exe`, ca xấu nhất (8 MiB, phần lớn là overlay ngẫu nhiên).
- Adapter `structure_adapter.py` dừng ở 32 s; timeout của tool là 30 s.
- Trên host, cùng file chạy SUCCESS.
- Ghi lại; KHÔNG nới timeout. Kết quả fail-closed (TIMEOUT, cây tiến trình bị kill). Đỉnh RAM của các lần còn lại không đổi.
- Hai ca FAILED khác (resource sâu 20 000 tầng, bảng 100 000 import) đã biết từ host.

## 4. Mức RAM 640 MiB

- Đỉnh đo trên máy ảo (303 MiB) trùng với host (303 MiB).
- Đề xuất: bỏ nhãn TẠM cho mức 640 MiB. Owner duyệt 2026-12-06: 640 MiB là mức chính thức.

## 5. Cần sửa trong README top-level (chưa sửa, chờ Owner)

- Cài đặt: cài Python 3.12 từ python.org, vì alias Microsoft Store không dùng được. Chạy `setup.cmd <đường dẫn model nhóm chia sẻ>`.
- Model không có trong Git. Lấy file từ nhóm; lệnh cài kiểm SHA-256 và từ chối file sai.
- Agent cần Ollama và `ollama pull qwen3.5:4b`. Trên máy chỉ có CPU, Agent có thể hết giờ: khi đó báo INVESTIGATION_INCOMPLETE và MANUAL_REVIEW, chứ không đưa ra kết luận. Dùng `scan --fast` để xem detector và các tool.
- Tốc độ trên máy ảo 6 lõi: khoảng 21 s/file với `--fast`.

## Trạng thái

- Engineering: PARTIAL. Lần chạy này setup fail vì test phụ thuộc thời gian; đã sửa. Còn chờ Owner chạy lại `-Phase full` để xác nhận setup PASS.
- Research: không áp dụng. Đây là kiểm cài đặt, không phải đánh giá.

## Lần chạy 2 (gói `f91faf8`, sau khi sửa test_08 và cách che tên)

Cùng máy ảo, cùng nhãn: **VM, CPU only, not comparable with the host**. Python, Git và Ollama đã cài từ lần 1. Lần này `.venv` được tạo lại trong một clone mới. Trong Git chỉ có `vm_logs/run2/summary_full.json` và `vm_logs/run2/ram_measure_vm.json`; các file `*.log` chỉ ở local. Lần 1 ở trên giữ nguyên, gồm cả FAIL và TIMEOUT.

| Bước | Kết quả |
|---|---|
| clone | PASS. HEAD khớp `f91faf8` |
| `setup.cmd <model>` | **PASS** (exit 0, 74 s). "Cai dat xong va test deu dat"; 130 test OK, 3 skipped |
| `setup.cmd <model sửa 1 byte>` | PASS. Bị từ chối; model đã cài giữ nguyên |
| unittest, chạy riêng | exit 0 |
| `scan --fast`, 20 file System32 | PASS. 20/20 benign, MONITOR; 6,01 s/file. Lần 1 là 20,9 s/file: dao động lớn, không kết luận về tốc độ. Lần 1 có thể chậm vì là lần chạy đầu (cache, Defender), nhưng chưa kiểm |
| dashboard / `--demo-replay` | PASS. 200; chỉ nghe 127.0.0.1 |
| RAM theo 1a, bộ `--worst` | Đỉnh: detector 303,9, structure 303,5, imports 208,1, evidence 189,7 MiB. Breakaway 0; không có MEMORY_LIMIT; lần này không có TIMEOUT. Hai ca FAILED đã biết vẫn như cũ |
| Ollama | PASS. Chỉ nghe loopback; digest khớp host |
| `investigate` có Agent | INVESTIGATION_INCOMPLETE: `Ollama inference failed: TimeoutError` sau 97 s; MANUAL_REVIEW; fail-closed |
| Log | Không còn tên user |

## Trạng thái 13B

- **Engineering: PASS trên máy ảo sạch chỉ có CPU.** Cài đặt, self-test, kiểm SHA của model, quét nhanh, dashboard và giới hạn RAM đều đạt.
- **Agent trên máy ảo:** hết giờ ở cả hai lần, và fail-closed đúng thiết kế. Không nới timeout. Chưa thử trên máy ảo có GPU.
- **Research:** không áp dụng.
