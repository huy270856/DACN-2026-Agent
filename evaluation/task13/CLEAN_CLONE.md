# TASK 13B: phương án "clone sạch" (lần 1, 2026-12-05)

Đây KHÔNG phải máy sạch: Python 3.12 và Ollama đã cài sẵn, và Python gốc đã có sẵn các thư viện ML. Lần này chỉ kiểm hai điều: repo có tự đủ không, và venv có dùng được không. Log gốc nằm ngoài repo, ở `D:\dacn_task13\logs\`; log có đường dẫn cá nhân nên không commit.

Các bước, đúng như hướng dẫn cho người mới:
1. `git clone -b feat/task13-finalize` (d39fa07) vào `D:\dacn_task13\clean_clone`.
2. Chạy `setup.cmd`: tạo `.venv` từ Python 3.12.10 gốc, rồi `pip install -r requirements.txt`, rồi `unittest`.
   - **FAIL**: `requirements.txt` chỉ có `psutil`. Thiếu `jsonschema`, có trong `requirements-d0.txt` nhưng `setup.cmd` không cài file đó, nên 3 lỗi import ở `orchestrator`. Kết quả: 131 test, 3 lỗi, 2 bỏ qua. `setup.cmd` báo "Setup incomplete".
3. Cài thêm `requirements-d0.txt` và `research/independent_static_ml/requirements.txt` vào venv. Hai file này đều có trong repo nhưng README và `setup.cmd` không nhắc tới. Cài xong không lỗi.
4. `scan --fast` với DACN_HOME trống, trên một bản chép của notepad.exe (chỉ đọc, không chạy):
   - Kết quả: `BLOCKED_DETECTOR`, vì `model_lightgbm.txt` không có trong repo.
   - Hướng dẫn duy nhất là dòng lỗi: "train it via research.independent_static_ml.train_lightgbm".
   - Dashboard hiện file là "Lỗi quét": fail-closed, đúng thiết kế.
5. `dashboard` và `dashboard --demo-replay` trên cổng loopback 8799: cả hai khởi động được, trang chủ và `/api/v1/files` trả 200.
6. Đo RAM theo 1a trong venv: **BLOCKED**. Không có model thì detector không chạy, và `--fast` dừng trước các tool T0 còn lại.

Phát hiện quan trọng cho venv, chưa kiểm được trên máy này:
- D6 chạy adapter bằng `sys._base_executable -I`, tức Python gốc, không phải python của venv.
- Vì vậy adapter KHÔNG thấy thư viện cài trong venv.
- Trên máy này, Python gốc đã có `lightgbm`, `lief`, `numpy` và `jsonschema`, nên lỗi bị che.
- Trên một máy thật sự sạch, nơi thư viện chỉ có trong venv, detector và các analyzer sẽ ra FAILED. Kết quả vẫn fail-closed nhưng sản phẩm không dùng được.

## Lần 2 và 3 (sau khi sửa (a) và (b), commit d4c9653 và 6f8de88)

Version thư viện, đo bằng `importlib.metadata` với `-I`: Python gốc và venv giống hệt nhau. Đây là các version đã tạo ra kết quả TASK 11 và 12, nay được ghim trong `requirements.txt`:

| Gói | Version |
|---|---|
| Python | 3.12.10 |
| psutil | 7.2.2 |
| jsonschema | 4.26.0 |
| jsonschema-specifications | 2025.9.1 |
| referencing | 0.37.0 |
| rpds-py | 2026.9.1 |
| attrs | 26.1.0 |
| numpy | 2.5.4 |
| scipy | 1.18.1 |
| scikit-learn | 1.5.2 |
| joblib | 1.6.0 |
| threadpoolctl | 3.8.0 |
| lightgbm | 4.5.0 |
| lief | 0.15.1 |

Thay đổi:
- `requirements.txt` có đủ dependency runtime. Lần 2 còn thiếu `scikit-learn`, nên `scan --fast` báo `ModuleNotFoundError: sklearn` (vì `ember_v2` import nó); lần 3 đã thêm.
- `setup.cmd [đường dẫn model]` báo lỗi rõ cho từng thành phần thiếu: không có Python 3.12, cài thư viện lỗi, thiếu model, model sai SHA, Python gốc thiếu thư viện (xem mục 6 ở trên), test không đạt. Thông báo viết tiếng Việt không dấu, vì `cmd` không hiển thị UTF-8 ổn định.
- `python -m dacn.install_model <file>`: chép file sang tên tạm, kiểm SHA-256 của bản chép với manifest, khớp thì mới đổi tên vào chỗ. Lệch thì xóa bản tạm và từ chối.
  - Lần 2 phát hiện lỗi: nếu model đúng đã có sẵn, lệnh trả "đã cài" mà không kiểm file được đưa vào. Đã sửa, kèm test.
  - Không có bước train lại trong hướng dẫn chính. Nếu train lại, SHA sẽ không khớp manifest và kết quả sẽ khác báo cáo, nên model đó bị từ chối.

Kết quả lần 3 (clone mới, `.venv` mới, DACN_HOME trống). Model lấy từ bản đã khóa trên máy này, đóng vai file nhóm chia sẻ:
- `setup.cmd <model>`: PASS. Model được cài và SHA-256 khớp manifest. unittest: 130 test, OK, 2 bỏ qua.
- Thiếu model: `setup.cmd` dừng với thông báo "THIEU MODEL". File không tồn tại hoặc sai SHA: bị từ chối, exit 1.
- `scan --fast` trên bản chép notepad.exe: `COMPLETED`, benign, `NO_ALERT`, 8,7 s (lần chạy đầu, có thời gian khởi động).
- `dashboard --demo-replay`: `/api/v1/files` trả 200, gồm notepad.exe "Chưa thấy cảnh báo" và ca minh họa TASK 08 "Cần chú ý".
- Đo RAM theo 1a bằng python của venv (`ram_measure_clone_venv.json`, bộ `--worst`, mức 640 MiB):

  | Công cụ | Đỉnh lớn nhất |
  |---|---|
  | detector | 301 MiB |
  | structure | 302 MiB |
  | imports | 208 MiB |
  | evidence | 189 MiB |

  - Trùng với máy dev. Không có cờ breakaway, không lần nào ra `MEMORY_LIMIT`.
  - Hai ca FAILED đã biết từ trước: resource sâu 20 000 tầng, và bảng 100 000 import.
  - LƯU Ý: adapter vẫn chạy bằng Python gốc (mục 6), nên đây chưa phải số đo của "analyzer trong venv". Phải đo lại sau khi sửa D6.
- pytest không có trong `requirements.txt`. `setup.cmd` chạy `unittest` như trước; full suite pytest vẫn chạy trên repo dev.

Cần sửa trong README top-level ở 13C (CHƯA sửa, chờ Owner xem):
- Thay `pip install -r requirements.txt` bằng `setup.cmd <đường dẫn model nhóm chia sẻ>`.
- Nói rõ model không có trong Git: lấy file từ nhóm, cài bằng `python -m dacn.install_model`, và lệnh này kiểm SHA-256.
- Ghi rằng cần Python 3.12. Nếu sửa D6 theo (c) chưa được duyệt, Python gốc cũng phải có thư viện.
- Train lại chỉ là tùy chọn, kèm cảnh báo SHA sẽ không khớp và kết quả sẽ khác báo cáo.

## Lần 4 (sau review 13B, commit 0c3c96b)

Sửa theo review:
- M: `install_model` in thông báo tiếng Việt và từng báo lỗi khi output được ghi ra file với code page cũ. Nay stdout và stderr dùng `errors="replace"`, còn `setup.cmd` đặt `PYTHONIOENCODING=utf-8`, nên mã thoát chỉ phản ánh kết quả cài.
- L: đường dẫn model tương đối được đổi thành tuyệt đối: `Path.resolve` trong `install_model`, và `%~f1` trong `setup.cmd`. LƯU Ý: ở 0c3c96b, dòng `%~f1` vẫn đứng SAU `pushd`, nên vẫn tính theo thư mục repo; câu "đã sửa" lúc đó là sai. Đã sửa thật ở lần 5, xem bên dưới.
- L: file tạm `.installing` luôn bị xóa khi lỗi, và được thêm vào `.gitignore`.
- L: ghim thêm `typing_extensions==4.16.0`.
- Test: 5 test mới đều fail trên 3d931f7.

Kết quả, chạy từ `D:\dacn_task13\logs` với log ghi ra file và model ở đường dẫn tương đối `..\shared_model_lightgbm.txt`:
- `setup.cmd`: PASS. Model được cài, SHA-256 khớp manifest; unittest 130 OK. Lần chạy này KHÔNG kiểm được lỗi đường dẫn tương đối, vì `logs` và `clean_clone` là hai thư mục anh em, nên `..\shared_model_lightgbm.txt` tính theo thư mục nào cũng trỏ cùng một chỗ.
- Không có file `.installing` nào sót lại. `git status` của clone sạch (model đã được ignore).
- `scan --fast`: COMPLETED, benign.

## Lần 5: sửa L1 thật (review kiểm lại)

- Dòng `set "MODEL_SRC=%~f1"` được chuyển lên TRƯỚC `pushd "%~dp0"`, nên đường dẫn tương đối tính theo thư mục người gọi.
- Test `test_setup_cmd_resolves_a_relative_model_path_from_the_callers_folder` chạy thật phần đầu của `setup.cmd` bằng `cmd.exe`, với thư mục hiện tại KHÁC thư mục repo. Test fail trên `setup.cmd` của 0c3c96b, pass sau khi sửa.

## Lần 6: sau khi sửa D6 cho venv (commit a557615)

Adapter nay chạy bằng `.venv\Scripts\python.exe -I`, còn worker vẫn là Python gốc. Chạy lại trên host: clone mới, venv mới, DACN_HOME trống. Đây vẫn không phải máy sạch.
- `setup.cmd <model>`: PASS, unittest 130 OK. Bước kiểm giờ chạy bằng `.venv\Scripts\python.exe -I`, không kiểm Python gốc nữa.
- `scan --fast` notepad: COMPLETED, benign, `t0_missing` rỗng, tức mọi analyzer đều SUCCESS.
- Đo RAM theo 1a trong venv (`ram_measure_clone_venv2.json`, bộ `--worst`, mức 640 MiB):

  | Công cụ | Đỉnh lớn nhất |
  |---|---|
  | detector | 303 MiB |
  | structure | 303 MiB |
  | imports | 208 MiB |
  | evidence | 190 MiB |

  - Số tiến trình trong Job tăng thêm 1 (detector 4, evidence 5), vì nay có launcher của venv.
  - Đỉnh RAM gần như không đổi. Cờ breakaway luôn bằng 0, không lần nào ra `MEMORY_LIMIT`.
  - Hai ca FAILED vẫn là hai ca đã biết: resource sâu 20 000 tầng, và bảng 100 000 import.
- Score giống hệt từng bit giữa Python gốc và python của venv (`venv_equivalence.json`): detector 19/19 file DEV, 1000/1000 bản ghi EMBER; structure 19/19.
