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
