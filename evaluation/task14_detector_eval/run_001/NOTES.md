# run_001 — ghi chú review (2026-12-13)

RESULTS.md và results.json là output tất định của `analyze.py`: chạy lại từ cùng đầu vào ra đúng từng byte. Hai file đó giữ nguyên, các ghi chú dưới đây nằm riêng ở file này.

- **L1 — nhãn version:** script in ra `task14-v1.1`, nhưng lần chạy này theo PROTOCOL `task14-v1.2`. v1.2 chỉ thêm bước lấy metadata (fetch_metadata, §4a); logic của analyze không đổi giữa hai bản.
- **L2 — mốc FPR ≤ 1% kém ổn định:** chỉ có 134 benign chấm được, nên ở mốc này chỉ được phép 1 báo nhầm. Khoảng tin cậy của hiệu TPR (2024 − 2018) là [+0.021, +0.458], rất rộng. Đừng nhấn mạnh con số 41.5% so với 83.7%. Với TASK 16: không chọn ngưỡng sản phẩm chỉ dựa trên 135 benign này.

Reviewer: PASS (rerun khớp byte, sha khớp, mẫu số đủ, không có dữ liệu nhạy cảm).
