# Đính chính diễn giải kiểm tra compatibility

TASK 13, 2026-12-06. Không chạy lại thí nghiệm, không thay detector, vectorizer,
model, threshold hoặc frozen JSON.

`artifacts/parity_check.json` ghi AUC 0,9973120182796916 trên 20.000 feature
records khi dùng vector độc lập với model EMBER chính thức. Artifact và các báo
cáo lịch sử gọi đây là bằng chứng xác nhận feature parity. Diễn giải đó quá mạnh:
AUC đo thứ hạng dự đoán, không kiểm từng tọa độ vector. Sai lệch ở feature không
được model dùng hoặc có ảnh hưởng nhỏ có thể giữ nguyên AUC; không có quy luật
rằng mọi sai thứ tự/giá trị feature đều làm AUC về 0,5.

Kết quả cũ chỉ là **compatibility sanity check** cho model và các records đã
chọn. Nó không chứng minh equality toàn bộ 2.381 chiều, không chứng minh đường
raw PE → vector, và không phải kết quả model deliverable. Đọc đính chính này
cùng `README.md`, `REPORT.md` và JSON lịch sử; các nguồn đó giữ nguyên để bảo
toàn provenance, không được dùng câu diễn giải cũ như chứng minh equality.

`parity_check.py` hiện ghi `feature-compatibility-sanity-v1`, giữ field AUC cũ để
đọc tương thích, thêm diễn giải có giới hạn và chỉ tạo output mới (exclusive
create); chạy trùng đường dẫn sẽ bị từ chối. Chưa có kết quả mới từ bản sửa.

Bằng chứng so sánh vector trực tiếp nằm riêng ở
`evaluation/task05c/repair/parity_direct.py` và
`evaluation/task05c/repair/results/parity_direct.json`. Phạm vi của bằng chứng
đó phải đọc theo nhóm feature và records thực sự đã đối chiếu; không mở rộng
thành mọi input hoặc mọi raw PE. Muốn khẳng định equality đầy đủ cần protocol
đối chiếu từng chiều với implementation chuẩn, corpus bao phủ edge cases,
tolerance và denominators khóa trước. Việc này chưa được thực hiện trong gói sửa.

Engineering correction: triển khai, chờ review. Research: không có run mới;
giới hạn suy luận được sửa, số liệu và kết quả âm giữ nguyên.
