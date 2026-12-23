# TASK 25, bước 0: kết quả

- **Loại:** tính trên giấy, tất định, không gọi model. Kế hoạch và luật khóa ở `6d2c640`, tình huống khóa ở `01aac61` (SHA-256 `ea13dd1e…`). Không ca nào phải sửa sau khi kiểm khả thi.
- **Sửa sau khóa:** chỉ phần nạp JSON trong `headroom.py` (danh sách đổi về tuple), trước khi in ra số nào; và một dòng đếm cặp thêm ở cuối.
- **Chạy lại:** `python headroom.py --cases`, `python holdout.py`.

## 1. Kết quả chính (48 tình huống, ngân sách 6 chiến lược)

| Bên | Đạt, tất cả | Đạt, bỏ nhóm OPEN | Sai mà chắc |
|---|---|---|---|
| FIXED (tìm, quét, trả lời) | 20,8% | 26,3% | 79,2% |
| RANDOM | 14,5% | 16,9% | 58,5% |
| RULE (luật khóa trước) | **64,6%** | 78,9% | 35,4% |
| RULE* (trần của luật, dò trên chính bộ này) | 91,7% | 97,4% | |
| PLAN* (không nhìn kết quả) | 85,4% | 84,2% | |
| BEST (chọn lý tưởng) | **100%** | 100% | |

| Chênh lệch | Tất cả | Bỏ nhóm OPEN |
|---|---|---|
| BEST − RULE | **+35,4** [20,8; 52,1] | +21,1 [7,9; 34,2] |
| BEST − RULE* | **+8,3** [0,0; 18,8] | +2,6 [0,0; 7,9] |
| BEST − PLAN* (giá trị của việc nhìn kết quả rồi đổi hướng) | +14,6 [6,2; 25,0] | +15,8 [5,3; 26,3] |

## 2. Đọc theo mốc đã khóa
Rơi vào **trường hợp 2**: còn nhiều chỗ hơn luật hiện có, nhưng dưới 10 điểm so với luật tốt nhất có thể. Theo cách đọc đã khóa, về **độ chính xác** thì việc nên làm trước là viết luật tốt hơn.

## 3. Kiểm thêm sau khi thấy kết quả (không thay mốc đã khóa)
RULE* có thể chỉ học thuộc 48 ca. Dò luật trên 23 cặp rồi thử trên cặp còn lại chỉ đạt **47,9%**, kém cả RULE (−16,7 [−29,2; −6,2]). Vậy 91,7% không phải mức luật thật sẽ đạt.

Phép này cũng thiên lệch theo chiều ngược lại: máy dò luật không biết ưu tiên luật hợp lý như người viết. BEST cũng là trần dò trên chính bộ này. Vì vậy chỗ trống thật nằm **đâu đó giữa 8 và 35 điểm**, bước 0 không chốt được con số.

## 4. Luật trượt 17 ca vì sao (Planner phân loại bằng tay)

| Nguyên nhân | Số ca | Ca |
|---|---|---|
| Luật chung sửa được: nới sai điều kiện, không ưu tiên file tự khởi động, không xem file đi kèm | 8 | STRAIGHT-2B, ADAPT-2A, 4B, 7B, CONTEXT-3A, 3B, OPEN-1A, 1B |
| Phải thêm mẫu yêu cầu hoặc bộ lọc mới: "chưa từng kiểm", "so sánh hai file" | 5 | OPEN-3A, 3B, 4A, 4B, 5A |
| Phải hiểu nghĩa tên file và câu nói: "để nghe nhạc", "giống thư mời", "giả làm phần mềm nổi tiếng" | 4 | ADAPT-5A, CONTEXT-5A, OPEN-2A, 2B |

Nếu sửa hết 8 ca luật chung, luật lên khoảng 39/48 (81%). 9 ca còn lại là chỗ Agent có lý do tồn tại: **việc chưa có mẫu** và **việc cần hiểu nghĩa**.

## 5. Các mặt khác tính được trên giấy
- **Quyền quyết định là thật:** 142 điểm quyết định trên các đường đúng ngắn nhất, điểm nào cũng có từ 2 lựa chọn hợp lệ, trung vị 19. Con số 19 cũng là rủi ro: model 4B dễ chọn sai khi danh sách dài.
- **Thao tác người dùng:** đường đúng ngắn nhất cần trung bình 3,0 thao tác nếu tự bấm, 1,0 nếu có Agent lý tưởng. Giả định: mỗi chiến lược một lần bấm, người dùng đã biết phải làm gì; chưa tính thao tác duyệt cách ly.
- **Bước:** RULE dùng 4,6 chiến lược mỗi ca, đường đúng ngắn nhất chỉ 2,0.

## 6. Hạn chế
- Một người viết cả luật lẫn tình huống. Luật khóa trước, nhưng tình huống được viết khi đã biết luật.
- 48 ca nhỏ, tự nghĩ ra, 2 đến 5 file mỗi máy. Tỉ lệ từng nhóm do Planner chọn, nên số trung bình phụ thuộc tỉ lệ đó.
- Cho sẵn bản hiểu câu đúng. Chưa nói gì về Qwen.
- Bộ này đã bị xem hết, **không dùng làm bộ kiểm tra cuối cho Agent**.

## 7. Trạng thái
- Engineering: PASS cho mô phỏng và phép tính (4 test đạt).
- Research: PARTIAL. Có trần, chưa có số của model thật.
