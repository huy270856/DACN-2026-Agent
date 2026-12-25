# Design system của dashboard (TASK 17)

Kiểu console bảo mật: thanh bên trái (logo + menu Tổng quan / Quét / Kết quả / Nhật ký), thanh trên (tên trang, trạng thái AI, nút đổi giao diện), nội dung rộng tối đa 1280 px. Mặc định giao diện tối, có nút chuyển sang sáng.

Bảng màu lấy từ `ui-ux-pro-max --design-system "security operations dashboard"` (Minimalism, nền slate navy `#0F172A`, thẻ `#162036`). Không dùng accent xanh lá và font Inter mà skill gợi ý: xanh lá dễ bị hiểu là "an toàn", còn VM chạy offline nên không tải web font.

## Token (`styles/tokens.css`)
- Component chỉ dùng tên token. Theme đổi bằng `data-theme` trên `<html>` (`dark` mặc định, `light`).
- Trạng thái: `--attention` (cam), `--neutral` (xám xanh, dùng cho "Chưa thấy cảnh báo"), `--error` (đỏ), `--danger` cho nút thao tác thay đổi hệ thống (Cách ly).
- Chữ: "Segoe UI Variable", "Segoe UI". Khoảng cách theo bước 4 px. Nút cao 40 px.
- Chữ thường và chữ phụ đạt tương phản ≥ 4.5:1 ở cả hai theme.

## Component (`js/ui.js`, `styles/app.css`)
| Component | Dùng cho |
|---|---|
| `pageHeader` | Tiêu đề trang, một dòng mô tả, nút chính |
| `statTile` | Ô số liệu: icon + số + nhãn, bấm để mở danh sách |
| `pill` | Trạng thái nhỏ (ví dụ trạng thái AI): icon + chữ |
| `badge` | Nhãn kết quả: luôn có icon, chữ và màu |
| `progress` | Thanh tiến độ từ số thật (đã xử lý / tổng). Độ rộng đặt bằng `style.setProperty` |
| `modal` | Hộp thoại `<dialog>`: có nút Hủy, đóng bằng Esc, trả focus về nút đã mở |
| `emptyState` | Trạng thái trống có icon minh họa |
| `card`, `disclosure` | Khối nội dung; mục thu gọn |
| `sign` | Một dấu hiệu: thấy gì, nghĩa là gì, phần mềm bình thường có hay gặp không |
| `chatPanel`, `turnView` (`js/pages/chat.js`) | Trợ lý AI của một file: câu trả lời hiện trước và luôn có nhãn "AI viết", căn cứ và chi tiết kỹ thuật thu gọn |
| `raw` | Chữ lấy từ file hoặc từ AI, tách khỏi chữ do hệ thống viết |
| `notice`, `loading`, `empty`, `failed`, `command` | Thông báo, trạng thái tải/trống/lỗi, lệnh CLI kèm nút chép |

Icon: SVG tự vẽ trong `ui.js`, lưới 24×24, nét 2 px bo tròn, không tô. Không emoji.

## Quy tắc
- Nội dung chỉ đưa vào trang bằng text node. Không `innerHTML`, không thuộc tính style dạng chuỗi (CSP cấm).
- Không CDN, không bước build, không web font.
- Mỗi thẻ tối đa một dòng mô tả. Thuật ngữ (SHA-256, điểm, ngưỡng, policy…) chỉ nằm trong "Chi tiết kỹ thuật".
- Không hiện điểm của bộ phát hiện dạng phần trăm hay xác suất.
- Dùng được bằng bàn phím, có viền focus, tôn trọng `prefers-reduced-motion`.
