# Design system của dashboard

Cho người không chuyên và để chiếu lên màn hình. Nền trung tính, xanh dương là màu chính, có sáng và tối. Dựa trên gợi ý của skill `ui-ux-pro-max` (tối giản, tương phản cao, ít chuyển động); không dùng phần nền đen kiểu "Matrix" và Google Fonts.

## Token (`styles/tokens.css`)
- Component chỉ dùng tên token, không dùng mã màu trực tiếp. Đổi theme bằng `data-theme` trên `<html>`.
- Trạng thái: `--attention` (cam), `--neutral` (xanh xám), `--error` (đỏ). "Chưa thấy cảnh báo" không dùng màu xanh lá, để không bị hiểu là "an toàn".
- Chữ: Segoe UI, 16 px, dòng 1,6. Khoảng cách theo bước 4 px. Nút và ô nhập cao ít nhất 44 px.

## Component (`js/ui.js`, `styles/app.css`)
| Component | Dùng cho |
|---|---|
| `badge` | Nhãn trạng thái: luôn có biểu tượng, chữ và màu |
| `card`, `disclosure` | Khối nội dung; mục thu gọn |
| `sign` | Một dấu hiệu: thấy gì, nghĩa là gì, phần mềm bình thường có hay gặp không |
| `raw` | Chữ lấy từ file, tách khỏi câu do hệ thống viết |
| `notice` | Thông báo thường, cảnh báo, lỗi |
| `command` | Lệnh CLI kèm nút chép |
| `loading`, `empty`, `failed` | Trạng thái đang tải, trống, lỗi |
| `.steps` | Các bước điều tra |

## Quy tắc
- Nội dung chỉ đưa vào trang bằng text node. Không dùng `innerHTML`.
- Biểu tượng là SVG vẽ trong `ui.js`. Không emoji, không CDN, không bước build.
- Dùng được bằng bàn phím, có viền focus rõ, tôn trọng `prefers-reduced-motion`.
- Câu chữ ngắn, tiếng Việt thường. Thuật ngữ chỉ nằm trong "Chi tiết kỹ thuật".
