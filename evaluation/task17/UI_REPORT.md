# TASK 17: Làm lại giao diện dashboard (báo cáo)

Nhánh `feat/task17-ui-refactor`, tách từ `origin/main` 6f42fd0. Chưa commit.

## Đã làm
- **17A. Khung trang và design system**
  - App shell:
    - thanh bên gồm logo và menu Tổng quan / Quét / Kết quả / Nhật ký;
    - thanh trên gồm breadcrumb, trạng thái AI dạng pill (icon + chữ) và nút Sáng/Tối;
    - nội dung rộng tối đa 1280 px.
  - Mặc định giao diện tối.
  - Bảng màu lấy từ `ui-ux-pro-max --design-system "security operations dashboard"` (nền slate navy).
    - Không dùng accent xanh lá: xanh lá dễ bị hiểu là "an toàn".
    - Không dùng font Inter, vì VM chạy offline.
  - Trang Tổng quan mới chỉ dùng `getFiles`, `getUserJobs`, `getHealth`.
  - Component mới: `pageHeader`, `statTile`, `pill`, `progress`, `emptyState`, `modal` (`<dialog>`). Bộ icon có 19 icon SVG cùng một nét.
- **17B. Trang Quét và trang Kết quả**
  - Trang Quét:
    - 2 nút chọn lớn (file / thư mục);
    - chọn chế độ bằng segmented control làm từ radio thật, dùng được phím mũi tên;
    - thanh tiến độ tính từ `processed/planned`;
    - số liệu theo dõi thư mục chuyển vào mục thu gọn "Chi tiết".
  - Trang Kết quả: header bảng dính; bấm vào bất kỳ chỗ nào trên dòng là mở file; Tab tới dòng rồi bấm Enter/Space cũng mở được.
- **17C. Trang chi tiết**
  - Hero gồm:
    - icon, tên file;
    - badge kết quả quét, badge "AI: …" và đề xuất, để không giấu kết quả AI điều tra;
    - kết luận một dòng;
    - các nút theo ngữ cảnh.
  - Nút Cách ly ở hero chỉ hiện khi hồ sơ Cần chú ý hoặc AI FLAGGED, **và** server cho phép (`can_request` hoặc đã có yêu cầu đang chờ). Không nới điều kiện.
  - Các mục: Dấu hiệu / AI điều tra / Cách ly / Chi tiết kỹ thuật (thu gọn).
    - Mục AI điều tra mở sẵn và hiện các bước dạng timeline.
- **17D**
  - Nhật ký hiện dạng timeline.
  - Báo cáo tải về được đổi `STYLE` (`report_html.py`). CSP hash vẫn tính từ `STYLE` lúc chạy và đã kiểm là khớp.
  - Rà lại câu chữ.

## Bỏ khỏi giao diện (backend/API giữ nguyên)
- Thẻ "Chặn mô phỏng (MOCK)".
- Thẻ "Chặn/khôi phục LAB_REAL". Các hàm `lab*` vẫn còn trong `api.js`.
- Footer dài và các đoạn nhắc MOCK/LAB_REAL.

## Bất biến đã giữ
- Không đổi `server.py`, CSP, token/Origin, loopback; không thêm endpoint.
- Không `innerHTML`, không thuộc tính style dạng chuỗi. Độ rộng thanh tiến độ đặt bằng `style.setProperty`.
- Luồng cách ly giữ đủ các bước: hiện file → hiện danh sách tiến trình sẽ bị dừng → gõ mã xác nhận → hộp xác nhận native của Windows. Phần gọi API không đổi.
  - Hộp thoại có nút Hủy và đóng được bằng Esc (trừ lúc đang gửi yêu cầu). Sau khi đóng, focus trả về nút đã mở hộp thoại.
- Những nội dung vẫn giữ:
  - `detector_note`, nằm trong Chi tiết kỹ thuật;
  - "Nhận xét của AI, có thể sai";
  - "không chứng minh file an toàn".
- Điểm LightGBM và ngưỡng chỉ nằm trong Chi tiết kỹ thuật.
- Chữ lấy từ file và từ AI vẫn hiển thị dạng `raw`.
- Không có câu nào ngụ ý AI lọc được báo nhầm.
- Không đổi logic hay trạng thái trong `views.py` / `explain_vi.py`. Chỉ đổi câu chữ:
  - `DISCLAIMER` bỏ chữ "LightGBM";
  - bỏ "(fail-closed)" khỏi 3 câu hiển thị cho người dùng.

## Kiểm tra
| Hạng mục | Loại bằng chứng | Kết quả |
|---|---|---|
| Ảnh trước/sau: 4 trang + chi tiết, sáng/tối, 1366×768 và 1920×1080 | Playwright, home tạm chỉ có file lành tính | PASS. Ảnh ở `.tmp/task17_shots/` (không commit) |
| Console trình duyệt khi duyệt các trang | Playwright | 0 lỗi |
| Tương phản chữ ≥ 4.5:1 (14 cặp token) | Tính theo công thức WCAG | PASS: thấp nhất 5.77 (tối), 5.02 (sáng) |
| Bàn phím: dòng bảng Enter, radio phím mũi tên, Esc đóng hộp thoại, trả focus | Playwright | PASS |
| Cách ly file trong `C:\Windows` | Thao tác thật trên UI | Server từ chối `TARGET_FORBIDDEN_LOCATION`, lỗi hiện trên hero (bảo vệ cũ giữ nguyên) |
| Full suite `python -m pytest tests` | Unit/integration | 1279 passed, 0 failed, 4 skipped (+103 subtests passed) |

### Hồ sơ "Cần chú ý" dùng để chụp ảnh
- `whoami.exe` (System32, lành tính), quét có AI bằng qwen3.5:4b → `ATTENTION` + AI `FLAGGED`, đề xuất "Cần người xem lại".
- `ping.exe` quét có AI → `NO_ALERT` + AI `FLAGGED`.
- Đây là kết quả thật của pipeline trên file lành tính, không phải dữ liệu dựng. Cả hai là báo nhầm (file lành tính bị đưa vào diện cần xem).

### E2E 8 bước trên host (.venv)
| Bước | Trạng thái | Ghi chú |
|---|---|---|
| 1. Quét nhanh từ UI | PASS | Owner thao tác thủ công, Owner tự báo, không có ảnh |
| 2. Quét có AI | PASS | Owner thao tác thủ công, Owner tự báo, không có ảnh. Trước đó dev đã chạy bằng CLI (ping/whoami, qwen3.5:4b) |
| 3. Kết quả → chi tiết | PASS | Bấm dòng mở đúng hồ sơ |
| 4. Nhờ AI điều tra từ hero | PASS | cmd.exe, khoảng 95 giây → FLAGGED, hero hiện "AI: Cần xem lại" |
| 5. Tải báo cáo | PASS | File tải về có style mới, CSP hash khớp |
| 6. Cách ly bản sao ping.exe đang chạy trong %TEMP%, rồi khôi phục | PASS | Owner thao tác thủ công, Owner tự báo, không có ảnh |
| 7. Theo dõi thư mục | PASS | Owner thao tác thủ công, Owner tự báo, không có ảnh |
| 8. Đổi theme | PASS | Đổi được và lưu vào localStorage |

Không tự động hóa các hộp native: đó là cổng xác nhận dành cho người dùng.

## Review
- Reviewer: PASS, không có lỗi High/Critical.
- Lỗi Medium đã sửa: lúc đang chờ hộp xác nhận native, nút Hủy vẫn đóng được hộp thoại, làm mất thông báo lỗi. Đã sửa:
  - nút Hủy bị tắt khi đang gửi yêu cầu;
  - trang luôn tải lại sau khi hộp thoại đóng.
- Lỗi Low chỉ ghi lại, không sửa:
  - `startQuarantine` không `clearTimeout`;
  - ô "Lỗi, chưa phân tích" gộp cả TOO_LARGE;
  - thông báo lỗi khi hỏi trạng thái bị lặp lại;
  - mỗi dòng bảng có 2 điểm dừng Tab (dòng và link);
  - `raw-name`;
  - theme mặc định là tối;
  - Owner gặp trang Nhật ký báo "Không kết nối được với dashboard" một lần.
    - Planner kiểm lại ngay sau đó: `/api/v1/activity` trả 200 trong khoảng 40 ms (thử 5 lần), trang hiển thị bình thường.
    - Không tái hiện được. Có thể do mất kết nối thoáng qua, hoặc lúc đó dashboard đang khởi động lại.
    - Không sửa.

## Khó khăn
Không có khó khăn lớn về kiến trúc hay kỹ thuật, nên không cập nhật challenge log.
- Ghi chú nhỏ: server dựng map file tĩnh lúc khởi động, nên mỗi lần sửa `webui/` phải khởi động lại dashboard.
- `pytest` ở thư mục gốc bị lỗi thu thập vì có file `tests_final.txt` (UTF-16) trong các thư mục POC untracked. Chạy với `tests/` thì không gặp.
