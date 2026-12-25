# TASK 24 — Mở giới hạn kích thước file: kết quả đo và quyết định

Ngày 2026-12-17. Nhánh `feat/task24-size-limit` (từ 2493586). Protocol `task24-v1` (`PROTOCOL.md`) được commit ở ba5cfc7 trước khi có bất kỳ điểm nào trên mẫu.

Loại bằng chứng: **DEV trên host**. Phần file lành chạy qua đường quét nhanh thật của sản phẩm (RAW_PE_E2E) trên file **giả định lành**. Phần malware là **DEV/post-hoc** trên điểm đã lưu của TASK 14. Đây không phải đánh giá xác nhận độc lập.

## Kết luận

**Mở tới 16 MiB với detector EMBER2024 (mặc định). Không mở 32 MiB.** "Xem sâu" và bộ cách ly vẫn giữ 8 MiB. Detector EMBER2018 (tùy chọn) vẫn 8 MiB.

| Quy tắc (chốt trước khi đo) | 8–32 MiB | 8–16 MiB |
|---|---|---|
| FPR ≤ 3% | 1/229 = 0,44% ✓ | 1/144 = 0,69% ✓ |
| Cận trên Wilson 95% ≤ 6% | 2,43% ✓ | 3,83% ✓ |
| 0 analyzer OOM/quá giờ ở giới hạn hiện tại | **9 detector chạm 640 MiB** ✗ | 0 ✓ |
| Quyết định | không đạt | **mở 16 MiB** |

Không nâng giới hạn RAM. Muốn mở 32 MiB thì phải đo RAM thật của detector khi không có giới hạn, theo một protocol mới (xem mục 6).

## Hoàn thành kỹ thuật: PASS (chờ review)
- Giới hạn đi theo detector (`dacn.investigation.analysis_limit_bytes()`). Các cổng v5/`--fast`, v4.3 và legacy, extractor EMBER2024, adapter cấu trúc và imports, picker, cổng AI trong web API cùng đổi và có test khóa sự đồng bộ.
- "Xem sâu" có giới hạn riêng 8 MiB, được kiểm ngay ở API.
- Thêm dòng ghi chú trên dashboard cho file > 8 MiB đã phân tích.
- Full suite: xem mục 5. E2E dashboard: xem mục 4.

## Hoàn thành nghiên cứu: PARTIAL
- Quy tắc quyết định đã áp đúng như chốt. Mẫu số đầy đủ.
- Nhãn "lành" chỉ là giả định, mẫu chỉ có 144 file 8–16 MiB, và phần malware là post-hoc. Vì vậy con số FPR/TPR ở dải lớn mới là ước lượng DEV, chưa phải đánh giá độc lập.

## 1. Mẫu file lành
- 2478 ứng viên (`.exe`/`.dll`, 8 < kích thước ≤ 32 MiB) từ Program Files, ứng dụng Electron, thư mục game Steam/HoYoPlay/Riot-Tencent và Downloads trên máy Owner. Không chạy file nào.
- Có 65 publisher. Giới hạn K = 35 file mỗi publisher (ban đầu 41, hạ xuống để không publisher nào vượt 15% sau khi bỏ file trùng SHA).
- **n = 238**: 144 file 8–16 MiB và 94 file 16–32 MiB. Có 64 publisher trong mẫu; lớn nhất (Microsoft) chiếm 14,7%. 37 file trùng SHA bị bỏ qua.
- Danh sách SHA chỉ nằm trong `.tmp/task24` (gitignored). `sample.json` sha256 `7c16d691…`.

## 2. Kết quả trên file lành (qua đường quét nhanh của sản phẩm)

| Dải | n | Chấm được | Không chấm được | Báo nhầm (≥ ngưỡng 0.6343001) | FPR, Wilson 95% |
|---|---|---|---|---|---|
| 8–32 MiB | 238 | 229 | 9 | 1 | 0,44% [0,08%; 2,43%] |
| 8–16 MiB | 144 | 144 | 0 | 1 | 0,69% [0,12%; 3,83%] |
| 16–32 MiB | 94 | 85 | 9 | 0 | 0% [0%; 4,32%] |

- **9 file không chấm được:** tất cả cỡ 18–29 MiB, bị `DETECTOR_FAILED`/`memory_limit`, vì Job của detector chạm 640 MiB. Đây là fail-closed: file hiện "Lỗi quét", không bao giờ thành "Chưa thấy cảnh báo". Chúng không được tính là lành đúng.
- **File báo nhầm duy nhất:** một DLL 8,3 MiB trong thư mục Steam (`D:\steam\bin`), raw score 0,838.
- Chỉ có 3 file có điểm trong khoảng [0,3; ngưỡng).
- **RAM đỉnh mỗi Job D6** (PeakJobMemoryUsed, giới hạn 640 MiB):

| Adapter | 8–16 MiB, lớn nhất | 16–32 MiB, lớn nhất |
|---|---|---|
| detector (`d5_adapter.py`) | 521 MiB (p95 447 MiB) | 751 MiB (chạm giới hạn ở 9 file) |
| cấu trúc | 355 MiB | 472 MiB |
| imports | 227 MiB | 407 MiB |
| strings/chữ ký/version/vị trí (`evidence_adapter.py`) | 118 MiB | 156 MiB |

- **Thời gian mỗi file** (Node B + detector + T0): 8–16 MiB có p50 13,4 giây, p95 24,7 giây, lớn nhất 35,5 giây. 16–32 MiB có p50 19,5 giây, p95 40,2 giây, lớn nhất 46,6 giây. Không có lần quá giờ nào.
- **Ghi nhận phụ, không thuộc quy tắc RAM/thời gian:** `static.pe_imports_table` bị FAILED ở 27/229 file (19 trong số đó thuộc 8–16 MiB) với lỗi "Import symbol exceeds name budget", tức một tên hàm dài hơn 160 ký tự (tên C++ đã mangle). Đây là giới hạn nội dung có từ trước, không liên quan kích thước, không phải OOM hay quá giờ. Dashboard ghi "Lần quét này chưa kiểm được: danh sách chức năng khai báo".

## 3. Malware (DEV/post-hoc, điểm đã lưu của TASK 14 run_001)
- Dữ liệu là `safe_export_001.zip`, khớp `input_sha256` `3c15a675…`. Tập là malware PRIMARY giống run_001, và mẫu số kiểm lại được (> 8 MiB: 59 lên kế hoạch, 48 chấm được).
- Ngưỡng sản phẩm 0.6343001:

| Dải | Lên kế hoạch | Chấm được | TPR (chỉ file chấm được), Wilson 95% | TPR tính cả file không chấm được |
|---|---|---|---|---|
| 8–16 MiB | 34 | 32 | 29/32 = 90,6% [75,8%; 96,8%] | 29/34 |
| 16–32 MiB | 18 | 16 | 14/16 = 87,5% [64,0%; 96,5%] | 14/18 |
| 8–32 MiB | 52 | 48 | 43/48 = 89,6% [77,8%; 95,5%] | 43/52 |

- Mẫu nhỏ, chấm trên máy ảo ngày 2026-12-13, chọn ngưỡng sau khi đã biết dữ liệu TASK 14. Không dùng để kết luận chung.

## 4. "Xem sâu" và E2E

**"Xem sâu" trên 5 file lành 10–32 MiB** (adapter thật, chỉ nâng `MAX_PE_BYTES`):

| Cỡ | Kết quả | Thời gian | RAM đỉnh (giới hạn 6 GiB) |
|---|---|---|---|
| 10,1 MiB | PROVIDER_ERROR (rea `execution_failure` ở `search_strings`; nguyên nhân chi tiết không lấy được vì output chẩn đoán bị cắt) | 12,6 s | 1,6 GiB |
| 14,0 MiB | OK nhưng `partial` (hết hạn mềm) | 196 s | 5,6 GiB |
| 18,0 MiB | TIMEOUT | 225 s | 3,1 GiB |
| 24,1 MiB | OK nhưng `partial` | 195 s | 2,3 GiB |
| 29,8 MiB | OK | 22 s | 1,8 GiB |

Chỉ 1/5 file đạt, nên "Xem sâu" **giữ 8 MiB**.

**E2E dashboard** (file lành, quét bằng CLI rồi xem trên dashboard bằng Playwright):
- `telemetry.dll` 9,0 MiB: quét xong trong 12,1 giây, "Chưa thấy cảnh báo".
- `libmfxsw32.dll` 15,4 MiB: quét xong trong 12,7 giây, "Chưa thấy cảnh báo". Trang chi tiết hiện ghi chú "File lớn hơn 8 MiB…". Bấm "Xem sâu" thì hiện "Chỉ xem sâu được file tối đa 8 MiB."
- `TeamViewer_Desktop.exe` 19,9 MiB: `NOT_ANALYZED_TOO_LARGE`. Trang hiện "File lớn hơn 16 MiB nên hệ thống chưa phân tích nội dung" và "AI chỉ điều tra file tối đa 16 MiB…". Bộ lọc hiện "Chưa phân tích (file > 16 MiB)".
- **Lỗi E2E phát hiện và đã sửa (có từ TASK 22):** khi "Xem sâu" kết thúc ngay, `os.replace` ghi file trạng thái bị Windows từ chối vì dashboard đang đọc cùng file. Bản ghi kẹt ở RUNNING và trang báo nhầm "dashboard đã tắt". `write_status` nay thử lại tối đa 1 giây.
- Cũng đã sửa: API từng dùng cổng 16 MiB cho "Xem sâu"; nay API dùng giới hạn riêng 8 MiB của nó.

## 5. Test
- Test mới `tests/test_task24_size_limit.py` có 9 test: hằng số đồng bộ, EMBER2018 giữ 8 MiB, extractor từ chối file > 16 MiB, ghi chú file lớn, "Xem sâu" từ chối file 12 MiB, `write_status` thử lại.
- Đã cập nhật `test_task13a_large.py`, `test_task07b_imports_table.py`, `test_task13_product.py` theo giới hạn mới.
- Full suite (`python -m pytest tests -q`), chạy sạch một lần trên bản cuối, bao gồm cả TASK 22E: **1388 passed, 0 failed, 5 skipped** (106 subtests passed, 647,6 giây, 2026-12-17). Không tính 5 test bị skip là pass.

## 6. Giới hạn, việc chưa làm, đề xuất
- **Bộ cách ly vẫn 8 MiB** (`response/control/broker.py`, `case_io.py`, `native/Preflight.cs`; nằm ngoài phạm vi, không được sửa). File 8–16 MiB bị cảnh báo thì yêu cầu cách ly sẽ bị preflight từ chối (fail-closed, file vẫn ở chỗ cũ). Muốn đồng bộ thì cần một task riêng có Owner duyệt.
- **Biên RAM của detector ở 8–16 MiB mỏng:** đỉnh 521 MiB trên giới hạn 640 MiB, và mới đo trên file lành. RAM với malware 8–16 MiB chưa đo, vì phần malware chỉ dùng điểm đã lưu. Nếu một file chạm giới hạn, kết quả là `DETECTOR_FAILED` ("Lỗi quét"), không bao giờ thành "Chưa thấy cảnh báo".
- **Khi đặt `DACN_DETECTOR=ember2018`:** lõi từ chối file trên 8 MiB, nhưng dashboard vẫn ghi "tối đa 16 MiB"/"file lớn hơn 16 MiB". Đây chỉ là chữ hiển thị, lõi vẫn fail-closed. Ghi lại, không sửa.
- **Review (2026-12-17):** PASS, không có finding High/Critical. Có 1 Medium (bộ cách ly 8 MiB, đã ghi ở trên) và 3 Low (đã ghi trong mục này).
- **README top-level** vẫn ghi 8 MiB ở 3 chỗ. Theo CLAUDE.md §8, sửa README cần hỏi Owner trước.
- **32 MiB:** cần đo RAM detector khi không có giới hạn trên các file 16–32 MiB, theo protocol mới, rồi mới tính chuyện nâng 640 MiB. Không làm trong task này vì protocol cấm chạy lại riêng các file lỗi.
- **Sửa harness sau khi chốt protocol** (đều trước lượt chấm đầy đủ, hoặc không đổi số):
  - (a) Dùng ngưỡng chính xác 0.6343001279… từ manifest thay cho 0.6343. Sửa sau khi chạy thử 1 file, trước 237 file còn lại.
  - (b) Sửa `load_plan` trả về tuple trong bước malware. Lần chạy lỗi không đọc được điểm nào nên cho toàn 0. File output của nó trong `.tmp/task24` (gitignored, không phải artifact đã đóng băng) đã bị lần chạy đúng ghi đè, nên không còn giữ bản cũ. Số 0 đó là lỗi harness, không phải kết quả đo. Lần chạy đúng khớp mẫu số run_001 (59/48).
  - (c) Bước "Xem sâu" dùng probe Job thay cho Job ngoài.
