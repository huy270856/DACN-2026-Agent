# ADDENDUM 1: run 1 hỏng trước khi có output, sửa cách nạp hàm không có pseudocode

Ngày 2026-12-04. Planner đã duyệt hướng sửa với các điều kiện dưới đây. Phụ lục có hiệu lực khi `FREEZE_2.json` có trạng thái FROZEN và đã commit. `PROTOCOL.md` và `FREEZE.json` giữ nguyên từng byte.

## 1. Sự cố
- Run 1 bắt đầu lúc 02:10:39 (giờ máy, UTC+7) tại commit `b40cda8789eee8cd6f50d8c2d5886a65c315712e`, với `FREEZE.json` có SHA-256 `a35637be1081f068c779fd5006890707ec57d2a6f90c72e3ccae29067c785410`.
- Arm A0 dừng sau 0,2 giây với returncode 1 (TypeError trong `arms/common.py`), lúc nạp các bản xuất, trước khi xét hàm nào. A1, A2, A3 chưa được gọi.
- **Không có output nào.** `D:\dacn_task11c\confirmatory` chỉ có hai file. Không có `runs/`, `attempts.jsonl`, `manifest.json` hay file kết quả.

| File | Nội dung | SHA-256 |
|---|---|---|
| `driver.jsonl` | một dòng start, một dòng end của A0 | `2eead9d9f821716a29ffa567064ed3c6a2768d33baa6003022c5569db97b43eb` |
| `1a/items.json` | 120 đầu vào: id, chương trình, địa chỉ | `120d73379397441ce836542cec24523d33308393ea85b021c31199a2de883e14` |

Thư mục này là bằng chứng và không được đụng tới. Run 1 được ghi là **HARNESS_ABORT, 0 output**. Lần chạy tiếp theo gọi là **run 2**, không bao giờ gọi là lần đầu. Run 2 ghi vào `D:\dacn_task11c\confirmatory_2`.

## 2. Nguyên nhân
Bản xuất của p008 có một hàm (`0x401e90`) mà Ghidra không decompile được, nên `pseudocode` là null. `common.py` đọc trường này như chuỗi.

Đây là **lỗ hổng kiểm thử của dev**. Dev đã biết hàm này từ bước 1: nó bị loại khỏi corpus với lý do `DECOMPILE_FAILED` trong `build_manifest.json`. Nhưng dev không báo cho tác giả arm và không thử nạp một bản xuất có hàm như vậy. DEV không có hàm null, diễn tập chỉ chạy trên DEV, và preflight chỉ kiểm hash, schema và địa chỉ.

## 3. Vì sao đây không phải lựa chọn sau khi thấy kết quả
- Chưa có output, nhãn hay điểm nào của arm nào trên TEST để dựa vào.
- Lỗi làm mọi arm cùng dừng, vì cả bảy arm dùng chung phần nạp này.
- Tác giả arm, người không thấy TEST, viết bản sửa. Bản sửa chỉ đổi cách xử lý giá trị null.

## 4. Thay đổi trong `arms/`
Chỉ `common.py` đổi, SHA-256 mới là `1371f3241803d6f0d646f2e833ccf030820d176382f0d958f212a8da5983860b`:

```diff
@@ def runtime_name(f):
+    if f['pseudocode'] is None:         # Ghidra could not decompile it: its shape is unknown
+        return None
     known = _RUNTIME_SHAPES.get(_shape(f['pseudocode'])[:8])
@@ def view(self, address):
-        code = f['pseudocode'].strip()
+        code = (f['pseudocode'] or '').strip()
```

Ngoài `arms/`:
- `confirm.py` và `make_freeze.py`: đổi đường dẫn freeze, thư mục kết quả và tên file hash của tác giả; thêm kiểm tra rằng `FREEZE.json`, `PROTOCOL.md` và mọi file đã ghim lần đầu không đổi, trừ các file nêu ở đây.
- `DEV_RESULTS.md`, `tests/test_arms.py` (của tác giả), `tests/test_confirm.py`, `tests/conftest.py`.
- File mới: `arms_freeze_2.json` (hash của tác giả, `aa80d667…`), `load_rehearsal.py`, `load_rehearsal.json`, `FREEZE_2.json` và phụ lục này.

**Không đổi:** luật A0, mapping capa, prompt, config, model, đầu vào, đáp án, scorer, tiêu chí, ngưỡng, thứ tự chạy, luật chạy lại.

## 5. Cách hiểu một hàm không có pseudocode
- Không được nhận là hàm runtime của C (`runtime_name` trả về None).
- `view` có `code` là chuỗi rỗng; `decompiled` giữ nguyên như bản xuất (false).
- Vẫn nằm trong bản đồ 1B, với import, chuỗi và cạnh gọi hàm của nó, như nhau cho N0, N1 và N2.
- Hàm duy nhất thuộc loại này trên TEST không phải hàm được chấm ở 1A và không phải hàm đích của câu hỏi 1B nào.

## 6. Bằng chứng trên DEV
- So `common.py` cũ và mới trên cả 312 hàm của bốn bản xuất DEV: mọi `view` và tên runtime giống hệt (dev kiểm).
- Kết quả DEV của A0, A1, N0, N1 và 2.560 request không đổi (tác giả arm báo; dev không chạy lại phép so này).
- Test mới của tác giả gán null cho hàm DEV và cho chạy qua mọi arm, với model giả.

## 7. Diễn tập nạp trên TEST (`load_rehearsal.py`)
Script chỉ dựng đối tượng đầu vào. Nó không gọi luật A0, capa hay SLM, không gửi request nào, không đọc đáp án, không in hay lưu nội dung hàm, menu hay lựa chọn.

Bản đồ 1B bình thường gọi `a0_rules.classify`. Trong diễn tập, hàm này được thay bằng hàm giả luôn trả về danh sách nhãn rỗng. **Vì vậy thứ tự bản đồ và menu trong diễn tập không phải thứ tự của lần chạy thật**, và luật A0 chưa được thử trên TEST.

| Đối tượng | Số dựng được | Lỗi |
|---|---|---|
| Bản xuất đã nạp | 16 (3.504 hàm) | 0 |
| `view` của hàm được chấm | 120 | 0 |
| Request A2 và A3, hai seed | 240 + 240 | 0 |
| Bản đồ và menu đầu tiên của câu hỏi | 48 + 48 | 0 |
| Request đầu tiên của N2 (seed 42) | 48 | 0 |

- Kiểu dữ liệu của `apis`, `strings`, `callers`, `callees`, `size`, `address` và `pseudocode` đúng ở cả 3.504 hàm. Có đúng **1** hàm null: p008 `0x401e90`.
- SHA-256 của từng nhóm đối tượng ở `load_rehearsal.json`.

**Ngữ cảnh (num_ctx 20.480).** Ước lượng gồm prompt, lược đồ JSON, hai câu trả lời dài tối đa và 300 token dự phòng, với 2,0 ký tự mỗi token. Lời gọi DEV dày nhất là 2,31 ký tự mỗi token, trên 165 lời gọi.

| Trường hợp xấu nhất | Ước lượng | Nếu 1,5 ký tự mỗi token |
|---|---|---|
| A2 | 10.016 | 11.255 |
| A3 | 14.380 | 17.074 |
| N2, bước đầu | 10.654 | 13.772 |
| N2, bước cuối giả định | 16.196 | 21.162 |

Không request nào vượt ở mức 2,0. Mức này được chọn sau khi bản đầu của script dùng 1,5, một con số không có căn cứ đo, và báo vượt ở bước cuối giả định của N2 khi có từ 2 lần tra cứu. Bước cuối giả định lấy các hàm dài nhất và dòng menu dài nhất của chương trình. Nếu vẫn vượt khi chạy thật thì đó là CONTEXT_OVERFLOW, tính là lỗi SLM theo PROTOCOL.

## 8. Luật cho lần tới
1. Nếu lại hỏng **trước khi có bất kỳ output nào**: dừng, báo Planner, không tự sửa.
2. Khi đã có **bất kỳ output nào của bất kỳ arm nào**: áp dụng PROTOCOL nguyên trạng. Không sửa code của arm, không chạy lại. Phần nào không chạy được thì là BLOCKED hoặc tính là lỗi theo luật đã freeze.
