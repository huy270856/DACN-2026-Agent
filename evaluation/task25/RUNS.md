# TASK 25 POC: nhật ký chạy và chỉnh

Mọi số ở đây là DEV-A (dữ liệu giả lập, câu do cùng session viết luật soạn ra). **Không phải bằng chứng hiệu quả.**

| Vòng | Nhánh | Thay đổi | DEV-A |
|---|---|---|---|
| B1 bản đầu | BTN, B1 | Chưa chỉnh | BTN 11/40, B1 38/40 |
| B1 vòng 1/2 | B1, quy trình chung | Thêm thời gian ("hồi sáng", "2 tiếng qua", "tải thứ sáu"), "N file mới nhất", "file nào nguy hiểm", triệu chứng chung, "khỏi quét". Tìm lỗ hổng bằng khoảng 40 câu tự nghĩ, không phải ca DEV-A | B1 39/40 |
| B1 vòng 2/2 (cuối) | B1 | Thêm "tối thứ bảy", "từ hôm qua đến giờ", "bỏ mấy cái ảnh ra", "đầu có sao không", kết quả quét cũ; sửa lỗi "mã độc" bị hiểu là file DOC. Tìm bằng khoảng 45 câu tự nghĩ. Làm sau khi đã có prompt B2/B3 | B1 39/40 |
| SLM bản đầu | B2, B3, H (seed 42) | Chưa chỉnh. Trace `runs/dev_a_slm_r0` | B2 27/40, B3 5/40, H 25/40 |
| SLM vòng 1/2 | B2, B3 (seed 42) | Trích nguyên văn cụm thời gian và phần loại trừ. B3 có thêm bước hiểu câu bằng SLM, chỉ được đề xuất cách ly khi hiểu là người dùng yêu cầu, phải tìm trước khi hỏi, công cụ vừa lặp bị đóng một bước. Quy trình chung: câu đổi yêu cầu thì tìm lại. `runs/dev_a_slm_r1a` | B2 30/40, B3 22/40, H NOT_RUN |
| SLM vòng 2/2 (cuối) | B2, B3, H (seed 42) | Mọi trường phải kèm trích dẫn, code kiểm trích dẫn có thật trong câu. Hạn chế hỏi lại và điều kiện nguồn. `runs/dev_a_slm_r2` | B2 29/40, B3 22/40, H 29/40 |

Vòng 2 không tốt hơn vòng 1 (chênh 1 ca, một seed, trong mức nhiễu). Khóa bản vòng 2 vì đó là bản cuối của quy trình đã đăng ký, không quay lại chọn bản điểm cao hơn.

DEV-A đang thiên vị B1: người viết luật cũng là người viết câu. Vì vậy không kết luận gì từ khoảng cách B1 và B2 ở bảng này.

Lỗi thấy ở SLM 4B trên DEV-A: "sáng hôm qua" thành TODAY MORNING, "hôm kia" thành DAYS_AGO 5, "toi wa" không hiểu, winrar thành file nén, không biết "Telegram" là thư mục khi câu dài; ở B3 là tự thêm loại file hoặc thư mục người dùng không nói, tìm lặp lại, không finish.

Ca B1 còn trượt: `A-S08-03` (câu "nếu không kiểm được thì tìm file khác"). Quy trình cố định không có bước rẽ nhánh này. Giữ nguyên.

## Sửa cách đo sau vòng chỉnh cuối, trước LOCK (PROTOCOL mục 12)
Không đổi luật B1, quy trình, prompt, khóa bước hay hàm thời gian.
- A: `confident_wrong` đếm cả `forced_end` có `status` `ANSWERED`; thêm `confident_wrong_not_forced`.
- B: code xếp file trong câu trả lời theo mới nhất trước.
- C: đọc được cả JSON và JSONL; từ chối dữ liệu có hash khác LOCK, và từ chối ca do Planner viết khi chưa có LOCK.
- D: `need_obs` tính cả quan sát thành công ở lượt trước.
- So ngưỡng cổng với sai số 1e-9.

Chấm lại trace `runs/dev_a_slm_r2` (48 lượt mỗi nhánh, seed 42). Trace gốc giữ nguyên, điểm lưu trong đó là điểm cũ; đọc lại bằng `analyze.py --rescore`.

| Nhánh | Đạt cũ | Đạt mới | Sai mà chắc cũ | Sai mà chắc mới | Mới, không tính `forced_end` |
|---|---|---|---|---|---|
| B2 | 29/40 | 29/40 | 7 | 7 | 7 |
| B3 | 22/40 | 22/40 | 6 | 9 | 6 |
| H | 29/40 | 29/40 | 6 | 9 | 6 |

Chạy lại BTN 11/40, B1 39/40 (`runs/dev_a_det_r2`), không đổi. `runs/dev_a_slm_smoke_fix` (2 ca) chỉ để kiểm đường chạy code.

## Đo thêm (5 ca DEV-A, seed 42)
| | B2 | B3 |
|---|---|---|
| GPU, trung vị tới kết quả hữu ích đầu tiên | 3,3 giây (lấy từ `dev_a_slm_r2`) | 6,4 giây |
| CPU (`num_gpu=0`) | 31,5 giây | 50,5 giây |

Khi chạy B3 trên GPU: Ollama báo model chiếm 3.209 MiB VRAM; cả GPU dùng 6.794 MiB, gồm phần của chương trình khác; `llama-server` dùng khoảng 2,4 GB RAM. Trên CPU: khoảng 4,0 GB RAM.

## Kiểm soát lần chạy, sau review PASS `32d86da`, trước LOCK
Không đổi `b1.py`, `workflow.py`, `sim.py`, `slm_arms.py`.
- `poc.py`: khi có LOCK thì kiểm digest, phiên bản Ollama, cấu hình và seed trước ca đầu và sau ca cuối, ghi `run_end.json`; bắt buộc `--out`; DEV-B chỉ chạy nguyên bộ.
- `analyze.py`: đúng một dòng cho mỗi (nhánh, ca, seed), một digest duy nhất, đúng dữ liệu và đúng LOCK; từ chối `--rescore` trên DEV-B; cổng so trên giá trị chưa làm tròn; kiểm G1 gồm cả lần quét lỗi và điều kiện của `NOT_FOUND`, `INSUFFICIENT`.
- `score.py`: `text_flags` bỏ qua câu giới hạn do code viết. `lock.py`: khóa thêm `agent/config.py`.

Chấm lại `runs/dev_a_slm_r2` qua đường DEV-A: B2 29, B3 22, H 29 trên 40; sai mà chắc 7, 9, 9; không đổi. G1 kiểm lại cả ba trace SLM r0, r1a, r2: 0 vi phạm.

## DEV-B, model 4B (chạy một lần, sau LOCK `2a72dff`)
- `runs/dev_b_det` (BTN, B1), `runs/dev_b_4b` (B2, B3, H; seed 42, 7, 123): 120 + 540 dòng, hợp lệ, không chạy lại. Phần SLM 16:14:56 đến 17:19:17 ngày 2026-12-23.
- GPU trước khi chạy: chương trình khác dùng 2667 MiB, tải 26 đến 38%.
- `runs/dev_b_4b/raw.jsonl` được nén thành `raw.jsonl.gz`; SHA-256 của file chưa nén: `561cfab20bca4b1948e1a571290ac32974036b05d20bdb455faafc450df11fb1`.
- Planner tính lại bằng code riêng (`planner_check/`): 660 dòng, 0 dòng lệch.
