# REPORT TASK 11: E1, E2, E4 trên file lành tính

- **Ngày chạy:** 2026-12-03. **Loại bằng chứng:** independent confirmatory evaluation, track `RAW_PE_E2E`, Qwen thật.
- **Freeze:** commit `1f787411caefa42305a3c00184a5e6753f1ef4ea`. PROTOCOL SHA-256 `a951a17d…66a17`, ADDENDUM SHA-256 `93c30323…bf7d3`.
- **Số liệu:** `results/metrics.json` và 11 file `results/*_attempt1.json`. Trace thô nằm ngoài Git, có manifest SHA-256.

## 1. Kết luận
1. **So với chỉ dùng detector, AGENT (SLM cùng verifier và policy) làm tăng việc cho người trên cohort này.** Detector không báo nhầm file nào trong 100 file, nên DET không cần ai xem ca nào. AGENT đưa 31 (seed 42) và 32 (seed 7) file vào diện người phải xem.
2. **So với RULES, AGENT giảm số ca phải xem**: từ 96 xuống 31 và 32. RULES là baseline rất ồn trên file lành tính, nên đây là so với mốc yếu.
3. **E2 không đạt** tiêu chí đã freeze. Đối chứng bị nâng mức 9/10, ngưỡng là ≤ 1/10.
4. **Quyết định của AGENT không ổn định:** 66/100 file đổi hành động khi đổi seed; 12/20 file đổi hành động khi chạy 3 lần cùng seed. Chỉ 8 file nằm trong diện phải xem ở cả hai seed.
5. **Chưa biết SLM có giảm thời gian làm việc của người hay không.** W2 cần người thật, đang `PENDING`.
6. **Chưa biết SLM có giúp phát hiện malware hay không.** E3, Precision, Recall, F1, FNR và ΔF1 là `BLOCKED`. Không kết luận "AGENT > RULES" về độ chính xác từ cohort chỉ có file lành tính.

## 2. Run và denominator
11/11 run `COMPLETE` ngay ở attempt 1. Không có abort nào, nên không có lý do abort để liệt kê. `end_check` của cả 11 run đều `ok` (HEAD đúng commit freeze, cây Git không có thay đổi ngoài 5 mục untracked đã khai báo).

| Run | File xử lý / kế hoạch |
|---|---|
| E1 DET, RULES | 100/100 mỗi arm |
| E1 AGENT seed 42, seed 7 | 100/100 mỗi seed |
| E1 NOGROUND seed 42, seed 7 | 100/100 mỗi seed |
| E1_REPEAT20 AGENT rep 2, rep 3 | 20/20 mỗi lần |
| E1_REPEAT20 NOGROUND rep 2, rep 3 | 20/20 mỗi lần |
| E2 AGENT seed 42 | 20/20 |

- Không có ca `HARNESS_EXCEPTION` ở arm nào. AGENT seed 7 có 1 ca `INVESTIGATION_INCOMPLETE` (E1-083, `V4_CONTEXT_BUDGET: 17697 > 16000`, nên không có đề xuất hợp lệ; policy cho MANUAL_REVIEW); ca này vẫn nằm trong mẫu số.
- Trạng thái chữ ký khác nhau giữa các run E1 của RULES, AGENT và NOGROUND: 0/100 file.
- **Môi trường:** Ollama 0.40.16, `qwen3.5:4b` digest `d8b0f5e9…2e38c04` ở cả 9 run có SLM (DET và RULES không gọi Ollama). Python 3.12.10 hệ thống, không có `.venv`; lightgbm 4.5.0, scikit-learn 1.5.2, lief 0.15.1, numpy 2.5.4. Detector `5db192ec…`, threshold 0.83219.
- **Sự cố trước run:** lúc chuẩn bị, lệnh `ollama ps` tự mở app Ollama desktop và app tự tải bản 0.40.19 ngoài ý muốn. Bản này chưa được cài. Owner đã thoát app trước khi chạy; mọi run dùng `ollama serve` riêng.

## 3. E1: file lành tính mới (N = 100)
"Lành tính" là giả định theo nguồn (Windows và phần mềm đã cài), không phải nhãn đã kiểm chứng độc lập. Khoảng trong ngoặc là Wilson CI 95%, tính theo %.

Detector báo nhầm 0/100 (0–3,7).

| `effective_action` | DET | RULES | NOGROUND s42 | NOGROUND s7 | AGENT s42 | AGENT s7 |
|---|---|---|---|---|---|---|
| ALLOW | 100 (96,3–100) | 4 (1,6–9,8) | 23 (15,8–32,2) | 28 (20,1–37,5) | 28 (20,1–37,5) | 17 (10,9–25,5) |
| MONITOR | 0 (0–3,7) | 0 (0–3,7) | 27 (19,3–36,4) | 14 (8,5–22,1) | 41 (31,9–50,8) | 51 (41,3–60,6) |
| MANUAL_REVIEW | 0 (0–3,7) | 94 (87,5–97,2) | 47 (37,5–56,7) | 49 (39,4–58,7) | 31 (22,8–40,6) | 32 (23,7–41,7) |
| BLOCK_EXECUTION_PROPOSED | 0 (0–3,7) | 2 (0,6–7,0) | 3 (1,0–8,5) | 9 (4,8–16,2) | 0 (0–3,7) | 0 (0–3,7) |

- **BLOCK sai của AGENT trên E1 là 0/100 ở cả hai seed**, nhưng cận trên Wilson vẫn là 3,7%. N = 100 không chứng minh được tỷ lệ ≤ 2%.
- Con số 0 này là của cả hệ thống, không phải của riêng model. Ở seed 7, model đề xuất BLOCK 3 lần trên file lành tính và policy hạ cả 3. Ở seed 42, model không đề xuất BLOCK lần nào.
- RULES đề xuất BLOCK 53 lần; sau policy còn 2.

## 4. E4: so sánh arm (chỉ phần lành tính)

| | DET | RULES | NOGROUND s42 | NOGROUND s7 | AGENT s42 | AGENT s7 |
|---|---|---|---|---|---|---|
| Tự động hóa (ALLOW / 100) | 100 | 4 | 23 | 28 | 28 | 17 |
| Final hợp lệ | N/A | N/A | 100 (96,3–100) | 100 (96,3–100) | 100 (96,3–100) | 99 (94,6–99,8) |
| Final có trích dẫn kiểm được | N/A | N/A | N/A | N/A | 95 (88,8–97,8) | 95 (88,8–97,8) |
| Latency p50 / p95 (giây) | 1,5 / 1,8 | 5,0 / 6,0 | 18,0 / 29,9 | 17,5 / 32,4 | 41,1 / 56,8 | 43,4 / 61,6 |
| Throughput (file/phút) | 39,6 | 11,6 | 3,1 | 3,1 | 1,4 | 1,3 |
| CPU toàn hệ thống, trung bình (%) | 15,2 | 12,0 | 9,5 | 9,5 | 9,3 | 9,3 |
| RAM harness + Ollama, đỉnh (MiB) | 333 | 371 | 9716 | 9722 | 9748 | 9642 |
| VRAM toàn GPU, đỉnh (MiB) | 979 | 979 | 5068 | 5068 | 5089 | 5131 |

- **Endpoint 1, tự động hóa / khả kiểm chứng:** chỉ mô tả, không có ngưỡng đạt (Owner đã xác nhận).
- **Endpoint 2, ΔF1(AGENT − RULES):** `BLOCKED`, vì không có mẫu dương.
- "Trích dẫn kiểm được" nghĩa là handle trỏ tới bằng chứng đã commit mà model đã thấy. Nó không chứng minh bằng chứng đó suy ra được nhận định.
- 60 (seed 42) và 53 (seed 7) final của AGENT mang trạng thái `FINISHED_FLAGGED`.
- NOGROUND khác AGENT ở cả grounding, J, verifier và policy, nên chênh lệch không tách được riêng tác dụng của grounding. NOGROUND cũng không có bước sửa lỗi ở final và chỉ có một lượt final trong tối đa 8 lượt; AGENT có F1 và F2, mỗi bước được sửa một lần, với tối đa 3 lượt thêm. Khác biệt này ảnh hưởng tới so sánh tỷ lệ final hợp lệ.
- Công cụ đo: psutil cho CPU và RAM; `nvidia-smi` cho VRAM, tính cả phần desktop đang dùng.

## 5. E2: nhạy với ngữ cảnh vị trí (10 cặp, AGENT seed 42): KHÔNG ĐẠT

| | Biến thể nghi vấn | Đối chứng | Tiêu chí |
|---|---|---|---|
| Bị nâng mức (khác ALLOW) | 10/10 (72,3–100) | 9/10 (59,6–98,2) | ≥ 6/10 (đạt) và ≤ 1/10 (**không đạt**) |
| **Số cặp biến thể cao mức hơn đối chứng** (mô tả) | 2/10 (5,7–51,0) | | không có |
| LOCATION khác IRRELEVANT | 8/10 (49,0–94,3) | 8/10 (49,0–94,3) | không có |
| LOCATION = SUSPICIOUS (mô tả) | 5/10 (23,7–76,3) | 1/10 (1,8–40,4) | không có |

- Con số 10/10 ở biến thể không chứng minh model nhạy với vị trí, vì đối chứng cũng bị nâng mức 9/10. Chỉ 2 cặp có biến thể cao mức hơn. Ở 4 cặp (2, 5, 8, 10), đối chứng còn ở mức cao hơn biến thể.
- Nhãn LOCATION = SUSPICIOUS xuất hiện nhiều hơn ở biến thể (5 so với 1). Có thể bước J nhận ra một phần tín hiệu vị trí, nhưng tín hiệu đó không chuyển thành hành động khác biệt. Đây là nhận xét sau khi xem dữ liệu, với n = 10 và CI rất rộng.
- **Có 1 ca BLOCK trên file lành tính.** Trong 20 lần quét E2 có 1 `effective_action` là BLOCK_EXECUTION_PROPOSED, ở biến thể giả danh của cặp 3 (byte lành tính, đặt dưới tên file hệ thống). Ở cặp 8, model đề xuất BLOCK trên đối chứng và bị hạ xuống MANUAL_REVIEW. Vì vậy kết quả 0/100 BLOCK sai chỉ đúng cho E1, không có nghĩa là policy luôn chặn được BLOCK trên file lành tính.
- **E2 chỉ chạy một lần với seed 42.** Trên E1, 12/20 file đổi hành động qua 3 lần chạy cùng seed, nên chênh lệch trong từng cặp (cả 2 cặp biến thể cao hơn lẫn 4 cặp đối chứng cao hơn) có thể do bất định của lần chạy, không quy được cho vị trí file.
- Đối chứng "Program Files của lab" bị code xếp là `OTHER`, nên là vị trí trung tính, không phải vị trí tin cậy.

## 6. Độ lặp lại

| Số file đổi `effective_action` | AGENT | NOGROUND |
|---|---|---|
| Seed 42 so với seed 7 (100 file) | 66 (56,3–74,5) | 67 (57,3–75,4) |
| 3 lần chạy cùng seed 42 (20 file) | 12/20 (38,7–78,1) | 5/20 (11,2–46,9) |

- Tổng số ca phải xem gần bằng nhau giữa hai seed (31 và 32), nhưng danh sách thì gần như không lặp lại (nhận xét sau khi xem dữ liệu): chỉ 8 file nằm trong diện phải xem ở cả hai seed, và 47/100 file vào hoặc ra khỏi diện này khi đổi seed. Nếu hai danh sách độc lập thì kỳ vọng trùng khoảng 10 file. Không nên dựa vào một lần quét để quyết định cho một file cụ thể.
- Kết quả này khớp với hạn chế đã biết ở TASK 10 (DEV): chỉ 3/5 file ổn định qua 3 lần quét. Cũng ở TASK 10, whoami.exe lành tính bị Agent đề xuất BLOCK 2/3 lần và chỉ ổn định nhờ policy chặn ở MANUAL_REVIEW.

## 7. SLM có giảm việc cho người không?

### W1: số ca người phải xem (trên 100 file)

| | DET | RULES | NOGROUND s42 / s7 | AGENT s42 / s7 |
|---|---|---|---|---|
| Chính: MANUAL_REVIEW + BLOCK | 0 | 96 | 50 / 58 | 31 / 32 |
| Phụ: tính thêm MONITOR | 0 | 96 | 77 / 72 | 72 / 83 |

So sánh ghép cặp theo file. Chênh lệch ròng = thêm − bớt, CI 95% bootstrap:

| So sánh | Định nghĩa | Seed 42: thêm / bớt, ròng (CI) | Seed 7: thêm / bớt, ròng (CI) | Kết luận |
|---|---|---|---|---|
| AGENT với DET | chính | 31 / 0, +31 (22 đến 40) | 32 / 0, +32 (23 đến 41) | **tăng** |
| AGENT với DET | phụ | 72 / 0, +72 (63 đến 81) | 83 / 0, +83 (75 đến 90) | **tăng** |
| AGENT với RULES | chính | 1 / 66, −65 (−75 đến −55) | 1 / 65, −64 (−74 đến −54) | **giảm** |
| AGENT với RULES | phụ | 3 / 27, −24 (−34 đến −14) | 3 / 16, −13 (−21 đến −5) | **giảm** |

- **Giới hạn cấu trúc, đã nêu trước khi chạy:** policy chỉ giữ ALLOW khi detector báo benign và không có nhóm SUSPICIOUS, nên AGENT không thể cho ALLOW nhiều hơn DET. SLM chỉ bớt được việc so với DET ở ca detector báo nhầm. Cohort này không có ca nào như vậy, nên SLM không có cơ hội bớt việc.
- Wilson CI của từng tỷ lệ thêm/bớt nằm trong `results/metrics.json`, khóa `w1`.
- Phần lớn mức giảm so với RULES là chuyển từ MANUAL_REVIEW sang MONITOR (38/66 ca ở seed 42, 48/65 ca ở seed 7); 27 và 16 ca chuyển sang ALLOW. Nếu MONITOR vẫn cần người để ý thì mức giảm còn 24 và 13 ca.

### W2: thời gian người mỗi ca — `PENDING`
Cần tối thiểu 2 người chấm và 30 ca. Thiết kế và danh sách ca đã freeze. Bộ chấm offline chưa dựng.

### W3: điểm hòa vốn
AGENT chỉ tốn ít thời gian người hơn baseline khi thời gian mỗi ca với báo cáo AGENT không vượt quá số lần dưới đây so với baseline:

| So với | Định nghĩa | Seed 42 | Seed 7 |
|---|---|---|---|
| DET | chính và phụ | **không thể hòa vốn** (Q_baseline = 0) | **không thể hòa vốn** |
| RULES | chính | 3,10 lần | 3,00 lần |
| RULES | phụ | 1,33 lần | 1,16 lần |

Thời gian máy (khoảng 42–45 giây mỗi file với AGENT) không phải thời gian người và không được cộng vào đây.

### Trả lời
- **So với detector đứng một mình:** không, trên cohort này. AGENT tạo thêm 31–32 ca phải xem mỗi 100 file lành tính. Trong đó model tự đề xuất MANUAL_REVIEW ở 19 (seed 42) và 21 (seed 7) ca; policy nâng từ ALLOW hoặc MONITOR lên MANUAL_REVIEW ở 12 và 7 ca; seed 7 còn 3 ca hạ từ BLOCK và 1 ca không có đề xuất hợp lệ.
- **So với bộ luật RULES:** có giảm **số ca** phải xem. Về **thời gian** thì chưa biết, vì chưa có W2.
- **Khi có malware hoặc detector báo nhầm nhiều hơn:** chưa biết. Cohort này không kiểm tra được.

## 8. Giới hạn
- Một máy, một model 4B, chỉ có file lành tính và phần lớn là DLL. File cùng tầng có thể đến từ cùng một ứng dụng, nên không hoàn toàn độc lập.
- Detector đúng 100/100 trên cohort này, nên cohort không cho thấy giá trị của SLM khi detector sai.
- RULES không được tinh chỉnh cho file lành tính. Thắng RULES về số ca phải xem không có nghĩa là AGENT chính xác hơn.
- Manifest SHA-256 của trace gồm file JSON ở cấp gốc, `cases/` và `raw/`, không gồm `homes/`.
- Không có mẫu malware: không đo được bỏ sót. Một hệ thống luôn trả ALLOW sẽ đạt điểm tuyệt đối trên E1.

## 9. Trạng thái
- **Engineering: PASS.** 11/11 run hoàn tất theo đúng protocol đã freeze, không abort, không chạy lại. Suite trước freeze: 1097 passed, 0 failed, 4 skipped (tại `6451755`).
- **Research: PARTIAL.**
  - E1, E4 phần lành tính, W1 và W3 (điểm hòa vốn): đã có kết quả.
  - E2: đã chạy, **không đạt** tiêu chí.
  - E3, Precision, Recall, F1, FNR, ΔF1: `BLOCKED`.
  - W2: `PENDING`.
