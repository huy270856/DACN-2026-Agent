# PROTOCOL TASK 11C, Cổng 1: SLM đọc và điều tra mã dịch ngược

**Trạng thái: DRAFT. Chưa freeze, chưa có arm nào chạy trên TEST.** Ngày soạn 2026-12-04.
Protocol có hiệu lực khi `FREEZE.json` có `status: FROZEN` và đã commit. Sau đó không đổi prompt, nhãn, luật, mapping capa, ngưỡng hay tập TEST. Phát hiện lỗi thì ghi lại và báo cáo cả kết quả gốc.

## 1. Câu hỏi
- **1A (đọc):** khi được đưa đúng một hàm, SLM 4B có mô tả đúng hành vi hơn luật tất định và capa không?
- **1B (điều tra):** khi được tự chọn bước tiếp theo, SLM có tìm đúng hàm cần xem hơn code tin cậy không?

1B chỉ chạy nếu 1A đạt. Cổng 1 không trả lời được SLM có giúp phát hiện malware hay giúp người làm nhanh hơn hay không. Mọi file đều lành tính và không file nào được chạy.

## 2. Dữ liệu
| | DEV | TEST |
|---|---|---|
| Hàm | 20, từ 4 chương trình | 120, từ 16 chương trình |
| Lộ qua API / không lộ qua API | 10 / 10 | 60 / 60 |
| Tự viết / nguồn mở | 14 / 6 | 73 / 47 |
| Câu hỏi 1B | 8 | 48 |

- Nhãn là tập đóng 9 nhãn, định nghĩa ở `inputs/LABELS.md`. Đáp án lấy từ mã nguồn, ở `EVALUATOR_ONLY/`.
- Build bằng Zig 0.13.0, `-O1 -fno-inline`, đã strip. Pseudocode xuất bằng Ghidra 12.1.4.
- DEV đã dùng để chỉnh mọi arm. TEST chỉ chạy một lần.
- Arm chỉ nhận id, mã chương trình trung tính, địa chỉ hàm hoặc câu hỏi, bản xuất Ghidra, binary đã strip (chỉ A1) và `LABELS.md`.

## 3. Các arm
| Arm 1A | Đầu vào | Số lần chạy trên TEST |
|---|---|---|
| A0 luật | API, chuỗi, hằng số và mẫu trong pseudocode | 120 |
| A1 capa | Cùng file, ánh xạ rule sang nhãn | 16 chương trình, 120 hàm |
| A2 SLM không mã | Chỉ API và chuỗi của hàm | 240 (2 seed) |
| A3 SLM có mã | Như A2, thêm pseudocode | 240 (2 seed) |

| Arm 1B | Cách chọn hàm | Số lần chạy trên TEST |
|---|---|---|
| N0 | Code tin cậy chọn theo hạng và đồ thị gọi hàm | 48 |
| N1 | Ngẫu nhiên trong menu | 48 × 1.000 lần rút |
| N2 | SLM chọn | 96 (2 seed) |

Mọi arm 1B có cùng bản đồ, cùng 2 hàm bắt buộc và tối đa 4 bước thêm. Tra cứu cũng tốn một bước.

## 4. Cấu hình
Nguồn chính là `arms/config.json`; file này và code của arm do một tác giả riêng viết và đã được chép nguyên từng byte (`arms_freeze.json`).
- Model `qwen3.5:4b`, digest `d8b0f5e9760c…`, Ollama 0.40.16 trên loopback. Seed 42 và 7, temperature 0,1, top_k 20, top_p 0,95, thinking tắt, num_ctx 20480.
- num_predict 3000 cho A2/A3, 500 cho N2. Hết giờ sau 300 giây mỗi lần gọi. Tối đa 1 lần sửa định dạng.
- capa: flare-capa 10.0.0, capa-rules v10.0.0 ở commit ghim, 222/1054 rule được ánh xạ.

`FREEZE.json` do `make_freeze.py` sinh. Nó giữ SHA-256 của corpus, đáp án, prompt, luật, mapping, config, scorer, driver, protocol này, bản xuất và binary TEST, cùng phiên bản gói và commit của capa.

## 5. Thứ tự chạy
Từ thư mục `evaluation/task11c`, bằng Python 3.12.10:

1. `python confirm.py preflight`: kiểm mọi hash, phiên bản, digest model. Sai một mục là dừng.
2. `python confirm.py run-1a`: A0, A1, A2, A3 theo thứ tự này.
3. `python confirm.py seal 1a`: kiểm đủ số lần chạy, ghi SHA-256 của mọi trace thô.
4. `python confirm.py score-1a`: kiểm seal, rồi mới mở đáp án. Đây là bước đầu tiên đọc `EVALUATOR_ONLY`.
5. Chỉ khi quyết định 1A là PASS: `run-1b`, `seal 1b`, `score-1b`.

Trace thô nằm ở `D:\dacn_task11c\confirmatory`, ngoài Git. Kết quả đã chấm được xuất sang `results/`. Driver không ghi đè file nào.

## 6. Dừng và chạy lại
- Một lần chạy duy nhất. Mỗi cặp (hàm, seed) hoặc (câu hỏi, seed) đã có kết quả, đúng hay hỏng, là kết quả cuối.
- **Lỗi SLM** (output hỏng sau 1 lần sửa, hết giờ, vượt context) tính là sai và nằm trong mẫu số. Không chạy lại.
- **Lỗi hạ tầng của SLM** (mất kết nối, HTTP 5xx, trả lời dở, sai digest, tiến trình bị tắt) không tạo kết quả. Đúng lần chạy đó được bắt đầu lại từ đầu với cùng đầu vào, tối đa 3 lần bắt đầu. Quá 3 lần thì cả đợt dừng.
- **Lỗi của phần tất định** (A0, A1, N0, N1, mỗi lần chạy capa, bản đồ hàm của N2): mọi exception, capa hỏng, capa quá 1.800 giây hoặc tiến trình bị tắt đều được bắt đầu lại, tối đa 3 lần. Sau lần thứ ba, đơn vị đó nhận bản ghi FAILED cuối cùng và đợt chạy đi tiếp.
- Bản ghi FAILED đến scorer dưới dạng INVALID_OUTPUT, hoặc TIMEOUT nếu capa hết giờ, kèm `reason` (ARM_EXCEPTION, CAPA_FAILED, CAPA_TIMEOUT). Nó là sai, nằm trong mẫu số và không phải nhãn thừa. Với N1, câu đó có tỷ lệ thành công 0. Nếu bản đồ của N2 hỏng, câu đó trượt ở cả hai seed.
- Mọi lần bắt đầu ghi ở `attempts.jsonl`, mọi lỗi hạ tầng ở `aborts.jsonl`, mọi lần gọi arm ở `driver.jsonl`. Sau khi đợt dừng, chạy lại cùng lệnh sẽ tiếp phần còn thiếu.
- capa hỏng hẳn trên một chương trình thì mọi hàm của chương trình đó là sai với A1. `capa_programs.json` phân biệt trường hợp này với "capa chạy xong nhưng không khớp rule nào".
- **Báo cáo bắt buộc:** số lần hỏng và lý do của từng arm, kể cả arm tất định, đứng ngay cạnh kết quả chính (`failures` và `capa_programs` trong `SCORE.json`).
- Nếu không hoàn tất được, kết quả ghi là BLOCKED. Không chấm một phần.

## 7. Chỉ số và quyết định (nguyên văn kế hoạch)
Qwen3.5:4b, seed 42 và 7, temperature 0,1. Khoảng tin cậy 95% bằng bootstrap theo chương trình.

**1A, chỉ số chính:** hàm được gán đúng toàn bộ nhãn, không thừa, **ở cả hai seed**.

| Kết quả 1A | Quyết định |
|---|---|
| A3 hơn cả A0 và A1 với CI trên 0; không thua có ý nghĩa ở nhóm lộ qua API; tỷ lệ hàm có mô tả sai ≤ 5% | Đạt, sang 1B |
| Hơn cả A0 và A1 nhưng mô tả sai từ 5% đến 10% | Đạt có điều kiện: kết quả SLM chỉ là gợi ý, luôn hiện kèm mã. Owner quyết có sang 1B không |
| Còn lại | Dừng hướng Ghidra với SLM. Công bố kết quả âm |

Căn cứ mức 5%: hồ sơ 4 hàm với mức sai 5% mỗi hàm có khoảng 19% khả năng chứa ít nhất một mô tả sai; với 10% là khoảng 34%, ngang mức 5–7/20 báo cáo có lỗi ở 06B-J. Phép tính giả định lỗi độc lập. Với 120 hàm, quan sát 5% vẫn có CI khoảng 2–10%.

**1B, chỉ số chính:** tỷ lệ câu hỏi mà mọi hàm đích đã được mở trong ngân sách, tính trên cả hai seed.

| Kết quả 1B | Quyết định |
|---|---|
| N2 hơn N0, CI trên 0 | SLM giữ quyền chọn bước. Được gọi là Agent điều tra, trong phạm vi đã đo |
| CI chứa 0 | Không kết luận được. Không tuyên bố SLM điều tra tốt hơn; Owner chọn giữ quyền chọn 4 bước hay giao cho code |
| N2 kém N0, CI dưới 0 | Code chọn hàm, SLM chỉ đọc. Gọi đúng tên là "quy trình có SLM hỗ trợ" |

Giới hạn: 48 câu chỉ đủ phát hiện chênh lệch lớn, khoảng 25 điểm phần trăm trở lên.

### Định nghĩa chốt trước khi có kết quả
- **Hơn:** chênh lệch ghép cặp trên cùng hàm (hoặc câu hỏi), cận dưới CI 95% lớn hơn 0. Bootstrap 10.000 lần, lấy mẫu lại theo chương trình. A3 phải hơn **cả** A0 và A1.
- **Không thua có ý nghĩa ở nhóm lộ qua API:** cận trên CI của (A3 − baseline) không nhỏ hơn 0, với từng baseline.
- **Hàm có mô tả sai:** SLM khẳng định ít nhất một nhãn không có trong đáp án. Tính trên cả 120 hàm cho từng seed, lấy **seed xấu hơn** để so với mức 5% và 10% (ước lượng điểm, kèm CI).
- **Arm tất định** (A0, A1, N0) chạy một lần, dùng chung kết quả cho cả hai seed.
- **Lỗi SLM** (output hỏng sau số lần sửa cho phép, hết giờ, vượt context) tính là sai, không loại khỏi mẫu số. Lỗi hạ tầng (Ollama chết) được chạy lại theo luật đã freeze.
- **1B:** một câu hỏi là đạt khi mọi hàm đích đã được mở ở **cả hai seed**. N1 dùng trung bình trên 1.000 lần chọn ngẫu nhiên.

Chỉ số phụ: F1 theo nhãn, đúng dòng trích dẫn, số bước, dừng sớm hoặc hết ngân sách, thời gian, độ giống nhau giữa hai seed. Báo riêng mã tự viết và nguồn mở.

## 8. Diễn giải I1–I9 (đã cài trong `scorer.py`)
- **I1.** Đúng 5% là PASS, đúng 10% là CONDITIONAL.
- **I2.** CONDITIONAL cũng đòi "không thua có ý nghĩa ở nhóm lộ qua API".
- **I3.** CI là khoảng percentile 2,5–97,5 của chênh lệch. Mỗi lần lấy lại đủ số chương trình, có hoàn lại. Chênh lệch bằng tổng chia tổng, nên chương trình nhiều hàm có trọng số lớn hơn. Nhóm con chỉ lấy lại các chương trình có hàm thuộc nhóm.
- **I4.** So với 0 là so nghiêm ngặt: cận dưới bằng 0 không phải "hơn", cận trên bằng 0 không phải "thua".
- **I5.** Lỗi SLM là sai nhưng không phải mô tả sai, vì không khẳng định gì. Tỷ lệ lỗi báo bên cạnh.
- **I6.** Seed xấu hơn là seed có ước lượng điểm cao hơn; bằng nhau thì lấy seed 42.
- **I7.** Câu trả lời không nhãn là hợp lệ nhưng sai, vì hàm nào trong corpus cũng có nhãn.
- **I8.** 1B: hai lần mở bắt buộc được tính vào hàm đích và vào 6 lần mở. Được dừng sớm. Lần chạy kết thúc bằng lỗi SLM là trượt.
- **I9.** N1: điểm mỗi câu là tỷ lệ lần rút thành công, không có seed.

## 9. Xác nhận của Planner, ngày 2026-12-03, trước khi có output SLM trên TEST
1. CONDITIONAL cũng đòi không thua ở nhóm lộ qua API. Cách đọc theo nghĩa đen (không đòi) chỉ in ở phụ lục (`decision_if_conditional_ignores_api`).
2. Đúng 5% là PASS; đúng 10% là CONDITIONAL.
3. Giữ nguyên corpus và tiêu chí.
4. Không thêm tập hàm trung tính (hàm không có nhãn nào).

Driver chỉ cho chạy 1B khi quyết định là PASS. Nếu là CONDITIONAL, driver dừng và Owner quyết. Muốn chạy tiếp phải có phụ lục protocol ghi trước khi chạy.

## 10. Công bố trước các giới hạn

### Điều kiện ở nhóm lộ qua API nghiêm với A3
Bộ lọc corpus đòi hàm nhóm này phải gọi API đặc trưng cho nhãn. Vì vậy một luật chỉ nhìn tên import đã đúng 58/60 hàm TEST; hai hàm còn lại có thêm một nhãn không lộ qua API. A3 gần như không thể hơn baseline ở nhóm này, chỉ có thể không thua.

Mô phỏng (`simulate_api_condition.py`, **kết quả giả lập, không arm nào được chạy**): xác suất A3 bị xếp là "thua có ý nghĩa" với một baseline. Giả định hàm sai được đặt ngẫu nhiên và độc lập.

| Baseline đúng | A3 sai 4 | A3 sai 5 | A3 sai 6 | A3 sai 8 |
|---|---|---|---|---|
| 60/60 | 68% | 92% | 99% | 100% |
| 58/60 | 0% | 0% | 7% | 54% |
| 54/60 | 0% | 0% | 0% | 0% |

Nếu 1A trượt **chỉ vì** điều kiện này thì quyết định vẫn là FAIL. REPORT phải nói rõ điều đó, và báo riêng chênh lệch trên cả 120 hàm và trên 60 hàm không lộ qua API.

### Mức 5% và 10%
Hai mức này đo nhãn thừa trên hàm vốn có ít nhất một nhãn. Chúng không đo việc bịa trên mã trung tính. Con số "hồ sơ 4 hàm" (19% và 34%) vì vậy có thể quá lạc quan.

### Dữ liệu và nhãn
- `-O1 -fno-inline` cho hàm gọn hơn phần mềm thật. Kết quả không suy ra được cho mã bị inline hay bị làm rối.
- Nhãn do hai LLM xem: một session viết, một session review. Khoảng 8 hàm không được review mù, và reviewer nhìn thấy tên hàm gốc. Không có người chấm độc lập.
- Model có thể đã thấy mã nguồn mở khi huấn luyện. Vì vậy báo riêng hai nguồn.
- Chương trình tự viết chỉ có 15–21 hàm của mình (khoảng 65 kể cả runtime), nên điều hướng 1B ở đó dễ hơn nguồn mở.

### Cách ly
Tác giả của arm chỉ nhận gói DEV (`handout_manifest.json`) và được dặn không mở phần khác. Đây là cách ly bằng bàn giao và chỉ dẫn, không phải kiểm soát quyền truy cập. Người tích hợp driver biết TEST, nên không được sửa gì trong `arms/`.

### Chỉnh trên DEV
- Kết quả DEV của cấu hình đã chốt là **FAIL**: A0 20/20, A1 11/20, A2 7/20, A3 16/20. Tỷ lệ mô tả sai của A3 là 20% (seed 42) và 10% (seed 7). Đây là số chẩn đoán, không phải kết quả.
- A0, N0 và N2 được viết hoặc chỉnh sau khi đã xem DEV, nên điểm DEV của chúng là lạc quan. A0 là 18/20 ở vòng đầu.
- A2 không dùng prompt tốt nhất của nó: ở vòng 4 và 5, A2 đạt 10/20 với A3 14/20. Prompt được chọn theo điểm A3. A3 − A2 vì vậy có thể bị thổi lên, và không phải tiêu chí quyết định.
- Prompt của N2 nói rằng thường có từ hai hàm trở lên tham gia. Điều này đúng theo cách ra câu hỏi; N0 cũng dùng hiểu biết đó.
- Cùng seed không cho kết quả giống hệt: cùng cấu hình, A3 được 15/20 ở vòng 7 và 16/20 ở lần chạy cuối.
- Có hai lần thử thinking bị dừng và không chấm, một lần vì prompt bị sửa trong lúc chạy, một lần vì dùng cấu hình hỏng của vòng 6. Vòng 8 bật thinking, chỉ chạy seed 42: 18/20 so với 17/20 khi tắt, nhưng mất 65 giây mỗi hàm. Cấu hình chốt tắt thinking.

### Chỉ số phụ về lỗi SLM
Scorer in thêm `failure_rate` và `decision_if_failures_are_false_claims`, tức quyết định nếu coi mọi lỗi SLM là mô tả sai. Quyết định chính thức luôn theo chỉ số chính.

### Lỗi của arm tất định
Baseline hỏng bị tính là sai, nên mọi lỗi của A0 hoặc A1 đều có lợi cho A3; lỗi của N0 có lợi cho N2. Vì vậy phải báo cáo chúng cạnh kết quả chính. `SCORE.json` có thêm chỉ số phụ A3 − A1 sau khi bỏ các chương trình mà capa hỏng (`secondary_without_failed_capa_programs`). Chỉ số này **không bao giờ** được dùng để quyết định. Nếu nó cho kết luận khác với chỉ số chính, REPORT phải nói rõ.

Phần xử lý lỗi này được tác giả arm thêm ngày 2026-12-04, sau lần chạy DEV cuối và trước mọi lần chạy trên TEST. Luật, prompt, config và mapping không đổi. Bốn file kết quả của A0, A1, N0, N1 trên DEV giống hệt trước khi sửa. A2, A3 và N2 không chạy lại; tác giả kiểm 2.560 request và thấy không đổi.

### Giới hạn của 1B
- 48 câu từ 16 chương trình, 3 câu mỗi chương trình. CI rộng và lấy mẫu lại theo chương trình; chỉ chênh lệch từ khoảng 25 điểm phần trăm mới dễ thấy.
- Hai hàm bắt buộc có thể đã giải xong một số câu (3/8 trên DEV). Các câu đó không phân biệt được các arm.
- "CI chứa 0" không chứng minh hai arm ngang nhau.
- Mở đúng hàm không có nghĩa là trả lời đúng câu hỏi. 1B không đo câu trả lời.

## 11. Kiểm tra đã làm trước freeze
- Diễn tập driver từ đầu đến cuối trên DEV, với A0, A1, N0, N1 thật và SLM giả (MOCK_LLM). Không dùng Ollama. Đây chỉ là bằng chứng máy móc chạy đúng.
- Trường hợp capa hoặc bản đồ N2 hỏng hẳn được thử bằng bản ghi giả trong unit test, không phải bằng lỗi thật.
- Trên TEST chỉ kiểm hash và tính hợp lệ của đầu vào. Không arm nào được chạy.
- Chương trình tổng hợp 1.100 hàm, ghép từ DEV (`timing_synthetic.py`): dựng bản đồ khoảng 2 giây, N1 khoảng 4 giây cho 1.000 lần rút. Tác giả arm đo capa trên ba file của Windows: 28, 36 và 76 giây cho 555, 717 và 1.708 hàm, so với giới hạn 1.800 giây.
