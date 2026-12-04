# TASK 11C, Cổng 1: SLM đọc mã dịch ngược. Kết quả 1A

Ngày 2026-12-04. Nguồn số liệu: `results/1a/SCORE.json`. Loại bằng chứng: đánh giá confirmatory, Qwen thật, chạy trên mã đã dịch ngược của chương trình lành tính. Không file nào được thực thi.

## 1. Kết luận
**Quyết định 1A: FAIL.** SLM 4B không hơn bộ luật viết riêng cho bài này, và mô tả sai nhiều hơn mức cho phép. Theo plan và protocol, hướng Ghidra với SLM dừng ở đây và 1B không chạy.

Được đưa đúng một hàm, Qwen3.5:4b (A3) mô tả đúng 92/120 hàm ở cả hai seed. Bộ luật tất định (A0) đúng 105/120. A3 hơn capa (A1), nhưng protocol đòi hơn **cả** A0 và A1.

| Điều kiện để PASS | Kết quả | Đạt |
|---|---|---|
| A3 hơn A0, CI trên 0 | −10,8 điểm (−18,8; −2,5) | Không. A3 kém hơn |
| A3 hơn A1, CI trên 0 | +32,5 điểm (+20,7; +43,0) | Có |
| Không thua có ý nghĩa ở nhóm lộ qua API | so với A0: −16,7 (−27,3; −7,5); so với A1: −1,7 (−17,5; +12,7) | Không. Thua A0 |
| Hàm có mô tả sai ≤ 5% (≤ 10% cho CONDITIONAL) | 15,8% (9,8–21,9) | Không. Vượt cả 10% |

A3 trượt ba điều kiện riêng, nên đây không phải trường hợp trượt chỉ vì điều kiện ở nhóm lộ qua API. Hai cách đọc phụ trong `SCORE.json` (`decision_if_conditional_ignores_api`, `decision_if_failures_are_false_claims`) cũng là FAIL.

## 2. Kết quả chính
Đúng nghĩa là gán đủ mọi nhãn, không thừa, ở cả hai seed. CI 95% là bootstrap 10.000 lần theo chương trình.

| Arm | Cả 120 hàm | Lộ qua API (60) | Không lộ qua API (60) | Hàm có mô tả sai, seed xấu hơn | Lần chạy hỏng |
|---|---|---|---|---|---|
| A0 luật | **105** (87,5%) | 60 | 45 | 6 = 5,0% (1,7–8,4) | 0/120 |
| A1 capa | 53 (44,2%) | 51 | 2 | 9 = 7,5% (3,3–12,2) | 0/120 |
| A2 SLM không mã | 38 (31,7%) | 37 | 1 | 10 = 8,3% (4,7–11,9) | 0/240 |
| A3 SLM có mã | 92 (76,7%) | 50 | 42 | 19 = 15,8% (9,8–21,9) | 0/240 |

Mọi lần chạy bắt đầu đúng một lần, không có abort. Ba trong 240 lần chạy A3 cần một lần sửa định dạng vì thiếu số dòng (f057 cả hai seed, f161 seed 7). capa chạy xong trên cả 16 chương trình.

| Chênh lệch, điểm phần trăm | Cả 120 hàm | Lộ qua API | Không lộ qua API |
|---|---|---|---|
| A3 − A0 | −10,8 (−18,8; −2,5) | −16,7 (−27,3; −7,5) | −5,0 (−16,4; +9,3) |
| A3 − A1 | +32,5 (+20,7; +43,0) | −1,7 (−17,5; +12,7) | +66,7 (+53,4; +80,3) |
| A3 − A2 | +45,0 (+35,5; +55,0) | +21,7 (+6,3; +39,7) | +68,3 (+58,7; +78,9) |

## 3. Đọc kết quả
- **Pseudocode có ích cho SLM.** A3 hơn A2 rõ ở cả hai nhóm. SLM đọc được một phần đáng kể mã không lộ qua API (42/60).
- **SLM không hơn luật.** Trên cả 120 hàm và ở nhóm lộ qua API, A3 kém A0 với CI dưới 0. Ở nhóm không lộ qua API, CI của A3 − A0 chứa 0: không kết luận được, không phải ngang nhau.
- **SLM hơn capa, trong phạm vi hẹp.** Khoảng cách chủ yếu đến từ nhóm không lộ qua API, nơi capa chỉ đúng 2/60. capa gần như không có rule cho CONFIG_PARSE (3) và PATTERN_MATCH (1). Với DATA_DECODE và CHECKSUM thì có rule (54 và 32) nhưng vẫn trượt phần lớn. Ở nhóm lộ qua API, CI của A3 − A1 chứa 0.
- **SLM gán thừa nhãn.** Seed 42 có 19 hàm bị gán ít nhất một nhãn không có trong đáp án, seed 7 có 18.
- **Không có kết luận nào về điều hướng.** 1B chưa chạy, nên không biết SLM có tự chọn đúng hàm cần xem hay không.

## 4. Chỉ số phụ
F1 theo nhãn. A0 và A1 chạy một lần; A3 ghi seed 42 / seed 7.

| Nhãn | A0 | A1 | A3 |
|---|---|---|---|
| FILE_READ | 1,00 | 0,90 | 0,94 / 0,97 |
| FILE_WRITE | 1,00 | 0,92 | 1,00 / 1,00 |
| REGISTRY | 1,00 | 1,00 | 1,00 / 1,00 |
| NETWORK | 1,00 | 0,97 | 0,93 / 0,93 |
| PROCESS_CREATE | 1,00 | 0,80 | 0,94 / 1,00 |
| DATA_DECODE | 0,88 | 0,00 | 0,69 / 0,74 |
| CHECKSUM | 0,93 | 0,42 | 0,71 / 0,77 |
| CONFIG_PARSE | 0,83 | 0,00 | 0,86 / 0,83 |
| PATTERN_MATCH | 0,69 | 0,00 | 0,82 / 0,81 |

| Nguồn mã | Số hàm | A0 | A1 | A2 | A3 | A3 − A0 |
|---|---|---|---|---|---|---|
| Tự viết | 73 | 67 | 26 | 18 | 56 | −15,1 (−23,5; −7,7) |
| Nguồn mở | 47 | 38 | 27 | 20 | 36 | −4,3 (−18,6; +11,5) |

- Hai seed cho cùng câu trả lời ở 105/120 hàm với A3, và 105/120 với A2.
- Thời gian trung bình mỗi hàm: A3 3,1 giây, A2 1,8 giây.
- Trích dẫn dòng hợp lệ 421/421 và 431/431. Code tin cậy chỉ nhận số dòng có thật, nên con số này không chứng minh dòng được dẫn ủng hộ nhãn.

### Thăm dò (làm sau khi thấy kết quả, không dùng để quyết định)
Các số này chỉ mô tả lỗi. Chúng không có CI, không phải tiêu chí và không phải căn cứ để đề xuất cách kết hợp luật với SLM.

| | Cả hai đúng | Chỉ A0 đúng | Chỉ A3 đúng | Cả hai sai |
|---|---|---|---|---|
| Cả 120 hàm | 83 | 22 | 9 | 6 |
| Lộ qua API | 50 | 10 | 0 | 0 |
| Không lộ qua API | 33 | 12 | 9 | 6 |

- Nhãn thừa của A3 (số hàm, seed 42 / seed 7): CHECKSUM 7 / 4, DATA_DECODE 6 / 5, PATTERN_MATCH 4 / 6, CONFIG_PARSE 2 / 3, FILE_READ 1 / 0.
- Ở nhóm lộ qua API, A3 sai 10 hàm mà A0 đều đúng. Sáu hàm có nhãn đúng ở cả hai seed nhưng thêm nhãn thừa ở ít nhất một seed (f048, f063, f070, f077, f136, f175). Bốn hàm thiếu nhãn đúng ở ít nhất một seed (f069, f121, f124, f135).
- PATTERN_MATCH là nhãn duy nhất A3 có F1 cao hơn A0 ở cả hai seed.

Tập TEST đã lộ kết quả. Không dùng nó để chỉnh prompt hay thử thêm cấu hình.

## 5. Diễn biến các lần chạy
- **Run 1: HARNESS_ABORT, 0 output.** Một hàm không có pseudocode làm hỏng bước nạp. Chi tiết, cách sửa và bằng chứng ở `ADDENDUM_1.md`.
- **Run 2: lần chạy được báo cáo ở đây.** Commit `fac2a3850a3c22b2bda5637c0d99ecb4fa38d97d`, bắt đầu 09:59:39, xong 10:22:14.
- Trước run 2, một reviewer độc lập (LLM) chạy lại phép so trên DEV giữa code cũ và mới. A0, A1, N0, N1 giống từng byte. 2.560 request SLM có cùng SHA-256 `f0ed6d99…`. Phép so này bổ sung cho addendum mục 6, nơi ghi rằng dev chưa tự chạy lại.

| Vật chứng | SHA-256 |
|---|---|
| `FREEZE.json` | `a35637be1081f068c779fd5006890707ec57d2a6f90c72e3ccae29067c785410` |
| `FREEZE_2.json` | `de67f288f41a72a778127d648add18d4a35e1ae2dca91966fba73c277dd35d2d` |
| `SEAL.json` 1A | `647c884ab51e188ce7b80088101dad085c066b6e5a65438d7a875fad99bec1eb` |
| `SCORE.json` 1A | `f518bb4434b7b42213a44d6a0dc60d5a742a55c9455cad0aa72cdc62eb8a1cc9` |

Trace thô ở `D:\dacn_task11c\confirmatory_2`, ngoài Git. Seal giữ hash của mọi file trong thư mục `1a/`, không phủ `driver.jsonl`.

Dòng "server config" của Ollama 0.40.16 (`D:\dacn_task11c\server\serve_run2.log`), RTX 3070 8 GB, CUDA:

```
time=2026-12-04T09:59:17.854+07:00 level=INFO source=routes.go:2474 msg="server config" env="map[CUDA_VISIBLE_DEVICES: GGML_VK_VISIBLE_DEVICES: GPU_DEVICE_ORDINAL: HIP_VISIBLE_DEVICES: HSA_OVERRIDE_GFX_VERSION: HTTPS_PROXY: HTTP_PROXY: LLAMA_ARG_FIT: LLAMA_ARG_FIT_TARGET: NO_PROXY: OLLAMA_CONTEXT_LENGTH:0 OLLAMA_CREATE_REMOTE:false OLLAMA_DEBUG:INFO OLLAMA_DEBUG_LOG_REQUESTS:false OLLAMA_EDITOR: OLLAMA_FLASH_ATTENTION:false OLLAMA_GO_TEMPLATE:true OLLAMA_GPU_OVERHEAD:0 OLLAMA_HOST:http://127.0.0.1:11434 OLLAMA_IGPU_ENABLE: OLLAMA_KEEP_ALIVE:5m0s OLLAMA_KV_CACHE_TYPE: OLLAMA_LLM_LIBRARY: OLLAMA_LOAD_TIMEOUT:5m0s OLLAMA_MAX_LOADED_MODELS:0 OLLAMA_MAX_QUEUE:512 OLLAMA_MAX_TRANSFER_STREAMS:4 OLLAMA_MODELS:C:\\Users\\Admin\\.ollama\\models OLLAMA_NOHISTORY:false OLLAMA_NOPRUNE:false OLLAMA_NO_CLOUD:false OLLAMA_NUM_PARALLEL:1 OLLAMA_ORIGINS:[http://localhost https://localhost http://localhost:* https://localhost:* http://127.0.0.1 https://127.0.0.1 http://127.0.0.1:* https://127.0.0.1:* http://0.0.0.0 https://0.0.0.0 http://0.0.0.0:* https://0.0.0.0:* app://* file://* tauri://* vscode-webview://* vscode-file://*] OLLAMA_REMOTES:[ollama.com] OLLAMA_SCHED_SPREAD:false OLLAMA_VULKAN:true ROCR_VISIBLE_DEVICES:]"
```

## 6. Giới hạn
Các giới hạn công bố trước ở PROTOCOL mục 10 vẫn nguyên. Quan trọng nhất khi đọc kết quả này:
- **A0 có lợi thế, và chỉ được đo ở bài này.** Luật được viết cho đúng 9 nhãn đóng, và 56 ca giáo khoa dùng để tổng quát hóa trùng chủ đề với một phần hàm TEST. Nhóm lộ qua API được chọn theo cách mà luật nhìn tên import gần như luôn đúng. Kết quả không nói A0 tổng quát được ra mã thật.
- **Tập nhãn đóng.** Thí nghiệm không đo việc giải thích tự do, và cũng không cho phép suy ra SLM sẽ hơn luật ở đó.
- **Nhãn do hai LLM xem,** không có người chấm độc lập.
- **Mã gọn hơn phần mềm thật** (`-O1 -fno-inline`, không làm rối), và mọi chương trình đều lành tính. Kết quả không nói gì về malware hay về việc SLM giúp người làm nhanh hơn.
- **Một model, một cấu hình:** Qwen3.5:4b, tắt thinking. Không suy ra cho model lớn hơn.
- Kết quả này chỉ dùng bằng chứng tĩnh, không kết luận gì về bằng chứng động.

## 7. Trạng thái
| Phần | Trạng thái | Bằng chứng |
|---|---|---|
| Engineering | **PASS** | Pipeline chạy đủ 4 arm, seal và chấm xong. 155 test passed, 0 failed, 0 skipped sau freeze (test SLM dùng MOCK_LLM) |
| Nghiên cứu 1A | **Hoàn tất, kết quả âm (FAIL)** | `results/1a/SCORE.json` |
| Nghiên cứu 1B | **NOT_RUN** | Protocol chỉ cho chạy khi 1A PASS |
| Phép kiểm tra 11C-R | **NOT_RUN** | Cần addendum riêng, freeze trước khi huấn luyện. Không ảnh hưởng quyết định này |
