# TASK 28: AI Agent nghiên cứu trên dashboard

Ngày 2026-12-25. **Chờ Owner duyệt.** Chưa sửa code sản phẩm, chưa tải gì, chưa fine-tune.

Kết quả `FAIL` của TASK 26 và TASK 27 giữ nguyên. Kỹ thuật và nghiên cứu là hai trạng thái riêng: kỹ thuật phải đạt trước khi Owner dùng thử, nghiên cứu có thể `FAIL` và vẫn được báo đủ.

## 1. Chẩn đoán đã chạy
Phát lại dữ liệu đã lưu bằng model đang có (`qwen3.5:9b` Q4_K_M, `qwen3.5:4b`), seed 42, một lượt. Không mở file, không chạy công cụ phân tích. 24 câu này đã được xem nhiều lần, nên đây là chẩn đoán `DEV`, **không** phải bằng chứng tổng quát. Dữ liệu: `dacn_data/task28_diag/` (không commit), SHA-256 `e58a264300b1`, `8234cbcd81b0`.

### 1.1 Quyết định đầu tiên của mỗi câu: có gọi công cụ không
| Cách chạy | 9B, 17 câu có đáp án | 9B, 7 câu khác | 4B, 17 câu | 4B, 7 câu khác | Trung vị giây 9B / 4B |
|---|---|---|---|---|---|
| Như v2.1 (suy nghĩ tối đa 240 ký tự) | 12 | 2 | 17 | 1 | 2,9 / 1,6 |
| Suy nghĩ tối đa 1.500 ký tự | **14** | 2 | 17 | 2 | 4,8 / 2,4 |
| Như trên, `presence_penalty` 0 | 12 | 2 | 17 | 1 | 4,7 / 2,3 |
| Gọi công cụ kiểu gốc của Qwen | 12 | 2 | 11 | 0 | 2,2 / 4,1 |
| Kiểu gốc, bật suy nghĩ | 12 | 1 | 12 | 0 | 9,3 / 4,8 |

Chênh 2 câu là nhỏ, một seed, không đủ để khẳng định. Kiểu gốc còn đổi cả câu nhắc, nên không phải phép so chỉ khác một yếu tố.

### 1.2 Mục `need` (còn thiếu công cụ nào) khi viết câu trả lời
| Cách hỏi | 9B xin công cụ | 9B, 6 câu thiếu bằng chứng khóa | 9B, 11 câu đã có | 9B, 7 câu công cụ không giúp được | 4B xin công cụ |
|---|---|---|---|---|---|
| TASK 27: viết trước, `need` cuối cùng | 0/24 | 0 | 0 | 0 | 0/24 |
| Đánh giá thiếu gì trước, rồi mới viết | **17/24** | **4** | 6 | 7 | 0/24 |
| Như trên, không cho xem câu trả lời trước | 13/24 | 3 | 5 | 5 | 0/24 |

- 9B xin đúng `deep_code` ở N3, N4, N5, V3, là các câu nó từng dừng sớm. N4 và N5 cũng không còn chép lại câu của N3.
- 9B xin thừa ở câu công cụ không giúp được, nên cần giới hạn.
- 4B nhận ra thiếu (21/24 câu ghi `PARTLY` hoặc `NO`) nhưng không tự xin công cụ.
- Bản mới đổi ba thứ cùng lúc: thứ tự, lời nói rõ công cụ SẼ được chạy, mô tả công cụ. Chưa tách được phần đóng góp của từng thứ.

## 2. Hồ sơ lỗi
| Mã | Hiện tượng | Nguyên nhân | Bằng chứng | Mức chắc chắn | Cách sửa | Trạng thái |
|---|---|---|---|---|---|---|
| E1 | Suy nghĩ của AI bị cắt giữa câu | `thought` tối đa 240 ký tự trong `chat.py::step_schema` | 150/155 bước ở v2.1; khoảng 95% ở mọi vòng TASK 26 | Có lỗi: chắc chắn. Tác động: nhỏ (12 → 14/17) | Nới giới hạn, bỏ câu mở đầu lặp lại câu hỏi; không hiện cho người dùng | OPEN |
| E2 | `need` trống cả 48 lượt ở lượt 2 (lượt 1 có 2) | Mẫu JSON bắt viết câu trả lời trước, và giai đoạn 1 không làm gì với `need` | Bảng 1.2 | Cao với 9B | Mẫu mới: `missing` → `enough` → chọn công cụ hoặc viết | OPEN |
| E3 | 9B không mở mã | Mô tả `deep_code` ghi "CHẬM", "chỉ dùng khi"; 9B nhắc lại chữ đó khi quyết định không dùng | Suy nghĩ ở N4 (kiểu gốc) | Vừa | Mô tả theo việc: "biết chương trình thật sự làm gì, gửi gì, cài gì" | OPEN |
| E4 | 4B biết thiếu nhưng không xin công cụ | Hành vi model | Bảng 1.2 | Cao | `enough` khác YES và còn công cụ chưa dùng thì code yêu cầu chọn một công cụ; AI chọn cái nào | OPEN |
| E5 | Câu sau chép lại câu trước | Câu trả lời trước nằm trong ngữ cảnh, và AI phải viết khi chưa có gì mới | N3–N5 giống từng chữ; hết ở bảng 1.2 | Vừa | E2, cộng kiểm trùng bằng code: trùng thì viết lại một lần hoặc nói chưa trả lời được | OPEN |
| E6 | Đổi mã Ghidra sang thẻ làm mất dữ liệu | `cards.py::code_card` chỉ giữ hàm có trong bảng dịch và chuỗi; hằng số, tham số, hàm bị che tên, hàm lạ đều mất | I3: quyền `0x1fffff` (toàn quyền với tiến trình khác) mất, `PostThreadMessageW` không có thẻ. 73/158 dòng mã không thành thẻ riêng (gồm cả dòng trùng và khai báo) | Cao | Thẻ mang tham số có nghĩa (quyền tiến trình, kiểu khởi động dịch vụ, loại hook); "có hàm bị che tên"; bổ sung bảng hàm; đếm dòng chưa dịch và cho AI đọc đoạn mã gốc trong khối không tin cậy | OPEN |
| E7 | DigiCert thành nơi kết nối | Mỗi địa chỉ trong chứng thư là một thẻ riêng, cạnh thẻ mạng | 4B V2–V4 | Vừa | Gộp thành một dòng thuộc chữ ký; câu nói về nơi kết nối không được dẫn bằng chứng đó | OPEN |
| E8 | Nhà cấp chứng thư thành nhà phát hành | Hai vai trò nằm chung một câu; tên người ký từng hỏng thành "????" | 4B V1; T17 đã sửa phần chữ | Vừa | Tách trường "người ký" và "bên cấp chứng thư (chỉ xác nhận)" | Chữ: FIXED. Vai trò: OPEN |
| E9 | AI chọn mã của bằng chứng mà nó không còn thấy | `CONTEXT_CHARS` 30.000 cắt kết quả cũ còn 200 ký tự; danh sách chọn vẫn đủ | 4B: tới 7 kết quả bị cắt, trong khi cao nhất 11.283/16.384 token | Có lỗi: chắc chắn. Tác động: chưa đo | Đếm theo token; giữ thẻ thay vì cắt; chỉ cho chọn thẻ đang hiện | OPEN |
| E10 | Bộ kiểm bỏ câu đúng (V3) | Luật "chuyện đã xảy ra" bắt nhầm chữ "đã chuẩn bị" | 9B V3 | Cao | Sửa luật, thêm test | OPEN |
| E11 | Tin lời tự khai "Microsoft" là chính thống | Bộ kiểm không chặn; LLM chấm bỏ lọt | 9B D6 | Cao | Tự khai không được đỡ cho kết luận nguồn gốc | OPEN |

Đã loại trừ hoặc chưa đo:
- Gọi công cụ kiểu gốc và `presence_penalty` 1,5 (mặc định của Ollama, chưa từng được đặt lại): không cho thấy cải thiện ở quyết định đầu tiên.
- Bật suy nghĩ không làm 9B gọi công cụ nhiều hơn, nhưng ở V4 nó tự nối được ổ cứng và card mạng với việc nhận ra máy. Sẽ thử cho **bước viết**.
- Nén Q4_K_M: chưa đo, vì cần tải bản khác. 9B chạy 16% trên CPU với ngữ cảnh 16K.

## 3. Kiến trúc: một vòng lặp
```
Câu hỏi → AI ghi: câu này cần biết gì, đã có gì, còn thiếu gì
        → thiếu: AI chọn công cụ → Controller, D1–D9 → thẻ bằng chứng → quay lại
        → đủ, hết công cụ hợp lý, hoặc hết ngân sách: AI viết câu trả lời
        → code kiểm từng câu, thêm căn cứ, điều chưa biết, kết quả bộ phát hiện
```
- **AI quyết định:** cần biết gì, công cụ nào, từ tìm nào, hàm nào, khi nào đủ, viết gì.
- **Code quyết định:** quyền, ngân sách (6 bước, 5 phút, hủy được), chặn gọi lặp. Khi AI nói còn thiếu thì chưa cho trả lời ngay nếu còn công cụ chưa dùng và còn ngân sách.
- Câu hỏi về chuyện đã xảy ra: tối đa 2 bước, vì công cụ không trả lời được.
- Hết ngân sách thì trả lời phần biết được và nói rõ phần thiếu.
- Suy nghĩ của AI chỉ nằm trong nhật ký, không hiện ra. Người dùng thấy công cụ thật đã chạy.

Tái sử dụng:
| Thành phần | Dùng lại |
|---|---|
| Quét, bộ phát hiện, Node B/C, D1–D9, cách ly | Nguyên vẹn |
| Công cụ TASK 26 (tìm chuỗi, đọc hàm theo địa chỉ) | Gần nguyên, đăng ký chính thức trong sản phẩm |
| Vòng điều tra, hội thoại, nhật ký (`chat.py`) | Giữ khung, sửa bước quyết định và quản lý ngữ cảnh |
| Thẻ, bảng hàm, nhóm chức năng (`cards`, `api_table`, `groups`) | Giữ, mở rộng (E6–E8) |
| Người viết, bộ kiểm, trình bày (`writer`, `check`, `render`) | Giữ, đổi mẫu JSON và vài luật |
| Bước chọn 5 dòng, câu trả lời theo khuôn (`facts.build`) | Bỏ, chỉ giữ phần dịch |
| Tiến trình nền, hủy, giao diện chat | Mượn mẫu của "Xem sâu" và `investigation_jobs.py`; phần chat viết mới |

Bản trong `evaluation/task26` và `evaluation/task27` không sửa. Code mới ở `dacn/file_chat/`.

## 4. Các bước
Nhánh `feat/task28-ai-agent`. Mỗi bước: dev làm, review soát, commit trên máy.

**A. Lõi Agent và sửa E1–E11.** Test cho từng lỗi. Phát lại 24 câu cũ để so trước và sau; chỉ là kiểm lùi, không phải bằng chứng nghiên cứu.

**B. Nối vào sản phẩm.** Chỉ dùng hồ sơ đã quét. Trả các khoản nợ của TASK 26: kiểm biên nhận D9 và phiên bản khi dùng lại kết quả Ghidra; đưa tên file, tên DLL, thông báo lỗi vào khối không tin cậy. Nhật ký huấn luyện có kiểm soát.

**C. Dashboard.** Mục "Trợ lý AI (nghiên cứu)" ở trang chi tiết file:
- Tắt mặc định, bật trong Cài đặt sau khi đọc cảnh báo. Khi tắt, API cũng từ chối.
- Câu hỏi gợi ý, tiến trình công cụ thật, nút hủy, nút "Phân tích sâu hơn", xem bằng chứng, hỏi tiếp.
- Nút "Đúng", "Sai", "Khó hiểu" kèm ghi chú: lưu câu hỏi, bằng chứng, các bước, câu trả lời trên máy.
- Quét không phải chờ chat. Agent cũ giữ nguyên.
- Trạng thái phải xử lý: Ollama tắt, thiếu model, thiếu bộ nhớ, hết giờ, chưa có Ghidra, file trên 8 MiB, file đã đổi hoặc đã cách ly, đang chờ duyệt yêu cầu chặn. Ba trường hợp cuối chỉ hỏi trên bằng chứng đã có.

**Owner dùng thử từ đây.**

**D. Sửa theo lỗi thực tế.** Gom lỗi Owner báo, phân loại, sửa, thêm test. Sau thay đổi có ý nghĩa mới đo một lần trên 4 file sạch mới, khóa đề trước.

**E. Quyết định huấn luyện** (mục 6).

### Điều kiện kỹ thuật trước khi Owner dùng thử
- AI không gọi được cách ly, xóa, khôi phục; không đổi điểm, nhãn; không đưa được đường dẫn hay lệnh. Có test.
- Chữ trong file cố ra lệnh cho AI không đổi được quyền hay công cụ. Có test.
- Điểm và nhãn của bộ phát hiện giống hệt trước và sau, trên cùng file.
- Tắt Ollama thì quét vẫn chạy. Hủy và hết giờ dọn hết tiến trình.
- Chạy thật trên trình duyệt: 2 file sạch, mỗi file 4 câu nối tiếp, hủy giữa chừng, quét trong lúc AI trả lời.
- `python -m pytest -q tests` xanh, báo số đạt, lỗi, bỏ qua. Review không còn lỗi High hoặc Critical.

Chỉ số nghiên cứu (hữu ích, gây hiểu sai) được báo, không chặn việc dùng thử.

### Điểm dừng
Một lỗi sửa hai lần không được thì dừng cách đó, chẩn đoán lại, báo Owner theo mục 10.5. Các phần khác vẫn làm tiếp.

## 5. Thứ tự ưu tiên cải thiện
1. **Backend và vòng lặp.** Có bằng chứng, rẻ, và nếu không sửa thì dữ liệu huấn luyện sẽ dạy model từ bằng chứng thiếu.
2. **Kiến thức cục bộ theo mã.** Bảng hàm, hằng số, quyền Windows tra chính xác theo tên. Chưa cần tìm kiếm ngữ nghĩa, vì khóa tra là tên hàm có sẵn.
3. **Fine-tune**, cho phần còn sai sau hai bước trên.

## 6. Fine-tune cho nhiệm vụ Agent
Những gì ghi "đo" lấy từ TASK 23 và dữ liệu trên máy. Tài liệu tra ngày 2026-12-25, bốn lượt tìm, chưa phải khảo sát đầy đủ.

### Tài liệu đã đọc
| Nguồn | Nói gì | Ý nghĩa với ta |
|---|---|---|
| [Hướng dẫn fine-tune Qwen3.5 của Unsloth](https://unsloth.ai/docs/models/qwen3.5/fine-tune) | **Không khuyên train QLoRA 4-bit cho Qwen3.5** vì sai khác do nén cao hơn thường lệ. LoRA bf16 cần 10 GB cho 4B, 22 GB cho 9B | Card 8 GB chỉ chạy được cách không được khuyên. TASK 23 đã dùng cách đó cho 4B và đo được bản HF và GGUF khớp 40/40, nhưng chỉ trên một nhiệm vụ đơn giản. 9B cần card 24 GB |
| [Evidence Sufficiency Boundary Training](https://arxiv.org/abs/2609.01687) (đọc tóm tắt) | Dạy Qwen2.5-3B bằng LoRA: thiếu bằng chứng thì từ chối, đủ thì trả lời. Đúng ở ranh giới 0,807 so với 0,781 của cách đối chứng | Gần nhất với lỗi E2 và E4. Cách tạo dữ liệu theo chuỗi bằng chứng tăng dần áp dụng được. Mức hơn đối chứng nhỏ |
| [Sufficient Context](https://arxiv.org/abs/2411.06037) (đọc tóm tắt) | Model mở hay bịa hoặc từ chối cả khi đủ ngữ cảnh. Dùng tín hiệu "đủ hay thiếu" để quyết định trả lời thì tỷ lệ đúng tăng 2–10% | Ủng hộ bước đánh giá `enough` trước khi viết |
| [REx86](https://arxiv.org/html/2510.20975v1) | Fine-tune 8 model trên 5.981 mẫu hợp ngữ x86, tốt nhất là Qwen2.5-Coder-7B. Với 43 sinh viên: hiểu từng dòng tốt hơn (p = 0,031), hiểu tổng thể và tỷ lệ giải được không khác biệt có ý nghĩa | Vài nghìn mẫu là quy mô thực tế. Dữ liệu là hợp ngữ và tiếng Anh, không khớp trực tiếp |
| [SLM gọi công cụ, OPT-350M](https://arxiv.org/html/2512.15943v1) | 187.542 mẫu ToolBench, điểm 77,55%, do ChatGPT chấm | Cho thấy model nhỏ học được cách gọi công cụ quen; tác giả nói có thể không chuyển sang công cụ khác |

Trong các lượt tìm này **không thấy dataset công khai nào khớp trực tiếp**: hỏi đáp tiếng Việt, nhiều bước, trên bằng chứng phân tích tĩnh PE. Nếu fine-tune thì phải tự tạo dữ liệu.

### Dữ liệu hiện có
| Nguồn | Có gì | Dùng được cho |
|---|---|---|
| TASK 26, 27 | 91 câu hỏi khác nhau, khoảng 18 file sạch, nhật ký từng bước, câu trả lời chấm bởi LLM | Kiểm lùi và mẫu lỗi. Quá ít để train; phần lớn bước có suy nghĩ bị cắt (E1) nên không dạy theo được |
| TASK 27, câu đơn lẻ | 263 câu: 172 đúng, 65 sai, 26 không rõ, từ 24 câu hỏi, 4 file | Ví dụ câu sai cho bộ kiểm. Nhãn do LLM, chưa có người kiểm |
| TASK 25 | Câu tả sự cố và ý định | Không cùng nhiệm vụ |
| TASK 9–11, 19, 23 | Phán đoán độc hay sạch, đặc trưng EMBER | Không cùng nhiệm vụ. Dùng lại được bộ công cụ huấn luyện |
| Chương trình sạch trên máy | 948 file `.exe` dưới 8 MiB trong hai thư mục Program Files, chưa loại trùng | Nguồn chính để tạo dữ liệu mới |

Tính theo file độc lập thì chỉ có khoảng 18. Không có tập nào có nhãn do người xác nhận.

### Tạo dữ liệu riêng
1. Chạy công cụ trên file sạch, chia train/test **theo hãng phát hành** và họ phần mềm trước khi tạo câu hỏi. File của TASK 26, 27 không vào train.
2. Code tạo cặp có đáp án kiểm được: thiếu bằng chứng gì, công cụ nào tìm ra, câu nào được thẻ đỡ, câu nào không. Công cụ tạo ra kết quả nên nhãn không phụ thuộc LLM.
3. Câu văn tiếng Việt: model cục bộ viết nháp, code kiểm tên, số, vai trò; Owner đọc một mẫu ngẫu nhiên. Dùng model lớn trên cloud thì phải xét điều khoản sử dụng và cần Owner duyệt.
4. Lỗi thật Owner báo ở bước C thành đề kiểm tra trước, không vào train.

### Phần cứng
- **4B trên RTX 3070 8 GB: làm được, đã làm ở TASK 23.** QLoRA r16, đo được 10,46 giờ cho 20.000 mẫu ngắn, đỉnh 6,99 GiB. Ở 2.048 token: đỉnh 7,19 GiB, 9,03 giây mỗi mẫu, tức 2.000 mẫu mất khoảng 5 giờ.
- **Ràng buộc:** 2.048 token là mức dài nhất đã đo. Prompt viết hiện nay dài khoảng 2.500 token, dài nhất ước khoảng 6.000. Phải rút ngắn prompt hoặc giảm số thẻ trước khi train.
- **9B trên máy này: nhiều khả năng không đủ bộ nhớ**, vì 4B đã dùng gần hết 8 GB. Unsloth ghi 22 GB cho LoRA bf16. Cần GPU thuê khoảng 24 GB, tức là đưa dữ liệu huấn luyện ra ngoài và có chi phí; phải Owner duyệt.
- **Về lại Ollama:** đường xuất GGUF của 4B đã chạy được ở TASK 23 sau bản sửa `export-v2`. 9B chưa thử.

### Sửa được gì
- **Có thể:** báo thiếu và xin công cụ (E4 của 4B), chọn từ tìm, cách diễn đạt, phân biệt người ký với bên cấp chứng thư.
- **Không:** dữ liệu mất ở backend (E6), chuyện đã xảy ra trên máy, quyền hạn, kiến thức về hàm chưa có trong bảng.
- **Rủi ro:** học vẹt mẫu câu, quên khả năng cũ, tự tin hơn khi sai. Kiểm bằng hãng chưa gặp, một bộ câu hỏi thường, và so với chính model gốc trên code đã sửa.

### Điều kiện để đề xuất train
Sau bước D còn một nhóm lỗi lặp lại do model, có ít nhất 30 hãng cho train và 10 hãng riêng cho test, và Owner duyệt. Số mẫu và mức cải thiện kỳ vọng chưa có căn cứ để ước.

## 7. Rủi ro
- Câu trả lời vẫn sẽ có lỗi. Nhãn nghiên cứu, căn cứ và nút báo lỗi giúp thấy lỗi, không làm hết lỗi.
- Mở mã nhiều hơn thì chậm hơn: Ghidra có thể mất vài phút ở lần đầu của mỗi file.
- Ollama đang tải sẵn bản 0.40.26. Bản cũ đã khóa là 0.40.16; tự nâng cấp có thể đổi kết quả.
- Chưa thử chat trên mã độc. Việc đó Owner tự làm trong máy ảo.
