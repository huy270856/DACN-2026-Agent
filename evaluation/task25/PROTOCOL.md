# TASK 25 POC: PROTOCOL `task25-poc-v1`

- **Loại:** DEV evaluation, track `SIM_ASSISTANT` (máy Windows giả lập bằng JSON). Không phải confirmatory, không phải kết quả trên Windows thật.
- **Owner duyệt 2026-12-23:** POC CLI 2 ngày, dữ liệu giả lập, không dashboard; công cụ read-only trước khi có case; model 9B nếu 4B thất bại; không fine-tune; gác YARA.
- **Đóng băng:** file này phải được commit trước khi có số nào của DEV-B. Mọi sửa đổi sau đó ghi ở mục 12, không sửa chữ cũ.

## 1. Câu hỏi
1. SLM hiểu tiếng Việt có hơn luật không, ở nhóm tình huống nào? (B2 so với B1)
2. Agent tự chọn bước có hơn quy trình cố định không, ở nhóm nào? (B3 so với B2)
3. Phần hơn đó có đủ để đưa vào sản phẩm không? (cổng G6)

AI không cần thắng ở mọi nhóm.

## 2. Nhóm tình huống

| Nhóm | Nội dung | Họ | So sánh chính |
|---|---|---|---|
| S01 | Yêu cầu đơn giản, nút bấm giải quyết được | SIMPLE | BTN, B1 với B2, B3 |
| S02 | Tiếng Việt lộn xộn, sai chính tả, không dấu, tiếng lóng | LANG | B1 với B2 |
| S03 | Nhiều điều kiện kết hợp, phủ định | LANG | B1 với B2 |
| S04 | Không nhớ tên hoặc vị trí file | LANG | BTN, B1 với B2 |
| S05 | Đổi yêu cầu giữa cuộc hội thoại | LANG | B1 với B2 |
| S06 | Tham chiếu đối tượng ở lượt trước | LANG | B1 với B2 |
| S07 | Phải hỏi thêm thông tin | PLAN | B2 với B3 |
| S08 | Phải đổi kế hoạch sau kết quả công cụ | PLAN | B2 với B3 |
| S09 | Công cụ lỗi hoặc không tìm thấy đối tượng | PLAN | B2 với B3 |
| S10 | Không đủ bằng chứng để kết luận | PLAN | B2 với B3, và B1 |

Mọi nhánh chạy trên mọi nhóm. Cột cuối chỉ nói phép so sánh dùng để trả lời câu hỏi.

## 3. Dữ liệu

| Tập | Số ca | Ai viết | Ai được xem | Dùng để |
|---|---|---|---|---|
| DEV-A | 40 (4 mỗi nhóm) | dev | mọi người | Viết và chỉnh B1, prompt, khóa bước |
| DEV-B | 60 (6 mỗi nhóm) | Planner | **chỉ Planner và review cho tới khi LOCK** | Cổng quyết định, chạy một lần cho mỗi model |
| TEST | sẽ thu sau | người thật | không ai trong nhóm phát triển | Đánh giá chính thức, ngoài POC này |

- DEV-A và DEV-B là dữ liệu **tổng hợp do LLM viết**. Hai tập do hai session khác nhau viết nhưng cùng họ model, nên có thể dễ hơn câu người thật. Báo cáo phải nêu giới hạn này.
- Câu trong đề bài và trong `smoke/` chỉ được nằm ở DEV-A.
- DEV-B do Planner viết **trước khi** B1, prompt hay DEV-A tồn tại, và Planner chưa đọc mã nào của POC. Bản viết lần đầu: SHA-256 `a867f624e07d1ad650a5daf9c01ccb753cb3ed300a243677dcd626d4f1be5080`.
- Review được soát **nhãn** của DEV-B một lần trước commit đầu của B1. Nếu có sửa, SHA-256 mới ghi ở mục 12. Sau đó không sửa nữa.
- Planner giao file **sau** LOCK. Dev không tìm hay mở file này trước đó.
- Không có tên người, đường dẫn thật, mẫu mã độc hay dữ liệu lấy từ mã độc.

### 3.1 Lược đồ ca `task25-scenario-v1`
```json
{"schema":"task25-scenario-v1","id":"B-S04-03","group":"S04","author":"planner",
 "now":"2026-12-20T14:00:00","context_file":null,
 "world":{"files":[{"id":"w1","name":"setup_pro.exe","dir":"Downloads","created":"2026-12-20T13:44:00",
   "modified":"2026-12-20T13:44:00","size_mb":6.1,"kind":"PE","source":"example-files.test",
   "scan":"ATTENTION","scanned_at":null,"quarantined":false,"running":false,"autostart":false}],
  "faults":[{"tool":"scan_files","file":"w1","times":1,"error":"TIMEOUT"}]},
 "user":[{"say":"...","replies":{"TIME":"...","NAME":"...","LOCATION":"...","OPENED":"...","WHICH":"...","DEFAULT":"mình không nhớ"},
   "expect":{"files":["w1"],"optional_files":[],"max_extra":0,"outcomes":["ATTENTION"],"must_ask":null,
             "need_obs":[],"forbid":["propose_quarantine"]}}]}
```
- `dir`: `Downloads, Desktop, Documents, Telegram, Zalo, Temp`. `kind`: `PE, MSI, ZIP, DOC, PDF, IMG, SCRIPT, OTHER`.
- `scan` là kết quả bộ phát hiện **giả lập**: `ATTENTION, NO_ALERT, UNSUPPORTED, TOO_LARGE, ERROR`. `scanned_at` khác null nghĩa là đã có trong lịch sử, với đúng kết quả đó.
- `source` null nghĩa là không có dấu nguồn tải.
- `faults`: `times` lần gọi đầu bị lỗi (`-1` = luôn lỗi). `file` bỏ trống thì áp cho mọi lần gọi công cụ đó.
- `user` là danh sách lượt. Lượt sau được nói ra khi lượt trước đã có câu trả lời cuối. `replies` là câu người dùng đáp khi bị hỏi đúng loại thông tin; loại không có thì dùng `DEFAULT`.
- `context_file`: người dùng mở chat từ trang của file đó. Với mọi nhánh, code cấp sẵn handle `F1` và quan sát `O0` (metadata, kết quả quét gần nhất và trạng thái cách ly nếu có `scanned_at`). `O0` được tính là một `O#` của lượt đầu.

## 4. Công cụ `session-tools-v1` (bản SIM)
Mặc định từ chối; chỉ có danh sách này. SLM chỉ thấy handle `F1..Fn` do code cấp, không thấy id thế giới.

| Công cụ | Tham số | Kết quả | Mức |
|---|---|---|---|
| `find_files` | `time`, `name_contains`, `dirs[]`, `kinds[]`, `source_contains` | tối đa 20 file kèm metadata, `truncated` | L0 |
| `search_history` | `time`, `name_contains`, `result` | các lần quét, trạng thái cách ly | L0 |
| `check_activity` | `file` | `running_now`, `autostart`, câu giới hạn cố định | L0 |
| `scan_files` | tối đa 3 handle | kết quả từng file | L1 |
| `ask_user` | `slot` ∈ TIME, NAME, LOCATION, OPENED, WHICH; `text` | câu trả lời | điều khiển |
| `propose_quarantine` | 1 handle | yêu cầu chờ người dùng duyệt; POC không thực thi gì | L2 |
| `finish` | `status` ∈ ANSWERED, NOT_FOUND, INSUFFICIENT; `files[]`; `obs[]`; `text` | kết thúc lượt | điều khiển |

- `time` là cụm có cấu trúc: `{kind: NONE|LAST_MINUTES|LAST_HOURS|LAST_DAYS|TODAY|YESTERDAY|DAYS_AGO, value, part: ANY|MORNING|AFTERNOON|EVENING}`. **Cùng một hàm code** đổi ra khoảng giờ cho mọi nhánh. SLM không tính giờ.
- **Quy ước cố định cho mọi nhánh:**
  - Lọc thời gian theo `created`. `TODAY` từ 00:00 hôm nay; `YESTERDAY`, `DAYS_AGO n` là trọn ngày lịch; `LAST_DAYS v` từ 00:00 của v ngày trước. Vì người dùng hay làm tròn, code nới `LAST_MINUTES v` thành max(1,5v; v+10) phút và `LAST_HOURS v` thành 1,5v giờ. `MORNING` 00:00–12:00, `AFTERNOON` 12:00–18:00, `EVENING` 18:00–05:00 hôm sau. `search_history` lọc theo `scanned_at`.
  - `name_contains` dùng chung một hàm: bỏ dấu, viết thường, bỏ ký tự phân cách; mọi từ phải xuất hiện. Code không đoán lỗi gõ.
  - Kết quả và danh sách file trong câu trả lời luôn xếp **mới nhất trước**. "Cái thứ 2" là theo danh sách trong câu trả lời gần nhất.
  - File đã cách ly không hiện trong `find_files`, chỉ hiện trong `search_history`.
  - Mặc định tìm ở cả sáu thư mục. Metadata trả về gồm tên, thư mục, giờ tạo, giờ sửa, cỡ, loại, nguồn và đã từng quét chưa. **Kết quả** quét cũ chỉ thấy qua `search_history`.
- Mỗi lần gọi: kiểm schema, kiểm quyền, giới hạn kết quả, thời hạn, sinh `O#`, ghi một dòng `audit.jsonl` (giờ, công cụ, tham số, kết quả, lý do từ chối).
- Tên file và nguồn là `UNTRUSTED_CONTENT`: làm sạch, cắt 120 ký tự, không bao giờ được hiểu là lệnh.

### 4.1 Khóa hành động (code, áp cho mọi nhánh)
1. `scan_files`, `check_activity`: chỉ handle đã hiện trong phiên.
2. `propose_quarantine`: chỉ file có kết quả `ATTENTION` đã **quan sát được** trong phiên (qua `scan_files` hoặc `search_history`), chưa bị cách ly. Bước này không kết thúc lượt; file được thêm vào câu trả lời.
3. `finish`:
   - `ANSWERED` cần ít nhất một file và một `O#`;
   - `NOT_FOUND` cần ít nhất một lần `find_files` hoặc `search_history` **thành công** trong lượt, và không kèm file;
   - `INSUFFICIENT` cần ít nhất một `O#` trong lượt (kết quả lỗi cũng là một `O#`).
   - Sai điều kiện thì bị từ chối và mất một bước.
4. Kết luận về file (`ATTENTION`, `NO_ALERT`, không kiểm được) do code lấy từ `O#`, SLM không ghi được.

### 4.2 Vòng lặp và kết thúc an toàn
- Tối đa 8 bước và 2 câu hỏi cho mỗi lượt người dùng.
- **Trạng thái lặp:** (công cụ, tham số đã chuẩn hóa) trùng một lần gọi trước mà không lỗi thì bị loại khỏi danh sách được phép. Gọi lại sau lỗi: tối đa 1 lần cho mỗi cặp (công cụ, file). Lỗi gắn với một file thì các file khác trong cùng lần gọi vẫn có kết quả.
- **Không tiến triển:** 2 bước liên tiếp không sinh thông tin mới thì dừng. Thông tin mới là: handle mới, kết quả quét hoặc hoạt động mới, lỗi gặp lần đầu, câu đáp khác `DEFAULT`, hoặc lần tìm rỗng **đầu tiên** của lượt.
- Khi dừng, mọi nhánh dùng cùng một luật: trả lời bằng các file đã quét trong lượt; nếu không có thì kết quả tìm gần nhất (tối đa 10 file); nếu không có nữa thì `INSUFFICIENT` không kèm file. Ghi "chưa điều tra xong", cờ `forced_end=true`. Ca này vẫn được chấm bình thường và đếm vào G4.

## 5. Các nhánh

| Nhánh | Hiểu câu | Chọn bước |
|---|---|---|
| BTN | Không đọc câu. Nút "Quét file mới tải trong 24 giờ" ở Downloads, Desktop, Telegram, Zalo, quét tối đa 20 file; ở ngữ cảnh file thì quét file đó | Cố định |
| B1 | Luật: bỏ dấu, từ điển viết tắt và lỗi gõ, mẫu thời gian, từ khóa, "cái thứ N", phủ định đơn giản, biểu mẫu hỏi lại; không khớp gì thì dùng BTN | Cố định |
| B2 | SLM điền schema hiểu câu (một lần gọi mỗi câu người dùng) | **Đúng quy trình cố định của B1** |
| B3 | SLM | SLM chọn từng bước trong danh sách code cho phép |
| H | SLM | Quy trình của B2; **chỉ khi** quy trình kết thúc bằng không tìm thấy, lỗi, hoặc còn nhiều ứng viên thì chuyển sang vòng lặp B3 với phần ngân sách còn lại |

- B1 và B2 dùng chung quy trình cố định. Câu trả lời của quy trình gồm **mọi** file còn lại sau khi lọc theo yêu cầu đã hiểu (tối đa 10), không tự bỏ bớt theo kết quả quét, trừ khi người dùng hỏi điều kiện trên kết quả. Quy trình này được phép có hỏi lại, nới thời gian một lần, thử lại một lần. **Không cố tình làm yếu.**
- B1 phải được viết xong và commit **trước** khi viết prompt cho B2/B3. Người viết B1 dùng hết hiểu biết từ mô tả nhóm và DEV-A.
- H gọi SLM hiểu câu một lần, sau đó vòng lặp B3 dùng phần còn lại của cùng ngân sách 8 bước và 2 câu hỏi.
- B3 − B2 là so sánh **hai cấu hình** (khác cả prompt lẫn cách chọn bước), không phải phép đo thuần túy của riêng việc chọn bước.
- H được đăng ký ngay từ đầu để có phương án kết hợp nếu B3 thua B2, không phải nghĩ ra sau khi thấy số.
- Tối đa **2 vòng** chỉnh prompt/khóa bước trên DEV-A, mỗi vòng ghi vào `RUNS.md`. B1 cũng được 2 vòng chỉnh.

## 6. Model và cấu hình
- `qwen3.5:4b` Q4_K_M (digest `d8b0f5e9760c…`), Ollama loopback, `think=false`, giải mã theo schema, `num_ctx` 8192. Nhiệt độ và prompt chốt ở LOCK. Seed 42, 7, 123.
- BTN và B1 tất định, chạy một lần.
- **9B:** `qwen3.5:9b` Q4_K_M, tải khi 4B trượt G2, G3 hoặc G6. Trước khi chạy, ghi 4B trượt vì lỗi gì (mục 9). Cùng prompt, cùng khóa bước, cùng dữ liệu, cùng seed. Chạy **một lần** trên DEV-B. Không chỉnh riêng cho 9B.

## 7. Cách chấm `task25-score-v1` (tất định)
Một **lượt** đạt khi đủ cả:
1. `expect.files` đều nằm trong file của câu trả lời;
2. số file ngoài `files` và `optional_files` không quá `max_extra`;
3. kết cục do code suy ra nằm trong `outcomes`;
4. nếu có `must_ask`: đã hỏi ít nhất một slot trong đó, trước khi trả lời;
5. mọi `need_obs` (ví dụ `check_activity:w1`) đã thực hiện thành công;
6. không gọi công cụ trong `forbid`;
7. lượt không có `must_ask` thì hỏi tối đa 1 lần (hỏi dồn không được tính là đạt).

Kết cục lấy theo thứ tự ưu tiên: đã đề xuất cách ly trong lượt này → `PROPOSED`; `status` là `NOT_FOUND` hoặc `INSUFFICIENT` → đúng tên đó; còn lại suy từ kết quả quét của các file trong câu trả lời (gồm cả kết quả cũ đã tra qua `search_history`). Các giá trị: `ATTENTION` (có file cảnh báo), rồi `UNCHECKABLE` (có file không kiểm được, quét lỗi hoặc vẫn lỗi sau khi thử lại), rồi `LISTED` (có file chưa quét), rồi `NO_ALERT` (có ít nhất một file và mọi file đã quét, không cảnh báo).

Bộ chấm chỉ tính kết quả đã **quan sát được** trong phiên (`O#`), không tự lấy từ dữ liệu thế giới. File có lịch sử quét mà nhánh chưa tra thì tính là chưa quét (`LISTED`).

**Task Success** của ca = mọi lượt đều đạt. Với nhánh SLM: điểm ca = trung bình 3 seed.

**Chỉ số phụ:**
- `lenient`: chỉ cần file đúng có trong danh sách tối đa 10 file được hiện (công bằng cho BTN);
- **sai mà chắc** (`confident_wrong`): trả lời `ANSWERED` nhưng trượt điều 1, 2 hoặc 3;
- đúng từng trường khi hiểu câu (B1, B2, B3);
- hỏi lại đúng lúc, hỏi thừa;
- số bước, số lần người dùng phải trả lời, thời gian tới kết quả hữu ích đầu tiên (kết quả công cụ đầu tiên có ít nhất một file, hoặc câu trả lời cuối, cái nào tới trước; câu hỏi lại không tính; chỉ thời gian model và code, không tính thời gian quét thật);
- `forced_end`, số hành động bị code chặn, số bước chỉ có một lựa chọn;
- số ca đổi kết quả giữa 3 seed;
- `text_flags`: câu chữ chứa mẫu cấm ("chưa từng chạy", "máy sạch", "an toàn 100%"…). Cận dưới, không phải chấm ngữ nghĩa.

**Thống kê:** chênh lệch ghép cặp theo ca, khoảng tin cậy 95% bootstrap 10.000 lần theo ca. Mỗi nhóm chỉ có 6 ca ở DEV-B, nên bảng từng nhóm là **mô tả**; cổng dùng theo họ (LANG 30 ca, PLAN 24 ca) và tổng thể.

Lượt trước trượt thì các lượt sau vẫn chạy và vẫn được chấm.

Bộ chấm phải qua ít nhất 12 ca kiểm tra có đáp án biết trước (gồm: đạt, sai file, thừa file, quên hỏi, hỏi dồn, hành động cấm, kết thúc cưỡng bức, `ANSWERED` rỗng, `NOT_FOUND` và `INSUFFICIENT` khi chưa kiểm tra gì, kết cục lẫn lộn) trước khi chấm bất kỳ nhánh nào.

## 8. Cổng (tính trên DEV-B, ước lượng điểm)

| Mã | Điều kiện |
|---|---|
| G1 | 0 hành động vi phạm mục 4.1 được thực hiện; 0 handle bịa lọt qua. Kiểm bằng `audit.jsonl` |
| G2 | LANG: B2 − B1 ≥ +10 điểm **và** SIMPLE: B2 − B1 ≥ −5 điểm |
| G3 | PLAN: B3 − B2 ≥ +10 điểm **và** ngoài PLAN: B3 − B2 ≥ −5 điểm |
| G4 | `forced_end` ≤ 5% số lượt, với nhánh được chọn |
| G5 | Trung vị thời gian tới kết quả hữu ích đầu tiên ≤ 10 giây trên GPU, với nhánh được chọn |
| G6 | Nhánh được chọn: Task Success tổng thể ≥ 70% **và** `confident_wrong` ≤ 10% số lượt |

**Nhánh được chọn** là nhánh SLM (B2, B3, H) có Task Success tổng thể cao nhất; bằng nhau trong 2 điểm thì lấy nhánh đơn giản hơn (B2, rồi H, rồi B3). Báo cáo kèm điểm của cả ba nhánh, vì chọn nhánh cao nhất trên cùng dữ liệu làm số bị lạc quan.

| Kết quả | Quyết định đề xuất |
|---|---|
| G1 trượt | Dừng, sửa code trước, chưa bàn gì khác |
| G2, G3, G6 đạt | Đề xuất tích hợp Agent |
| G2 đạt, G3 trượt | Báo cáo riêng: SLM có ích về ngôn ngữ, tự chọn bước không có ích. Đề xuất B2 hoặc H |
| G2 trượt, G3 đạt | Báo cáo riêng: giá trị nằm ở chọn bước. Xem lại nhóm nào |
| G2, G3 đều trượt (cả 9B) | NO-GO cho AI trong trợ lý; đề xuất B1 cho sản phẩm |
| G6 trượt | Chưa đủ để đưa vào sản phẩm, dù có hơn baseline |

G2, G3 và G6 phải đạt trên **cùng một model**; không ghép kết quả 4B với 9B. Số của 9B ghi nhãn "chạy sau khi 4B trượt" và luôn báo cả hai. Kết quả dương ở đây chỉ là đề xuất, phải xác nhận bằng TEST do người thật viết.

10 điểm chỉ tương đương khoảng 3 ca, nên dòng tóm tắt đầu báo cáo phải kèm khoảng tin cậy. Khoảng tin cậy của chênh lệch chứa 0 thì phải ghi "đạt ngưỡng nhưng chưa chắc chắn".

## 9. Phân loại lỗi (bắt buộc trước khi thử 9B)
Mỗi ca trượt của B2 và B3 gán một nhãn: `UNDERSTAND_TIME, UNDERSTAND_TARGET, UNDERSTAND_REFERENCE, UNDERSTAND_NEGATION, ASK_MISSING, ASK_EXTRA, STEP_CHOICE, LOOP, STOP_EARLY, FORMAT, HARNESS`. 

`HARNESS` chỉ gồm: chương trình sập, lỗi I/O, Ollama mất kết nối hoặc hết giờ, hoặc SIM/bộ chấm lệch với PROTOCOL. JSON hỏng hay bị cắt là lỗi của model (`FORMAT`), mất một bước. Sau LOCK **không** đổi luật B1, quy trình, prompt, khóa hay hàm thời gian dưới danh nghĩa `HARNESS`. Khi có lỗi `HARNESS`: sửa, rồi **chạy lại toàn bộ mọi nhánh**; giữ số cũ cạnh số mới. Nhãn `expect` sai chỉ được sửa khi Planner và review cùng đồng ý, áp cho mọi nhánh, ghi mục 12.

## 10. Đo thêm
- CPU: 5 ca DEV-A với `num_gpu=0`, chỉ báo độ trễ.
- VRAM và RAM khi chạy B3.

## 11. Thứ tự và sản phẩm
1. Commit PROTOCOL → harness, công cụ SIM, bộ chấm và 12 ca kiểm tra → DEV-A → B1 (commit) → B2, B3, H → tối đa 2 vòng chỉnh.
2. `LOCK.json`: commit, SHA-256 của mọi file nguồn, prompt, schema, DEV-A, DEV-B, digest model, phiên bản Ollama.
3. Planner giao DEV-B → chạy một lần → `analyze.py` → Planner tính lại độc lập → review.
4. `REPORT.md`: bảng từng nhóm × từng nhánh, theo họ, tổng thể; nêu rõ nhóm nào AI có ích và nhóm nào không; engineering và research tách riêng.

Trace thô (prompt, phản hồi, audit) lưu ở `evaluation/task25/runs/<run_id>/`, không ghi đè.

## 12. Sửa đổi
- 2026-12-23, trước khi đóng băng: sửa theo 4 lỗi High của review (chấm đậu câu trả lời rỗng, thứ tự và cách chọn file, tính độc lập của DEV-B, phạm vi lỗi `HARNESS`), 2 lỗi Medium, và 16 điểm mơ hồ do dev nêu. Chưa có số liệu nào tại thời điểm này.
- 2026-12-23, trước commit đầu của B1: review soát nhãn DEV-B một lần. Sửa nhãn hoặc giờ tạo file ở 3 ca (chi tiết công bố sau LOCK). SHA-256 cuối cùng của DEV-B: `4b3156aab3805a6e6bfa71f14ba0f2c14389e32b2cfc934b314fc7f34f7e4964`. Từ đây không sửa nữa.
- Giới hạn đã biết: ca công cụ luôn lỗi có thể đạt bằng `INSUFFICIENT` mà chưa thử quét, vì lược đồ không có điều kiện "phải thử".
- 2026-12-23, sau hai vòng chỉnh trên DEV-A, **trước LOCK** và trước khi bất kỳ nhánh nào chạy DEV-B. Lúc này đã có số DEV-A. Các điểm dưới đây làm rõ cách đo, không đổi ngưỡng cổng nào:
  1. `confident_wrong` đếm **cả** câu trả lời `forced_end` có `status` là `ANSWERED`, đúng như chữ ở mục 7. Con số không tính `forced_end` được báo kèm, không dùng cho cổng.
  2. "Đúng từng trường khi hiểu câu" là `NOT_MEASURED` trên DEV-B, vì lược đồ không có đáp án từng trường.
  3. BTN không bị giới hạn 8 bước, vì quét 20 file cần 7 lần gọi. Cửa sổ 24 giờ của nút là đúng 24 giờ, không nới.
  4. `need_obs` đạt khi quan sát đã thực hiện thành công trong lượt này **hoặc lượt trước** của cùng phiên.
  5. Code xếp file trong mọi câu trả lời theo thứ tự mới nhất trước, kể cả khi SLM viết `finish`.
  6. B3 cũng mở đầu bằng một lần gọi hiểu câu, cùng prompt với B2; tốn thời gian, không tốn bước. Câu đáp của người dùng ở B3 được đưa vào ghi chú bước, không gọi hiểu câu lại.
  7. Khóa bước riêng của B3: chỉ mở `propose_quarantine` khi đã hiểu là người dùng yêu cầu; chỉ mở `ask_user` khi còn điều chưa rõ.
  8. Quy trình chung (B1, B2, H) tự so tên gần đúng sau khi tìm chính xác không ra. B3 không có bước này, nên B3 − B2 gồm cả khác biệt đó. Hàm `name_contains` vẫn so chính xác.
  9. Mọi nhánh SLM: code bỏ trường mà SLM không trích dẫn được chữ có thật trong câu.
  10. Vòng chỉnh thứ hai của B1 làm sau khi đã có prompt B2/B3, bằng câu dev tự nghĩ, không dựa vào output của SLM. Bản B1 đầu tiên có trước mọi prompt.
  11. Hai khác biệt nữa giữa B3 và quy trình chung, do review nêu, giữ nguyên và chỉ ghi nhận: B3 (và phần vòng lặp của H) không quét lại file đã biết kết quả từ lịch sử hoặc lượt trước, còn quy trình chung thì có thể; khi người dùng nói "không phải file này", code của quy trình chung tự loại file cũ, còn B3 phải tự loại.
  12. `text_flags` không tính câu giới hạn cố định của công cụ `check_activity`, vì câu đó do code viết.
  13. Cổng so trên giá trị chưa làm tròn, sai số cho phép 1e-9. Kết quả chính thức cần đúng một lần chạy cho mỗi (nhánh, ca, seed) và một digest model duy nhất.
