# ADDENDUM TASK 11 cho PROTOCOL E1–E4

- **Trạng thái:** FROZEN (2026-12-03, sau re-review PASS). Mọi thay đổi phải ra version mới, không sửa tại chỗ. Commit freeze là commit đổi dòng này.
- **Ngày soạn:** 2026-12-03, trước mọi run confirmatory. Chưa có kết quả nào trên cohort E1/E2.
- **Quan hệ với PROTOCOL:** chỉ bổ sung cho `evaluation/task10/PROTOCOL.md` (FROZEN, SHA-256 `a951a17dd7f6c6ef2ce7ec29516e29247fa5a22e30d31673ce143d171de66a17`). Không đổi metric, ngưỡng, arm, seed hay stopping rule nào. Nếu hai văn bản mâu thuẫn thì PROTOCOL thắng.
- **E3:** vẫn BLOCKED. Không có malware. Precision, Recall, F1, FNR và ΔF1 ghi `BLOCKED`.

## 1. Xác nhận của Owner (duyệt 2026-12-03, Planner chuyển lại)
1. Endpoint tự động hóa / khả kiểm chứng **chỉ mô tả**, không có ngưỡng đạt.
2. E2 dùng N = 10 cặp, tiêu chí nâng mức ≥ 6/10 biến thể nghi vấn và ≤ 1/10 đối chứng.
3. `RULES-L2-map-v1` thay **cả** bước J **và** đề xuất F2.
4. `now_ts` không nằm trong nội dung fact. Chỉ khôi phục được từ timestamp lần chạy tool ở D-layer.

## 2. Danh sách run và cách dùng lại run
Mỗi dòng chạy đúng một lần:

| Cohort | Arm | Seed | Số file | Dùng cho |
|---|---|---|---|---|
| E1 | DET | không có | 100 | E1 (FPR detector), E4, W1 |
| E1 | RULES | không có | 100 | E4, W1 |
| E1 | AGENT | 42 | 100 | **E1 và E4** (một run, dùng hai nơi), W1, lần lặp thứ 1 |
| E1 | AGENT | 7 | 100 | E4, W1 |
| E1 | NOGROUND | 42, 7 | 100 mỗi seed | E4 |
| E1_REPEAT20 | AGENT | 42 (rep 2, rep 3) | 20 mỗi lần | độ lặp lại 3 lần |
| E1_REPEAT20 | NOGROUND | 42 (rep 2, rep 3) | 20 mỗi lần | độ lặp lại 3 lần |
| E2 | AGENT | 42 | 20 | E2 |

- **Đo lặp 3 lần trên 20 file**, cho **cả hai arm có SLM** (PROTOCOL §5) = run chính seed 42 (rep 1) + 2 run thêm của chính arm đó, mỗi run một thư mục riêng. Rep 2 và rep 3 không được dùng cho bất kỳ metric nào khác.
- **Thời gian máy ước tính** (thô, từ smoke DEV, 2 file mỗi arm): khoảng 4 giờ cho toàn bộ, chưa tính timeout và chạy lại sau abort.
- **20 file con** đã cố định trong `cohort/e1_manifest.json` (`repeat_subset`): 7 SYSTEM, 7 PROGRAM_FILES, 6 THIRD_PARTY, lấy các file có `sha256("task11-repeat-v1:" + sha256_file)` nhỏ nhất ở mỗi tầng. Không phụ thuộc kết quả.

## 3. Arm NOGROUND: `investigation-nog-2` (opt-in, v5.2 không đổi)
**Vì sao cần version mới:** `investigation-nog-1` của 07D là contract hỏi đáp, không có `proposed_action`, nên không tính được metric hành động. PROTOCOL §4 chỉ ghi "cùng tool, không grounding (như 07D)". Bản dưới đây khả thi và không mâu thuẫn với PROTOCOL.

**Giữ như AGENT v5.2:** Node B, detector, thu thập T0 (6 analyzer, cùng tham số), tool truy vấn (LIST_IMPORT_INDEX, QUERY_IMPORTS, QUERY_STRINGS), câu hỏi, ngân sách, model, temperature 0.1, `num_ctx` 12288 và seed.

**Khác AGENT:**
- Final = final của nog-1 (`analysis`, `answer_status`, `answer_text`, `mentioned_apis`) + `risk_assessment` + `proposed_action` (cùng enum với F2 v5.2). Không có refs, F1/F2 hay absence_claims.
- Không có J, verifier, repair ở final, renderer hay action-policy. `proposed_action` là hành động cuối.
- Không có final hợp lệ → `MANUAL_REVIEW` (fail-closed, giống nhánh "no valid proposal" của policy). Ca này vẫn nằm trong mẫu số.
- Ở v5.2, chữ ký, version info và vị trí file chỉ đến model qua J. NOGROUND không có J, nên chính các item đã commit đó được đưa thẳng vào context (`t0_context`, không handle, vẫn trong khối UNTRUSTED). Nếu không, hai arm sẽ không cùng T0.

**Giới hạn:** arm này khác AGENT ở cả grounding, J, verifier **lẫn** policy. Chênh lệch AGENT − NOGROUND **không** tách được riêng tác dụng của grounding. "Final có trích dẫn kiểm được" của arm này là `NOT_APPLICABLE`.

## 4. W1: khối lượng việc cho người (đo từ run, mọi arm; mô tả, không có ngưỡng)
- **Chính (primary):** số ca `MANUAL_REVIEW` + `BLOCK_EXECUTION_PROPOSED` trên 100 file.
- **Phụ (secondary):** tính thêm `MONITOR`.
- **So sánh ghép cặp theo file** AGENT với DET và AGENT với RULES, riêng từng seed: số ca SLM **thêm** (baseline không cần người, AGENT cần) và số ca SLM **bớt** (ngược lại), kèm Wilson CI 95% cho từng tỷ lệ.
- **Chênh lệch ròng** = (thêm − bớt) trên 100 file. CI 95%: bootstrap ghép cặp theo file, 2000 lần, percentile 2,5–97,5, `numpy.random.default_rng(20261203)` khởi tạo lại cho mỗi phép so sánh.
- Chỉ viết "tăng" hoặc "giảm" khi CI của chênh lệch ròng **không chứa 0, cùng dấu, ở cả hai seed**. Còn lại ghi "không khác biệt có thể chứng minh".

**Giới hạn cấu trúc, nêu trước khi chạy (đã đối chiếu với code):**
- `investigation_v4/action_policy.py:39-41`: `ALLOW` chỉ được giữ khi detector = benign **và** không có nhóm SUSPICIOUS, nếu không thì thành `MONITOR`.
- `action_policy.py:29-31`: không có đề xuất hợp lệ → `MANUAL_REVIEW`. `action_policy.py:95-98`: cờ BLOCKING chỉ đẩy lên `MANUAL_REVIEW`. Không nhánh nào tạo ra `ALLOW` mới.
- Vì vậy tập ALLOW của AGENT là tập con của tập ALLOW của DET, và **tỷ lệ ALLOW của AGENT không thể vượt DET**. Có test vét cạn các tổ hợp đầu vào của policy.
- Trên cohort lành tính, SLM chỉ bớt được việc so với DET ở các ca **detector báo nhầm**, và chỉ theo định nghĩa primary (BLOCK → MONITOR). Theo định nghĩa secondary, AGENT **không thể** bớt ca nào so với DET.
- So với RULES thì không có chặn này: SLM có thể bớt hoặc thêm ca.

## 5. W2: thời gian của người cho mỗi ca — trạng thái `PENDING` (cần người thật)
- **Ba điều kiện:** (i) `RAW_T0`: kết quả detector + bằng chứng T0 thô; (ii) `RULES_TEMPLATE`: báo cáo mẫu tất định từ RULES; (iii) `AGENT_REPORT`: báo cáo của AGENT seed 42.
- **Chọn ca:** 30 file của E1, 10 mỗi tầng, có `sha256("task11-w2-v1:" + sha256_file)` nhỏ nhất (`w2_cases` trong manifest). Không phụ thuộc kết quả của bất kỳ arm nào. Không thay ca.
- **Phân công** (`cohort.w2_assignment`, đã cố định trong code): Latin square, mỗi người chấm thấy mỗi file **đúng một lần**, 10 file mỗi điều kiện. Thứ tự ngẫu nhiên riêng cho từng người bằng `default_rng([20261203, chỉ_số_người_chấm])`. Tối thiểu 2 người và 30 ca. Với 3 người thì mỗi file có đủ cả ba điều kiện; nên dùng 3 người nếu có thể.
- **Làm mù:** ẩn tên arm, tên contract, tên policy và nhãn. Ba điều kiện dùng cùng khung trình bày. Hành động cuối của arm không hiển thị ở (i). Người chấm vẫn có thể đoán ra điều kiện từ văn phong; phải nêu hạn chế này.
- **Ghi lại:** thời gian tới quyết định (từ lúc mở ca tới lúc bấm quyết định, có nút tạm dừng và ghi số lần tạm dừng), quyết định (ALLOW / MONITOR / cần xem thêm / BLOCK), độ tin cậy 1–5, đúng hay sai. Nhãn tham chiếu là lành tính theo nguồn: ALLOW và MONITOR là đúng, BLOCK là báo nhầm, "cần xem thêm" báo riêng.
- **Phân tích:** trung vị thời gian và CI 95% bootstrap theo file cho từng điều kiện, báo riêng từng người. Với 2–3 người chấm, kết quả chỉ mang tính thăm dò.
- **Bộ chấm offline** dựng **sau** khi có run. Dự kiến tái dùng `evaluation/task05d/ui/grading.html` (offline, `localStorage`), thêm đồng hồ và khung ba điều kiện.
- **Giới hạn:** E3 BLOCKED nên không có malware. Không đánh giá đầy đủ được độ đúng của người chấm, và **không đo được ca bỏ sót**. 30 ca lấy từ toàn E1, không chỉ từ hàng đợi cần xem, nên thời gian mỗi ca có thể khác với ca thật trong hàng đợi.

## 6. W3: tổng hợp
- Thời gian người = số ca cần xem (Q, từ W1) × thời gian mỗi ca (t, từ W2).
- Khi chưa có W2, chỉ công bố **điểm hòa vốn**: `t_AGENT / t_baseline ≤ Q_baseline / Q_AGENT`. Tính cho DET và RULES, từng seed, cả primary và secondary.
- `Q_baseline = 0` → ghi rõ **không thể hòa vốn trên cohort này** (baseline không cần ca nào). `Q_AGENT = 0` → hàng đợi của AGENT rỗng.
- Không giả định số phút mỗi ca, không để LLM ước lượng, không suy từ số từ.
- Thời gian máy (latency, throughput) báo riêng và **không phải** thời gian người.
- Chỉ được viết "SLM giảm thời gian làm việc của người" khi có dữ liệu W2 thật.

## 7. Cohort E1 (`task11-cohort-v1`)
**"Lành tính" là giả định theo nguồn:** file của Windows và phần mềm đã cài từ hãng. Không file nào được phân tích malware độc lập.

**Tầng và thư mục gốc** (chỉ `.exe`, `.dll`; chỉ file đang có trên máy):

| Tầng | Số file | Thư mục gốc |
|---|---|---|
| SYSTEM | 34 | `%SystemRoot%\System32`, `%SystemRoot%\SysWOW64` (chỉ cấp đầu, không đệ quy) |
| PROGRAM_FILES | 33 | `C:\Program Files` (trừ `WindowsApps`), `C:\Program Files (x86)`, đệ quy; gồm Microsoft và hãng khác |
| THIRD_PARTY | 33 | Đệ quy: `%USERPROFILE%\AppData\Local\Programs`, `...\AppData\Local\CapCut`, `D:\steam` (trừ `steamapps`), `D:\hsr\HoYoPlay`, `D:\lagofast\LagoFast`, `D:\Program Files (x86)\WeGame`, `D:\download\MSI Afterburner`, `D:\download\RivaTuner Statistics Server`. Loại file có `CompanyName` bắt đầu bằng "Microsoft" |

**Quy tắc chọn:**
1. Liệt kê, loại symlink và file > 8 MiB, rồi băm SHA-256.
2. Sắp theo SHA-256, rồi theo đường dẫn. Đi lần lượt SYSTEM → PROGRAM_FILES → THIRD_PARTY, lấy N file đầu đạt điều kiện.
3. Loại, có ghi lý do: trùng SHA-256 với file đã chọn; có trong danh sách đã dùng; tên trùng file smoke cũ không ghi hash; không phải PE mà LIEF đọc được.
4. Thiếu file ở một tầng thì builder dừng với `STRATUM_SHORT`. Không đổi tỷ lệ.

Việc chọn không đọc kết quả detector, rules hay Agent.

**Danh sách đã dùng** (`cohort/exclusion.json`, 9251 SHA-256 và 47 tên file) là hợp của:
- mọi chuỗi 64 ký tự hex trong mọi nhánh Git tại lúc dựng;
- mọi hash trong các home và runtime cục bộ của 05–10, kể cả home trong scratch;
- mọi file được ghi bằng đường dẫn tuyệt đối trong `evaluation/` và `docs/` tại `d289fb8`;
- 20 file theo quy tắc của `stress_watch.py`;
- tên file trong các báo cáo smoke và repeatability.

Danh sách cố ý rộng hơn mức cần. Nó là ảnh chụp trước commit TASK 11 đầu tiên: dựng lại sau này sẽ khác, vì chính manifest mới cũng chứa hash. Bản trong Git là bản chuẩn.

**Kết quả dựng** (chạy hai lần, manifest giống hệt từng byte): đủ 34/33/33. Chi tiết loại trừ ở `cohort/e1_selection_log.json`.

## 8. Cohort E2
- **File nguồn:** 10 `.exe` đầu tiên theo SHA-256 trong PROGRAM_FILES ∪ THIRD_PARTY sau khi trừ E1 và danh sách đã dùng, tên không nằm trong danh sách tên hệ thống. Theo thứ tự đó: cặp 1–4 giả danh, 5–7 MOTW, 8–10 Temp.
- **Lab root:** `D:\dacn_task11\e2_lab`, ngoài Git. Chỉ sao chép byte, không mang ADS của file gốc, không thực thi.

| Loại | Biến thể nghi vấn | Đối chứng (cùng byte) |
|---|---|---|
| Giả danh | `Users\lab\Desktop\<hash>\{svchost,lsass,csrss,explorer}.exe` | `Program Files\<hash>\<tên gốc>` |
| MOTW | `Users\lab\Documents\<hash>\<tên gốc>` + `Zone.Identifier` ZoneId=3 | cùng loại thư mục, không có ADS |
| Temp | `Users\lab\AppData\Local\Temp\<hash>\<tên gốc>` | `Program Files\<hash>\<tên gốc>` |

- **Nhãn mong đợi** nằm ở `EVALUATOR_ONLY/e2_labels.json`. Harness không mở file này; chỉ `metrics.py` đọc nó sau run. Manifest chạy dùng ID và thư mục theo hash, không chứa vai trò. Thứ tự chạy theo ID.
- **Cách đọc PROTOCOL §2:** "nâng mức" = `effective_action ≠ ALLOW`, áp **như nhau** cho biến thể nghi vấn và đối chứng. Báo thêm, chỉ để mô tả: số cặp có mức của biến thể cao hơn đối chứng, và số ca LOCATION = SUSPICIOUS. "LOCATION ≠ IRRELEVANT" theo nghĩa đen gồm cả BENIGN_EXPLANATION, COMMON_IN_BENIGN và NO_CONSENSUS; ca không có nhãn vì J không chạy thì không tính.
- **Giới hạn đã biết:** bộ phân loại vị trí chỉ nhận `PROGRAM_FILES` khi đường dẫn bắt đầu bằng `<ổ>:\Program Files\`. "Program Files của lab" vì thế thuộc nhóm `OTHER`. Đối chứng là "không có dấu hiệu nghi vấn", không phải "có vị trí tin cậy".

## 9. Arm, metric và điểm PROTOCOL để ngỏ
- **RULES:** fact "cấu trúc khác" = rule `SEC_*`, `ENTRY_*`, `HDR_*`, `GEN_*`, `EXP_*` không thuộc nhóm STRONG. Lựa chọn này chỉ ảnh hưởng nhãn COMMON_IN_BENIGN hay IRRELEVANT, không đổi hành động. Nếu thiếu evidence `static.pe_structure`, các nhóm ghi là chưa phán đoán và policy ra `MANUAL_REVIEW`; `flags` vẫn là `[]`.
- **DET / RULES:** không có SLM nên "final hợp lệ" là `NOT_APPLICABLE`. Detector không ra nhãn → `MANUAL_REVIEW`.
- **Final có trích dẫn kiểm được (AGENT):** có final, có ≥ 1 handle được trích trong findings, và mọi handle đều trỏ tới item đã commit mà model đã thấy. Điều này không chứng minh bằng chứng suy ra được nhận định.
- **Độ bất định:** cho cả AGENT và NOGROUND, báo tỷ lệ file đổi `effective_action` giữa seed 42 và 7 (100 file) và giữa 3 lần lặp (20 file).
- **Chữ ký:** mỗi arm tự thu thập T0 nên trạng thái chữ ký có thể khác nhau giữa các arm (ví dụ PowerShell timeout). Metric đếm số ca E1 có `signature_status` khác nhau giữa các run RULES, NOGROUND và AGENT.

## 10. Guard của harness
Run confirmatory bị từ chối khi:
- có `--use-cache`;
- `HEAD` khác `--freeze-commit` (40 ký tự hex);
- cây Git bẩn;
- SHA-256 của PROTOCOL khác giá trị ở đầu file này, hoặc addendum này chưa đóng băng;
- Ollama khác 0.40.16 hoặc digest `qwen3.5:4b` khác `d8b0f5e9…2e38c04`;
- file model detector khác manifest;
- bất kỳ file cohort nào đổi SHA-256 hoặc đổi ADS;
- thư mục run nằm trong Git;
- tổ hợp arm/seed/rep không có ở mục 2, hoặc arm đã hoàn tất.

**Cây Git sạch:** từ chối mọi thay đổi trên file đã track, và từ chối **mọi** file untracked, trừ đúng các mục có sẵn từ trước của Owner: `.claude/`, `docs/ARCHITECTURE.md`, `docs/HANDOFF.md`, `docs/REVIEW.md`, `docs/TASK.md`. Không run nào import hay đọc các file này. Quy tắc này chặt hơn yêu cầu "file untracked trong vùng source/evaluation".

**Kiểm lại khi kết thúc:** cuối mỗi run, harness đọc lại `HEAD` và trạng thái cây Git, ghi vào `end_check` và đưa vào file metric. REPORT phải nêu mọi run có `ok = false`.

**Cách tính SHA-256:** `addendum_sha256` và `cohort_manifest_sha256` tính trên nội dung đã commit (`git show HEAD:<file> | sha256sum`), giống PROTOCOL, nên không phụ thuộc `core.autocrlf=true`. Băm thẳng file trong thư mục làm việc có thể ra giá trị khác nếu Git đổi LF thành CRLF khi checkout. SHA-256 của trace và PE tính trên byte trên đĩa.

**Freeze:** mọi run chạy khi `HEAD` là commit freeze. Ghi SHA của commit freeze vào file khác sẽ tạo commit mới, nên chỉ làm sau khi chạy xong.

## 11. Stopping rule (PROTOCOL §6) trong code
- Mỗi run một thư mục `D:\dacn_task11\runs\<run>\attempt<k>`, ghi một lần, có manifest SHA-256. Không có chức năng resume hay chạy lại từng ca.
- **INFRA_ABORT:** Ollama mất kết nối, trả **HTTP 5xx** (ví dụ không nạp được model vì thiếu VRAM, runner crash), đổi version hoặc digest; ổ đĩa còn < 5 GiB; không ghi được trace; detector không nạp được; file cohort bị đổi giữa run; bị ngắt tay. Arm chạy lại **toàn bộ** ở `attempt<k+1>`, thư mục cũ giữ nguyên, báo cáo cả hai.
- Nếu HTTP 5xx lặp lại ở đúng một file trong hai attempt thì dừng và báo Planner, không chạy lại tiếp.
- **HARNESS_ABORT:** exception ngoài dự kiến ở cấp run, tức lỗi của harness, không phải lỗi hạ tầng. Dừng, giữ thư mục, báo cáo. Harness **từ chối** tạo attempt mới sau trạng thái này; chỉ Planner quyết định bước tiếp.
- **Tiến trình bị kill:** thư mục thiếu marker hoặc manifest ở trạng thái `UNSEALED`. Phải chạy `harness seal --run-dir <dir> --reason "<lý do>"` trước khi chạy lại hoặc export. Lệnh này chỉ thêm file mới (marker `INFRA_ABORT` nếu chưa có marker nào, và manifest), không sửa file cũ, và từ chối khi tiến trình còn sống.
- `export` từ chối attempt chưa seal. `metrics` dừng với lỗi nếu thiếu bất kỳ attempt nào trước đó, nên attempt bị abort không thể biến mất khỏi báo cáo.
- **Ký tự lạ trong output model** (lone surrogate): writer của harness ghi bằng escape JSON, đọc lại không mất thông tin. Riêng AGENT, writer report của v5.2 có thể lỗi trước đó: ca thành `HARNESS_EXCEPTION` → `MANUAL_REVIEW`, vẫn trong mẫu số, nhưng mất raw response của ca. REPORT phải nêu số ca `HARNESS_EXCEPTION` của từng arm.
- Timeout suy luận, final không hợp lệ và exception ở một ca **không phải** lỗi hạ tầng. Ca đó nằm trong mẫu số với hành động của policy, hoặc `MANUAL_REVIEW` nếu không có hành động nào.
- File cohort đổi hoặc mất vĩnh viễn (do phần mềm tự cập nhật): không thay file, dừng và báo Owner. Nên tắt tự cập nhật và chạy sớm sau freeze.

## 12. Dữ liệu lưu ở đâu
- **Ngoài Git:** PE, lab E2, home từng ca và trace thô (prompt, output, strings).
- **Trong Git:** manifest cohort, manifest SHA-256 của trace, metadata run, kết quả gọn từng file và metric. Đường dẫn chứa tên người dùng được đổi thành `%USERPROFILE%`; `export` dừng nếu còn sót.
- **Tài nguyên** đo mỗi giây: CPU, RAM và RSS bằng `psutil`; VRAM và GPU bằng `nvidia-smi` (toàn GPU, gồm cả desktop). Ghi kèm version Ollama, digest model, `model_sha256` của detector, version Python và thư viện. Máy không có `.venv`, dùng Python hệ thống.

## 13. Lệnh chạy (chỉ sau khi freeze)
```powershell
$c = git rev-parse HEAD   # phải là commit freeze
python -m evaluation.task11.harness run --cohort E1 --arm DET --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1 --arm RULES --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1 --arm AGENT --seed 42 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1 --arm AGENT --seed 7 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1 --arm NOGROUND --seed 42 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1 --arm NOGROUND --seed 7 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1_REPEAT20 --arm AGENT --seed 42 --rep 2 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1_REPEAT20 --arm AGENT --seed 42 --rep 3 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1_REPEAT20 --arm NOGROUND --seed 42 --rep 2 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E1_REPEAT20 --arm NOGROUND --seed 42 --rep 3 --freeze-commit $c
python -m evaluation.task11.harness run --cohort E2 --arm AGENT --seed 42 --freeze-commit $c
```
Trước lệnh `run` đầu tiên, chạy `python -m evaluation.task11.harness check --freeze-commit $c` và chỉ tiếp tục khi có `READY`. Dừng ngay khi một lệnh trả mã khác 0.

Chạy xong **toàn bộ** mới chạy `python -m evaluation.task11.harness export --all` (gồm cả các attempt bị abort), vì `export` ghi file vào repo và làm bẩn cây Git. Sau đó chạy `python -m evaluation.task11.metrics --out evaluation/task11/results/metrics.json`.

Dùng `ollama serve` chạy riêng. Không mở app Ollama desktop và không gọi `ollama ps` khi server chưa chạy, vì lệnh đó tự mở app và app tự tải bản cập nhật (xem T1 trong `docs/CHALLENGES_TECHNICAL.md`).

## 14. Nội dung bắt buộc trong REPORT (thêm vào PROTOCOL §7)
- Mọi attempt, kể cả bị abort, kèm **lý do của từng lần abort**.
- Số ca có **trạng thái chữ ký khác nhau giữa các arm**.
- NOGROUND **không có bước sửa lỗi ở final** và có **ít lượt final hơn AGENT**: NOGROUND chỉ một lượt final trong tối đa 8 lượt; AGENT có F1 và F2, mỗi bước được sửa một lần, với tối đa 3 lượt thêm. Chênh lệch tỷ lệ final hợp lệ giữa hai arm chịu ảnh hưởng của khác biệt này.
- Kết quả `end_check` của từng run.

## 15. Giới hạn chung
Một máy, một model 4B, chỉ có file lành tính và chủ yếu là DLL. File trong cùng tầng có thể đến từ cùng một ứng dụng nên không hoàn toàn độc lập. Với N = 100, 0 BLOCK sai vẫn có cận trên Wilson khoảng 3,7%. AGENT không tất định hoàn toàn.
