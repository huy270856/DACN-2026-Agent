# Plan định hướng sau TASK 08: Agent điều tra dựa trên bằng chứng ngữ nghĩa

Trạng thái: APPROVED (Owner, 2026-11-29). Planner.

## Context
- TASK 08 cho kết quả âm: AGENT không hơn RULES. Nhưng tự phản biện cho thấy nguyên nhân chính là **cách đặt bài toán**: bắt SLM bắt lỗi LightGBM trên chính feature EMBER mà LightGBM đã học, strings chỉ là số đếm, và không có phản chứng.
- Bằng chứng ủng hộ hướng mới: chất lượng bằng chứng chính là đòn bẩy. Ở 05C, Agent không có fact và có 0 CONFLICTS ở FN. Ở 08, có fact thì FN lên 5–6/10.
- Owner xác nhận (2026-11-29):
  - Yêu cầu của thầy là SLM (không phải LLM) giúp **giảm thời gian làm việc của con người**. Mức tối thiểu do thầy đặt, mức tối đa tự phát huy.
  - Chấp nhận công cụ phân tích tĩnh local (capa, kiểm chữ ký qua Windows API).
  - Thời gian còn ≥ 1 tháng; ưu tiên core + nhanh; chức năng ngoài MVP chỉ ghi nhận, không làm sâu.
  - Phần cứng: i5-14400F, 32 GB RAM, RTX 3070 8 GB. Đủ cho SLM ≤ 4B, chạy tuần tự.
- 09A-fix (CLI `--agent-mode v4.3`, rules v1.2) đã xong. Đó là bản fix, **không phải** TASK 09.

## Giấy xác nhận SOREL: kết quả kiểm tra (đã xác minh)
| Nguồn ràng buộc | Thực tế |
|---|---|
| Nhà cung cấp (Sophos/ReversingLabs) | Bucket S3 **public**, README ghi rõ "no credentials are required". Không đăng ký, không cần duyệt. Có file *Terms and Conditions of Use* (PDF; Planner chưa đọc được vì lỗi 503, **Owner cần tự đọc**). Code theo Apache-2.0; yêu cầu trích dẫn paper. Binary đã disarm: `OptionalHeader.Subsystem` và `FileHeader.Machine` = 0, nén zlib. Tổng khoảng 8 TB |
| Nhà trường hoặc giảng viên | Owner cho biết không có yêu cầu nào |
| Do chính dự án tự đặt | (1) Dòng gốc ở CLAUDE.md §4: "BLOCKED until authorized samples are formally provided", có từ trước. (2) Điều kiện "xác nhận của giảng viên" **do Planner đề xuất** lúc 2026-11-28 00:40; Owner duyệt và Planner ghi vào §4. Đây là biện pháp an toàn tự đặt, không phải yêu cầu bắt buộc từ bên ngoài |

**Đề xuất xử lý:**
- Bỏ điều kiện "xác nhận của giảng viên". Thay bằng một ghi chú do **Owner** tự viết: `docs/MALWARE_DATA_AUTHORIZATION.md`, ghi:
  - nguồn SOREL-20M, ngày tải, Owner đã đọc Terms;
  - nơi lưu ngoài repo, phạm vi exclusion của Defender;
  - quy tắc xử lý: không khôi phục header, không chạy file, chỉ đọc tĩnh, giải nén trong bộ nhớ hoặc trong thư mục riêng;
  - không commit binary, không commit IOC thô.
- Owner tự sửa §4 của CLAUDE.md (session đã bị classifier chặn khi tự sửa chính sách).
- Báo thầy chỉ để thông tin; nên ghi trong báo cáo đồ án.
- Lấy **tập con** (khoảng 200–300 SHA): chọn theo metadata (họ malware, năm), tải từng file. Owner tải; Planner/dev chỉ chuẩn bị danh sách SHA và checklist nếu Owner muốn.
- Lưu ý: **repo là PUBLIC**. Trace có strings của malware (URL, domain C2) phải để trong runtime gitignored, hoặc redact trước khi commit.

## Định hướng: TASK 09 "Agent điều tra dựa trên bằng chứng ngữ nghĩa"
Giả thuyết nghiên cứu, đăng ký trước: **giá trị của SLM so với rule tăng theo độ giàu ngữ nghĩa của bằng chứng.** Kết quả âm hay dương đều dùng được.

Phân quyền:
- Verdict: LightGBM (không đổi nhãn).
- Điều tra, phán đoán từng bằng chứng, đánh giá rủi ro, **đề xuất hành động**: SLM.
- Guard và tổng hợp tất định: trusted code.
- Cách ly: người dùng duyệt qua D8, rồi D5 thực thi.

### 09B: Tầng bằng chứng L2 (trusted, read-only, qua D4 allowlist; mỗi tool có schema D0 và version)
1. `static.pe_strings` v0.1:
   - trích ASCII/UTF-16 thật;
   - phân loại tất định: URL, IP, domain, đường dẫn, registry (Run key), lệnh/PowerShell, base64 dài;
   - mỗi mục có handle `S#`, đánh dấu `UNTRUSTED_CONTENT`, giới hạn số lượng và độ dài.
2. `static.signature` v0.1: Authenticode nhúng và **catalog**. Trả status, signer, issuer. Đây là phản chứng chính. Dùng lại `signature_status()` ở `evaluation/task05d/sample_discovery.py:60` (PowerShell `Get-AuthenticodeSignature`, read-only), chuyển thành adapter.
3. `static.version_info` v0.1: CompanyName, ProductName, OriginalFilename, đọc qua LIEF resources.
4. `context.file_location` v0.1 (Node B sở hữu):
   - nhóm vị trí (System32, Program Files, thư mục user/Downloads/Temp);
   - Mark-of-the-Web (đọc ADS `Zone.Identifier`);
   - tên giống binary hệ thống nhưng nằm ngoài thư mục hệ thống.
5. capa (P2, tùy chọn): capability theo rule công khai, có timeout. Chỉ làm sau MVP nếu thời gian cho phép.

Fact cấu trúc dùng lại `investigation_v4/structure_rules.py` (v1.2). Tool mới đi theo mẫu của `investigation_v4/structure_tool.py`.

### 09C: Agent contract `investigation-v5.0` (mỗi lần gọi một ràng buộc, theo bài học A1/A5)
- **J (phán đoán nhỏ):** mỗi nhóm bằng chứng nhận một nhãn enum `SUSPICIOUS | BENIGN_EXPLANATION | IRRELEVANT`, có refs. Chạy k=3 lần, lấy đa số. Báo cáo cả độ bất đồng.
- **F1/F2:** dùng lại v4.3 (`investigation_v4/contract.py`, `renderer.py`). F2 thêm `risk_assessment` {LOW, MEDIUM, HIGH} và `proposed_action` {ALLOW, MONITOR, MANUAL_REVIEW, QUARANTINE_PROPOSED}.
- **Policy tất định (trusted, có version):** đầu vào là nhãn detector, kết quả J đã đồng thuận và các guard. Ví dụ guard:
  - QUARANTINE_PROPOSED cần ≥ 2 phán đoán SUSPICIOUS đã đồng thuận và có grounding;
  - chữ ký hợp lệ từ publisher tin cậy thì hạ mức đề xuất.

  Kết quả là `effective_recommendation`, chưa thực thi.

### 09D: Cách ly qua D8 (cần Owner tự thêm ngoại lệ quarantine vào CLAUDE.md §4; việc này vẫn còn chờ)
- Dùng lại `orchestrator/trust.py` `ApprovalService` (`create_request`, `record_decision`, `authorize_response`) và luồng REQUIRE_APPROVAL của D1.
- Thao tác: chuyển file vào thư mục quarantine, khóa ACL, ghi log, có `restore`. Không chạy file, không xóa file.

### 09E: CLI sản phẩm (MVP)
- `python -m dacn scan --file <PE>`: verdict, bằng chứng, nhận định của Agent, đề xuất, hỏi người dùng có duyệt cách ly không.
- `--dir <folder>`: triage, Agent xếp hạng rủi ro và in bảng tóm tắt. Đây là phần giảm thời gian cho người dùng.
- `quarantine list|restore`.

UI (09F) làm sau MVP, mức tối thiểu.

### 10: Đánh giá (đăng ký trước; cohort mới; DEV và confirmatory tách riêng)
- E1: PE lành tính mới, n khoảng 100 (System32, Program Files, ứng dụng phổ biến). Arm L1 so với L2, mỗi mức có RULES và AGENT.
- E2: bài test ngữ cảnh dựng từ file lành tính (giả danh tên, có MOTW, nằm trong Temp). An toàn, không cần malware.
- E3: tập con SOREL raw đã disarm, n khoảng 100–200, sau khi có ghi chú của Owner.
- E4: metric giảm thời gian: tỷ lệ file được triage tự động kèm đề xuất có grounding, thời gian mỗi file, độ đúng của đề xuất so với nhãn.
- Phụ (nếu kịp): ablation SLM khác ≤ 4B, chạy tuần tự trên 8 GB (Phi-4-mini 3.8B, Gemma 3 4B). Chỉ thêm vào allowlist khi Owner duyệt và tự pull.

## Thứ tự làm (core + nhanh)
0. Owner: đọc Terms của SOREL; viết `MALWARE_DATA_AUTHORIZATION.md`; sửa §4 (SOREL và quarantine). Làm song song với các bước khác.
1. 09B tool 1–4, có test. Smoke trên khoảng 5 PE lành tính.
2. 09C v5.0, có test với MOCK. Smoke Qwen thật.
3. 09D, 09E (MVP CLI).
4. E1 + E2, rồi E3. Tiếp theo là REPORT và CHALLENGES.
5. Ghi nhận, không làm sâu: capa, UI đầy đủ, script malware, fine-tune.

Quy trình giữ như cũ:
- dev implement; review 1 vòng, chỉ chặn High/Critical;
- Owner chạy eval live bằng script `-FreezeCommit`;
- commit local `[TASK 09x]`, push khi xong cả TASK 09, không merge.

## Verification
- Unit test cho mỗi tool và adapter: schema D0, fail-closed, giới hạn strings, D4 deny với tool lạ.
- Test policy tất định: bảng chân trị guard.
- Test D8: không duyệt thì không cách ly; restore đúng hash; có audit log.
- Regression `python -m pytest -q` xanh.
- Metrics 08 trên frozen vẫn IDENTICAL.
- DEV smoke CLI live trên PE lành tính.
- Demo end-to-end: `scan --file`, đề xuất, duyệt D8, quarantine, restore.
- Eval E1–E3 theo protocol đã freeze. Engineering và Research báo riêng.

## Push đang chờ (tách khỏi plan)
- TASK 08 (d61ba32) và 09A-fix (247334e): Owner quyết thời điểm push, không merge.
- Sau khi push 08, xóa tag `backup/task08-pre-rewrite`.

Ghi chú đổi nhãn (Planner, 2026-11-29): phần tool bằng chứng là TASK 09A.1 (các commit cũ mang nhãn [TASK 09B]); phần Agent v5 là TASK 09A.2 (các commit cũ mang nhãn [TASK 09C]). Commit cũ giữ nguyên. Lý do: trên origin đã có feat/task09b-execution-prevention và feat/task09c-file-process-monitoring.
