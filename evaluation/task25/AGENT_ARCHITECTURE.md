# TASK 25: hệ thống còn là "AI Agent" không, và phương án Constrained Agent

- **Loại:** phân tích kiến trúc trên giấy, cùng số liệu có sẵn (`oracle/agent_level.py`). Không triển khai, không chạy model.
- **Phạm vi số liệu:** 60 ca DEV-B do AI viết, `qwen3.5:4b`, phân tích sau khi đã thấy kết quả. Là căn cứ để chọn hướng, không phải kết quả mới.

## 1. Trả lời ngắn
1. **Chỉ chuyển câu nói thành JSON rồi để code làm hết thì không nên gọi là AI Agent.** Gọi đúng là "quy trình có AI hỗ trợ".
2. **Constrained Agent đáp ứng được định nghĩa**, nếu AI thật sự quyết định bước kế tiếp dựa trên kết quả và quyết định đó có thể khác luật mặc định.
3. **Chưa thử phương án tương đương**, nhưng các mảnh chính đã thử và tín hiệu không tốt. Trên bộ tình huống hiện tại, phần AI chọn chiến lược có thể thêm chỉ khoảng 2–3 ca trên 60.
4. Đúng tên đề tài và AI làm tốt hơn luật là **hai chuyện khác nhau**. Phương án này giải quyết được chuyện thứ nhất, chưa có bằng chứng cho chuyện thứ hai.

## 2. Đối chiếu định nghĩa

| Nguồn | Agent là gì | JSON + code | Constrained Agent |
|---|---|---|---|
| [Anthropic](https://www.anthropic.com/engineering/building-effective-agents) | Model tự điều khiển quá trình và việc dùng công cụ; "workflow" là đi theo đường code định sẵn | Workflow, gần kiểu "routing" | Nằm giữa: tự chọn đường đi, nhưng mỗi đoạn là code |
| [OpenAI](https://openai.com/business/guides-and-resources/a-practical-guide-to-building-ai-agents/) | Dùng LLM để điều khiển quy trình và ra quyết định; ứng dụng có LLM mà không để nó điều khiển quy trình thì không phải agent | Không phải agent | Phải, trong giới hạn được cho |

Không có định nghĩa duy nhất được mọi người thừa nhận. Giảng viên có thể dùng định nghĩa khác.

**Sản phẩm hiện tại thì sao?** Theo mã, `investigate` mặc định (Agent v5.2) cho code chạy sẵn mọi công cụ phân tích. AI được chọn đọc tiếp nhóm import nào, dừng lúc nào, nhận định từng nhóm bằng chứng và đề xuất hành động; code quyết định khuyến nghị cuối. Đó là một agent **rất hẹp**, đã có thật, không phụ thuộc chatbox. Các đánh giá trước (TASK 08, 11) không cho thấy nó hơn luật.

**Phép thử chống "agent trên danh nghĩa".** Phải đạt cả ba thì mới nên gọi là agent:
- phần lớn điểm quyết định có từ hai lựa chọn hợp lệ trở lên;
- AI có lúc chọn khác luật mặc định;
- đổi quyết định của AI thì kết quả điều tra đổi theo.

## 3. Phương án: Constrained Agent

**Code giữ:** bản hiểu câu, danh sách file, bằng chứng, điều chưa biết, ngân sách, quyền công cụ (D1–D9), và **mọi tham số**. AI chỉ chọn mã chiến lược hoặc quyết định từ danh sách hợp lệ, kèm mã bằng chứng làm lý do.

| Chiến lược (code thực hiện trọn vẹn) | Dùng khi |
|---|---|
| Tìm theo mô tả | Có ít nhất một điều kiện |
| Nới một điều kiện (thời gian, tên hoặc nơi) | Tìm không ra |
| Tra lịch sử và khu cách ly | File biến mất hoặc từng được quét |
| Quét nhóm ứng viên | Đã có danh sách |
| Kiểm tra đang chạy, tự khởi động | Có file đáng ngờ, hoặc người dùng hỏi |
| Đào sâu một file: chữ ký, import, chuỗi, cấu trúc | Kết quả quét chưa đủ rõ |
| Tìm file liên quan: cùng nguồn, cùng lúc | Đã có file bị cảnh báo |

Sau mỗi chiến lược, AI chọn một trong năm quyết định bạn nêu:

| Quyết định | Code chặn khi |
|---|---|
| Chuyển chiến lược | Lặp lại chiến lược cũ mà trạng thái không đổi |
| Thu thập thêm bằng chứng | Hết ngân sách (đề xuất 4 chiến lược mỗi lượt) |
| Hỏi lại người dùng | Đã hỏi một lần, hoặc không còn điều gì mơ hồ |
| Đề xuất ứng phó | Chưa có kết quả cảnh báo đã quan sát, hoặc người dùng chưa duyệt |
| Kết thúc | Chưa có bằng chứng nào; kết luận về file do code lấy từ kết quả |

AI trả lời hỏng hoặc quá giờ thì dùng luật mặc định, nên hệ thống không kém an toàn hơn bản không có AI.

## 4. So với những gì đã thử

| | Hybrid H (đã thử) | AI tự chọn bước B3 (đã thử) | Constrained Agent |
|---|---|---|---|
| AI được quyết định khi | Quy trình bí: không thấy, lỗi, còn nhiều file | Mọi bước | Sau mỗi chiến lược, kể cả khi thành công |
| Đơn vị chọn | Từng công cụ | Từng công cụ | Cả chiến lược |
| Ai điền tham số | AI | AI | Code |
| Đổi hướng, hỏi lại, kết thúc | Có | Có | Có |
| Chống lặp | Từ chối lệnh trùng | Từ chối lệnh trùng | Loại chiến lược trùng khỏi danh sách |

**Kết luận: không tương đương.** Phần mới là chọn ở mức chiến lược và code điền tham số. Phần **đã thử** là để model 4B quyết định đổi hướng, hỏi lại hay kết thúc sau khi thấy kết quả.

### Số liệu cũ nói gì
**a) Bỏ lỗi tham số có đủ không?** Khi đã có sẵn bản hiểu câu, AI tự chọn bước trượt 85/180 lần:
- 41 lần có tham số tìm kiếm tự thêm. Phương án mới loại được lỗi này.
- 16 lần bị buộc dừng vì lặp. Loại được một phần.
- 28 lần do chính quyết định của AI: kết thúc sai, chọn sai file, kết luận khi chưa đủ bằng chứng. Phương án mới **không** tự sửa được.

Giả định rộng tay: nếu mọi lần sai tham số đều thành đúng, tỉ lệ đạt là 75,6%. Nếu mọi lần buộc dừng cũng thành đúng, là 84,4%, tức **chỉ ngang** quy trình cố định (85,0%). Cách chia này do luật tự động làm. Vài lỗi do bản hiểu câu có sẵn gây ra, và vài lỗi do công cụ thiếu bộ lọc, nên đây là ước lượng thô.

**b) Ở chỗ quy trình bí, AI có gỡ được không?** So từng lượt giữa Hybrid và quy trình cố định:

| Bản hiểu câu | Số lần chuyển cho AI | Sai thành đúng | Đúng thành sai |
|---|---|---|---|
| Có sẵn, 4B | 24 | 2 | 6 |
| AI tự hiểu, 4B | 67 | 10 | 13 |
| AI tự hiểu, 9B | 74 | 10 | 18 |

Một phần "đúng thành sai" chỉ do luật chấm "hỏi tối đa một câu". Dù vậy, không có dấu hiệu lợi ròng.

**c) Còn bao nhiêu chỗ để AI chọn chiến lược tạo khác biệt?** Quy trình cố định đã tự nới thời gian, tìm tên gần đúng và tra lịch sử. Trong 9 ca nó không thể đạt (đánh giá bằng tay):
- 6 ca thiếu bộ lọc hoặc cách kết luận, sửa bằng code: S03-01, S03-02, S03-05, S05-03, S08-06, S09-06.
- 1 ca chọn file gần thời điểm nhất, code cũng làm được: S08-01.
- 2 ca cần hiểu nghĩa sau khi thấy kết quả: S04-03 ("tên toàn là số"), S08-05 (bộ gõ tiếng Việt nhưng file tên UniKey).

Vậy trần thêm của AI chọn chiến lược trên bộ này là **2–3 ca, khoảng 3–5 điểm**. Bộ này gồm việc ngắn, chưa có điều tra nhiều nhánh, nên không trả lời được cho loại việc đó.

### Nghiên cứu ngoài
- [StateFlow](https://arxiv.org/abs/2403.11322): tổ chức tác vụ theo trạng thái cho kết quả cao hơn ReAct 13% (InterCode SQL) và 28% (ALFWorld), chi phí thấp hơn 5 và 3 lần, với GPT-3.5. Ủng hộ việc ràng buộc agent, nhưng không phải model 4B.
- [Agentless](https://arxiv.org/abs/2407.01489): quy trình cố định ba bước, không để LLM chọn hành động kế tiếp, từng đạt kết quả cao nhất trong nhóm mã nguồn mở trên SWE-bench Lite với chi phí thấp. Nhắc rằng agent không mặc nhiên tốt hơn.
- Chưa tìm thấy nghiên cứu nào đo model cỡ 4B chọn chiến lược điều tra mã độc. Hai mục trên đọc qua kết quả tìm kiếm, chưa đọc toàn văn.

## 5. Tính khả thi

| Mặt | Đánh giá |
|---|---|
| Kỹ thuật | Khả thi. Đa số chiến lược ghép từ công cụ đã có; "tìm file liên quan" phải viết mới |
| Tốc độ | Khoảng 1,6 giây mỗi quyết định (trung vị đo ở vòng lặp cũ), tối đa 4–5 quyết định mỗi lượt |
| An toàn | Hẹp hơn bản cũ: AI không viết tham số, không chạm quyền D4/D8 |
| Hơn luật | Rủi ro cao, theo mục 4 |
| Đo được | Cần tình huống mới có nhiều nhánh hợp lệ. DEV-B không dùng được để kết luận |

**Rủi ro lớn nhất:** thiết kế danh sách hợp lệ quá chặt thì AI chỉ còn một lựa chọn, thành agent trên danh nghĩa. Nới quá thì lặp lại lỗi của B3.

## 6. Đề xuất
**Không triển khai ngay.** Nếu Owner muốn đi tiếp, làm theo thứ tự và dừng ở bước nào không đạt:

1. **Bước 0, không cần model:** liệt kê mọi đường đi chiến lược hợp lệ trên một bộ tình huống điều tra nhiều nhánh mới viết, tính kết quả tốt nhất có thể so với luật mặc định. Chênh dưới 10 điểm thì dừng, vì không còn chỗ cho AI tạo khác biệt.
2. **Bước 1, POC nhỏ:** dùng bản hiểu câu có sẵn. So ba cách chọn trên **cùng** chiến lược: luật mặc định, chọn ngẫu nhiên trong danh sách hợp lệ, `qwen3.5:4b`.
   - Đạt khi AI hơn ngẫu nhiên ít nhất 10 điểm, không kém luật, sai mà chắc không quá 10%, và qua phép thử ở mục 2.
   - Hơn ngẫu nhiên nhưng kém luật: AI có ra quyết định thật nhưng không có lợi. Báo cáo như vậy, không đưa vào sản phẩm.
3. **Bước 2:** ghép với phần hiểu câu, sau khi có kết quả HUMAN-60.

Bước 0 và 1 không phụ thuộc HUMAN-60 và không được dùng câu của người thật.

**Nếu dừng ở bước 0 hoặc 1**, đề tài vẫn bảo vệ được một cách trung thực: hệ thống có một agent hẹp chạy thật, bị ràng buộc bởi D1–D9, và nghiên cứu đo được khi nào nên và không nên giao quyền quyết định cho model nhỏ. Không được viết rằng AI Agent phát hiện hay ứng phó tốt hơn luật.

## 7. Câu nên hỏi giảng viên
> "Trong đề tài này, AI Agent có bắt buộc phải tự chọn bước điều tra tiếp theo không? Nếu em để agent chọn trong một tập chiến lược giới hạn, có đo và so với luật, nhưng kết quả không hơn luật, thì có được chấp nhận không?"

## 8. Trạng thái
- Engineering: `NOT_RUN`, chưa có mã của phương án này.
- Research: phân tích trên giấy và trên trace cũ; hiệu quả thật chưa biết.
