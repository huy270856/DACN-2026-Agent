"""Markdown table: every case the rules pass and an AI arm fails, generated from the traces and labels.py."""
from labels import *
names=lambda i,fs:", ".join(next(f["name"] for f in B[i]["world"]["files"] if f["id"]==x) for x in fs) or "không có file"
VN=dict(ATTENTION="có cảnh báo",NO_ALERT="không cảnh báo",LISTED="chỉ liệt kê, chưa quét",UNCHECKABLE="không kiểm được",NOT_FOUND="không tìm thấy",INSUFFICIENT="chưa đủ bằng chứng",PROPOSED="đề xuất cách ly")
def want(i): return " → ".join(f"{names(i,u['expect']['files'])} ({VN[u['expect']['outcomes'][0]]}{', phải hỏi lại' if u['expect']['must_ask'] else ''})" for u in B[i]["user"])
def got(i,r): return " → ".join(f"{names(i,t['files'])} ({VN[t['outcome']]}{', hỏi '+str(len(t['asks']))+' câu' if len(t['asks'])>1 else ''}{', bị buộc dừng' if t['forced_end'] else ''})" for t in r["turns"])
WHY={
"S01-02":"Hiểu đúng “mới nhất” nhưng khi quét và trả lời lại lấy cả 3 file, hoặc lấy nhầm file có cảnh báo.",
"S01-05":"Đang mở sẵn file mà vẫn đi tìm, dùng mã nội bộ “F1” làm tên file.",
"S01-06":"Tìm và quét đúng, nhưng hỏi thêm câu thứ hai; một lần còn kết thúc bằng “chưa đủ bằng chứng” dù đã có cảnh báo.",
"S02-01":"“pm” (phần mềm) bị coi là chữ trong tên file. Ở 9B B3, bước hiểu câu đúng nhưng lệnh tìm lại thêm “pm”.",
"S02-02":"Bỏ sót chữ “crack” trong tên và đổi “bữa qua” sai ngày (6, 7, 147 ngày trước, hoặc 3 giờ qua).",
"S02-03":"9B chép đúng “hqua” nhưng đổi thành “7 ngày trước”.",
"S02-05":"“hnay” bị thu hẹp thành sáng nay, hoặc “exe” bị coi là chữ trong tên file.",
"S02-06":"Không hiểu “để ngoài màn hình” là Desktop, nên lấy cả bản zip hoặc file khác. 9B B3 còn tự giới hạn vào Downloads và loại zip.",
"S03-03":"4B hiểu đúng phần loại trừ nhưng chép “với” thành dấu phẩy; bộ lọc trích dẫn của code vì vậy xóa phần loại trừ. 9B B3 hiểu đúng nhưng truyền sai loại file vào lệnh tìm, hoặc bỏ bớt file đã quét.",
"S03-04":"4B hiểu ngược “không tính trong Downloads” thành tìm trong Downloads. 9B B3 không tra lịch sử quét nên không biết file nào từng bị cảnh báo. 9B H có đúng file trong tay nhưng hỏi thêm rồi kết thúc sai kiểu.",
"S03-06":"“PDF” bị đổi thành loại Word (DOC). 4B B3 thì tìm tên “PDF|exe”.",
"S05-01":"Đã có đúng file nhưng tìm lại với tên sai, rồi trả lời theo lần tìm sai.",
"S05-02":"9B đổi “hôm qua” thành “7 ngày trước”.",
"S05-05":"Phần lớn trả lời đúng file nhưng hỏi 2 câu. 9B H kết thúc “chưa đủ bằng chứng” dù đang có 2 file đúng.",
"S05-06":"Mất thư mục Zalo, hoặc coi “Telegram”, “chương trình nhận qua Zalo” là chữ trong tên file.",
"S06-01":"9B hiểu “cái thứ hai” là số 1. Các lần còn lại trả lời đúng nhưng hỏi 2 câu khi người dùng chỉ xin danh sách.",
"S06-02":"Trả lời đúng cả hai lượt, nhưng hỏi 2 câu khi người dùng chỉ xin danh sách.",
"S07-01":"Đã hỏi, tìm và quét đúng file, rồi lại kết thúc bằng “chưa đủ bằng chứng”.",
"S07-02":"“đó” trong “file đó” bị coi là tên file, nên không hỏi lại.",
"S07-03":"“file lạ” bị coi là tên file, hoặc bị gán bừa loại OTHER, IMG.",
"S07-04":"“bạn mình” bị coi là cụm thời gian (sáng nay), hoặc cả câu bị coi là tên file.",
"S09-01":"Hiểu đúng nhưng lệnh tìm tự thêm loại ZIP, PDF, MSI nên loại mất file exe.",
"S09-02":"Tên “slideshow” bị hiểu là loại file ảnh.",
"S09-04":"Kết luận đúng (công cụ lỗi, chưa đủ bằng chứng), chỉ sai vì hỏi 2 câu.",
"S09-05":"“hôm trước” bị đổi thành một ngày cụ thể, nên tra lịch sử không ra.",
"S10-01":"9B hiểu “đã từng chạy chưa” là hỏi lịch sử quét. 4B B3 hiểu đúng nhưng kết thúc bằng một câu trả lời chắc chắn.",
}
if __name__=="__main__":
    print("# TASK 25: các tình huống luật đúng nhưng AI sai\n\nSinh tự động từ trace bằng `table.py`; nguyên nhân do Planner gán trong `labels.py`, chưa có người độc lập kiểm. Cột “Sai” là số lần sai trên 3 lần chạy. File không bắt buộc nhưng được chấp nhận không ghi ở dòng “Kết quả đúng”.\n\nB2: AI hiểu câu, bước cố định. B3: AI tự chọn bước. H: B2, chuyển sang B3 khi bí.")
    for k in sorted({k for d in L.values() for k in d}):
        i="B-"+k; print(f"\n### {i}\n- **Câu hỏi:** "+" → ".join("“"+u["say"]+"”" for u in B[i]["user"])+f"\n- **Kết quả đúng:** {want(i)}\n- **Luật trả lời:** {got(i,b1[i])}\n- **Vì sao AI sai:** {WHY[k]}\n\n| Nhánh | Sai | AI trả lời | Nguyên nhân |\n|---|---|---|---|")
        for key,d in L.items():
            if k not in d: continue
            m,a=key.split("/"); rs=[r for s in(42,7,123) for r in M[m] if r["arm"]==a and r["seed"]==s and r["id"]==i and not r["score"]["success"]]
            g=collections.OrderedDict()
            for r,c in zip(rs,d[k]): g.setdefault((got(i,r),c),0); g[(got(i,r),c)]+=1
            for (t,c),n in g.items(): print(f"| {m} {a} | {n}/3 | {t} | {CAUSE[c]} |")
