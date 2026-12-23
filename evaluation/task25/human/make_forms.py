"""Builds one offline HTML form per participant code. `python make_forms.py <output folder>`"""
import hashlib, html, json, random, sys
from pathlib import Path
from scenarios import S, world, first_files

CODES = [f"P{i}" for i in range(1, 9)]            # odd = set A, even = set B
WD = ("Thứ hai", "Thứ ba", "Thứ tư", "Thứ năm", "Thứ sáu", "Thứ bảy", "Chủ nhật")
RESULT = {"ATTENTION": "có dấu hiệu cần chú ý", "NO_ALERT": "chưa thấy cảnh báo", "UNSUPPORTED": "loại file này chưa kiểm được"}
ACTIONS = [["CHECK", "Xem file có nguy hiểm không"], ["LIST", "Chỉ tìm hoặc hiện danh sách file"], ["QUARANTINE", "Cách ly hoặc xóa file"],
           ["ACTIVITY", "Xem file có đang chạy không"], ["HISTORY", "Hỏi về file đã kiểm tra trước đây hoặc file bị mất"], ["OTHER", "Hỏi điều khác, không giống các việc trên"]]


def stamp(ts):
    return f"{WD[ts.weekday()]} {ts:%d/%m, %H:%M}"


def situation(sid):
    from datetime import datetime
    group, now, story, own, hide, opt = S[sid]
    files, now = world(sid)
    row = lambda f: {"id": "ghost" if f["_ghost"] else f["id"], "mark": {"*": "★", "x": "✕"}.get(f["_mark"], ""), "name": f["name"], "dir": f["dir"],
                     "time": stamp(datetime.fromisoformat(f["created"])), "source": f["source"] or "không rõ",
                     "masked": {k: (f["_partial"] if k == "name" and f["_partial"] else "không nhớ") for k in hide} if f["_mark"] == "*" else {},
                     "gone": f["quarantined"]}
    out = {"id": sid, "now": stamp(now), "story": story, "files": [row(f) for f in files if not f["_ghost"]],
           "ghost": [row(f) for f in files if f["_ghost"]], "chat": None}
    if "first" in opt:
        kind = opt["first"][1]
        out["chat"] = {"list": kind == "LIST", "lines": [f["name"] + ("" if kind == "LIST" else ": " + RESULT[f["scan"]]) for f in first_files(sid, files)],
                       "ids": [f["id"] for f in first_files(sid, files)]}
    return out


PAGE = """<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Khảo sát cách nhắn cho trợ lý kiểm tra file (__CODE__)</title>
<style>
:root{color-scheme:light}body{font:17px/1.55 "Segoe UI",Arial,sans-serif;color:#1c2430;background:#f4f6f8;margin:0}
main{max-width:860px;margin:0 auto;padding:20px 16px 60px}section{background:#fff;border:1px solid #d5dbe2;border-radius:8px;padding:20px;margin:16px 0}
h1{font-size:24px;margin:8px 0}h2{font-size:20px;margin:0 0 8px}.now{color:#4a5665}.story{font-size:19px;font-weight:600;margin:10px 0}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:15px;margin:12px 0}th,td{border-bottom:1px solid #e1e6eb;text-align:left;padding:7px 8px;white-space:nowrap}
tr.star{background:#fff5d6}tr.gone td{color:#7a8594}.q{color:#9a4a00;font-style:italic}.chat{background:#e9f1fb;border-radius:8px;padding:12px 16px;margin:12px 0}
textarea,input[type=text]{font:inherit;width:100%;box-sizing:border-box;padding:10px;border:1px solid #98a4b3;border-radius:6px}label{display:block;margin:7px 0}
button{font:inherit;font-weight:600;padding:10px 20px;border:0;border-radius:6px;background:#1459b3;color:#fff;cursor:pointer;margin:12px 8px 0 0}button:disabled{background:#a9b4c1;cursor:default}
button.alt{background:#fff;color:#1459b3;border:1px solid #1459b3}:focus-visible{outline:3px solid #f0a500;outline-offset:2px}.err{color:#b00020;font-weight:600;min-height:1.5em}.note{color:#4a5665;font-size:15px}
.said{background:#eef2f5;border-left:4px solid #1459b3;padding:10px 14px;white-space:pre-wrap}
</style><main id="app"></main><script>
const CODE="__CODE__",FORM="__FORM__",Q=__DATA__,ACTIONS=__ACTIONS__,KEY="task25-human-"+CODE+"-"+FORM.slice(0,8);
let st={at:-1,step:1,answers:{},begin:null},mem=true;try{st=JSON.parse(localStorage.getItem(KEY))||st}catch(e){mem=false}
const app=document.getElementById("app"),esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])),$=q=>app.querySelector(q);
const save=()=>{try{localStorage.setItem(KEY,JSON.stringify(st))}catch(e){}};let shown=0;
function rows(fs,mask,tick){return fs.map(f=>{const c=k=>mask&&f.masked[k]?'<span class="q">'+esc(f.masked[k])+'</span>':esc(f[k]);
 return `<tr class="${f.mark=="★"?"star":""} ${f.gone?"gone":""}"><td>${tick?`<input type="checkbox" name="t" value="${f.id}" aria-label="${esc(f.name)}"> ${f.mark}`:f.mark}</td><td>${c("name")}</td><td>${f.gone?"không còn thấy":c("dir")}</td><td>${c("time")}</td><td>${c("source")}</td></tr>`}).join("")}
const said=a=>`<p><b>Bạn đã nhắn:</b></p><div class="said">${esc(a.say)}</div>`;
const table=(fs,mask,tick)=>`<div class="wrap"><table><tr><th>${tick?"Chọn":""}</th><th>Tên file</th><th>Thư mục</th><th>Tải lúc</th><th>Tải từ</th></tr>${rows(fs,mask,tick)}</table></div>`;
function intro(){app.innerHTML=`<h1>Bạn sẽ nhắn gì cho trợ lý kiểm tra file?</h1><section>
<p>Hãy tưởng tượng máy tính của bạn có một trợ lý. Bạn nhắn tin cho nó để hỏi về các file trên máy.</p>
<p>Có <b>${Q.length} tình huống</b>, chia làm hai phần, khoảng 15 đến 20 phút. Phần 1: ở mỗi tình huống, bạn xem bảng file rồi <b>gõ tin nhắn đúng như bạn vẫn nhắn hằng ngày</b>. Không có câu đúng hay sai. Viết tắt, không dấu hay sai chính tả đều được.</p>
<p>File có dấu <b>★</b> là file bạn đang nghĩ tới. Trợ lý không nhìn thấy dấu này. Chỗ ghi <span class="q">không nhớ</span> là điều bạn không nhớ.</p>
<p>Các file đều là giả, không có gì để tải về hay mở.</p>
<p class="note">Biểu mẫu chạy trên máy bạn và không tự gửi gì đi. Nó ghi câu trả lời và thời gian làm mỗi tình huống, không hỏi tên bạn. Đừng gõ tên thật, số điện thoại hay mật khẩu.</p>
<label><input type="checkbox" class="ok"> Tôi tự viết, không nhờ AI hay người khác viết hộ.</label>
<label><input type="checkbox" class="ok"> Tôi chưa xem báo cáo hay câu thử của dự án này.</label>
<label><input type="checkbox" class="ok"> Tôi đồng ý cho nhóm đồ án dùng câu trả lời ẩn danh để nghiên cứu.</label>
<button id="go" disabled>Bắt đầu</button></section>`;
const b=[...app.querySelectorAll(".ok")];b.forEach(x=>x.onchange=()=>$("#go").disabled=!b.every(y=>y.checked));
$("#go").onclick=()=>{st.at=0;st.begin=new Date().toISOString();save();draw()}}
function head(q,mask,tick){let s=`<h1>Phần ${st.step==1?1:2}, tình huống ${st.at+1} trên ${Q.length}</h1><section><div class="now">Bây giờ là ${q.now}</div><div class="story">${esc(q.story)}</div>`;
 if(q.chat)s+=`<div class="chat"><b>Trợ lý:</b><ol>${q.chat.lines.map((l,i)=>`<li>${esc(l)}${Q[st.at].files.find(f=>f.id==q.chat.ids[i]).mark=="★"?" ★":""}</li>`).join("")}</ol></div>`;
 if(q.ghost.length&&!tick)s+=`<p>File bạn nghĩ tới:</p>`+table(q.ghost,mask,false)+`<p>Các file thấy trên máy:</p>`;
 if(!(q.chat&&q.chat.list)||tick)s+=table(q.files,mask,tick);return s}
function one(){const q=Q[st.at];shown=Date.now();app.innerHTML=head(q,true,false)+`<label for="say"><b>Bạn nhắn gì cho trợ lý?</b></label><textarea id="say" rows="3" maxlength="400"></textarea>
<p class="note">Sau khi bấm, bạn không sửa lại câu này được.</p><div class="err" role="alert"></div><button id="n">Gửi tin nhắn</button></section>`;
$("#say").focus();$("#n").onclick=()=>{const v=$("#say").value.trim();if(v.length<2){$(".err").textContent="Bạn chưa gõ tin nhắn.";return}
st.answers[q.id]={say:v,say_s:Math.round((Date.now()-shown)/1000)};st.at++;save();draw()}}
function two(){const q=Q[st.at],a=st.answers[q.id];app.innerHTML=head(q,true,false)+said(a)+`<p>Trợ lý có thể hỏi lại bạn. Hãy trả lời theo những gì bạn còn nhớ.</p>
<label for="rt"><b>Nếu trợ lý hỏi “Bạn tải file đó khoảng khi nào?”, bạn trả lời gì?</b> <span class="note">Bỏ trống nếu không nhớ.</span></label><input type="text" id="rt" maxlength="200">
<label for="rw"><b>Nếu trợ lý thấy nhiều file giống nhau và hỏi “Bạn muốn nói file nào?”, bạn trả lời gì?</b> <span class="note">Bỏ trống nếu không biết.</span></label><input type="text" id="rw" maxlength="200">
<button id="n">Tiếp</button></section>`;$("#n").onclick=()=>{Object.assign(a,{reply_time:$("#rt").value.trim(),reply_which:$("#rw").value.trim()});st.step=3;save();draw()}}
function three(){const q=Q[st.at],a=st.answers[q.id];app.innerHTML=head(q,false,true)+`<label><input type="checkbox" name="t" value="none"> Không có file nào trong bảng là file tôi nói tới</label>`+said(a)+`
<p><b>1. Ở bảng trên, hãy chọn (các) file mà tin nhắn này nói tới.</b> Bảng đã hiện đủ tên.</p>
<p><b>2. Lúc nhắn câu đó, bạn muốn trợ lý làm gì?</b></p>${ACTIONS.map(x=>`<label><input type="radio" name="a" value="${x[0]}"> ${x[1]}</label>`).join("")}
<div class="err" role="alert"></div><button id="n">${st.at+1<Q.length?"Tình huống tiếp theo":"Hoàn thành"}</button></section>`;
$("#n").onclick=()=>{const t=[...app.querySelectorAll("[name=t]:checked")].map(x=>x.value),c=$("[name=a]:checked");
if(!t.length||!c){$(".err").textContent=!t.length?"Bạn chưa chọn file ở mục 1.":"Bạn chưa chọn việc ở mục 2.";return}
if(t.includes("none")&&t.length>1){$(".err").textContent="Bạn vừa chọn file, vừa chọn “Không có file nào”. Hãy bỏ một bên.";return}
Object.assign(a,{files:t,action:c.value});st.at++;st.step=2;save();draw()}}
function middle(){app.innerHTML=`<h1>Xong phần 1</h1><section><p>Phần 2 đi lại ${Q.length} tình huống vừa rồi. Với mỗi tin nhắn bạn đã gõ, bạn trả lời vài câu ngắn. Tin nhắn cũ không sửa được nữa.</p><button id="n">Sang phần 2</button></section>`;
$("#n").onclick=()=>{st.at=0;st.step=2;save();draw()}}
function done(){if(!st.end){st.end=new Date().toISOString();save()}const out=JSON.stringify({schema:"task25-human-v1",code:CODE,form:FORM,begin:st.begin,end:st.end,answers:st.answers});
app.innerHTML=`<h1>Bạn đã làm xong, cảm ơn bạn!</h1><section><p><b>Còn một bước:</b> bấm nút dưới đây rồi gửi file <b>ket_qua_${CODE}.json</b> cho người đã nhờ bạn. File thường nằm trong thư mục Downloads.</p>
<button id="d">Tải file kết quả</button><button id="c" class="alt">Sao chép kết quả dạng chữ</button><p class="note" id="m" role="status">Nếu không tải được file, hãy sao chép kết quả dạng chữ và dán vào tin nhắn.</p><textarea id="o" rows="5" readonly aria-label="Kết quả dạng chữ"></textarea></section>`;$("#o").value=out;
$("#d").onclick=()=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([out],{type:"application/json"}));a.download="ket_qua_"+CODE+".json";a.click()};
$("#c").onclick=()=>{$("#o").select();document.execCommand("copy");$("#m").textContent="Đã sao chép."}}
function draw(){scrollTo(0,0);st.at<0?intro():st.at>=Q.length?(st.step==1?middle():done()):st.step==1?one():st.step==2?two():three()}draw();
</script></html>"""


def build(code):
    ids = [s for s in S if s[0] == ("A" if int(code[1:]) % 2 else "B")]
    random.Random("order-" + code).shuffle(ids)
    data = json.dumps([situation(s) for s in ids], ensure_ascii=False).replace("</", "<\\/")
    page = PAGE.replace("__DATA__", data).replace("__ACTIONS__", json.dumps(ACTIONS, ensure_ascii=False)).replace("__CODE__", code)
    form = hashlib.sha256(page.encode()).hexdigest()
    return page.replace("__FORM__", form), form


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    forms = {}
    for c in CODES:
        page, forms[c] = build(c)
        (out / f"bieu_mau_{c}.html").write_text(page, encoding="utf-8", newline="\n")
    (Path(__file__).parent / "forms.json").write_text(json.dumps(forms, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(len(forms), "forms in", out.name)
