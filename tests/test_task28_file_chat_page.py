"""TASK 28 step C: the page of the file chat. The real functions of webui/js/pages/chat.js run in Node with a small stand-in for
`document` that has no way to parse markup, so text that is not put in as text has nowhere to go."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "webui" / "js" / "pages" / "chat.js"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(not NODE, reason="node needed to run the page's own functions")
HOSTILE = "<img src=x onerror=alert(1)></p><script>steal()</script>"

DOM = """
class Node { constructor(tag) { this.tag = tag; this.attrs = {}; this.children = []; this.on = {}; this.dataset = {};
    this.classList = { add: (c) => { this.attrs.class = `${this.attrs.class || ""} ${c}`; }, toggle: () => true }; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(k, f) { this.on[k] = f; }
  append(...c) { this.children.push(...c.map((x) => (x instanceof Node ? x : { text: String(x) }))); }
  replaceChildren(...c) { this.children = []; this.append(...c); }
  focus() { focused = this; } }
let focused = null;
globalThis.document = { createElement: (t) => new Node(t), createElementNS: (_, t) => new Node(t) };
const flat = (n) => (n.text !== undefined ? n.text : n.children.map(flat).join(""));
const all = (n, out = []) => { if (n.tag) { out.push(n); n.children.forEach((c) => all(c, out)); } return out; };
const C = await import(process.argv[1]);
const input = JSON.parse(process.argv[2]);
"""


def run(code, value=None):
    out = subprocess.run([NODE, "--input-type=module", "-e", DOM + code, PAGE.as_uri(), json.dumps(value)],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout)


def turn(**change):
    card = {"id": "O1.1", "text": f"Trong file có chữ «{HOSTILE}»", "note": "chỉ là chữ trong file", "basis": "OBSERVED"}
    t = {"turn_id": "TURN-1", "question": f"Có {HOSTILE} không?", "deeper": False, "stored_only": None, "lead": [], "ai_note": None, "advice": None,
         "detector": "Bộ phát hiện KHÔNG cảnh báo file này.", "answer": [{"text": f"File có chữ «{HOSTILE}».", "evidence": ["O1.1", "O1.1"]}], "message": None,
         "notice": None, "gap": None, "unknown": [HOSTILE], "evidence": [card], "means": [HOSTILE], "not_seen": [],
         "steps": [{"tool": "strings", "label": "Tìm chữ trong file", "looked_for": f"«{HOSTILE}»", "added": 1, "by_code": False, "value": HOSTILE, "scope": HOSTILE, "message": None},
                   {"tool": "signature", "label": "Xem chữ ký", "looked_for": None, "added": 0, "by_code": True, "value": None, "scope": None, "message": None}],
         "stop": {"code": "ENOUGH", "text": "AI thấy đã đủ."}, "technical": [{"raw": HOSTILE, "evidence_id": "EV-1"}], "model": {"name": "m", "digest": "d"}, "seconds": 3}
    return {**t, **change}


SHOW = """
const t = C.turnView(input.turn, input.alerted, []);
const nodes = all(t);
const cite = nodes.find((n) => n.attrs.class === "cite");
cite?.on.click();
console.log(JSON.stringify({ text: flat(t), tags: [...new Set(nodes.map((n) => n.tag))], cites: nodes.filter((n) => n.attrs.class === "cite").length,
  answer: flat(nodes.find((n) => (n.attrs.class || "").startsWith("chat-answer"))), notices: nodes.filter((n) => (n.attrs.class || "").includes("notice")).map(flat),
  details: nodes.filter((n) => n.tag === "details").map((n) => n.open === true), focused: focused?.tag || null }));
"""


@needs_node
def test_text_from_the_file_and_the_ai_is_only_text():
    got = run(SHOW, {"turn": turn(), "alerted": False})
    assert got["text"].count(HOSTILE) >= 9
    assert not {"img", "script"} & set(got["tags"])


@needs_node
def test_the_answer_comes_first_with_its_mark_and_the_rest_is_folded():
    got = run(SHOW, {"turn": turn(), "alerted": False})
    assert got["answer"].startswith("AI viết") and got["cites"] == 1                    # one number per card
    assert got["details"] == [True, False, False, False] and got["focused"] == "li"      # only the basis, opened by its number
    assert got["text"].index("AI viết") < got["text"].index("Bộ phát hiện")
    assert "(AI chọn bước này)" in got["text"] and "(ứng dụng chọn bước này)" in got["text"]


@needs_node
def test_a_message_of_the_application_is_not_marked_as_written_by_the_ai():
    got = run(SHOW, {"turn": turn(answer=[], message="AI chưa trả lời được câu này."), "alerted": False})
    assert "AI viết" not in got["text"] and got["answer"] == "Ứng dụng viếtAI chưa trả lời được câu này."


@needs_node
def test_on_an_alerted_file_the_detector_speaks_before_the_ai():
    line, note = "Bộ phát hiện CẢNH BÁO file này.", "Phần dưới do AI viết, không đổi cảnh báo."
    got = run(SHOW, {"turn": turn(lead=[line], detector=line, ai_note=note), "alerted": True})
    text = got["text"]
    assert got["notices"] == [line] and text.count(line) == 1
    assert text.index(line) < text.index(note) < text.index(got["answer"])


@needs_node
def test_a_gap_named_by_the_ai_keeps_its_mark():
    got = run(SHOW, {"turn": turn(gap="nó gửi gì đi", unknown=["Điều còn thiếu: nó gửi gì đi", "Chưa chạy file."]), "alerted": False})
    assert "nó gửi gì đi AI viết" in got["text"] and "Chưa chạy file. AI viết" not in got["text"]


@needs_node
def test_suggested_questions_are_few_new_and_start_with_safety_on_an_alerted_file():
    got = run("console.log(JSON.stringify([C.nextQuestions([], false), C.nextQuestions([], true), C.nextQuestions(input, false)]));", ["  file này DÙNG để làm gì "])
    assert [len(g) for g in got] == [3, 3, 3]
    assert got[0][0] == "File này dùng để làm gì?" and got[1][0] == "File này có an toàn không?" and got[0][0] not in got[2]


@needs_node
def test_progress_tells_only_what_really_happens():
    jobs = [{"state": "RUNNING", "steps": []}, {"state": "RUNNING", "steps": [{"tool": "strings", "state": "RUNNING"}]},
            {"state": "RUNNING", "steps": [{"tool": "strings", "state": "DONE"}]}, {"state": "RUNNING", "steps": [{"tool": None, "state": "RUNNING"}]},
            {"state": "STOPPING", "steps": []}]
    got = run("console.log(JSON.stringify([...input.map(C.progressLine), C.elapsed(5400), C.elapsed(125000), C.elapsed(-5)]));", jobs)
    assert got == ["AI đang đọc câu hỏi và chọn việc cần xem", "Đang xem file", "AI đang đọc kết quả và chọn việc tiếp theo", "AI đang viết câu trả lời",
                   "Đang dừng câu hỏi", "5 giây", "2 phút 5 giây", "0 giây"]


@needs_node
def test_quotes_of_the_file_are_told_apart():
    assert run('console.log(JSON.stringify([C.parts("a «b» c"), C.parts("x « y")]));') == [["a ", {"quote": "b"}, " c"], ["x « y"]]


def test_the_page_has_one_panel_and_no_button_that_acts_on_the_file():
    js, detail = PAGE.read_text(encoding="utf-8"), (PAGE.parent / "detail.js").read_text(encoding="utf-8")
    assert "chat ??= chatPanel(id)" in detail and "chat?.stop()" in detail
    imported = re.search(r"import \{([^}]*)\} from \"\.\./api\.js\"", js).group(1).split(",")
    assert {i.strip() for i in imported} == {"askChat", "cancelChat", "deeperChat", "getChat", "getChatSetting", "rateChat", "retryChatCode", "setChatSetting"}
    assert not re.search(r"quarantine|restore|/delete", js) and "innerHTML" not in js
