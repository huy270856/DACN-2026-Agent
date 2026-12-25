"""One finished question -> plain data for the UI, and the same as text (`file-chat-result-v3`).

Code writes everything except the sentences that passed the check. Nothing here is a verdict: the detector line comes from
the detector, and the advice from the policy.
"""
import difflib
import re

from . import cards as K, check as C, policy_text as POLICY, prompts as P, text as X

VERSION = "file-chat-result-v3"      # v3: "deeper", "gap" (the one line in "unknown" that the SLM wrote), "looked_for" of a step, messages NO_MEMORY and NOTHING_MORE
#                                      v2: "ai_note", "at", "stored_only"; on an alerted file the detector line leads every answer; stop code BY_CODE
MAX_MEANS, MAX_NOT_SEEN, MAX_BASIS, SAME_AS_QUESTION = 2, 3, 6, 0.8
NO_GUARANTEE = "Ứng dụng chỉ đọc file, không chạy file, nên không bảo đảm được file an toàn hay độc hại."
CANNOT = "Chưa trả lời được câu này từ những gì đã đọc trong file."
NOT_WRITTEN = "AI chưa viết được câu trả lời, vì model trên máy này quá chậm hoặc bị lỗi. Dưới đây là những gì công cụ đã đọc được trong file."
NO_MEMORY = "AI chưa viết được câu trả lời, vì máy không đủ bộ nhớ trống. Hãy đóng bớt chương trình đang mở rồi hỏi lại. Dưới đây là những gì công cụ đã đọc được trong file."
NOTHING_MORE = "Đã thử xem kỹ hơn nhưng không tìm thêm được gì mới cho câu này. Câu trả lời ở trên vẫn là những gì AI biết được từ file."
DEFECT = "Có lỗi trong ứng dụng nên chưa trả lời được câu này."
SAME = "Chưa trả lời được câu này: AI phần lớn chỉ lặp lại câu trả lời của một câu hỏi trước."
ASK_BACK = ("AI chưa hiểu rõ câu hỏi. Bạn nói cụ thể hơn giúp: bạn muốn biết file này dùng để làm gì, của ai, có thể làm việc gì "
            "(mạng, file, registry, mật khẩu, bàn phím...), hay có đáng lo không?")
# The detector gives one number and no reason. No product part holds a checked reason of it, so code says that and nobody guesses.
REASON = ("Bộ phát hiện chấm một điểm chung từ rất nhiều đặc điểm của file cùng lúc, nên không có một lý do riêng nào để nêu ra. AI không biết lý do và không đoán. "
          "Bạn có thể hỏi file này có những phần gì, dùng để làm gì; những điều đó là nội dung của file, không phải lý do của bộ phát hiện.")
AI_NOTE = "Phần trả lời dưới đây do AI viết từ nội dung file. Đó không phải kết quả quét và không làm thay đổi cảnh báo ở trên."
STOPPED = {"BY_CODE": "Ứng dụng tự trả lời câu này, không dùng AI.", "ENOUGH": "Đã đủ bằng chứng để trả lời.", "BUDGET_STEPS": "Đã hết số lần xem cho một câu hỏi.", "BUDGET_TIME": "Đã hết thời gian cho một câu hỏi.",
           "NO_TOOL_LEFT": "Không còn công cụ nào dùng được cho file này.", "ANSWERED_WITH_GAP": "AI trả lời dù còn thiếu, sau khi đã được nhắc.", "CANCELLED": "Người dùng đã dừng.",
           "ASK_USER": "Câu hỏi chưa rõ.", "MODEL_ERROR": "Model trên máy này không trả lời được.", "MODEL_NO_MEMORY": "Máy không đủ bộ nhớ trống để chạy AI.", "INTERNAL_ERROR": "Có lỗi trong ứng dụng.", "PUBLISHER_UNVERIFIED": "Dừng tìm vì file chỉ cho biết tên tự khai và tên người ký; không công cụ nào xác minh được ai thật sự phát hành.", "OTHER": "AI cho rằng không còn công cụ nào giúp được.",
           **{k: f"AI dừng vì {v}." for k, v in P.STOP.items()}}
TOOL_VI = {"imports": "Xem các chức năng Windows mà file khai báo", "strings": "Tìm chữ trong file", "structure": "Xem cấu trúc file", "signature": "Kiểm tra chữ ký số", "version": "Đọc phần file tự giới thiệu",
           "deep_code": "Đọc mã bên trong file", "read_function": "Đọc kỹ một phần mã"}
LINK = re.compile(r"^(?:nhưng|tuy nhiên|tuy vậy|vì vậy|vì thế|do đó|do vậy|như vậy|ngoài ra|đồng thời|bên cạnh đó|cụ thể|theo đó|sau đó|mặt khác|hơn nữa|tóm lại)\s*,?\s+", re.I)
DANGLING = re.compile(r"\s*(?:(?:nhưng|và|tuy nhiên|tuy vậy|vì vậy|vì thế|do đó|do vậy|như vậy|ngoài ra|đồng thời|bên cạnh đó|cụ thể|theo đó|sau đó|mặt khác|hơn nữa|tóm lại)\s*,?\s*)?nó\b", re.I)


STEP_TEXT = {"REPEATED": "Đã xem rồi nên không chạy lại.", "STORED_ONLY": "Không chạy công cụ nữa, chỉ đọc kết quả đã lưu.", "CODE_TOOLS_NOT_INSTALLED": "Máy này chưa cài bộ đọc mã.", "TOO_LARGE_FOR_CODE": "Phần đọc mã chỉ hỗ trợ file tối đa 8 MiB.",
             "UNKNOWN_FUNCTION": "Phần mã này chưa xuất hiện trong kết quả nào.", "BAD_VALUE": "Từ tìm không dùng được.", "CANCELLED": "Đã dừng theo yêu cầu.", "UNKNOWN_TOOL": "AI chọn một công cụ không có trong danh sách."}


def step_text(code):
    """Why a step gave nothing, in words of code"""
    return STEP_TEXT.get(code, "Công cụ chưa kịp xong trong thời gian cho phép." if "TIMEOUT" in code else "Công cụ không cho kết quả với file này.")


def detector_line(alerted):
    """The result of the detector in words of code. On an alerted file it also says not to open it, whatever the SLM writes below."""
    return K.detector_card(alerted)["text"] + "." + (f" {POLICY.DO_NOT_OPEN}" if alerted else "")


def looked_for(tool, value):
    """What the SLM searched for, for the user: words between « », kinds of text by their name, no address and no number of a function"""
    if tool not in ("imports", "strings") or not value or X.orders(value):
        return ""
    m = re.search(r"(.*?) ?trang (\d+)$", value)
    words = [K.CATEGORY.get(w.upper()) or X.quote(w, 60) for w in (m.group(1) if m else value).split(", ") if w.strip()]
    return ", ".join(words) + (f"{' (' if words else ''}phần {m.group(2)}{')' if words else ''}" if m else "")


def advice(question, alerted):
    """What code says to a question about what to do, "" for other questions"""
    remove, use = X.ACTION.search(question), X.uses(question)
    if not remove and not use:
        return ""
    if alerted:
        return f"{POLICY.TEXT['ASK_QUARANTINE']} {POLICY.TEXT['MANUAL_REVIEW']}"
    return " ".join([*([POLICY.NO_BASIS] if remove else []), *([POLICY.BEFORE_OPENING] if use else [])])


def judge(sentences, cards, question):
    """Checks every sentence. The first inference that passed stays, later ones go; a sentence after a dropped one may not start with "Nó"."""
    checks, inferred = [C.check(s, cards, question) for s in sentences], False
    for s, c in zip(sentences, checks):
        if s.get("kind") == "INFERENCE" and c["status"] != "DROP" and not C.UNSURE.search(str(s["text"])):
            if inferred:
                c.update(status="DROP", reasons=["SECOND_INFERENCE"], text="")
            inferred = True
    for n in range(1, len(checks)):
        if checks[n]["status"] != "DROP" and checks[n - 1]["status"] == "DROP" and DANGLING.match(str(sentences[n]["text"])):
            checks[n]["text"] = re.sub(r"\bnó\b", lambda m: "file này" if m.start() else "File này", checks[n]["text"], count=1, flags=re.I)
        if checks[n]["status"] != "DROP" and checks[n - 1]["status"] == "DROP":      # "Do đó, ..." of a sentence that the reader never saw
            rest = LINK.sub("", checks[n]["text"])
            checks[n]["text"] = rest[:1].upper() + rest[1:]
    return checks


def gap_text(gap, cards, question):
    """The SLM's short statement of what is missing, shown only when it is plain and claims nothing about the file."""
    gap = X.first_sentence(X.clean(gap).replace("*", ""))
    same = lambda t: " ".join(re.findall(r"\w+", t.lower()))  # noqa: E731
    if not gap or X.technical(gap) or X.orders(gap) or difflib.SequenceMatcher(None, same(gap), same(question), autojunk=False).ratio() >= SAME_AS_QUESTION:       # the question again says nothing
        return ""
    bad = set(C.drops(gap, ["FILE"], cards, question)) - {"ABSENCE"}
    return "" if bad else gap


def _card(i, c):
    return {"id": i, "kind": c["kind"], "text": c["text"], "note": c["note"]}


def build(*, turn_id, question, status, steps, stop, cards, checks, unknown, gap, now, broken, alerted, technical, model, seconds, deeper=False, at="", notice="", context_full=False, stored_only=None, found=()):
    """technical: item id -> {"raw", "evidence_id", "tool"}   found: cards to show when the model could not write an answer"""
    kept = [c for c in checks if c["status"] != "DROP"] if status == "ANSWERED" else []
    cited = list(dict.fromkeys(i for c in kept for i in c["evidence"])) or list(found)
    basis = [i for i in cited if cards[i]["kind"] not in ("DETECTOR", "NOT_SEEN")][:MAX_BASIS]
    misses = sorted((i for i, c in cards.items() if c["kind"] == "NOT_SEEN" and (c["obs"] in now or i in cited)), key=lambda i: cards[i]["obs"] not in now)[:MAX_NOT_SEEN]
    codes = list(dict.fromkeys(u for u in unknown if u in P.UNKNOWN))
    # What code knows for certain about such a question is read first: the detector for "is it malware?", "not known" for "has it done this?"
    # On an alerted file the detector always comes first: no sentence of the SLM can then read as if it took the alert back.
    detector, todo = detector_line(alerted), advice(question, alerted)
    lead = ([detector] if alerted or stop == "BY_CODE" or todo or X.DANGER.search(question) else []) + ([P.UNKNOWN["HAPPENED"]] if X.happened(question) else [])
    open_ = [P.UNKNOWN[u] for u in codes] + ([f"Điều còn thiếu: {gap}"] if gap else [])
    open_ += [f"Có công cụ không cho kết quả với file này ({', '.join(TOOL_VI[t].lower() for t in broken)}), nên câu trả lời có thể thiếu."] if broken else []
    return {
        "version": VERSION, "turn_id": turn_id, "at": at, "question": question, "deeper": deeper, "status": status,
        "answer": [{"text": c["text"], "evidence": c["evidence"], "limits": c["reasons"]} for c in kept],
        "message": "" if kept else notice, "evidence": [_card(i, cards[i]) for i in basis], "means": list(dict.fromkeys(m for i in basis for m in cards[i]["means"]))[:MAX_MEANS],
        "not_seen": [_card(i, cards[i]) for i in misses], "unknown": open_, "gap": gap, "detector": detector, "lead": lead, "ai_note": AI_NOTE if alerted and (kept or gap) else "",
        "advice": todo, "notice": NO_GUARANTEE if todo or X.DANGER.search(question) else "",
        "steps": steps, "stop": {"code": stop, "text": STOPPED.get(stop, STOPPED["OTHER"])},
        "technical": [{"card": i, **technical[x]} for i in [*basis, *misses] for x in cards[i].get("items", ()) if x in technical][:60],
        "context_full": context_full, "stored_only": stored_only or None, "model": model, "seconds": seconds}


def plain_text(r):
    """The result as the user would read it"""
    line = lambda c: f"  - {c['text']}" + (f" ({c['note']})" if c["note"] else "") + "."  # noqa: E731
    out = [*([r["stored_only"]["text"]] if r["stored_only"] else []), *r["lead"], *([r["ai_note"]] if r["ai_note"] else []), " ".join(s["text"] for s in r["answer"]) or r["message"]]
    if r["evidence"]:
        out += ["Căn cứ:", *map(line, r["evidence"]), *(f"  > {m}" for m in r["means"])]
    if r["not_seen"] or r["unknown"]:
        out += ["Chưa biết:", *map(line, r["not_seen"]), *(f"  - {u}" for u in r["unknown"])]
    return "\n".join([*out, *([] if r["detector"] in r["lead"] else [r["detector"]]), *(["Khuyến nghị (theo quy tắc): " + r["advice"]] if r["advice"] else []), *([r["notice"]] if r["notice"] else [])])
