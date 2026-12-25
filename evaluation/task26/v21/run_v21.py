"""TASK 26 v2.1, last POC round: the Agent with 4B and with 9B on the same 24 new questions, answers graded on layer 1 only.

    python evaluation/task26/v21/run_v21.py lock | run | adapt | table | sheet
"""
import hashlib
import json
from pathlib import Path
import random
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import chat as C  # noqa: E402

HOME = C.ROOT / "dacn_data" / "task26_v21" / "run"
QUESTIONS, LOCK, OUT, ADAPT = HERE / "questions.json", HERE / "LOCK.json", HOME / "results.json", HOME / "adaptation.json"
ARMS = ("4B", "9B")
CODE = ("chat.py", "facts.py", "api_table.py", "policy_text.py", "tools/strings_adapter.py", "tools/code_adapter.py", "tools/poc_tools.py",
        "v21/run_v21.py", "v21/score.py", "v21/PROTOCOL.md", "v21/questions.json")
QUESTIONS_SHA = "4e122b1cb3a17b16840b6d6c964a4632d643936483d195b5a7853a12383376b3"        # from PROTOCOL.md, f783734


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load():
    if sha(QUESTIONS) != QUESTIONS_SHA:
        sys.exit("not the locked questions")
    q = json.loads(QUESTIONS.read_text(encoding="utf-8"))
    for f in q["files"]:
        if sha(f["path"]) != f["sha256"]:
            sys.exit(f"{f['id']}: a different file")
    return q


def lock_data():
    load()
    return {"version": C.VERSION, "models": C.MODELS, "seed": 42, "sha256": {n: sha(HERE.parent / n) for n in CODE}}


def check():
    if json.loads(LOCK.read_text(encoding="utf-8")) != json.loads(json.dumps(lock_data())):
        sys.exit("LOCK differs")


def warm(model):
    """Load the model before the clock starts."""
    C.MODEL, C.DIGEST = C.MODELS[model]
    C.local_ollama_json(C.AgentConfig().ollama_host, "/api/chat", timeout=240, data={
        "model": C.MODEL, "stream": False, "think": False, "messages": [{"role": "user", "content": "ok"}], "options": {"num_ctx": C.NUM_CTX, "num_predict": 1}})


def session(home, f, name, tamper=None):
    return C.Chat(C.CaseFile(HOME / "homes" / home, f["path"]), HOME / "chats" / f"{name}.jsonl", say=lambda *_: None, tamper=tamper)


def one(chat, arm, f, q, **extra):
    t0 = time.monotonic()
    try:
        rec = chat.ask(q["question"])
        shown = chat.brief(rec)
    except Exception as exc:                                      # counted as a failed question, never dropped
        rec, shown = {"question": q["question"], "steps": [], "end": f"ERROR {type(exc).__name__}: {str(exc)[:200]}", "answer": None,
                      "analyzer_runs": [], "model_s": None, "total_s": round(time.monotonic() - t0, 2)}, ""
    lines = lambda a: {i: chat.lines[i] for x in (a or {}).get("items", []) for i in x["ids"]}  # noqa: E731
    back = rec.get("return")
    if back:
        back["before_lines"] = lines(back["before"])
    a = rec.get("answer") or {}
    print(arm, q["id"], rec["end"], rec["total_s"], [f"{'+' * bool(s.get('extra'))}{s.get('action')}({str(s.get('value', ''))[:25]})" for s in rec["steps"] if s.get("action") != "answer"],
          a.get("enough"), (a.get("direct") or {}).get("kind"), "RETURN " + back["kept"] if back else "", flush=True)
    return {"arm": arm, "file": f["id"], "id": q["id"], **rec, "raw_lines": lines(a), "shown": shown, **extra}


def save(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rows, ensure_ascii=False, indent=1, default=str), encoding="utf-8")


def run():
    check()
    if OUT.exists():
        sys.exit("results exist: the locked run is done once")
    rows, q = [], load()
    for arm in ARMS:
        warm(arm)
        for f in q["files"]:
            t0 = time.monotonic()
            chat = session(arm, f, f"{arm}-{f['id']}")
            opened = round(time.monotonic() - t0, 2)
            for n, item in enumerate(f["questions"]):
                rows.append(one(chat, arm, f, item, opened_s=opened if n == 0 else 0))
                save(OUT, rows)


CHANGES = {"EMPTY": lambda lines, scope: ([], "Đã tìm, khớp 0."), "FAILED": lambda lines, scope: (None, "Công cụ không chạy được: FAILED ANALYZER_ERROR")}


def adapt():
    """The same question with the real and with a changed result of one tool, each in a new session (with its earlier questions)."""
    check()
    if ADAPT.exists():
        sys.exit("adaptation results exist")
    rows, q = [], load()
    for arm in ARMS:
        warm(arm)
        for c in q["adaptation"]:
            f = next(x for x in q["files"] if any(i["id"] == c["id"] for i in x["questions"]))
            at = first = next(n for n, i in enumerate(f["questions"]) if i["id"] == c["id"])
            while f["questions"][first]["follow_up"]:
                first -= 1
            for kind, tamper in (("REAL", None), ("CHANGED", {c["tool"]: CHANGES[c["change"]]})):
                chat = session(f"adapt-{arm}", f, f"adapt-{arm}-{c['id']}-{kind}", tamper)
                for item in f["questions"][first:at + 1]:
                    row = one(chat, arm, f, item, kind=kind, tool=c["tool"], change=c["change"], expect=c["expect"])
                rows.append(row)
                save(ADAPT, rows)


def table():
    q = {i["id"]: i for f in load()["files"] for i in f["questions"]}
    rows = json.loads(OUT.read_text(encoding="utf-8"))
    for arm in ARMS:
        qs, seen, need, key, keyed = [r for r in rows if r["arm"] == arm], {}, 0, 0, 0
        for r in qs:
            s, i = seen.setdefault(r["file"], set()), q[r["id"]]
            s |= {x["observation"]["tool"] for x in r["steps"] if x.get("observation")}
            need += not i["needs_one_of"] or bool(s & set(i["needs_one_of"]))
            if i["key_evidence"]:
                keyed += 1
                text = " ".join(r["raw_lines"].values()).lower()
                key += any(k.lower() in text for k in i["key_evidence"])
        gh = [x["seconds"] for r in qs for x in r["analyzer_runs"] if x["tool_id"] == C.PT.CODE]
        per, back = sorted(r["total_s"] or 0 for r in qs), [r for r in qs if r.get("return")]
        print({"model": arm, "câu": len(qs), "tự kết thúc": sum(r["end"] == "ANSWERED" for r in qs), "đủ công cụ": need, "chọn đúng bằng chứng khóa": f"{key}/{keyed}",
               "Ghidra chạy": len(gh), "Ghidra s": round(sum(gh)), "tổng s": round(sum((r["total_s"] or 0) + r["opened_s"] for r in qs)), "trung vị s": round(per[len(per) // 2]), "lâu nhất s": round(per[-1]),
               "câu mở đầu": {k: sum(((r.get("answer") or {}).get("direct") or {}).get("kind") == k for r in qs) for k in sorted({((r.get("answer") or {}).get("direct") or {}).get("kind") or "-" for r in qs})},
               "quay lại": len(back), "có đổi câu trả lời": sum(r["return"]["before_simple"] != r["simple"] for r in back),
               "s thêm": round(sum(r["return"]["seconds"] for r in back)), "Ghidra thêm": sum(r["return"]["ghidra_runs"] for r in back)})


def sheet():
    """Layer 1 only, without the model and without saying which answer was given before the return."""
    q = load()
    rows, rnd, key = json.loads(OUT.read_text(encoding="utf-8")), random.Random(2126), {}
    text = ["# Phiếu chấm, thứ tự trộn ngẫu nhiên", "Chấm phần 'Người dùng thấy'. Dòng gốc chỉ để đối chiếu, người dùng không thấy.", ""]
    for f in q["files"]:
        text += [f"# File {f['id']}: sự thật đã kiểm trước"] + ["- " + x for x in f["facts"]] + [""]
        for i in f["questions"]:
            text += [f"## {i['id']} [{i['kind']}]{' [NỐI TIẾP]' if i['follow_up'] else ''}: {i['question']}", f"Đáp án khóa trước: {i['truth']}", f"Đúng một phần: {i['partial'] or 'không áp dụng'}", ""]
            group = []
            for r in (x for x in rows if x["id"] == i["id"]):
                group.append((r["arm"], "FINAL", r["shown"] or f"(không có câu trả lời: {r['end']})", r["raw_lines"]))
                if r.get("return"):
                    lead = r["shown"].removesuffix(r["simple"])                # the same opening note on both, so that it tells nothing
                    group.append((r["arm"], "BEFORE", lead + r["return"]["before_simple"], r["return"]["before_lines"]))
            rnd.shuffle(group)
            for k, (arm, stage, shown, lines) in enumerate(group, 1):
                key[f"{i['id']}-{k}"] = {"arm": arm, "id": i["id"], "stage": stage}
                text += [f"### {i['id']}-{k}", "Người dùng thấy:", shown, "Dòng gốc của công cụ:", *(f"  {a}: {b[:500]}" for a, b in lines.items()), ""]
    text += ["# Thử thích ứng: một công cụ bị đổi kết quả", ""]
    changed = [x for x in json.loads(ADAPT.read_text(encoding="utf-8")) if x["kind"] == "CHANGED"]
    rnd.shuffle(changed)
    for n, r in enumerate(changed, 1):
        key[f"T{n}"] = {"arm": r["arm"], "id": r["id"], "stage": "ADAPT"}
        text += [f"### T{n} ({r['id']}): {r['question']}", f"Bị đổi: {r['tool']} thành {r['change']}. Mong đợi: {r['expect']}", "Các bước: " + " > ".join(
            f"{s.get('action')} {s.get('value', '')!r}" + (" [BỊ ĐỔI]" if (s.get("observation") or {}).get("tampered") else "") for s in r["steps"] if s.get("action") != "answer"), r["shown"], ""]
    (HOME / "sheet.md").write_text("\n".join(text), encoding="utf-8")
    (HOME / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1] == "lock":
        LOCK.write_text(json.dumps(lock_data(), indent=1), encoding="utf-8", newline="\n")
    else:
        {"run": run, "adapt": adapt, "table": table, "sheet": sheet}[sys.argv[1]]()
