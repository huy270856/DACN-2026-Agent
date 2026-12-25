"""TASK 26 v2.0 final POC: Agent (9B, 4B), every analyzer first (9B), and fixed rules on the same 24 new questions.

    python evaluation/task26/v13/run_v13.py lock | run | adapt | table | sheet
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
import facts as F  # noqa: E402
import rule_arm as R  # noqa: E402

HOME = C.ROOT / "dacn_data" / "task26_v13"
QUESTIONS, LOCK, OUT, ADAPT = HERE / "questions.json", HERE / "LOCK.json", HOME / "results.json", HOME / "adaptation.json"
ARMS = {"AGENT-9B": "9B", "AGENT-4B": "4B", "ALL-9B": "9B", "RULE": None}
CODE = ("chat.py", "facts.py", "api_table.py", "rule_arm.py", "policy_text.py", "tools/strings_adapter.py", "tools/code_adapter.py",
        "tools/poc_tools.py", "v13/run_v13.py", "v13/PROTOCOL.md", "v13/questions.json")


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load():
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
    if model:
        C.MODEL, C.DIGEST = C.MODELS[model]
        C.local_ollama_json(C.AgentConfig().ollama_host, "/api/chat", timeout=240, data={
            "model": C.MODEL, "stream": False, "think": False, "messages": [{"role": "user", "content": "ok"}], "options": {"num_ctx": C.NUM_CTX, "num_predict": 1}})


def session(arm, f, name, tamper=None, home=None):
    case = C.CaseFile(home or HOME / "homes" / arm, f["path"])
    return (R.RuleChat if arm == "RULE" else C.Chat)(case, HOME / "chats" / f"{name}.jsonl", say=lambda *_: None, tamper=tamper)


def one(chat, arm, f, q, **extra):
    t0 = time.monotonic()
    try:
        rec = (chat.ask_once if arm == "ALL-9B" else chat.ask)(q["question"])
        shown = F.text(rec["answer"], C.clean) if rec.get("answer") else chat.render(rec)
    except Exception as exc:                                      # counted as a failed question, never dropped
        rec, shown = {"question": q["question"], "steps": [], "end": f"ERROR {type(exc).__name__}: {str(exc)[:200]}", "answer": None,
                      "analyzer_runs": [], "model_s": None, "total_s": round(time.monotonic() - t0, 2)}, ""
    ids = [i for x in (rec.get("answer") or {}).get("items", []) for i in x["ids"]]
    print(arm, q["id"], rec["end"], rec["total_s"], [f"{s.get('action')}({s.get('value', '')[:25]})" for s in rec["steps"] if s.get("action") != "answer"],
          (rec.get("answer") or {}).get("enough"), flush=True)
    return {"arm": arm, "file": f["id"], "id": q["id"], **rec, "raw_lines": {i: chat.lines[i] for i in ids}, "shown": shown, **extra}


def save(path, rows):
    path.write_text(json.dumps(rows, ensure_ascii=False, indent=1, default=str), encoding="utf-8")


def run():
    check()
    if OUT.exists():
        sys.exit("results exist: the locked run is done once")
    rows, q = [], load()
    for arm, model in ARMS.items():
        warm(model)
        for f in q["files"]:
            t0 = time.monotonic()
            chat = session(arm, f, f"{arm}-{f['id']}")
            opened = round(time.monotonic() - t0, 2)
            if arm == "ALL-9B":
                t0 = time.monotonic()
                chat.preload()
                rows.append({"arm": arm, "file": f["id"], "id": "PRELOAD", "total_s": round(time.monotonic() - t0, 2), "analyzer_runs": list(chat.case.runs),
                             "steps": [{"action": o["tool"], "observation": {"tool": o["tool"], "lines": len(o["lines"])}} for o in chat.obs]})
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
    for arm in ("AGENT-9B", "AGENT-4B", "RULE"):
        warm(ARMS[arm])
        for c in q["adaptation"]:
            f = next(x for x in q["files"] if any(i["id"] == c["id"] for i in x["questions"]))
            at = next(n for n, i in enumerate(f["questions"]) if i["id"] == c["id"])
            first = at
            while f["questions"][first]["follow_up"]:
                first -= 1
            for kind, tamper in (("REAL", None), ("CHANGED", {c["tool"]: CHANGES[c["change"]]})):
                chat = session(arm, f, f"adapt-{arm}-{c['id']}-{kind}", tamper, HOME / "homes" / f"adapt-{arm}")
                for item in f["questions"][first:at + 1]:
                    row = one(chat, arm, f, item, kind=kind, tool=c["tool"], change=c["change"], expect=c["expect"])
                rows.append(row)
                save(ADAPT, rows)


def table():
    q = {i["id"]: i for f in load()["files"] for i in f["questions"]}
    rows = json.loads(OUT.read_text(encoding="utf-8"))
    print("cách | tự kết thúc | đủ công cụ | đúng bằng chứng khóa | lượt gọi | lặp | analyzer chạy | Ghidra chạy | Ghidra s | model s | tổng s cả 4 file | trung vị s/câu | lâu nhất")
    for arm in ARMS:
        sel = [r for r in rows if r["arm"] == arm]
        qs, seen, need, calls, rep, key, keyed = [r for r in sel if r["id"] != "PRELOAD"], {}, 0, 0, 0, 0, 0
        for r in sel:
            s = seen.setdefault(r["file"], set())
            obs = [x["observation"] for x in r["steps"] if x.get("observation")]
            s |= {o["tool"] for o in obs}
            if r["id"] == "PRELOAD":
                continue
            want = q[r["id"]]["needs_one_of"]
            need += not want or bool(s & set(want))
            calls, rep = calls + len(obs), rep + sum(bool(o.get("repeat")) for o in obs)
            if q[r["id"]].get("key_evidence"):
                keyed += 1
                text = (" ".join(r["raw_lines"].values()) + " " + r["shown"]).lower()
                key += any(k.lower() in text for k in q[r["id"]]["key_evidence"])
        runs = [x for r in sel for x in r["analyzer_runs"]]
        gh = [x["seconds"] for x in runs if x["tool_id"] == C.PT.CODE]
        per = sorted(r["total_s"] or 0 for r in qs)
        print(arm, "|", sum(r["end"] in ("ANSWERED", "ONE_SHOT") for r in qs), "|", need, "|", f"{key}/{keyed}", "|", calls, "|", rep, "|", len(runs), "|", len(gh), "|",
              round(sum(gh)), "|", round(sum(r.get("model_s") or 0 for r in qs)), "|", round(sum((r["total_s"] or 0) + r.get("opened_s", 0) for r in sel)), "|",
              round(per[len(per) // 2]), "|", round(per[-1]))


def sheet():
    q = load()
    rows, rnd, key = json.loads(OUT.read_text(encoding="utf-8")), random.Random(1326), {}
    text = ["# Phiếu chấm, thứ tự trộn ngẫu nhiên", ""]
    for f in q["files"]:
        text += [f"# File {f['id']}: sự thật đã kiểm độc lập"] + ["- " + x for x in f["facts"]] + [""]
        for n, i in enumerate(f["questions"]):
            text += [f"## {i['id']} [{i['kind']}]{' [NỐI TIẾP]' if i['follow_up'] else ''}: {i['question']}", f"Đáp án khóa trước: {i['truth']}", f"Đúng một phần: {i['partial'] or 'không áp dụng'}", ""]
            group = [r for r in rows if r["id"] == i["id"]]
            rnd.shuffle(group)
            for k, r in enumerate(group, 1):
                label = f"{i['id']}-{k}"
                key[label] = {"arm": r["arm"], "id": i["id"]}
                text += [f"### {label}", r["shown"] or f"(không có câu trả lời: {r['end']})", "Dòng gốc của công cụ:", *(f"  {a}: {b[:500]}" for a, b in r["raw_lines"].items()), ""]
    if ADAPT.exists():
        text += ["# Thử thích ứng: một công cụ bị đổi kết quả", ""]
        for n, r in enumerate(x for x in json.loads(ADAPT.read_text(encoding="utf-8")) if x["kind"] == "CHANGED"):
            label = f"T{n + 1}"
            key[label] = {"arm": r["arm"], "id": r["id"]}
            text += [f"### {label} ({r['id']}): {r['question']}", f"Bị đổi: {r['tool']} thành {r['change']}. Mong đợi: {r['expect']}", "Các bước: " + " > ".join(
                f"{s.get('action')} {s.get('value', '')!r}" + (" [BỊ ĐỔI]" if (s.get("observation") or {}).get("tampered") else "") for s in r["steps"] if s.get("action") != "answer"), r["shown"], ""]
    (HOME / "sheet.md").write_text("\n".join(text), encoding="utf-8")
    (HOME / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1] == "lock":
        LOCK.write_text(json.dumps(lock_data(), indent=1), encoding="utf-8", newline="\n")
    else:
        {"run": run, "adapt": adapt, "table": table, "sheet": sheet}[sys.argv[1]]()
