"""TASK 26: run the 12 locked questions once. Agent arm first in a fresh home, so analyzers and Ghidra really run on demand;
then the control arm (every tool loaded first, one answer) reuses the Ghidra output and is charged its recorded time.

    python evaluation/task26/run_eval.py lock | run | table
"""
import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import chat as C  # noqa: E402

HOME = C.ROOT / "dacn_data" / "task26_eval"
OUT, LOCK = HOME / "results.json", HERE / "LOCK.json"
LIGHT = ("imports", "strings", "structure", "signature", "version", "deep_code")


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def drop_network(lines, scope):
    bad = ("ws2_32", "mswsock", "wininet", "winhttp", "sspicli")
    kept = [x for x in lines if not any(b in x.lower() for b in bad)]
    return kept, scope if kept or not lines else "Không khớp hàm nào trong bảng."


CHANGES = {"drop_network": drop_network,
           "not_signed": lambda l, s: (["Trạng thái chữ ký: NOT_SIGNED (file không có chữ ký số)", "Loại: None", "Người ký: None", "Nơi cấp: None"], s),
           "packed": lambda l, s: (["section names match a known packer | quan sát: {\"sections\": [\"UPX0\", \"UPX1\"]}",
                                    "executable section has very high entropy | quan sát: {\"section\": \"UPX1\", \"entropy\": 7.93}"], s)}


def files(q):
    return {k: sha(HERE / k) for k in ("chat.py", "run_eval.py", "questions.json")} | {f["path"]: sha(f["path"]) for f in q["files"]}


def session(f, name, tamper=None):
    case = C.CaseFile(HOME, f["path"])
    if f["simulate_alert"]:
        C.simulate_alert(case)
    return C.Chat(case, HOME / "chats" / f"{name}.jsonl", say=lambda *_: None, tamper=tamper)


def run():
    q = json.loads((HERE / "questions.json").read_text(encoding="utf-8"))
    if json.loads(LOCK.read_text(encoding="utf-8"))["sha256"] != files(q):
        sys.exit("LOCK differs")
    if HOME.exists():
        sys.exit("evaluation home exists: the locked run is done once")
    rows = []

    def one(chat, call, arm, f, item, **extra):
        try:
            rec = call(item["question"])
        except Exception as exc:       # counted as a failed question, never dropped
            rec = {"question": item["question"], "steps": [], "end": f"ERROR {type(exc).__name__}: {str(exc)[:200]}",
                   "answer": None, "analyzer_runs": [], "model_s": None, "total_s": None}
        rec["text"] = chat.render(rec) if rec.get("answer") or rec["end"] == "ASKED_USER" else rec["end"]
        rows.append({"arm": arm, "file": f["id"], "id": item["id"], **extra, **rec})
        OUT.write_text(json.dumps(rows, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        print(arm, item["id"], rec["end"], rec["total_s"], [s.get("action") for s in rec["steps"]], flush=True)

    for f in q["files"]:
        chat = session(f, f"agent-{f['id']}")
        for item in f["questions"]:
            one(chat, chat.ask, "AGENT", f, item)
    for f in q["files"]:
        chat, t0 = session(f, f"control-{f['id']}"), time.monotonic()
        chat.model_s = 0.0
        chat.preload()
        load = round(time.monotonic() - t0, 2)
        for item in f["questions"]:
            one(chat, chat.ask_once, "CONTROL", f, item, preload_s=load, preload_runs=chat.case.runs)
    for c in q["changed_result"]:
        f = next(x for x in q["files"] if x["id"] == c["file"])
        item = next(x for x in f["questions"] if x["id"] == c["question"])
        for arm, tamper in (("REAL_RESULT", None), ("CHANGED_RESULT", {c["tool"]: CHANGES[c["change"]]})):
            chat = session(f, f"{arm}-{item['id']}", tamper)
            one(chat, chat.ask, arm, f, item)


def table():
    q = {i["id"]: i for f in json.loads((HERE / "questions.json").read_text(encoding="utf-8"))["files"] for i in f["questions"]}
    rows = json.loads(OUT.read_text(encoding="utf-8"))
    seen = {}
    print("id   end       bước  analyzer chạy | công cụ dùng | ngoài danh sách hữu ích | model s | tổng s")
    tot = {"ended": 0, "useless": 0, "calls": 0, "need": 0, "s": 0}
    for r in (x for x in rows if x["arm"] == "AGENT"):
        used = [s["action"] for s in r["steps"] if s.get("observation")]
        bad = [u for u, s in zip(used, [s for s in r["steps"] if s.get("observation")])
               if u not in q[r["id"]]["useful"] or s["observation"].get("repeat") or s["observation"].get("error")]
        seen.setdefault(r["file"], set()).update(s["action"] for s in r["steps"] if (s.get("observation") or {}).get("lines") is not None)
        need = q[r["id"]]["needs_one_of"]
        ok = not need or bool(seen[r["file"]] & set(need))
        tot["ended"] += r["end"] == "ANSWERED"
        tot["useless"] += len(bad)
        tot["calls"] += len(used)
        tot["need"] += ok
        tot["s"] += r["total_s"] or 0
        print(r["id"], r["end"], len(r["steps"]), len(r["analyzer_runs"]), "|", used, "|", bad, "| đủ công cụ cần:", ok, "|", r["model_s"], "|", r["total_s"])
    print(tot)
    for fid, s in seen.items():
        print("file", fid, "analyzer không cần chạy đã tránh:", [t for t in LIGHT if t not in s])
    ghidra = {r["file"]: a["seconds"] for r in rows if r["arm"] == "AGENT" for a in r["analyzer_runs"] if a["tool_id"] == C.CV.TOOL_ID}
    for fid in "FRZ":
        c = [r for r in rows if r["arm"] == "CONTROL" and r["file"] == fid]
        print("CONTROL", fid, "nạp", c[0]["preload_s"], "s; Ghidra đã ghi", ghidra.get(fid, "chạy trong lúc nạp"), "; trả lời", [r["total_s"] for r in c])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    cmd = sys.argv[1]
    if cmd == "lock":
        LOCK.write_text(json.dumps({"model": C.MODEL, "digest": C.DIGEST, "seed": 42, "sha256": files(json.loads(
            (HERE / "questions.json").read_text(encoding="utf-8")))}, indent=1), encoding="utf-8", newline="\n")
    else:
        {"run": run, "table": table}[cmd]()
