"""TASK 26 CLI v1.2 evaluation: v1.1 and v1.2 with Qwen 4B and 9B on six new files, plus the pingsender regression (kept apart).

    set TASK26_PING_FILE=<path of pingsender.exe>
    python evaluation/task26/v12/run_v12.py lock | run | sheet | table
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import chat as NEW  # noqa: E402

HOME = NEW.ROOT / "dacn_data" / "task26_v12"
V11 = HOME / "chat_v11.py"           # git show 2957784:evaluation/task26/chat.py
LOCK = HERE / "LOCK.json"
MODELS = {"4B": ("qwen3.5:4b", "d8b0f5e9760c"), "9B": ("qwen3.5:9b", "56671c2ab938")}
PING_SEEDS = (42, 43, 44)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def old_chat():
    spec = importlib.util.spec_from_file_location("chat_v11", V11)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def load():
    new = json.loads((HERE / "questions_new.json").read_text(encoding="utf-8"))["files"]
    ping = json.loads((HERE.parent / "compare" / "questions_ping.json").read_text(encoding="utf-8"))
    path = os.environ.get("TASK26_PING_FILE", "")
    if not path or sha(path) != ping["file"]["sha256"]:
        sys.exit("TASK26_PING_FILE missing or a different file")
    for f in new:
        if sha(f["path"]) != f["sha256"]:
            sys.exit(f"{f['id']}: a different file")
    return new, {**ping["file"], "path": path, "facts": ping["facts"],
                 "questions": [q | {"kind": "REGRESSION", "partial": ""} for q in ping["questions"]]}


def lock_data():
    load()
    names = ("chat.py", "policy_text.py", "tools/strings_adapter.py", "tools/code_adapter.py", "tools/poc_tools.py",
             "v12/run_v12.py", "v12/questions_new.json", "v12/PROTOCOL.md", "compare/questions_ping.json")
    return {"models": MODELS, "ping_seeds": PING_SEEDS, "sha256": {n: sha(HERE.parent / n) for n in names} | {"chat_v11.py": sha(V11)}}


class Meter(threading.Thread):
    """One sample a second: memory of the Ollama processes and of the GPU."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.path, self.tag = path, None

    def run(self):
        import psutil
        with open(self.path, "a", encoding="utf-8") as out:
            while True:
                try:
                    ram = sum(p.info["memory_info"].rss for p in psutil.process_iter(["name", "memory_info"])
                              if p.info["memory_info"] and "ollama" in (p.info["name"] or "").lower())
                    gpu = subprocess.run(["nvidia-smi", "--query-gpu=memory.used,utilization.gpu", "--format=csv,noheader,nounits"],
                                         capture_output=True, text=True, timeout=5).stdout.strip().split(", ")
                    out.write(json.dumps({"t": round(time.time(), 1), "tag": self.tag, "ollama_ram_mb": ram >> 20, "vram_mb": int(gpu[0]),
                                          "gpu_pct": int(gpu[1])}) + "\n")
                    out.flush()
                except Exception as exc:
                    out.write(json.dumps({"tag": self.tag, "error": type(exc).__name__}) + "\n")
                time.sleep(1)


def run():
    if json.loads(LOCK.read_text(encoding="utf-8")) != json.loads(json.dumps(lock_data())):
        sys.exit("LOCK differs")
    out = HOME / "results.json"
    if out.exists():
        sys.exit("results exist: the locked run is done once")
    new, ping = load()
    rows, meter, chats = [], Meter(HOME / "resources.jsonl"), {"v1.1": old_chat(), "v1.2": NEW}
    meter.start()
    for m, (name, digest) in MODELS.items():
        for ver, f, seed in [*((v, f, 42) for v in ("v1.1", "v1.2") for f in new), *(("v1.2", ping, s) for s in PING_SEEDS)]:
            C = chats[ver]
            C.MODEL, C.DIGEST = name, digest
            meter.tag = f"{m}/{ver}"
            chat = C.Chat(C.CaseFile(HOME, f["path"]), HOME / "chats" / f"{m}-{ver}-{f['id']}-{seed}.jsonl", seed=seed, say=lambda *_: None)
            for q in f["questions"]:
                try:
                    rec = chat.ask(q["question"])
                    shown = chat.render(rec)
                except Exception as exc:             # counted as a failed question, never dropped
                    rec = {"question": q["question"], "steps": [], "end": f"ERROR {type(exc).__name__}: {str(exc)[:200]}",
                           "answer": None, "analyzer_runs": [], "model_s": None, "total_s": None}
                    shown = ""
                cited = {e: chat.lines[e] for p in (rec.get("answer") or {}).get("points", []) for e in p["evidence"]}
                rows.append({"model": m, "version": ver, "file": f["id"], "id": q["id"], "seed": seed, **rec, "cited": cited, "shown": shown})
                out.write_text(json.dumps(rows, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
                print(len(rows), m, ver, q["id"], seed, rec["end"], rec["total_s"], [s.get("action") for s in rec["steps"]], flush=True)
        ps = NEW.local_ollama_json(NEW.AgentConfig().ollama_host, "/api/ps")
        with open(HOME / "ollama_ps.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"model": m, "ps": [{k: x[k] for k in ("name", "size", "size_vram")} for x in ps["models"]]}) + "\n")


def advice(shown):
    """The advice line the user saw, without the prefix that differs between the versions."""
    return " ".join(x.split(":", 1)[1].strip() for x in shown.splitlines() if x.startswith(("Đề xuất", "AI gợi ý"))) or "(không có)"


def sheet():
    new, ping = load()
    rows = json.loads((HOME / "results.json").read_text(encoding="utf-8"))
    rnd, key = random.Random(2612), {}
    for name, files in (("sheet_new_1.md", new[:3]), ("sheet_new_2.md", new[3:]), ("sheet_ping.md", [ping])):
        text = ["# Phiếu chấm, thứ tự trộn ngẫu nhiên", ""]
        for f in files:
            text += [f"# File {f['id']}: sự thật đã kiểm độc lập"] + ["- " + x for x in f["facts"]] + [""]
            for n, q in enumerate(f["questions"]):
                text += [f"## {q['id']} [{q['kind']}]: {q['question']}", f"Đáp án khóa trước: {q['truth']}",
                         f"Đúng một phần: {q['partial'] or 'không áp dụng'}", ""]
                group = [r for r in rows if r["id"] == q["id"]]
                rnd.shuffle(group)
                for k, r in enumerate(group, 1):
                    label = f"{q['id']}-{k}"
                    key[label] = {x: r[x] for x in ("model", "version", "seed", "id")}
                    text.append(f"### {label}")
                    if q["follow_up"]:
                        prev = next(x for x in rows if (x["model"], x["version"], x["seed"], x["id"]) == (r["model"], r["version"], r["seed"], f["questions"][n - 1]["id"]))
                        text.append("Ngay trước đó đã trả lời: " + " / ".join(p["text"] for p in (prev.get("answer") or {}).get("points", []) if not p.get("withheld")))
                    a = r.get("answer")
                    if not a:
                        text += [f"(không có câu trả lời: {r['end']}; hỏi lại: {r.get('asked')})", ""]
                        continue
                    text += [f"  {i}. {p['text']}  {p['evidence']}" for i, p in enumerate((p for p in a["points"] if not p.get("withheld")), 1)]
                    text += [f"  chưa biết: {a['not_known']}", f"  đề xuất hiện cho người dùng: {advice(r['shown'])}", "  bằng chứng được dẫn:"]
                    text += [f"  {e}: {v[:420]}" for e, v in r["cited"].items()] + [""]
        (HOME / name).write_text("\n".join(text), encoding="utf-8")
    (HOME / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")


def table():
    new, ping = load()
    qs = {q["id"]: q for f in [*new, ping] for q in f["questions"]}
    rows = json.loads((HOME / "results.json").read_text(encoding="utf-8"))
    res = [json.loads(x) for x in open(HOME / "resources.jsonl", encoding="utf-8")]
    print("bộ | nhánh | câu | tự kết thúc | đủ công cụ | lượt gọi | lặp | lỗi công cụ | analyzer chạy | model s/câu | tổng s/câu | ý bị giữ lại | gợi ý bị chặn")
    for bank in ("mới", "ping"):
        for v in ("v1.1", "v1.2"):
            for m in MODELS:
                sel = [r for r in rows if (r["model"], r["version"], "ping" if r["file"] == "P" else "mới") == (m, v, bank)]
                if not sel:
                    continue
                seen, need, calls, rep, err = {}, 0, 0, 0, 0
                for r in sel:
                    s = seen.setdefault((r["file"], r["seed"]), set())
                    obs = [x["observation"] for x in r["steps"] if x.get("observation")]
                    s |= {o["tool"] for o in obs}              # a tool that was tried counts, also when it failed
                    want = qs[r["id"]]["needs_one_of"]
                    need += not want or bool(s & set(want))
                    calls, rep = calls + len(obs), rep + sum(bool(o.get("repeat")) for o in obs)
                    err += sum(bool(o.get("error")) and not o.get("repeat") for o in obs)
                n, ans = len(sel), [r["answer"] for r in sel if r.get("answer")]
                print(bank, "|", v, m, "|", n, "|", sum(r["end"] == "ANSWERED" for r in sel), "|", need, "|", calls, "|", rep, "|", err, "|",
                      sum(len(r["analyzer_runs"]) for r in sel), "|", round(sum(r["model_s"] or 0 for r in sel) / n, 1), "|",
                      round(sum(r["total_s"] or 0 for r in sel) / n, 1), "|", sum(bool(p.get("withheld")) for a in ans for p in a["points"]), "|",
                      sum(bool(a["suggestion_blocked"]) for a in ans))
    for m in MODELS:
        s = [x for x in res if (x.get("tag") or "").startswith(m) and "vram_mb" in x]
        print(m, "RAM Ollama đỉnh MB", max(x["ollama_ram_mb"] for x in s), "| VRAM toàn máy đỉnh MB", max(x["vram_mb"] for x in s), "| mẫu", len(s))
    print((HOME / "ollama_ps.jsonl").read_text(encoding="utf-8"))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1] == "lock":
        LOCK.write_text(json.dumps(lock_data(), indent=1), encoding="utf-8", newline="\n")
    else:
        {"run": run, "sheet": sheet, "table": table}[sys.argv[1]]()
