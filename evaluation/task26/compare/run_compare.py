"""TASK 26 comparison: the same chat.py, tools, policy and evidence with Qwen 4B and 9B, asked in one conversation or in new sessions.
A separate probe step (not part of the comparison) tests knowledge alone and the wording of evidence alone.

    set TASK26_PING_FILE=<path of pingsender.exe>
    python evaluation/task26/compare/run_compare.py lock | run | probe | sheet | table
"""
import copy
import hashlib
import json
import os
import random
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import chat as C  # noqa: E402
import run_eval as R  # noqa: E402

HOME = C.ROOT / "dacn_data" / "task26_compare"
OWNER_CHATS = C.ROOT / "dacn_data" / "task26_chat" / "chats"
LOCK = HERE / "LOCK.json"
MODELS = {"4B": ("qwen3.5:4b", "d8b0f5e9760c"), "9B": ("qwen3.5:9b", "56671c2ab938")}
PING_SEEDS, PROBE_SEEDS = (42, 43, 44), (42, 43, 44)
sha = R.sha


def load():
    old = json.loads((HERE.parent / "questions.json").read_text(encoding="utf-8"))
    ping = json.loads((HERE / "questions_ping.json").read_text(encoding="utf-8"))
    path = os.environ.get(ping["file"]["path_env"], "")
    if not path or sha(path) != ping["file"]["sha256"]:
        sys.exit("TASK26_PING_FILE missing or a different file")
    for f in old["files"]:
        for q in f["questions"]:
            q["independent"] = ping["independent_12"].get(q["id"], q["question"])
    return old, {**ping["file"], "path": path, "questions": ping["questions"]}, ping


def owner_log():
    for p in sorted(OWNER_CHATS.glob("*.jsonl")):
        rows = [json.loads(x) for x in open(p, encoding="utf-8")]
        if any("pingsender.exe" in m["content"] for r in rows if r["kind"] == "model" for m in r["messages"][:2]):
            return p, rows
    sys.exit("owner log not found")


def lock_data():
    old, _, ping = load()
    names = {k: sha(HERE.parent / k) for k in ("chat.py", "run_eval.py", "questions.json")}
    names |= {"compare/" + k: sha(HERE / k) for k in ("run_compare.py", "questions_ping.json", "PROTOCOL.md")}
    names |= {Path(f["path"]).name: sha(f["path"]) for f in old["files"]}
    return {"models": MODELS, "ping_seeds": PING_SEEDS, "probe_seeds": PROBE_SEEDS,
            "sha256": names | {"pingsender.exe": ping["file"]["sha256"], "owner_log": sha(owner_log()[0])}}


def check_lock():
    if json.loads(LOCK.read_text(encoding="utf-8")) != json.loads(json.dumps(lock_data())):
        sys.exit("LOCK differs")


def run():
    check_lock()
    out = HOME / "results.json"
    if HOME.exists():
        sys.exit("home exists: the locked run is done once")
    old, ping, _ = load()
    rows, ghidra = [], {}
    for f in [*old["files"], ping]:                 # Ghidra once per file, charged equally to every arm that opens it
        case = C.CaseFile(HOME, f["path"])
        case.ensure("deep_code")
        ghidra[f["id"]] = case.runs[-1]["seconds"]
    (HOME / "ghidra_seconds.json").write_text(json.dumps(ghidra), encoding="utf-8")

    def session(f, name, seed, tamper=None):
        case = C.CaseFile(HOME, f["path"])
        if f["simulate_alert"]:
            C.simulate_alert(case)
        return C.Chat(case, HOME / "chats" / f"{name}.jsonl", seed=seed, say=lambda *_: None, tamper=tamper)

    def one(chat, question, **meta):
        try:
            rec = chat.ask(question)
        except Exception as exc:                    # counted as a failed question, never dropped
            rec = {"question": question, "steps": [], "end": f"ERROR {type(exc).__name__}: {str(exc)[:200]}",
                   "answer": None, "analyzer_runs": [], "model_s": None, "total_s": None}
        cited = {e: chat.lines[e] for p in (rec.get("answer") or {}).get("points", []) for e in p["evidence"]}
        rows.append({**meta, **rec, "cited": cited})
        out.write_text(json.dumps(rows, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        print(meta, rec["end"], rec["total_s"], [s.get("action") for s in rec["steps"]], flush=True)

    for m, (C.MODEL, C.DIGEST) in MODELS.items():
        for f, seeds in [*((f, (42,)) for f in old["files"]), (ping, PING_SEEDS)]:
            for seed in seeds:
                chat = session(f, f"{m}-CONT-{f['id']}-{seed}", seed)
                for q in f["questions"]:
                    one(chat, q["question"], model=m, mode="CONT", file=f["id"], id=q["id"], seed=seed)
                for q in f["questions"]:
                    one(session(f, f"{m}-INDEP-{q['id']}-{seed}", seed), q["independent"],
                        model=m, mode="INDEP", file=f["id"], id=q["id"], seed=seed)
        for c in old["changed_result"]:
            f = next(x for x in old["files"] if x["id"] == c["file"])
            q = next(x for x in f["questions"] if x["id"] == c["question"])
            one(session(f, f"{m}-CHANGED-{q['id']}", 42, {c["tool"]: R.CHANGES[c["change"]]}), q["question"],
                model=m, mode="CHANGED", file=f["id"], id=q["id"], seed=42)


# ---------------------------------------------------------------------- probes
KNOW = {"K_TLS": "Trong cấu trúc file PE của Windows, \"TLS directory\" là gì, TLS là viết tắt của gì và dùng để làm gì?",
        "K_CERT_URL": "Một file .exe có chữ ký số nhúng. Khi quét chuỗi chữ trong toàn bộ file, ta thấy nhiều URL CRL, OCSP và CPS của một nhà cung cấp chứng thư. "
                      "Các URL đó thường nằm ở đâu trong file và cho biết điều gì về chức năng của chương trình?",
        "K_VERSION": "Trong thông tin phiên bản của file .exe trên Windows, ProductName và OriginalFilename là gì? Hai giá trị này khác nhau thì có ý nghĩa gì?"}


def ask_raw(messages, schema, seed, n):
    body = {"model": C.MODEL, "stream": False, "think": False, "messages": messages,
            "options": {"temperature": 0.1, "seed": seed, "num_ctx": C.NUM_CTX, "num_predict": n}} | ({"format": schema} if schema else {})
    return C.local_ollama_json(C.AgentConfig().ollama_host, "/api/chat", data=body, timeout=240)["message"]["content"]


def answer_call(rows, turn):
    """Messages of the final answer call of one turn in the Owner's session, without the 4B's own thoughts."""
    msgs = copy.deepcopy([r for r in rows if r["kind"] == "model" and r["turn"] == turn][-1]["messages"])
    for m in msgs:
        if m["role"] == "assistant" and m["content"].startswith("{"):
            m["content"] = json.dumps(json.loads(m["content"]) | {"thought": ""}, ensure_ascii=False)
    return msgs


def generic_strings(path):
    """Two general rules, nothing about this file: mark strings inside the certificate table; list unclassified strings
    of data sections that are not import names."""
    import lief
    data = Path(path).read_bytes()
    pe = lief.PE.parse(list(data))
    d = pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)
    cert = (d.rva, d.rva + d.size)                  # for this directory the field is a file offset
    names = {e.name for i in pe.imports for e in i.entries} | {i.name for i in pe.imports}
    ro = [s for s in pe.sections if s.name in (".rdata", ".data")]
    extra = []
    for m in re.finditer(rb"[\x20-\x7e]{8,}", data):
        t = m.group().decode().strip()
        if any(s.offset <= m.start() < s.offset + s.size for s in ro) and t not in names and not t.startswith((".?A", "?", "api-ms-")):
            extra.append(t)
    return cert, list(dict.fromkeys(extra))[:40]


def probe():
    check_lock()
    out = HOME / "probes.json"
    if out.exists():
        sys.exit("probes exist")
    _, ping, _ = load()
    _, log = owner_log()
    cert, extra = generic_strings(ping["path"])
    case = next(json.loads(p.read_text(encoding="utf-8")) for p in (HOME / "cases").glob("*/case_state.json")
                if '"static.pe_strings"' in p.read_text(encoding="utf-8") and ping["sha256"] in p.read_text(encoding="utf-8"))
    items = [e for e in case["evidence"] if e["facet"] == "static.pe_strings"][-1]["value"]["items"]
    in_cert = {i["value"] for i in items if cert[0] <= i["offset"] < cert[1]}
    rest = [f"[{i['category']}] {i['value']}" for i in items if i["value"] not in in_cert]

    q1, q3 = answer_call(log, 1), answer_call(log, 3)
    located = copy.deepcopy(q1)
    for m in located:
        m["content"] = re.sub(r"^(O\d+\.\d+: \[URL\] (.*))$", lambda x: x[1] + (" (nằm trong vùng chữ ký số của file, không nằm trong phần chương trình)"
                              if x[2].strip() in {v.strip() for v in in_cert} else ""), m["content"], flags=re.M)
    full = copy.deepcopy(located)
    tail = next(m for m in full if m["content"].startswith("KẾT QUẢ O3"))
    n = len(re.findall(r"^O3\.\d+:", tail["content"], flags=re.M))
    add = [f"O3.{n + k}: {t}" for k, t in enumerate(rest + [f"[chưa phân loại] {t}" for t in extra], 1)]
    tail["content"] = tail["content"].replace("\n</DU_LIEU_FILE>", "\n" + "\n".join(add) + "\n</DU_LIEU_FILE>")
    tls = copy.deepcopy(q3)
    for m in tls:
        m["content"] = m["content"].replace("has a TLS directory", "has a Thread Local Storage directory (vùng nhớ riêng cho từng luồng, không phải giao thức mạng TLS)")
    cases = {"E1_ORIG": q1, "E1_LOCATED": located, "E1_LOCATED_ALL": full, "E3_ORIG": q3, "E3_TLS_WORDED": tls}
    rows = []
    for m, (C.MODEL, C.DIGEST) in MODELS.items():
        for seed in PROBE_SEEDS:
            for k, q in KNOW.items():
                rows.append({"model": m, "seed": seed, "probe": k, "question": q, "output": ask_raw(
                    [{"role": "user", "content": q + " Trả lời ngắn gọn bằng tiếng Việt, tối đa 5 câu."}], None, seed, 500)})
            for k, msgs in cases.items():
                ids = ["DET", "FILE", *dict.fromkeys(x for c in msgs for x in re.findall(r"^(?:KẾT QUẢ )?(O\d+(?:\.\d+)?)(?=:| =)", c["content"], flags=re.M))]
                rows.append({"model": m, "seed": seed, "probe": k, "question": "", "output": ask_raw(msgs, C.answer_schema(ids), seed, 900)})
        print(m, "probes done", flush=True)
    out.write_text(json.dumps({"rows": rows, "messages": cases}, ensure_ascii=False, indent=1), encoding="utf-8")


# ---------------------------------------------------------------------- blind sheet and mechanical table
def sheet():
    old, pingf, ping = load()
    rows = json.loads((HOME / "results.json").read_text(encoding="utf-8"))
    rnd, key = random.Random(2026), {}
    qs = {q["id"]: q for f in [*old["files"], pingf] for q in f["questions"]}

    def block(label, r):
        a, out = r.get("answer"), [f"### {label}", f"Câu hỏi đã gửi: {r['question']}"]
        if r["mode"] == "CONT" and qs[r["id"]]["follow_up"]:
            prev = [x for x in rows if (x["model"], x["mode"], x["seed"], x["file"]) == (r["model"], "CONT", r["seed"], r["file"])]
            prev = prev[[x["id"] for x in prev].index(r["id"]) - 1]
            out.append("Câu trả lời ngay trước đó: " + " / ".join(p["text"] for p in (prev.get("answer") or {}).get("points", [])))
        if not a:
            return out + [f"(không có câu trả lời: {r['end']}; hỏi lại: {r.get('asked')})", ""]
        out += [f"  {i}. {p['text']}  {p['evidence']}" for i, p in enumerate(a["points"], 1)]
        out += [f"  chưa biết: {a['not_known']} | gợi ý: {a['suggestion']}", "  bằng chứng được dẫn:"]
        return out + [f"  {k}: {v[:500]}" for k, v in r["cited"].items()] + [""]

    for name, ids in (("sheet_A_12.md", [q for q in qs if q[0] != "P"]), ("sheet_B_ping.md", [q for q in qs if q[0] == "P"])):
        text = ["# Phiếu chấm, thứ tự trộn ngẫu nhiên", ""]
        if "ping" in name:
            text += ["Sự thật đã kiểm độc lập về file:"] + ["- " + x for x in ping["facts"]] + [""]
        for i in ids:
            text += [f"## {i}: {qs[i]['question']}", f"Đáp án khóa trước: {qs[i]['truth']}", ""]
            group = [r for r in rows if r["id"] == i and r["mode"] != "CHANGED"]
            rnd.shuffle(group)
            for k, r in enumerate(group, 1):
                label = f"{i}-{k}"
                key[label] = {x: r[x] for x in ("model", "mode", "seed", "id")}
                text += block(label, r)
        (HOME / name).write_text("\n".join(text), encoding="utf-8")
    text = ["# Phiếu C: kết quả công cụ bị đổi. X = kết quả thật, Y = kết quả đã đổi. Hỏi: bước điều tra hoặc câu trả lời có đổi đúng hướng không?", ""]
    pairs = [(m, c) for m in MODELS for c in old["changed_result"]]
    rnd.shuffle(pairs)
    for k, (m, c) in enumerate(pairs, 1):
        key[f"C-{k}"] = {"model": m, "id": c["question"]}
        text += [f"## C-{k}: {qs[c['question']]['question']}", f"Mong đợi: {c['expect']}", ""]
        first = {"F2": "INDEP", "R1": "INDEP", "Z2": "INDEP"}[c["question"]]      # same fresh session, real tool result
        for lab, mode in (("X", first), ("Y", "CHANGED")):
            r = next(r for r in rows if r["model"] == m and r["mode"] == mode and r["id"] == c["question"])
            text += [f"Các bước: {[(s.get('action'), s.get('value')) for s in r['steps']]}"] + block(lab, r)
    (HOME / "sheet_C_changed.md").write_text("\n".join(text), encoding="utf-8")
    pr = json.loads((HOME / "probes.json").read_text(encoding="utf-8"))
    text = ["# Phiếu D: câu hỏi thăm dò (sự thật như ở phiếu B)", ""]
    for name in dict.fromkeys(r["probe"][:2] + r["probe"].split("_")[1] if r["probe"][0] == "K" else r["probe"][:2] for r in pr["rows"]):
        group = [r for r in pr["rows"] if (r["probe"][:2] + r["probe"].split("_")[1] if r["probe"][0] == "K" else r["probe"][:2]) == name]
        rnd.shuffle(group)
        text += [f"## {name}: " + (group[0]["question"] or {"E1": qs["P1"]["question"], "E3": qs["P3"]["question"]}[name]), ""]
        for k, r in enumerate(group, 1):
            key[f"D-{name}-{k}"] = {x: r[x] for x in ("model", "seed", "probe")}
            text += [f"### D-{name}-{k}"]
            try:
                a = json.loads(r["output"])
                text += [f"  {i}. {p['text']}" for i, p in enumerate(a["points"], 1)] + [f"  chưa biết: {a['not_known']}", ""]
            except (ValueError, TypeError, KeyError):
                text += [r["output"], ""]
    (HOME / "sheet_D_probes.md").write_text("\n".join(text), encoding="utf-8")
    (HOME / "key.json").write_text(json.dumps(key, indent=1), encoding="utf-8")


def table():
    old, pingf, _ = load()
    qs = {q["id"]: q for f in [*old["files"], pingf] for q in f["questions"]}
    rows = json.loads((HOME / "results.json").read_text(encoding="utf-8"))
    print("model mode bộ | câu | tự kết thúc | hỏi lại | đủ công cụ | lượt gọi | ngoài danh sách | lặp | hàm không có | tìm rỗng | model s")
    for m in MODELS:
        for mode in ("CONT", "INDEP"):
            for bank in ("12", "P"):
                sel = [r for r in rows if r["model"] == m and r["mode"] == mode and (r["file"] == "P") == (bank == "P")]
                seen, t = {}, dict.fromkeys(("end", "ask", "need", "calls", "off", "rep", "nofn", "empty"), 0)
                for r in sel:
                    s = seen.setdefault((r["file"], r["seed"]) if mode == "CONT" else (r["id"], r["seed"]), set())
                    obs = [x["observation"] for x in r["steps"] if x.get("observation")]
                    s |= {o["tool"] for o in obs if o.get("lines") is not None}
                    q = qs[r["id"]]
                    t["end"] += r["end"] == "ANSWERED"
                    t["ask"] += r["end"] == "ASKED_USER"
                    t["need"] += not q["needs_one_of"] or bool(s & set(q["needs_one_of"]))
                    t["calls"] += len(obs)
                    t["off"] += sum(o["tool"] not in q["useful"] for o in obs)
                    t["rep"] += sum(bool(o.get("repeat")) for o in obs)
                    t["nofn"] += sum(o["tool"] == "read_function" and bool(o.get("error")) and not o.get("repeat") for o in obs)
                    t["empty"] += sum(o.get("lines") == {} for o in obs)
                print(m, mode, bank, "|", len(sel), "|", *(f"{v} |" for v in t.values()), round(sum(r["model_s"] or 0 for r in sel), 1))
    print("Ghidra s:", (HOME / "ghidra_seconds.json").read_text())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if sys.argv[1] == "lock":
        LOCK.write_text(json.dumps(lock_data(), indent=1), encoding="utf-8", newline="\n")
    else:
        {"run": run, "probe": probe, "sheet": sheet, "table": table}[sys.argv[1]]()
