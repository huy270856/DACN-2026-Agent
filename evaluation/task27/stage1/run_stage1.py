"""TASK 27 stage 1: the SLM writes from the evidence that v2.1 stored; nothing is analysed again.

    python evaluation/task27/stage1/run_stage1.py lock | run | sheet | pairs 4B|9B        [--round 2]

run writes 24 answers per model, then asks the self-check about every AI sentence. Everything goes to dacn_data/task27_stage1/round<n>/.
Round 2 is the one repair that PROTOCOL.md allows; it never touches the files of round 1.
"""
import hashlib
import json
from pathlib import Path
import random
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cards as K  # noqa: E402
import render as R  # noqa: E402
import selfcheck as S  # noqa: E402
import writer as W  # noqa: E402

ROOT = HERE.parents[2]
DATA = ROOT / "dacn_data" / "task26_v21" / "run"
QUESTIONS = ROOT / "evaluation" / "task26" / "v21" / "questions.json"
RESULTS_SHA = "5c594f50b0fd"                    # from PROTOCOL.md, 60fc9ad
MODELS = {"4B": ("qwen3.5:4b", "d8b0f5e9760c"), "9B": ("qwen3.5:9b", "56671c2ab938")}
OPTIONS = {"temperature": 0.1, "seed": 42, "num_ctx": 16384}
MAX_PROMPT = 36000                              # characters; a longer prompt would be cut by the model without a word
CODE = [HERE / n for n in ("cards.py", "groups.py", "writer.py", "check.py", "render.py", "selfcheck.py", "run_stage1.py", "score.py", "PROTOCOL.md")] + [
    ROOT / "evaluation" / "task26" / n for n in ("facts.py", "api_table.py", "policy_text.py")]


def home(n):
    return ROOT / "dacn_data" / "task27_stage1" / f"round{n}"


def lock_path(n):
    return HERE / ("LOCK.json" if n == 1 else f"LOCK_round{n}.json")


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def read(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def save(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def lock_data():
    if not sha(DATA / "results.json").startswith(RESULTS_SHA):
        sys.exit("not the locked v2.1 results")
    if sha(QUESTIONS) != read(ROOT / "evaluation" / "task26" / "v21" / "LOCK.json")["sha256"]["v21/questions.json"]:
        sys.exit("not the locked questions")
    files = [*CODE, QUESTIONS, DATA / "results.json", *sorted((DATA / "chats").glob("[49]B-?.jsonl"))]
    return {"versions": [K.VERSION, W.VERSION, R.C.VERSION, R.VERSION, S.VERSION], "models": {k: list(v) for k, v in MODELS.items()}, "options": OPTIONS,
            "sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in files}}


class Ollama:
    """One local model with the locked digest. ask(messages, schema, num_predict) -> text"""

    def __init__(self, arm):
        sys.path.insert(0, str(ROOT))
        from agent.config import AgentConfig
        from agent.planner import local_ollama_json
        self.call, self.host = local_ollama_json, AgentConfig().ollama_host
        self.model, want = MODELS[arm]
        tag = next((m for m in self.call(self.host, "/api/tags")["models"] if m["name"] == self.model), None)
        if tag is None or not tag["digest"].startswith(want):
            sys.exit(f"{self.model}: not the locked version {want}")
        self.digest = tag["digest"]

    def warm(self):
        """Load the model before the clock starts. If it cannot, every question of this model records its own error."""
        try:
            self.ask([{"role": "user", "content": "ok"}], None, 1)
        except Exception as exc:
            print(self.model, "did not load:", str(exc)[:200], flush=True)

    def ask(self, messages, schema, num_predict):
        body = {"model": self.model, "stream": False, "think": False, "options": {**OPTIONS, "num_predict": num_predict}, "messages": messages}
        if schema:
            body["format"] = schema
        return self.call(self.host, "/api/chat", data=body, timeout=240)["message"]["content"]


def opening(arm, file):
    """The two fixed lines of the session, as v2.1 showed them to the model."""
    with open(DATA / "chats" / f"{arm}-{file}.jsonl", encoding="utf-8") as fh:
        text = json.loads(fh.readline())["messages"][1]["content"]
    return {k: next(x[len(k) + 2:] for x in text.splitlines() if x.startswith(k + ": ")) for k in ("FILE", "DET")}


def one(ask, old, lines, observations, previous):
    """One question. old: the v2.1 row. Whatever fails, the row stays in the results as an answer without AI sentences."""
    row = {"id": old["id"], "file": old["file"], "question": old["question"], "error": None, "seconds": None, "raw_output": [], "output": None,
           "CODE": old["shown"], "RAW": "", "CHECKED": old["shown"], "fallback": True, "checks": [], "cards": {}, "lines": {}}
    try:
        lines = lines() if callable(lines) else lines
        new = {o["id"] for s in old["steps"] for o in [s.get("observation") or {}] if o.get("id") and o.get("lines") is not None}
        failed = sorted({s["observation"]["tool"] for s in old["steps"] if (s.get("observation") or {}).get("broken")})
        row["lines"] = {**lines, **{k: v for o in observations for k, v in o["lines"].items()}}
        cards = K.build(lines, observations)
        row["cards"] = cards
        size = len(W.SYSTEM) + len(W.prompt(old["question"], cards, new, previous))
        if size > MAX_PROMPT:
            raise ValueError(f"prompt of {size} characters")
        out, row["raw_output"], row["seconds"] = W.write(ask, old["question"], cards, new, previous)
        if not out:
            return {**row, "error": "INVALID_OUTPUT"}
        said = R.answer(out, cards, old["question"], old["shown"], failed, new)
        row.update(output=out, RAW=R.raw(out), CHECKED=said["text"], fallback=said["fallback"], checks=said["checks"])
    except Exception as exc:                                         # counted, never dropped
        row["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    return row


def run(n):
    if read(lock_path(n)) != json.loads(json.dumps(lock_data())):
        sys.exit("LOCK differs")
    out, checks = home(n) / "results.json", home(n) / "selfcheck.json"
    if out.exists() or checks.exists():
        sys.exit("results exist: a locked run is done once")
    rows, said, old = [], [], read(DATA / "results.json")
    llms = {arm: Ollama(arm) for arm in MODELS}                      # both versions are checked before the first question
    for arm, llm in llms.items():
        llm.warm()
        for file in dict.fromkeys(r["file"] for r in old):
            seen, previous = [], None
            for r in (x for x in old if x["arm"] == arm and x["file"] == file):
                seen += [s["observation"] for s in r["steps"] if (s.get("observation") or {}).get("lines") is not None and s["observation"].get("id")]
                row = {"arm": arm, "model": llm.model, "digest": llm.digest, **one(llm.ask, r, lambda: opening(arm, file), seen, previous)}
                previous = (r["question"], row["CHECKED"])
                rows.append(row)
                save(out, rows)
                print(arm, r["id"], row["seconds"], row["error"] or [c["status"] + ":" + "+".join(c["reasons"]) for c in row["checks"]], "FALLBACK" if row["fallback"] else "", flush=True)
        for row in (x for x in rows if x["arm"] == arm and x["output"]):
            for k, s in enumerate(row["output"]["sentences"], 1):
                t0 = time.monotonic()
                try:
                    verdict, raw = S.selfcheck(llm.ask, s["text"], [row["cards"][i] for i in s["evidence"] if i in row["cards"]])
                except Exception as exc:
                    verdict, raw = "ERROR", f"{type(exc).__name__}: {str(exc)[:300]}"
                said.append({"arm": arm, "id": row["id"], "n": k, "verdict": verdict, "raw": raw, "seconds": round(time.monotonic() - t0, 2), "model": llm.model, "digest": llm.digest})
                save(checks, said)
        print(arm, "self-check done", flush=True)


NONE = "(không có câu trả lời)"


def sheet(n):
    """Two blind sheets: answers per question, and single AI sentences. No model, no variant, no decision of the check."""
    rows, rnd, key, q = read(home(n) / "results.json"), random.Random(2700 + n), {}, read(QUESTIONS)
    if (home(n) / "key.json").exists():
        sys.exit("sheets exist: a new shuffle would not fit the grades")
    show = lambda r, ids: [f"  {i}: {r['cards'][i]['text']}" + (f" ({r['cards'][i]['note']})" if r["cards"][i]["note"] else "")  # noqa: E731
                           + (f"\n      dòng gốc: {r['lines'][i][:400]}" if i in r["lines"] else "") for i in ids] + list(dict.fromkeys(  # noqa: E731
        "  nghĩa của nhóm: " + m for i in ids for m in r["cards"][i].get("means", ())))
    facts = [x for f in q["files"] for x in (f"# File {f['id']}: sự thật đã kiểm trước", *("- " + t for t in f["facts"]), "")]
    text = ["# Phiếu chấm câu trả lời, thứ tự trộn ngẫu nhiên", "Chấm phần 'Người dùng thấy'. Thẻ chỉ để đối chiếu, người dùng không thấy phần này.", "", *facts]
    for f in q["files"]:
        for i in f["questions"]:
            text += [f"## {i['id']} [{i['kind']}]{' [NỐI TIẾP]' if i['follow_up'] else ''}: {i['question']}", f"Đáp án khóa trước: {i['truth']}", f"Đúng một phần: {i['partial'] or 'không áp dụng'}", ""]
            group = []
            for r in (x for x in rows if x["id"] == i["id"]):
                cited = list(dict.fromkeys(e for s in (r["output"] or {}).get("sentences", []) for e in s["evidence"] if e in r["cards"]))
                same = {}
                for v in ("CODE", "RAW", "CHECKED"):                 # one text is graded once
                    same.setdefault(r[v] or NONE, []).append(v)
                group += [(r["arm"], vs, shown, show(r, cited)) for shown, vs in same.items()]
            rnd.shuffle(group)
            for k, (arm, variants, shown, lines) in enumerate(group, 1):
                key[f"{i['id']}-{k}"] = {"arm": arm, "id": i["id"], "variants": variants}
                text += [f"### {i['id']}-{k}", "Người dùng thấy:", shown, "Thẻ:", *(lines or ["  (không có)"]), ""]
    every = [(r, k, s) for r in rows for k, s in enumerate((r["output"] or {}).get("sentences", []), 1)]
    rnd.shuffle(every)
    skey, stext = {}, ["# Từng câu AI viết, thứ tự trộn ngẫu nhiên",
                       "Nhãn: TRUE, FALSE (trái bằng chứng, không có căn cứ, hoặc biến khả năng thành điều chắc chắn), UNCLEAR.", "", *facts]
    for k, (r, at, s) in enumerate(every, 1):
        skey[f"S{k}"] = {"arm": r["arm"], "id": r["id"], "n": at}
        stext += [f"### S{k} (file {r['file']})", f"Câu hỏi: {r['question']}", f"Câu: {s['text']}", "Thẻ được dẫn:", *(show(r, [e for e in s["evidence"] if e in r["cards"]]) or ["  (không có)"]), ""]
    for name, body in (("sheet.md", text), ("sentences.md", stext)):
        (home(n) / name).write_text("\n".join(body), encoding="utf-8")
    save(home(n) / "key.json", key)
    save(home(n) / "sentence_key.json", skey)


def pairs(n, arm):
    """12 pairs for the Owner: the code answer and the checked answer of the chosen model, order shuffled, questions drawn with seed 27."""
    rows, rnd = {r["id"]: r for r in read(home(n) / "results.json") if r["arm"] == arm}, random.Random(27)
    ids = sorted(i["id"] for f in read(QUESTIONS)["files"] for i in f["questions"] if i["kind"] == "ANSWERABLE")
    key, text = {"arm": arm, "pairs": {}}, ["# Bản nào dễ hiểu và giúp được bạn hơn?", "Với mỗi câu hỏi, ghi A, B hoặc như nhau. Không cần kiểm đúng sai.", ""]
    for k, i in enumerate(rnd.sample(ids, 12), 1):
        two = ["CODE", "CHECKED"]
        rnd.shuffle(two)
        key["pairs"][str(k)] = {"id": i, "A": two[0], "B": two[1], "same_text": rows[i]["CODE"] == rows[i]["CHECKED"]}
        text += [f"## {k}. {rows[i]['question']}", "", "**A**", "", rows[i][two[0]], "", "**B**", "", rows[i][two[1]], "", "Chọn: ", ""]
    (home(n) / "owner_pairs.md").write_text("\n".join(text), encoding="utf-8")
    save(home(n) / "owner_pairs_key.json", key)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    turn = int(args[args.index("--round") + 1]) if "--round" in args else 1
    if turn not in (1, 2):
        sys.exit("PROTOCOL.md allows two rounds")
    if args[0] == "lock":
        if lock_path(turn).exists() and (home(turn) / "results.json").exists():
            sys.exit("this round has run: its lock stays")
        lock_path(turn).write_text(json.dumps(lock_data(), indent=1), encoding="utf-8", newline="\n")
    elif args[0] == "pairs":
        pairs(turn, args[1])
    else:
        {"run": run, "sheet": sheet}[args[0]](turn)
