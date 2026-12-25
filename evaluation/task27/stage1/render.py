"""TASK 27 stage 1: what the user reads (`render-v1`). Code writes everything except the sentences that passed the check."""
import re

from cards import F, POLICY
import check as C
import writer as W

VERSION = "render-v1"
MAX_BASIS = 4
DANGLING = re.compile(r"\s*(?:(?:nhưng|và|tuy nhiên|tuy vậy|vì vậy|vì thế|do đó|do vậy|như vậy|ngoài ra|đồng thời|bên cạnh đó|cụ thể|theo đó|sau đó|mặt khác|hơn nữa|tóm lại)\s*,?\s*)?nó\b", re.I)


def raw(out):
    return " ".join(str(s["text"]).strip() for s in out["sentences"])


def advice(alerted):
    return (f"{POLICY.TEXT['ASK_QUARANTINE']} {POLICY.TEXT['MANUAL_REVIEW']}" if alerted else POLICY.NO_BASIS)


def stand_alone(sentences, checks):
    """A kept sentence right after a dropped one may not start with "Nó" or "Nhưng nó": the reader never saw what it refers to. Only that word changes."""
    for n in range(1, len(checks)):
        if checks[n]["status"] != "DROP" and checks[n - 1]["status"] == "DROP" and DANGLING.match(str(sentences[n]["text"])):
            checks[n]["text"] = re.sub(r"\bnó\b", lambda m: "file này" if m.start() else "File này", checks[n]["text"], count=1, flags=re.I)


def answer(out, cards, question, code_answer, failed=()):
    """-> {text, checks, fallback}. code_answer: the answer of v2.1, used when no sentence is left."""
    checks = [C.check(s, cards, question) for s in (out or {}).get("sentences", [])]
    stand_alone((out or {}).get("sentences", []), checks)
    kept = [c for c in checks if c["status"] != "DROP"]
    if not kept:
        return {"text": code_answer, "checks": checks, "fallback": True}
    text = ["AI nhận định: " + " ".join(c["text"] for c in kept)]
    basis = [i for i in dict.fromkeys(i for c in kept for i in c["evidence"]) if cards[i]["kind"] != "DETECTOR"][:MAX_BASIS]
    if basis:
        text.append("Căn cứ:")
        text += [f"  • {cards[i]['text']}" + (f" ({cards[i]['note']})" if cards[i]["note"] else "") + "." for i in basis]
    codes = list(dict.fromkeys((["HAPPENED"] if F.happened(question) else []) + [u for u in out.get("unknown") or [] if u in W.UNKNOWN]))
    unknown = [W.UNKNOWN[u] for u in codes] + ([f"Có công cụ không chạy được với file này ({', '.join(failed)}), nên kết quả có thể thiếu."] if failed else [])
    if unknown:
        text.append("Chưa biết:")
        text += [f"  • {u}" for u in unknown]
    text.append(cards["DET"]["text"] + ".")
    asks_action = bool(F.ACTION.search(question))
    if asks_action:
        text.append("Khuyến nghị (theo quy tắc): " + advice("CẢNH BÁO file" in cards["DET"]["text"] and "KHÔNG" not in cards["DET"]["text"]))
    if asks_action or F.DANGER.search(question):
        text.append(F.NO_GUARANTEE)
    return {"text": "\n".join(text), "checks": checks, "fallback": False}
