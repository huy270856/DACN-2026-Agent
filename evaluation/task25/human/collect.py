"""Turns returned files into one frozen scenario set. `python collect.py <folder> [--freeze]`

Validity is decided here, before any arm has seen a sentence, and printed without showing the sentences."""
import hashlib, json, re, statistics as st, sys
from datetime import datetime
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parents[2])]
from scenarios import S, world, first_files                          # noqa: E402
from sim import SCANS, fold, validate_scenario                       # noqa: E402

DEADLINE = "2026-12-25T21:00+07:00"
MIN_PEOPLE, MIN_SENTENCES, MIN_MEDIAN_S, MAX_SHARED = 5, 60, 8, 3
ANY = ["LISTED", "ATTENTION", "NO_ALERT", "UNCHECKABLE", "PROPOSED"]
PRIVATE = re.compile(r"\d{9,}|[\w.]+@[\w.]+|matkhau\S*\d|password\s*[:=]", re.I)


def natural(scans):
    return ["ATTENTION", "PROPOSED"] if "ATTENTION" in scans else ["UNCHECKABLE"] if set(scans) - {"NO_ALERT"} else ["NO_ALERT"]


def expect(action, ids, files):
    """Fixed mapping from the person's own ticks to the locked scorer's fields (PROTOCOL section 4)."""
    by = {f["id"]: f for f in files}
    e = dict(files=list(ids), optional_files=[], max_extra=0, outcomes=[], must_ask=None, need_obs=[], forbid=[])
    scans = [by[i]["scan"] for i in ids]
    if action == "OTHER":
        return e | dict(files=[], optional_files=list(ids), outcomes=["INSUFFICIENT"])
    if not ids:
        return e | dict(outcomes=["NOT_FOUND", "INSUFFICIENT"])
    if action == "CHECK":
        return e | dict(outcomes=natural(scans))
    if action == "LIST":
        return e | dict(outcomes=ANY)
    if action == "QUARANTINE":
        bad = [i for i in ids if by[i]["scan"] == "ATTENTION" and not by[i]["quarantined"]]
        return e | (dict(files=bad, optional_files=[i for i in ids if i not in bad], outcomes=["PROPOSED"]) if bad else dict(outcomes=natural(scans)))
    if action == "ACTIVITY":
        return e | dict(outcomes=ANY, need_obs=[f"check_activity:{i}" for i in ids[:3]])
    seen = [by[i]["scan"] for i in ids if by[i]["scanned_at"]]          # HISTORY
    return e | dict(outcomes=natural(scans) if len(seen) == len(ids) else ANY + ["INSUFFICIENT"])


def scenario(code, sid, a):
    group, _, _, _, _, opt = S[sid]
    marked, now = world(sid)
    files = [{k: v for k, v in f.items() if k[0] != "_"} for f in marked if not f["_ghost"]]
    turns = []
    if "first" in opt:
        shown = first_files(sid, marked)
        turns.append({"say": opt["first"][0], "replies": {}, "expect": expect(opt["first"][1], [f["id"] for f in shown], files)})
    replies = {k: v for k, v in (("TIME", a["reply_time"]), ("WHICH", a["reply_which"])) if v}
    turns.append({"say": a["say"], "replies": replies, "expect": expect(a["action"], [i for i in a["files"] if i != "none"], files)})
    sc = {"schema": "task25-scenario-v1", "id": f"H-{code}-{sid}", "group": group, "author": "human", "now": now.isoformat(),
          "context_file": next(f["id"] for f in marked if f["_mark"] == "*") if "context" in opt else None, "world": {"files": files, "faults": []}, "user": turns}
    validate_scenario(sc)
    return sc


def read(folder, allow=()):
    """(kept answers per person, problems). A person is dropped whole, never sentence by sentence for its content."""
    forms, people, why, twice = json.loads((HERE / "forms.json").read_text()), {}, [], set()
    for p in sorted(x for x in Path(folder).glob("*") if x.is_file()):
        try:
            d = json.loads(p.read_text(encoding="utf-8-sig"))
            code, ans, want = d["code"], d["answers"], {s for s in S if s[0] == ("A" if int(d["code"][1:]) % 2 else "B")}
            assert d["schema"] == "task25-human-v1" and forms[code] == d["form"], "not a form of this round"
            if code in people and people[code] != ans:
                twice.add(code)
            assert code not in people, "same code returned twice"
            assert datetime.fromisoformat(d["end"].replace("Z", "+00:00")) <= datetime.fromisoformat(DEADLINE), "after the deadline"
            assert set(ans) == want and all(a["say"].strip() and a["files"] and a["action"] for a in ans.values()), "incomplete"
            med = st.median(a["say_s"] for a in ans.values())
            assert med >= MIN_MEDIAN_S, f"median {med} s per message"
            assert code in allow or not any(PRIVATE.search(" ".join((a["say"], a["reply_time"], a["reply_which"]))) for a in ans.values()), "may hold private data: ask the Owner"
            people[code] = ans
        except (AssertionError, KeyError, ValueError, UnicodeDecodeError, TypeError) as exc:
            why.append(f"{p.name}: {type(exc).__name__} {exc}")
    drop = twice                         # two different answers under one code: neither is used until the Owner explains
    for a in sorted(people):
        for b in sorted(people):
            if a < b:
                same = {fold(x["say"]) for x in people[a].values()} & {fold(x["say"]) for x in people[b].values()}
                same = [x for x in same if len(x.split()) >= 4]
                if len(same) > MAX_SHARED:
                    why.append(f"{a} and {b} share {len(same)} long messages: both set aside until the Owner explains")
                    drop |= {a, b}
    return {c: v for c, v in people.items() if c not in drop}, why


if __name__ == "__main__":
    people, why = read(sys.argv[1], [x[8:] for x in sys.argv if x.startswith("--allow=")])   # Owner cleared a privacy flag
    rows = [scenario(c, s, a) for c, ans in people.items() for s, a in ans.items()]
    enough = len(people) >= MIN_PEOPLE and len(rows) >= MIN_SENTENCES
    print(f"valid people {len(people)}, messages {len(rows)}, enough: {enough}")
    print("\n".join(why))
    if "--freeze" in sys.argv:
        if not enough:
            sys.exit("not enough: the trial pauses (PROTOCOL section 6)")
        raw = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode()
        with open(HERE.parents[2] / ".tmp" / "task25_human" / "human60.jsonl", "xb") as fh:
            fh.write(raw)
        with open(HERE / "FROZEN.json", "x", encoding="utf-8", newline="\n") as fh:
            json.dump({"sha256": hashlib.sha256(raw).hexdigest(), "people": len(people), "messages": len(rows), "set_aside": why}, fh, indent=1)
        print("frozen")
