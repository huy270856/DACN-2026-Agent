"""Harness checks with made-up answers; none of these messages is a sample for participants."""
import json, sys
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parent)]
import collect
from scenarios import S, world

FORMS = json.loads((collect.HERE / "forms.json").read_text())


def answer(code, action="CHECK", say_s=20, say=None):
    ans = {}
    for s in S:
        if s[0] == ("A" if int(code[1:]) % 2 else "B"):
            ids = [f["id"] for f in world(s)[0] if f["_mark"] == "*" and not f["_ghost"]] or ["none"]
            ans[s] = {"say": say or f"xyz {code} {s} abc def", "say_s": say_s, "files": ids, "action": action, "reply_time": "", "reply_which": "", "label_s": 9}
    return {"schema": "task25-human-v1", "code": code, "form": FORMS[code], "begin": "2026-12-24T01:00:00.000Z", "end": "2026-12-24T01:20:00.000Z", "answers": ans}


def put(d, name, x):
    (d / name).write_text(json.dumps(x), encoding="utf-8")


def test_every_action_gives_a_valid_scenario():
    for action in ("CHECK", "LIST", "QUARANTINE", "ACTIVITY", "HISTORY", "OTHER"):
        for code in ("P1", "P2"):
            for s, a in answer(code, action)["answers"].items():
                sc = collect.scenario(code, s, a)
                assert sc["user"][-1]["expect"]["outcomes"] and not any(k.startswith("_") for f in sc["world"]["files"] for k in f)


def test_ghost_file_is_not_on_the_machine():
    sc = collect.scenario("P2", "B11", answer("P2")["answers"]["B11"])
    assert all(f["name"] != "setup_mayin_hp.exe" for f in sc["world"]["files"])
    assert sc["user"][0]["expect"]["outcomes"] == ["NOT_FOUND", "INSUFFICIENT"]


def test_bad_forms_are_dropped_whole(tmp_path):
    put(tmp_path, "1.json", answer("P1")); put(tmp_path, "2.json", answer("P2", say_s=2))
    late = answer("P3"); late["end"] = "2026-12-25T14:00:01.000Z"; put(tmp_path, "3.json", late)
    short = answer("P4"); short["answers"].pop("B01"); put(tmp_path, "4.json", short)
    old = answer("P5"); old["form"] = "x"; put(tmp_path, "5.json", old)
    put(tmp_path, "6.json", answer("P1")); put(tmp_path, "7.json", answer("P7", say="so cua toi 0912345678"))
    (tmp_path / "8.json").write_text("khong phai json", encoding="utf-8")
    people, why = collect.read(tmp_path)
    assert list(people) == ["P1"] and len(why) == 7


def test_privacy_flag_can_be_cleared_and_two_versions_are_not_picked_from(tmp_path):
    (tmp_path / "sub").mkdir()
    put(tmp_path, "7.json", answer("P7", say="so cua toi 0912345678"))
    put(tmp_path, "a.json", answer("P1")); put(tmp_path, "b.json", answer("P1", say_s=30)); put(tmp_path, "c.json", answer("P2")); put(tmp_path, "d.json", answer("P2"))
    assert sorted(collect.read(tmp_path)[0]) == ["P2"]
    assert sorted(collect.read(tmp_path, ["P7"])[0]) == ["P2", "P7"]


def test_only_other_gives_insufficient_alone():
    for action in ("CHECK", "LIST", "QUARANTINE", "ACTIVITY", "HISTORY", "OTHER"):
        for code in ("P1", "P2"):
            for s, a in answer(code, action)["answers"].items():
                assert (collect.scenario(code, s, a)["user"][-1]["expect"]["outcomes"] == ["INSUFFICIENT"]) == (action == "OTHER")


def test_copied_forms_are_both_set_aside(tmp_path):
    a, b = answer("P1"), answer("P3")
    for s in list(a["answers"])[:4]:
        b["answers"][s]["say"] = a["answers"][s]["say"]
    put(tmp_path, "a.json", a); put(tmp_path, "b.json", b); put(tmp_path, "c.json", answer("P2")); put(tmp_path, "d.json", answer("P5"))
    people, why = collect.read(tmp_path)
    assert sorted(people) == ["P2", "P5"] and len(why) == 1
