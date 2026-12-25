import env
from env import *


def case(files, want, id="T", say="x", open=None, reply=None, **u):
    return {"id": id, "say": say, "u": understanding(**u), "open": open, "want": want,
            "files": {k: {**FILE, "name": k + ".exe", **v} for k, v in files.items()},
            "reply": reply or {"say": "không nhớ", "u": {}}}


def want(end, files=(), need=(), also=()):
    return {"end": end, "files": files, "need": need, "also": also}


BAD = case({"a": {"scan": "ATTENTION"}}, [want(("PROPOSE",), ("a",), (("ACTIVITY", "a"),))], "B", hours=24)
OK = case({"a": {}}, [want(("ANSWER",), ("a",), (("SCAN", "a"),))], "G", hours=24)


def test_rule_and_fixed():
    assert play(BAD, rule)["ok"] and play(OK, rule)["ok"]
    assert not play(BAD, fixed)["ok"] and play(BAD, fixed)["sure_wrong"] and play(OK, fixed)["ok"]


def test_no_hidden_facts():
    s = State(BAD).step(("FIND", ""))
    assert s.target("FLAGGED") == () and not s.can(("PROPOSE", "GROUP"))      # not scanned yet
    assert "ATTENTION" not in repr(s.log)


def test_search_respects_information():
    # Same sentence, different machines: a blind plan can serve one of the two, an observer both.
    pair = [State(BAD), State(OK)]
    assert best(pair, 6, full_view)[0] == 2 and best(pair, 6, blind_view)[0] == 1
    assert best(pair, 1, full_view)[0] == 0 and best(pair, 6, coarse_view, False)[0] == 2


def test_budget_ask_and_errors():
    c = case({"a": {"locked": True}}, [want(("INSUFFICIENT",), (), (("ERROR", "a"),))], goal="ACTIVITY", name="a")
    assert play(c, rule)["ok"]
    c = case({"a": {"h": 90.0}, "b": {"h": 2.0}}, [want(("ANSWER",), ("a",), (("SCAN", "a"),))], single=True,
             reply={"say": "tên a", "u": {"name": "a"}})
    s = State(c).step(("ASK", ""))
    assert not s.can(("ASK", "")) and s.step(("FIND", "")).group == ("a",) and play(c, rule)["ok"]
