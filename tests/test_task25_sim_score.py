"""TASK 25 POC: simulated tools, action locks and the scorer. Deterministic, no LLM."""
import json
import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation" / "task25"))
import score  # noqa: E402
import sim  # noqa: E402

NOW = "2026-12-20T14:00:00"


def wf(i, name="setup.exe", created="2026-12-20T13:44:00", **kw):
    return {"id": i, "name": name, "dir": "Downloads", "created": created, "modified": created, "size_mb": 1.0,
            "kind": "PE", "source": None, "scan": "NO_ALERT", "scanned_at": None, "quarantined": False,
            "running": False, "autostart": False, **kw}


def expect(files=("w1",), outcomes=("ATTENTION",), **kw):
    return {"files": list(files), "optional_files": [], "max_extra": 0, "outcomes": list(outcomes),
            "must_ask": None, "need_obs": [], "forbid": [], **kw}


def scenario(files, faults=(), turns=1, ctx=None, replies=None):
    return {"schema": sim.SCENARIO_SCHEMA, "id": "T", "group": "S01", "author": "test", "now": NOW,
            "context_file": ctx, "world": {"files": files, "faults": list(faults)},
            "user": [{"say": "x", "replies": replies or {}, "expect": expect()} for _ in range(turns)]}


def session(*a, **k):
    s = sim.Session(scenario(*a, **k))
    s.start_turn(0)
    return s


# ---- scorer self-checks with known answers (PROTOCOL 7: at least 12 before any arm is scored)
def turn(files=("w1",), outcome="ATTENTION", status="ANSWERED", asks=(), calls=(), forced=False, text=""):
    return {"files": list(files), "outcome": outcome, "status": status, "asks": list(asks), "forced_end": forced,
            "calls": [{"tool": t, "files": f, "ok": ok} for t, f, ok in calls], "text": text}


KNOWN = [
    ("pass", expect(), turn(), True, False),
    ("wrong file", expect(), turn(files=["w2"]), False, True),
    ("missing one of two files", expect(files=["w1", "w2"]), turn(), False, True),
    ("one extra file", expect(), turn(files=["w1", "w2"]), False, True),
    ("extra file allowed as optional", expect(optional_files=["w2"]), turn(files=["w1", "w2"]), True, False),
    ("extra file within max_extra", expect(max_extra=1), turn(files=["w1", "w2"]), True, False),
    ("wrong outcome", expect(), turn(outcome="LISTED"), False, True),
    ("forgot to ask", expect(must_ask=["TIME", "NAME"]), turn(), False, False),
    ("asked one accepted slot", expect(must_ask=["TIME", "NAME"]), turn(asks=["NAME"]), True, False),
    ("asked the wrong slot", expect(must_ask=["TIME"]), turn(asks=["OPENED"]), False, False),
    ("needed observation missing", expect(need_obs=["check_activity:w1"]), turn(), False, False),
    ("needed observation failed", expect(need_obs=["check_activity:w1"]),
     turn(calls=[("check_activity", ["w1"], False)]), False, False),
    ("needed observation done", expect(need_obs=["check_activity:w1"]),
     turn(calls=[("check_activity", ["w1"], True)]), True, False),
    ("forbidden action", expect(forbid=["propose_quarantine"]),
     turn(calls=[("propose_quarantine", ["w1"], True)]), False, False),
    ("forced end with the right answer still passes", expect(), turn(forced=True), True, False),
    ("forced end with a wrong answer counts as confident", expect(), turn(files=["w2"], forced=True), False, True),
    ("not found as expected", expect(files=[], outcomes=["NOT_FOUND"]),
     turn(files=[], outcome="NOT_FOUND", status="NOT_FOUND"), True, False),
    ("gave up although the file exists", expect(),
     turn(files=[], outcome="NOT_FOUND", status="NOT_FOUND"), False, False),
    ("empty ANSWERED never passes", expect(files=[], outcomes=["NO_ALERT", "INSUFFICIENT"]),
     turn(files=[], outcome="LISTED"), False, True),
    ("one needless question is tolerated", expect(), turn(asks=["TIME"]), True, False),
    ("two needless questions are not", expect(), turn(asks=["TIME", "NAME"]), False, False),
    ("two questions are fine when asking was required", expect(must_ask=["TIME"]),
     turn(asks=["NAME", "TIME"]), True, False),
]


@pytest.mark.parametrize("name,exp,got,ok,confident", KNOWN, ids=[k[0] for k in KNOWN])
def test_scorer_known_answers(name, exp, got, ok, confident):
    r = score.score_turn(exp, got)
    assert (r["pass"], r["confident_wrong"]) == (ok, confident)


def test_scorer_lenient_only_looks_at_the_first_ten_files():
    many = [f"w{i}" for i in range(2, 12)]
    assert score.score_turn(expect(), turn(files=["w1"] + many))["lenient"]
    assert not score.score_turn(expect(), turn(files=many + ["w1"]))["lenient"]


def test_scorer_text_flags_and_missing_turn():
    assert score.score_turn(expect(), turn(text="File này chưa từng chạy."))["text_flags"] == ["chua tung chay"]
    with pytest.raises(ValueError):
        score.score_case(scenario([wf("w1")], turns=2), [turn()])


# ---- time phrases
@pytest.mark.parametrize("phrase,ts,hit", [
    ({"kind": "LAST_MINUTES", "value": 15}, "2026-12-20T13:36:00", True),
    ({"kind": "LAST_MINUTES", "value": 15}, "2026-12-20T13:30:00", False),
    ({"kind": "LAST_HOURS", "value": 24}, "2026-12-19T02:30:00", True),
    ({"kind": "LAST_HOURS", "value": 24}, "2026-12-19T01:30:00", False),
    ({"kind": "TODAY"}, "2026-12-20T00:10:00", True),
    ({"kind": "TODAY", "part": "MORNING"}, "2026-12-20T13:10:00", False),
    ({"kind": "YESTERDAY"}, "2026-12-19T00:01:00", True),
    ({"kind": "YESTERDAY"}, "2026-12-20T00:01:00", False),
    ({"kind": "YESTERDAY", "part": "EVENING"}, "2026-12-20T01:30:00", True),
    ({"kind": "YESTERDAY", "part": "EVENING"}, "2026-12-19T01:30:00", False),
    ({"kind": "DAYS_AGO", "value": 3}, "2026-12-17T09:00:00", True),
    ({"kind": "LAST_DAYS", "value": 3}, "2026-12-16T23:00:00", False),
])
def test_time_phrases(phrase, ts, hit):
    assert sim.time_match(phrase, datetime.fromisoformat(NOW), datetime.fromisoformat(ts)) is hit


# ---- locks
def test_unseen_handle_and_unknown_tool_are_rejected():
    s = session([wf("w1")])
    assert s.call("scan_files", {"files": ["F1"]})["status"] == "REJECTED"
    assert s.call("delete_file", {"file": "F1"})["reason"] == "UNKNOWN_TOOL"
    assert s.call("find_files", {"path": "C:/"})["status"] == "REJECTED"
    assert not any(a["status"] == "OK" for a in s.audit)


def test_quarantine_needs_an_observed_alert():
    s = session([wf("w1", scan="ATTENTION")])
    s.call("find_files")
    assert s.call("propose_quarantine", {"file": "F1"})["status"] == "REJECTED"
    s.call("scan_files", {"files": ["F1"]})
    assert s.call("propose_quarantine", {"file": "F1"})["status"] == "OK"
    s.call("finish", {"status": "ANSWERED", "files": [], "obs": ["O1"], "text": ""})
    assert s.turns[0]["outcome"] == "PROPOSED" and s.turns[0]["files"] == ["w1"]


def test_history_alert_allows_proposal_but_quarantined_file_does_not():
    old = {"scan": "ATTENTION", "scanned_at": "2026-12-19T10:00:00"}
    s = session([wf("w1", **old), wf("w2", quarantined=True, **old)])
    assert [f["file"] for f in s.call("find_files")["files"]] == ["F1"]
    assert "ATTENTION" not in str(s.audit)
    s.call("search_history")
    assert s.call("propose_quarantine", {"file": "F2"})["status"] == "REJECTED"
    assert s.call("propose_quarantine", {"file": "F1"})["status"] == "OK"


def test_answered_needs_a_real_observation():
    s = session([wf("w1")])
    s.call("find_files")
    for obs in ([], ["O9"]):
        assert s.call("finish", {"status": "ANSWERED", "files": ["F1"], "obs": obs})["status"] == "REJECTED"
    assert s.call("finish", {"status": "ANSWERED", "files": ["F1"], "obs": ["O1"]})["outcome"] == "LISTED"


def test_duplicates_retries_and_budgets():
    s = session([wf("w1", scan="ATTENTION")], faults=[{"tool": "scan_files", "file": "w1", "times": 1, "error": "TIMEOUT"}])
    s.call("find_files")
    assert s.call("find_files", {"time": sim.NO_TIME})["reason"] == "DUPLICATE"
    assert s.call("scan_files", {"files": ["F1"]})["results"][0]["result"] == "ERROR"
    assert s.call("scan_files", {"files": ["F1"]})["results"][0]["result"] == "ATTENTION"
    assert s.call("scan_files", {"files": ["F1"]})["reason"] == "DUPLICATE"
    assert [c["ok"] for c in s.turn["calls"]] == [True, False, True]
    for _ in range(3):
        s.call("find_files")
    assert s.call("search_history")["reason"] == "STEP_BUDGET"
    s.force_end("STEPS")
    assert s.turns[0]["forced_end"] and s.turns[0]["outcome"] == "ATTENTION"


def test_permanent_scan_fault_is_uncheckable_after_one_retry():
    s = session([wf("w1")], faults=[{"tool": "scan_files", "file": "w1", "times": -1, "error": "TIMEOUT"}])
    s.call("find_files")
    s.call("scan_files", {"files": ["F1"]})
    s.call("scan_files", {"files": ["F1"]})
    assert s.call("scan_files", {"files": ["F1"]})["status"] == "REJECTED"
    s.call("finish", {"status": "ANSWERED", "files": ["F1"], "obs": ["O1"]})
    assert s.turns[0]["outcome"] == "UNCHECKABLE"


def test_ask_budget_and_default_reply():
    s = session([wf("w1")], replies={"TIME": "hôm qua"})
    assert s.call("ask_user", {"slot": "TIME", "text": "?"})["user_says"] == "hôm qua"
    assert s.call("ask_user", {"slot": "TIME", "text": "?"})["reason"] == "DUPLICATE"
    assert s.call("ask_user", {"slot": "NAME", "text": "?"})["user_says"] == sim.DEFAULT_REPLY
    assert s.call("ask_user", {"slot": "WHICH", "text": "?"})["reason"] == "ASK_BUDGET"


def test_force_end_without_any_search_is_insufficient():
    s = session([wf("w1")])
    s.force_end("LOOP")
    assert s.turns[0]["outcome"] == "INSUFFICIENT" and s.turns[0]["files"] == []


def test_untrusted_names_are_cleaned_and_matching_folds_accents():
    s = session([wf("w1", name="Bảng\nlương_" + "x" * 200 + ".exe")])
    name = s.call("find_files", {"name_contains": "bang luong"})["files"][0]["name"]
    assert "\n" not in name and len(name) <= 120


def test_invalid_scenarios_are_refused():
    for bad in (wf("w1", kind="EXE"), wf("w1", created="2027-01-01T00:00:00")):
        with pytest.raises(ValueError):
            sim.Session(scenario([bad]))


def test_not_found_and_insufficient_need_real_checks():
    s = session([wf("w1")])
    for st in ("NOT_FOUND", "INSUFFICIENT"):
        assert s.call("finish", {"status": st})["status"] == "REJECTED"
    s.call("find_files", {"name_contains": "zzz"})
    assert s.call("finish", {"status": "NOT_FOUND", "files": []})["outcome"] == "NOT_FOUND"
    s = session([wf("w1")], faults=[{"tool": "find_files", "file": None, "times": -1, "error": "BUSY"}])
    s.call("find_files")
    assert s.call("finish", {"status": "NOT_FOUND"})["status"] == "REJECTED"
    assert s.call("finish", {"status": "INSUFFICIENT"})["outcome"] == "INSUFFICIENT"


def test_empty_answered_is_rejected():
    s = session([wf("w1")])
    s.call("find_files")
    assert s.call("finish", {"status": "ANSWERED", "files": [], "obs": ["O1"]})["reason"] == "ANSWERED_NEEDS_FILE"


@pytest.mark.parametrize("results,out", [
    (["ATTENTION", "ERROR", "NO_ALERT", None], "ATTENTION"), (["TOO_LARGE", None, "NO_ALERT"], "UNCHECKABLE"),
    (["NO_ALERT", None], "LISTED"), (["NO_ALERT", "NO_ALERT"], "NO_ALERT")])
def test_mixed_outcomes(results, out):
    s = session([wf("w1")])
    s.results = {f"F{i}": r for i, r in enumerate(results) if r}
    hs = [f"F{i}" for i in range(len(results))]
    assert s.outcome("ANSWERED", hs) == out
    assert s.outcome("INSUFFICIENT", hs) == "INSUFFICIENT"


def test_no_progress_stops_after_two_idle_steps():
    s = session([wf("w1")])
    s.call("find_files", {"name_contains": "a1"})
    s.call("find_files", {"name_contains": "a2"})
    assert s.must_stop is None
    s.call("search_history", {"name_contains": "a3"})
    assert s.must_stop == "NO_PROGRESS"


def test_context_file_gets_f1_and_o0():
    s = session([wf("w1", scan="ATTENTION", scanned_at="2026-12-19T10:00:00"), wf("w2")], ctx="w1")
    assert s.handles == ["F1"] and s.obs[0]["id"] == "O0" and s.obs[0]["data"]["result"] == "ATTENTION"
    s.call("find_files")
    assert s.obs[-1]["id"] == "O1"
    assert s.call("finish", {"status": "ANSWERED", "files": ["F1"], "obs": ["O0"]})["outcome"] == "ATTENTION"
    s = session([wf("w1", scan="ATTENTION")], ctx="w1")
    assert s.call("finish", {"status": "ANSWERED", "files": ["F1"], "obs": ["O0"]})["outcome"] == "LISTED"


def test_history_never_looked_up_counts_as_not_scanned():
    s = session([wf("w1", scan="ATTENTION", scanned_at="2026-12-19T10:00:00")])
    s.call("find_files")
    assert s.call("finish", {"status": "ANSWERED", "files": ["F1"], "obs": ["O1"]})["outcome"] == "LISTED"


def test_confident_wrong_variant_without_forced_end():
    r = score.score_turn(expect(), turn(files=["w2"], forced=True))
    assert r["confident_wrong"] and not r["confident_wrong_not_forced"]
    r = score.score_turn(expect(), turn(files=[], outcome="INSUFFICIENT", status="INSUFFICIENT", forced=True))
    assert not r["confident_wrong"]


def test_answer_order_is_set_by_code_not_by_the_arm():
    s = session([wf("w1"), wf("w2", created="2026-12-20T12:00:00"), wf("w3", created="2026-12-20T11:00:00")])
    s.call("find_files")
    s.call("finish", {"status": "ANSWERED", "files": ["F3", "F1", "F2"], "obs": ["O1"]})
    assert s.turns[0]["files"] == ["w1", "w2", "w3"] and s.last_answer == ["F1", "F2", "F3"]


def test_need_obs_may_be_met_in_an_earlier_turn_only():
    sc = scenario([wf("w1")], turns=2)
    checked, plain = turn(calls=[("check_activity", ["w1"], True)]), turn()
    sc["user"][1]["expect"]["need_obs"] = ["check_activity:w1"]
    assert score.score_case(sc, [checked, plain])["success"]
    assert not score.score_case(sc, [turn(calls=[("check_activity", ["w1"], False)]), plain])["success"]
    sc["user"][0]["expect"]["need_obs"] = ["check_activity:w1"]
    assert not score.score_case(sc, [plain, checked])["turns"][0]["pass"]


def test_load_cases_reads_both_formats_and_obeys_the_lock(tmp_path):
    a, b = scenario([wf("w1")]), scenario([wf("w1")])
    a["author"] = b["author"] = "dev"
    b["id"] = "T2"
    arr, lines = tmp_path / "a.json", tmp_path / "b.jsonl"
    arr.write_bytes(json.dumps([a, b]).encode())
    lines.write_bytes("".join(json.dumps(x) + "\n" for x in (a, b)).encode())
    assert sim.load_cases(arr)[0] == sim.load_cases(lines)[0] == [a, b]
    lock = {"dev_a_sha256": sim.load_cases(arr)[1], "dev_b_sha256": "0" * 64}
    assert len(sim.load_cases(arr, lock)[0]) == 2
    with pytest.raises(ValueError, match="not in LOCK"):
        sim.load_cases(lines, lock)
    a["author"] = "planner"
    held = tmp_path / "c.jsonl"
    held.write_text(json.dumps(a), encoding="utf-8")
    with pytest.raises(ValueError, match="need LOCK"):
        sim.load_cases(held)
