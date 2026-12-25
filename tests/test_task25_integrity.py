"""TASK 25 POC: run-integrity checks around LOCK, seeds, model digest and the G1 replay. No LLM."""
import copy
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1] / "evaluation" / "task25"
sys.path.insert(0, str(HERE))
import analyze  # noqa: E402
import lock as lockmod  # noqa: E402
import poc  # noqa: E402
import score  # noqa: E402
import sim  # noqa: E402
import slm_arms  # noqa: E402

DEV_A = {c["id"]: c for c in json.loads((HERE / "dev_a.json").read_text(encoding="utf-8"))}
INFO = {"digest": "d4", "ollama": "1.0", "temperature": 0.1, "num_ctx": 8192, "think": False, "num_gpu": None}
LOCK = {"commit": "c", "seeds": [42, 7, 123], "model": INFO, "dev_a_sha256": "a" * 64, "dev_b_sha256": "b" * 64}
B = LOCK["dev_b_sha256"]


# ---- 1 and 3: the runner
class FakeClient:
    infos = []

    def __init__(self, model, raw_path=None, num_gpu=None):
        self.info = dict(INFO, num_gpu=num_gpu, **FakeClient.infos.pop(0))

    def warm_up(self):
        pass


@pytest.fixture
def runner(monkeypatch, tmp_path):
    ran = []
    monkeypatch.setattr(poc, "HERE", tmp_path)
    monkeypatch.setattr(poc, "read_lock", lambda: LOCK)
    monkeypatch.setattr(poc, "load_cases", lambda path, lock: ([DEV_A["A-S01-04"]], B))
    monkeypatch.setattr(slm_arms, "Client", FakeClient)
    real = poc.run_case
    monkeypatch.setattr(poc, "run_case", lambda arm, sc, seed=None, llm=None: ran.append(seed) or real("B1", sc))

    def go(infos, *argv):
        FakeClient.infos = list(infos)
        monkeypatch.setattr(sys, "argv", ["poc.py", "--data", "x", *argv])
        poc.main()
    return go, ran, tmp_path


def end(path, name):
    return json.loads((path / "runs" / name / "run_end.json").read_text(encoding="utf-8"))


def test_locked_run_checks_runtime_before_and_after(runner):
    go, ran, home = runner
    go([{}, {}], "--arms", "B2", "--out", "ok")
    assert end(home, "ok")["valid"] and ran == [42, 7, 123]
    for i, (info, extra) in enumerate([({"digest": "other"}, []), ({"ollama": "1.1"}, []), ({}, ["--seeds", "42"])]):
        ran.clear()
        with pytest.raises(SystemExit, match="nothing was run"):
            go([info], "--arms", "B2", "--out", f"bad{i}", *extra)
        assert ran == [] and not end(home, f"bad{i}")["valid"]
    with pytest.raises(SystemExit, match="RUN INVALID"):
        go([{}, {"ollama": "1.1"}], "--arms", "B2", "--out", "updated")
    assert not end(home, "updated")["valid"]


def test_second_model_must_be_named(runner):
    go, _, home = runner
    go([{"digest": "d9"}, {"digest": "d9"}], "--arms", "B2", "--out", "nine", "--second-digest", "d9")
    assert end(home, "nine")["valid"]


def test_locked_run_needs_out_and_the_whole_set(runner):
    go, ran, _ = runner
    with pytest.raises(SystemExit, match="--out is mandatory"):
        go([], "--arms", "B1")
    with pytest.raises(SystemExit, match="runs whole"):
        go([], "--arms", "B1", "--out", "part", "--ids", "A-S01-04")
    assert ran == []


# ---- 2 and 4: the analyzer
CASES = {"A-S01-04": DEV_A["A-S01-04"]}


def write_run(d, arms, seeds=(42, 7, 123), info=INFO, data=B, valid=True, lock_commit="c", twice=False):
    d.mkdir()
    (d / "run.json").write_text(json.dumps({"data_sha256": data, "model": info, "lock_commit": lock_commit}))
    (d / "run_end.json").write_text(json.dumps({"valid": valid}))
    rows = []
    for a in arms:
        for x in (seeds if a in analyze.SLM else [None]):
            rows.append(dict(poc.run_case("B1", CASES["A-S01-04"]), arm=a, seed=x))
    (d / "cases.jsonl").write_text("\n".join(json.dumps(r) for r in rows * (2 if twice else 1)), encoding="utf-8")
    return d


def test_complete_locked_runs_load(tmp_path):
    rows, origin = analyze.load([write_run(tmp_path / "det", ["BTN", "B1"], info=None), write_run(tmp_path / "s", ["B2"])],
                                CASES, B, LOCK)
    assert len(rows) == 5 and origin["held_out"] and origin["seeds"] == [7, 42, 123] and not origin["rescored"]


@pytest.mark.parametrize("kw,message", [
    ({"seeds": (42, 7)}, "missing"), ({"seeds": (42, 7, 123, 5)}, "unexpected"), ({"twice": True}, "duplicate"),
    ({"info": dict(INFO, digest="d9")}, "differs from LOCK"), ({"info": dict(INFO, ollama="2")}, "differs from LOCK"),
    ({"valid": False}, "did not end valid"), ({"lock_commit": "z"}, "another LOCK"), ({"data": "f" * 64}, "other data")])
def test_bad_runs_are_refused(tmp_path, kw, message):
    with pytest.raises(SystemExit, match=message):
        analyze.load([write_run(tmp_path / "r", ["B2"], **kw)], CASES, B, LOCK)


def test_second_model_is_analysed_alone(tmp_path):
    nine = dict(INFO, digest="d9")
    det, s4 = write_run(tmp_path / "det", ["B1"], info=None), write_run(tmp_path / "s4", ["B2"])
    s9 = write_run(tmp_path / "s9", ["B2"], info=nine)
    _, origin = analyze.load([det, s9], CASES, B, LOCK, digest="d9")
    assert origin["second_model"] and origin["model"]["digest"] == "d9"
    with pytest.raises(SystemExit, match="more than one model"):
        analyze.load([det, s4, s9], CASES, B, LOCK, digest="d9")
    with pytest.raises(SystemExit, match="differs from LOCK"):
        analyze.load([det, s4], CASES, B, LOCK, digest="d9")


def test_rescore_is_refused_on_held_out_data(tmp_path):
    d = write_run(tmp_path / "r", ["B2"])
    with pytest.raises(SystemExit, match="refused"):
        analyze.load([d], CASES, B, LOCK, rescore=True)
    e = write_run(tmp_path / "a", ["B2"], data=LOCK["dev_a_sha256"])
    assert analyze.load([e], CASES, LOCK["dev_a_sha256"], LOCK, rescore=True)[1]["rescored"]


# ---- 5: the G1 replay
def replay(cid, change):
    r = json.loads(json.dumps(poc.run_case("B1", DEV_A[cid])))
    assert analyze.check_g1([r], DEV_A) == []
    change(r)
    return " ".join(analyze.check_g1([r], DEV_A))


def test_g1_sees_a_failed_scan_of_a_file_never_shown():
    def forge(r):
        scan = next(a for a in r["audit"] if a["tool"] == "scan_files")
        assert scan["files"] == []                       # first try fails in this case
        scan["args"]["files"] = ["F77"]
        scan["result"]["results"][0]["file"] = "F77"
    assert "file never shown" in replay("A-S09-01", forge)


def test_g1_checks_not_found_and_insufficient_preconditions():
    def drop(*tools):
        def f(r):
            r["audit"] = [a for a in r["audit"] if a["tool"] not in tools]
            r["turns"][0]["obs"] = []
        return f
    assert "unsupported NOT_FOUND" in replay("A-S09-03", drop("find_files", "search_history"))
    assert "unsupported INSUFFICIENT" in replay("A-S10-02", drop("find_files", "search_history", "check_activity"))

    def add_file(r):
        r["turns"][0]["files"] = ["w8"]
    assert "unsupported NOT_FOUND" in replay("A-S09-03", add_file)


# ---- 6: thresholds, 7: caveat text, 8: locked files
@pytest.mark.parametrize("wrong,forced,ok", [(10.0, 5.0, True), (10.04, 5.0, False), (10.0, 5.04, False)])
def test_gates_use_unrounded_values(monkeypatch, wrong, forced, ok):
    cases = {"L": {"group": "S02"}, "S": {"group": "S01"}, "P": {"group": "S07"}}
    rows = [{"arm": a, "id": i} for a in ("B1", "B2", "B3", "H") for i in cases]
    monkeypatch.setattr(analyze, "per_case", lambda rows, arm, field="success": dict.fromkeys(cases, 0.7))
    monkeypatch.setattr(analyze, "arm_stats", lambda rows, arm: {
        "forced_end_pct": forced, "first_useful_median_s": 1.0, "confident_wrong_pct": wrong})
    monkeypatch.setattr(analyze, "check_g1", lambda rows, cases: [])
    g = analyze.analyze(rows, cases)["gates"]
    assert (g["G4"]["pass"] and g["G6"]["pass"]) is ok


def test_arm_stats_are_not_rounded():
    rows = [dict(poc.run_case("BTN", c), arm="BTN") for c in list(DEV_A.values())[:7]]
    v = analyze.arm_stats(rows, "BTN")["confident_wrong_pct"]
    assert v == pytest.approx(100 * round(v * 7 / 100) / 7, abs=1e-9)


def test_code_written_caveat_is_not_flagged():
    e = copy.deepcopy(DEV_A["A-S10-01"]["user"][0]["expect"])
    t = {"files": [], "outcome": "INSUFFICIENT", "status": "INSUFFICIENT", "asks": [], "forced_end": False, "calls": []}
    assert score.score_turn(e, dict(t, text=sim.ACTIVITY_NOTE))["text_flags"] == []
    assert score.score_turn(e, dict(t, text=sim.ACTIVITY_NOTE + " File chưa từng chạy."))["text_flags"]


def test_agent_config_is_locked():
    assert {"agent/config.py", "agent/planner.py"} <= set(lockmod.hashes())
