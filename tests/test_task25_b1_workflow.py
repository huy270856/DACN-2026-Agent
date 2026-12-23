"""TASK 25 POC: rule arm B1, the button and the shared fixed workflow. Deterministic, no LLM."""
import json
import sys
from datetime import datetime
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1] / "evaluation" / "task25"
sys.path.insert(0, str(HERE))
import b1  # noqa: E402
import poc as run  # noqa: E402
import workflow  # noqa: E402

DEV_A = json.loads((HERE / "dev_a.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 20, 14)


def u(text, last=(), previous=None, slot=None):
    return b1.parse(text, {"slot": slot, "previous": previous, "now": NOW, "last_answer": list(last), "context_file": None})


@pytest.mark.parametrize("text,kind,value,part", [
    ("tải tối hôm qua", "YESTERDAY", 0, "EVENING"), ("tai toi wa", "YESTERDAY", 0, "EVENING"),
    ("khoang 15p truoc", "LAST_MINUTES", 15, "ANY"), ("3 hôm trước", "DAYS_AGO", 3, "ANY"),
    ("tải thứ sáu tuần trước", "DAYS_AGO", 2, "ANY"), ("tải nửa tiếng trước", "LAST_MINUTES", 30, "ANY"),
    ("hôm qua tải nhưng sáng nay mới mở", "YESTERDAY", 0, "ANY"), ("file vừa tải", "LAST_HOURS", 3, "ANY")])
def test_b1_time(text, kind, value, part):
    assert u(text)["time"] == {"kind": kind, "value": value, "part": part}


def test_b1_negation_reference_and_correction():
    a = u("quét file exe hôm nay nhưng không lấy file trong Zalo")
    assert a["kinds"] == ["PE"] and a["not_dirs"] == ["Zalo"] and a["dirs"] == []
    assert u("Quét thôi, đừng cách ly")["intent"] == "CHECK"
    last = [{"name": "a.exe"}, {"name": "b.exe"}]
    assert u("check cai thu 2", last)["index"] == 2 and u("check cai thu 2")["index"] == 0
    assert u("ko phai file nay, file hom qua co", last, workflow.EMPTY)["correction"] == "REJECT"
    assert u("giúp với") is None


def test_every_dev_a_case_closes_every_turn_within_budget():
    for sc in DEV_A:
        for arm in ("BTN", "B1"):
            r = run.run_case(arm, sc)
            assert len(r["turns"]) == len(sc["user"])
            assert arm == "BTN" or all(t["steps"] <= 8 and len(t["asks"]) <= 2 for t in r["turns"])


def test_deterministic_arms_repeat_exactly():
    def key(r):
        return [(t["files"], t["outcome"], t["asks"], t["calls"]) for t in r["turns"]]
    for sc in DEV_A[::5]:
        assert key(run.run_case("B1", sc)) == key(run.run_case("B1", sc))
